#pragma once
#include "libOTe/config.h"
#ifdef ENABLE_SPIN
#include "libOTe/TwoChooseOne/ConfigureCode.h"
#include "cryptoTools/Common/Aligned.h"
#include <spin/Code.h>
#include <spin/PreparedEncoder.h>
#include <algorithm>
#include <cstring>
#include <optional>
#include <variant>
#include <stdexcept>
#if defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace osuCrypto {

// Silent OT's SPIN compression (MultType::Spin): one party's prepared Turbo
// SPIN encoder (spin::Parameters::PacketRs8T64) and its scratch. Both parties
// must construct it from the same request, seed and noise distribution.
// Regular noise uses the full seeded setup; stationary noise uses the banked
// heuristic refresh. SpinConfigure (ConfigureCode.h) picks the noise.
class SpinCode {
public:
    // A stationary batch also scans a seed vector of nearly the same size.
    static constexpr u64 streamBlocks(SdNoiseDistribution noise) {
        return u64(1) << (noise == SdNoiseDistribution::Stationary ? 20 : 21);
    }

    // Called once on the empty expansion vector during configuration.
    static void reserveExpansion(AlignedUnVector<block>& v, u64 n) {
        if (n < (u64(1) << 19))
            return;
        // The pinned cryptoTools allocator guarantees 32 bytes. The leaf
        // kernels check the actual address before using 64-byte stores.
        v.reserve(n);
#if defined(__linux__) && defined(MADV_HUGEPAGE)
        // Only advise complete pages owned by this allocation. No dependency
        // on the kernel granting the request.
        const auto page = sysconf(_SC_PAGESIZE);
        if (page > 0) {
            const auto ptr = reinterpret_cast<std::uintptr_t>(v.data());
            const auto begin = (ptr + page - 1) / page * page;
            const auto end = (ptr + n * sizeof(block)) / page * page;
            if (end > begin)
                (void)madvise(reinterpret_cast<void*>(begin), end - begin, MADV_HUGEPAGE);
        }
#endif
    }

    // K for a request: the next multiple of 128, at least 8192 so the noise
    // configuration has room for its partitions. Not tied to the distance
    // certificates, which cover K = 2^14, 2^16, ..., 2^26.
    static u64 messageSize(u64 requested) {
        constexpr u64 minimum = 8192, maximum = u64(1) << 40;
        if (!requested || requested > maximum)
            throw std::invalid_argument("SPIN OT request size is out of range");
        const auto k = roundUpTo(std::max(requested, minimum), spin::message_alignment(parameters));
        if (!spin::valid_message_size(parameters, k))
            throw std::invalid_argument("SPIN OT request exceeds the largest Turbo code");
        return k;
    }

    SpinCode(u64 requested, block seed, SdNoiseDistribution noise,
        u64 bankSeed = spin::SetupOptions{}.bank_seed)
        : mEncoder(std::in_place_type<spin::PreparedEncoder>,
            spin::CodeSpec{ messageSize(requested), parameters, seed.get<u64>(0), seed.get<u64>(1) },
            spin::SetupOptions{ setup(noise).mode, bankSeed })
        , mBlocks(encoder().make_workspace())
    {}

    // Applies to the owned bank and persists across in-place refreshes.
    void setBankedScratchPolicy(spin::BankedScratchPolicy policy) {
        if (auto* owned = std::get_if<spin::PreparedEncoder>(&mEncoder))
            owned->setBankedScratchPolicy(policy);
        else
            throw std::invalid_argument("Shared full SPIN encoders have no banked scratch policy");
    }

    // Share a regular map across parties or workers. Each handle owns its scratch.
    explicit SpinCode(std::shared_ptr<const spin::PreparedEncoder> full)
        : mEncoder(std::move(full)), mBlocks(checkedFull().make_workspace())
    {}

    // Reseed in place when the size and noise mode match; otherwise rebuild.
    // A rebuild keeps the existing code's bank seed, so a worker-specific bank
    // stays on the same bank (and in step with its peer) across size changes.
    static void prepare(std::optional<SpinCode>& code, u64 requested, block seed, SdNoiseDistribution noise) {
        const spin::CodeSeed next{ seed.get<u64>(0), seed.get<u64>(1) };
        if (code && code->messageSize() == messageSize(requested) &&
            code->encoder().setup_options().mode == setup(noise).mode) {
            if (auto* owned = std::get_if<spin::PreparedEncoder>(&code->mEncoder)) {
                owned->setCodeSeed(next);
                return;
            }
            const auto spec = code->encoder().specification();
            if (spec.route_seed == next.route && spec.inner_seed == next.inner)
                return;
        }
        const u64 bankSeed = code ? code->encoder().setup_options().bank_seed
                                  : spin::SetupOptions{}.bank_seed;
        code.emplace(requested, seed, noise, bankSeed);
    }

    u64 messageSize() const { return encoder().message_size(); }
    u64 codeSize() const { return encoder().code_size(); }
    const spin::PreparedEncoder& encoder() const {
        if (const auto* owned = std::get_if<spin::PreparedEncoder>(&mEncoder))
            return *owned;
        return *std::get<std::shared_ptr<const spin::PreparedEncoder>>(mEncoder);
    }

    // Transposed encoding in place: x holds 2K blocks; the first K receive the
    // result and the rest are unchanged.
    auto reverseStream() { return encoder().reverse_stream(mBlocks); }

    void transpose(span<block> x) {
        encoder().transpose_inplace<block>(std::span<block>(x.data(), x.size()), mBlocks);
    }

    // The same map on 2K choice bytes, each 0 or 1 (correlated OT's separate
    // choices), through SPIN's bit-vector transpose. The first K bytes receive
    // the result. The first call allocates the bit workspace and scratch.
    void transpose(span<u8> x) {
        const u64 n = codeSize(), k = messageSize();
        if (x.size() != n)
            throw std::invalid_argument("SPIN choice transpose needs 2K bytes");
        if (!mBits) {
            mBits.emplace(encoder().make_bit_workspace());
            mBitsIn.resize(n / 64);
            mBitsOut.resize(k / 64);
        }
        constexpr u64 low = 0x0101010101010101ull;
        u64 high = 0;
        for (u64 w = 0; w < n / 64; ++w) {
            u64 word = 0;
            for (u64 j = 0; j < 8; ++j) {
                u64 v;
                std::memcpy(&v, x.data() + 64 * w + 8 * j, 8);
                high |= v & ~low;
                word |= ((v * 0x0102040810204080ull) >> 56) << (8 * j);
            }
            mBitsIn[w] = word;
        }
        if (high)
            throw std::invalid_argument("SPIN choice bytes must be 0 or 1");
        encoder().transpose_bits(std::span<const u64>(mBitsIn.data(), mBitsIn.size()),
            std::span<u64>(mBitsOut.data(), mBitsOut.size()), *mBits);
        for (u64 i = 0; i < k; i += 8) {
            const u64 bits = (mBitsOut[i / 64] >> (i % 64)) & 255;
            const u64 v = (((bits & 127) * 0x0002040810204081ull) & low) | ((bits >> 7) << 56);
            std::memcpy(x.data() + i, &v, 8);
        }
    }

private:
    static constexpr auto parameters = spin::Parameters::PacketRs8T64;
    static spin::SetupOptions setup(SdNoiseDistribution noise) {
        if (noise != SdNoiseDistribution::Regular && noise != SdNoiseDistribution::Stationary)
            throw std::invalid_argument("Invalid SPIN noise distribution");
        return { noise == SdNoiseDistribution::Stationary ? spin::SetupMode::BankedHeuristic : spin::SetupMode::Full };
    }

    const spin::PreparedEncoder& checkedFull() const {
        const auto& full = std::get<std::shared_ptr<const spin::PreparedEncoder>>(mEncoder);
        if (!full || full->setup_options().mode != spin::SetupMode::Full ||
            full->specification().parameters != parameters)
            throw std::invalid_argument("SPIN requires a full Turbo encoder");
        return *full;
    }

    std::variant<spin::PreparedEncoder, std::shared_ptr<const spin::PreparedEncoder>> mEncoder;
    spin::PreparedEncoder::Workspace mBlocks;
    std::optional<spin::PreparedEncoder::BitWorkspace> mBits;
    AlignedUnVector<u64> mBitsIn, mBitsOut;
};

}
#endif
