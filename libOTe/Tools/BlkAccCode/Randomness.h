#pragma once

#include <array>
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Common/block.h>

namespace osuCrypto
{

    // Keyed 32-bit mixer used as the Feistel round function of Feistel2KPerm:
    //
    //   feistelMix32(key, x) = fmix32(x + key + 0x9e3779b9)
    //
    // where fmix32 is the MurmurHash3 32-bit finalizer. The two multiplications
    // are what make the round function nonlinear over GF(2); a xorshift-only
    // round function is GF(2)-linear and leaves the Feistel network with
    // high probability differentials. This is a statistical mixer for a public
    // permutation, not a PRF: the round keys are derived from the public code seed.
    //
    // The scalar and SIMD overloads must agree bit for bit, since the sender and
    // receiver have to compute the same permutation regardless of which one a
    // given code path uses.
    inline u32 feistelMix32(u32 key, u32 x)
    {
        x += key;
        x += 0x9e3779b9u;
        x ^= x >> 16;
        x *= 0x85ebca6bu;
        x ^= x >> 13;
        x *= 0xc2b2ae35u;
        x ^= x >> 16;
        return x;
    }

    // Portable four lane version of feistelMix32. Used when SSE is not enabled.
    inline block feistelMix32Portable(const block& key, const block& x)
    {
        auto k = key.get<u32>();
        auto v = x.get<u32>();
        for (u64 i = 0; i < 4; ++i)
            v[i] = feistelMix32(k[i], v[i]);
        return block(v);
    }

    // Four lane version of feistelMix32. Each 32-bit lane of x is mixed with
    // the corresponding 32-bit lane of key.
    inline block feistelMix32(const block& key, const block& x)
    {
#ifdef OC_ENABLE_SSE2
        __m128i v = _mm_add_epi32(x, key);
        v = _mm_add_epi32(v, _mm_set1_epi32(static_cast<int>(0x9e3779b9u)));
        v = _mm_xor_si128(v, _mm_srli_epi32(v, 16));
        v = _mm_mullo_epi32(v, _mm_set1_epi32(static_cast<int>(0x85ebca6bu)));
        v = _mm_xor_si128(v, _mm_srli_epi32(v, 13));
        v = _mm_mullo_epi32(v, _mm_set1_epi32(static_cast<int>(0xc2b2ae35u)));
        v = _mm_xor_si128(v, _mm_srli_epi32(v, 16));
        return v;
#else
        return feistelMix32Portable(key, x);
#endif
    }

}
