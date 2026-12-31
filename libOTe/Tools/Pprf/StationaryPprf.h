#pragma once
#include "libOTe/config.h"

#ifdef ENABLE_PPRF
#include "RegularPprf.h"
#include "PprfUtil.h"
#include "cryptoTools/Common/Matrix.h"

namespace osuCrypto
{

	extern const std::array<AES, 2> gGgmAes;

#define STATIONARY_PPRF_SIMD8(VAR, STATEMENT) do { \
	{ constexpr u64 VAR = 0; STATEMENT; } \
	{ constexpr u64 VAR = 1; STATEMENT; } \
	{ constexpr u64 VAR = 2; STATEMENT; } \
	{ constexpr u64 VAR = 3; STATEMENT; } \
	{ constexpr u64 VAR = 4; STATEMENT; } \
	{ constexpr u64 VAR = 5; STATEMENT; } \
	{ constexpr u64 VAR = 6; STATEMENT; } \
	{ constexpr u64 VAR = 7; STATEMENT; } \
} while (0)

	namespace pprf
	{
		// The per-batch leaf refresh can use the block kernel below when leaves
		// are blocks, addition is XOR and the output is contiguous.
		template<typename F, typename CoeffCtx, typename Iter>
		constexpr bool stationaryBlockLeaves =
			std::is_same_v<F, block> &&
			std::is_base_of_v<CoeffCtxGF2, CoeffCtx> &&
			std::contiguous_iterator<Iter>;

#ifdef OC_ENABLE_VAES
		// One tree: out[i] = H(in[i]) = AES(in[i]) ^ in[i], the correlation-robust
		// hash of AES::hashBlocks, returning the XOR of all n outputs. Eight
		// independent AES chains per step keep both AES units busy (512-bit:
		// 32 blocks, 256-bit: 16 blocks); keys are broadcast once per batch.
		template<bool NT = false, bool ClearLow = false, bool Ahead = false>
		OC_FORCEINLINE block stationaryTreeLeaves(
			const AES& aes, const pprfVaes::YmmKey& yk,
#ifdef ENABLE_AVX512
			const pprfVaes::ZmmKey& zk,
#endif
			const block* in, block* out, u64 n)
		{
			u64 i = 0;
			__m256i ysum = _mm256_setzero_si256();
#ifdef ENABLE_AVX512
			__m512i zsum0 = _mm512_setzero_si512(), zsum1 = _mm512_setzero_si512();
			for (; i + 32 <= n; i += 32)
			{
				if constexpr (NT || Ahead) {
                    constexpr u64 ahead = 8;
                    if (n - i >= ahead + 32)
                        STATIONARY_PPRF_SIMD8(c, _mm_prefetch(
                            reinterpret_cast<const char*>(in + i + ahead + 4*c), _MM_HINT_NTA));
                }
                __m512i x[8], a[8];
				STATIONARY_PPRF_SIMD8(c, x[c] = _mm512_loadu_si512(in + i + 4 * c));
				STATIONARY_PPRF_SIMD8(c, a[c] = _mm512_xor_si512(x[c], zk.k[0]));
				for (u64 r = 1; r < 10; ++r)
					STATIONARY_PPRF_SIMD8(c, a[c] = _mm512_aesenc_epi128(a[c], zk.k[r]));
				STATIONARY_PPRF_SIMD8(c, a[c] = _mm512_xor_si512(_mm512_aesenclast_epi128(a[c], zk.k[10]), x[c]));
				if constexpr (NT) {
					STATIONARY_PPRF_SIMD8(c, _mm512_stream_si512(reinterpret_cast<__m512i*>(out + i + 4 * c), pprfVaes::leafOutput<ClearLow>(a[c])));
				} else {
					STATIONARY_PPRF_SIMD8(c, _mm512_storeu_si512(out + i + 4 * c, pprfVaes::leafOutput<ClearLow>(a[c])));
				}
				// 0x96 = three-way XOR.
				zsum0 = _mm512_ternarylogic_epi64(zsum0, a[0], a[2], 0x96);
				zsum1 = _mm512_ternarylogic_epi64(zsum1, a[1], a[3], 0x96);
				zsum0 = _mm512_ternarylogic_epi64(zsum0, a[4], a[6], 0x96);
				zsum1 = _mm512_ternarylogic_epi64(zsum1, a[5], a[7], 0x96);
			}
			const auto z = _mm512_xor_si512(zsum0, zsum1);
			ysum = _mm256_xor_si256(_mm512_castsi512_si256(z), _mm512_extracti64x4_epi64(z, 1));
#endif
			for (; i + 16 <= n; i += 16)
			{
				__m256i x[8], a[8];
				STATIONARY_PPRF_SIMD8(c, x[c] = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + i + 2 * c)));
				STATIONARY_PPRF_SIMD8(c, a[c] = _mm256_xor_si256(x[c], yk.k[0]));
				for (u64 r = 1; r < 10; ++r)
					STATIONARY_PPRF_SIMD8(c, a[c] = _mm256_aesenc_epi128(a[c], yk.k[r]));
				STATIONARY_PPRF_SIMD8(c, a[c] = _mm256_xor_si256(_mm256_aesenclast_epi128(a[c], yk.k[10]), x[c]));
				STATIONARY_PPRF_SIMD8(c, _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + i + 2 * c), pprfVaes::leafOutput<ClearLow>(a[c])));
				STATIONARY_PPRF_SIMD8(c, ysum = _mm256_xor_si256(ysum, a[c]));
			}
			for (; i + 2 <= n; i += 2)
			{
				const auto x = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + i));
				auto a = _mm256_xor_si256(x, yk.k[0]);
				for (u64 r = 1; r < 10; ++r)
					a = _mm256_aesenc_epi128(a, yk.k[r]);
				a = _mm256_xor_si256(_mm256_aesenclast_epi128(a, yk.k[10]), x);
				_mm256_storeu_si256(reinterpret_cast<__m256i*>(out + i), pprfVaes::leafOutput<ClearLow>(a));
				ysum = _mm256_xor_si256(ysum, a);
			}
			block sum = _mm_xor_si128(_mm256_castsi256_si128(ysum), _mm256_extracti128_si256(ysum, 1));
			if (i < n)
			{
				out[i] = aes.hashBlock(in[i]);
				sum ^= out[i];
				if constexpr (ClearLow)
					out[i] &= AllOneBlock ^ OneBlock;
			}
			return sum;
		}
#endif

		// Hash every cached leaf of every tree into `out` (tree-major, as the
		// cache) and call perTree(j, sum_j) after tree j, where sum_j is the XOR
		// of tree j's outputs. Not a coroutine and not inlined: the SIMD keys
		// and chains stay on the stack, out of the caller's coroutine frame.
		template<bool ClearLow = false, typename PerTree>
		OC_NOINLINE void stationaryBlockLeafRefresh(const AES& aes,
			const block* share, block* out, u64 numTrees, u64 treeSize, PerTree&& perTree, [[maybe_unused]] bool stream = false)
		{
#ifdef OC_ENABLE_VAES
			const pprfVaes::YmmKey yk(aes);
#ifdef ENABLE_AVX512
			const pprfVaes::ZmmKey zk(aes);
#endif
			for (u64 j = 0; j < numTrees; ++j)
			{
				const auto offset = j * treeSize;
#ifdef ENABLE_AVX512
				if (stream && !(reinterpret_cast<std::uintptr_t>(out + offset) & 63))
					perTree(j, stationaryTreeLeaves<true, ClearLow>(aes, yk, zk, share + offset, out + offset, treeSize));
				else
					perTree(j, stationaryTreeLeaves<false, ClearLow>(aes, yk, zk, share + offset, out + offset, treeSize));
#else
				perTree(j, stationaryTreeLeaves<false>(aes, yk, share + offset, out + offset, treeSize));
#endif
			}
#ifdef ENABLE_AVX512
			if (stream) {
				// The packed receiver reads its punctures after the complete batch.
				if constexpr (ClearLow) _mm_mfence();
				else _mm_sfence();
			}
#endif
#else
			for (u64 j = 0; j < numTrees; ++j)
			{
				const auto offset = j * treeSize;
				aes.hashBlocks(share + offset, treeSize, out + offset);
				block sum = ZeroBlock;
				for (u64 i = 0; i < treeSize; ++i)
					sum ^= out[offset + i];
				perTree(j, sum);
			}
#endif
		}
	}


	template<
		typename F,
		typename CoeffCtx = DefaultCoeffCtx<F>
	>
	class StationaryPprfSender : public PprfSender<F, CoeffCtx> {
	public:

		using VecF = typename CoeffCtx::template Vec<F>;

		RegularPprfSender<block> mSender;

		AlignedUnVector<block> mShare;

		u64 mExpandCounter = 0;

		bool mExpanded = false;
		bool mStreamLeaves = false;


		void configure(u64 domainSize, u64 pointCount) override
		{
			mExpanded = false;
			mStreamLeaves = false;
			mExpandCounter = 0;
			mShare.clear();
			mSender.configure(domainSize, pointCount);
		}

		// the number of base OTs that should be set.
		u64 baseOtCount() const override{
			if (mExpanded)
				return 0;
			else
				return mSender.baseOtCount();
		}

		// returns true if the base OTs are currently set.
		bool hasBaseOts() const  override {
			return mExpanded || mSender.hasBaseOts();
		}


		void setBase(span<const std::array<block, 2>> baseMessages) override {
			if (baseOtCount() != static_cast<u64>(baseMessages.size()))
				throw RTE_LOC;
			if (mExpanded)
				return;
			mSender.setBase(baseMessages);
		}

		task<> expand(
			Socket& chl,
			const VecF& value,
			block seed,
			VecF& output,
			PprfOutputFormat oFormat,
			bool programPuncturedPoint,
			u64 numThreads,
			CoeffCtx ctx = {}) override
		{
			if (oFormat != PprfOutputFormat::ByTreeIndex)
				throw RTE_LOC;//not impl
			if (!programPuncturedPoint)
				throw RTE_LOC;//not impl

			u64 numTrees = mSender.mPntCount;
			u64 treeSize = mSender.mDomain;
			pprf::validateExpandFormat(oFormat, output, treeSize, numTrees);
			if (value.size() != numTrees)
				throw std::invalid_argument("Stationary PPRF requires one value per tree. " LOCATION);
			if (mExpanded == false)
			{
				this->setTimePoint("StationaryPprfSender::expand.pprf start");
				mShare.resize(pprf::checkedSize(pprf::checkedMul(numTrees, treeSize)));
				co_await mSender.expand(chl, {}, seed, mShare, PprfOutputFormat::ByTreeIndex, false, numThreads);
				mExpanded = true;
				mExpandCounter = 0;
				this->setTimePoint("StationaryPprfSender::expand.pprf done");
			}


			MatrixView<block> share(mShare.data(), numTrees, treeSize);
			VecF sum, val;
			ctx.resize(sum, 8);
			ctx.resize(val, 8);
			ctx.zero(sum.begin(), sum.end());
			PRNG otMasker;
			std::array<block, 8> seeds;

			AES aes(mAesFixedKey.hashBlock(
				block(24152452152341234, 213423421546325324) ^
				block(mExpandCounter++)));

			std::vector<u8> buffer(pprf::checkedSize(
				pprf::checkedMul(ctx.template byteSize<F>(), numTrees)));

			if constexpr (pprf::stationaryBlockLeaves<F, CoeffCtx, decltype(output.begin())>)
			{
				// Same values as the generic loop below: leaf message j is
				// value[j] ^ (XOR of tree j's refreshed leaves).
				pprf::stationaryBlockLeafRefresh(aes, mShare.data(), std::to_address(output.begin()),
					numTrees, treeSize, [&](u64 j, block sum) {
						const block msg = sum ^ value[j];
						std::memcpy(buffer.data() + j * sizeof(block), &msg, sizeof(block));
					}, mStreamLeaves);
				co_await chl.send(std::move(buffer));
				co_return;
			}

			span<u8> leafMsgs = buffer;
			auto shareIter = share.data();
			auto outIter = output.begin();
			auto treeSize8 = treeSize / 8 * 8;


#define SIMD8(VAR, STATEMENT) \
	{ constexpr u64 VAR = 0; STATEMENT; }\
	{ constexpr u64 VAR = 1; STATEMENT; }\
	{ constexpr u64 VAR = 2; STATEMENT; }\
	{ constexpr u64 VAR = 3; STATEMENT; }\
	{ constexpr u64 VAR = 4; STATEMENT; }\
	{ constexpr u64 VAR = 5; STATEMENT; }\
	{ constexpr u64 VAR = 6; STATEMENT; }\
	{ constexpr u64 VAR = 7; STATEMENT; }\
	do{}while(0)

			for (u64 j = 0; j < numTrees; ++j)
			{
				ctx.zero(sum.begin(), sum.end());
				ctx.copy(sum[0], value[j]);
				u64 k = 0; 
				for (; k < treeSize8; k += 8)
				{
					aes.hashBlocks<8>(shareIter, seeds.data());

					SIMD8(q, ctx.template fromBlock<F>(val[q], seeds[q]));
					SIMD8(q, ctx.plus(sum[q], sum[q], val[q]));
					SIMD8(q, ctx.copy(outIter[q], val[q]));

					outIter += 8;
					shareIter += 8;
				}

				for (; k < treeSize; ++k)
				{
					auto seed = aes.hashBlock(*shareIter++);
					ctx.template fromBlock<F>(val[0], seed);
					ctx.plus(sum[0], sum[0], val[0]);
					ctx.copy(*outIter++, val[0]);
				}
				for (u64 i = 1; i < 8; ++i)
					ctx.plus(sum[0], sum[0], sum[i]);

				// copy m0 into the output buffer.
				span<u8> buff = leafMsgs.subspan(0, ctx.template byteSize<F>());
				leafMsgs = leafMsgs.subspan(buff.size());
				ctx.serialize(sum.begin(), sum.begin()+1, buff.begin());
			}

			co_await chl.send(std::move(buffer));
		}

		void clear() override {
			mSender.clear();
			mShare.clear();
			mExpanded = false;
			mExpandCounter = 0;
		}

	};


	template<
		typename F,
		typename CoeffCtx = DefaultCoeffCtx<F>
	>
	class StationaryPprfReceiver : public PprfReceiver<F, CoeffCtx>
	{
	public:

		RegularPprfReceiver<block> mRecver;
		AlignedUnVector<block> mShare;
		bool mExpanded = false;
		u64 mExpandCounter = 0;
		using VecF = typename CoeffCtx::template Vec<F>;

		void configure(u64 domainSize, u64 pointCount) override
		{
			mRecver.configure(domainSize, pointCount);
			mExpanded = false;
			mExpandCounter = 0;
			mShare.clear();
		}


		// this function sample mPntCount integers in the range
		// [0,domain) and returns these as the choice bits.
		BitVector sampleChoiceBits(PRNG& prng) override
		{
			if (mExpanded)
				return {};

			return mRecver.sampleChoiceBits(prng);
		}

		// choices is in the same format as the output from sampleChoiceBits.
		void setChoiceBits(const BitVector& choices) override
		{
			if (mExpanded)
			{
				if (choices.size())
					throw std::runtime_error("Stationary PPRF punctures cannot change after expansion. " LOCATION);
				return;
			}
			mRecver.setChoiceBits(choices);
		}


		// the number of base OTs that should be set.
		u64 baseOtCount() const override
		{
			if (mExpanded)
				return 0;
			else
				return mRecver.baseOtCount();
		}

		// returns true if the base OTs are currently set.
		bool hasBaseOts() const override
		{
			if (mExpanded)
				return true;
			else
				return mRecver.hasBaseOts();
		}

		void setBase(span<const block> baseMessages) override
		{
			if (baseOtCount() != static_cast<u64>(baseMessages.size()))
				throw RTE_LOC;
			if (mExpanded)
				return;
			mRecver.setBase(baseMessages);
		}

		// programPuncturedPoint says whether the sender is trying to program the
		// active child to be its correct value XOR delta. If it is not, the
		// active child will just take a random value.
		task<> expand(
			Socket& chl,
			VecF& output,
			PprfOutputFormat oFormat,
			bool programPuncturedPoint,
			u64 numThreads,
			CoeffCtx ctx = {}) override
		{
			return expandImpl<false>(chl, output, oFormat, programPuncturedPoint, numThreads, std::move(ctx));
		}

	private:
		friend class SilentOtExtReceiver;

		// Only the packed Silent OT receiver can discard output low bits.
		template<bool ClearLow>
		task<> expandImpl(Socket& chl, VecF& output, PprfOutputFormat oFormat,
			bool programPuncturedPoint, u64 numThreads, CoeffCtx ctx, bool stream = false)
		{

			if (oFormat != PprfOutputFormat::ByTreeIndex)
				throw RTE_LOC;//not impl
			if (!programPuncturedPoint)
				throw RTE_LOC;//not impl

			u64 numTrees = mRecver.mPntCount;
			u64 treeSize = mRecver.mDomain;
			pprf::validateExpandFormat(oFormat, output, treeSize, numTrees);
			if (mExpanded == false)
			{
				mShare.resize(pprf::checkedSize(pprf::checkedMul(numTrees, treeSize)));
				co_await mRecver.expand(
					chl, mShare,
					PprfOutputFormat::ByTreeIndex,
					false, numThreads);
				mExpanded = true;
				mExpandCounter = 0;
			}

			MatrixView<block> share(mShare.data(), numTrees, treeSize);

			VecF sum, val;
			ctx.resize(sum, 8);
			ctx.resize(val, 8);
			PRNG otMasker;
			std::array<block, 8> seeds;

			AES aes(mAesFixedKey.hashBlock(
				block(24152452152341234, 213423421546325324) ^
				block(mExpandCounter++)));

			std::vector<u8> buffer(pprf::checkedSize(
				pprf::checkedMul(ctx.template byteSize<F>(), numTrees)));
			auto shareIter = share.data();
			auto outIter = output.begin();
			auto treeSize8 = treeSize / 8 * 8;

			auto points = getPoints(PprfOutputFormat::ByTreeIndex);
			if constexpr (pprf::stationaryBlockLeaves<F, CoeffCtx, decltype(output.begin())>)
			{
				// Same values as the generic loop below: the punctured leaf
				// absorbs the XOR of tree j's refreshed leaves.
				block* out = std::to_address(output.begin());
				if (ClearLow && stream)
				{
					// Save the sums in the as-yet unused receive buffer. A single
					// fence then orders every streamed tree before its readback.
					pprf::stationaryBlockLeafRefresh<ClearLow>(aes, mShare.data(), out, numTrees, treeSize,
						[&](u64 j, block x) { std::memcpy(buffer.data() + j * sizeof(block), &x, sizeof(x)); }, true);
					for (u64 j = 0; j < numTrees; ++j)
					{
						block x;
						std::memcpy(&x, buffer.data() + j * sizeof(block), sizeof(x));
						out[j * treeSize + points[j]] ^= x;
					}
				}
				else
				{
					pprf::stationaryBlockLeafRefresh<ClearLow>(aes, mShare.data(), out, numTrees, treeSize,
						[&](u64 j, block x) { out[j * treeSize + points[j]] ^= x; });
				}
			}
			else
			for (u64 j = 0; j < numTrees; ++j) {
                // span<u8> buff = leafMsgs.subspan(0, ctx.template byteSize<F>());
                // leafMsgs = leafMsgs.subspan(buff.size());
                ctx.zero(sum.begin(), sum.end());
                // ctx.deserialize(buff.begin(), buff.end(), sum.begin());

                u64 k = 0;

                for (; k < treeSize8; k += 8) {
                    aes.hashBlocks<8>(shareIter, seeds.data());
                    SIMD8(q, ctx.template fromBlock<F>(val[q], seeds[q]));
                    SIMD8(q, ctx.minus(sum[q], sum[q], val[q]));
                    SIMD8(q, ctx.copy(outIter[q], val[q]));

                    shareIter += 8;
                    outIter += 8;
                }

                for (; k < treeSize; ++k) {
                    auto seed = aes.hashBlock(*shareIter++);
                    ctx.template fromBlock<F>(val[0], seed);
                    ctx.minus(sum[0], sum[0], val[0]);
                    ctx.copy(*outIter++, val[0]);
                }

                for (u64 i = 1; i < 8; ++i)
                    ctx.plus(sum[0], sum[0], sum[i]);

                // out = s1,s2,s3,...,rp,...,sn
                // sum = v+s1+s2+s3+...+sp+...+sn
                //        -s1-s2-s3-...-rp-...-sn
                //     = v+sp-rp
                // out[p] = sum + rp
                //        = v+sp
                ctx.plus(output[j * treeSize + points[j]], sum[0], output[j * treeSize + points[j]]);
            }

            co_await chl.recv(buffer);
            span<u8> leafMsgs = buffer;

            for (u64 j = 0; j < numTrees; ++j) {
                span<u8> buff = leafMsgs.subspan(0, ctx.template byteSize<F>());
                leafMsgs = leafMsgs.subspan(buff.size());
                ctx.deserialize(buff.begin(), buff.end(), sum.begin());

                ctx.plus(output[j * treeSize + points[j]], sum[0], output[j * treeSize + points[j]]);
            }

		}


	public:
		std::vector<u64> getPoints(PprfOutputFormat format) const override
		{
			return mRecver.getPoints(format);
		}

		void getPoints(span<u64> points, PprfOutputFormat format) const override
		{
			mRecver.getPoints(points, format);
		}

		void clear() override
		{
			mExpanded = false;
			mRecver.clear();
			mShare.clear();
			mExpandCounter = 0;
		}

	};
}

#undef SIMD8
#undef STATIONARY_PPRF_SIMD8

#endif
