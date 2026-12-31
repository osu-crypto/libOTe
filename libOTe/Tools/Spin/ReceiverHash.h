#pragma once
#include "libOTe/config.h"
#include "cryptoTools/Common/Defines.h"
#if defined(ENABLE_SPIN) && defined(OC_ENABLE_VAES) && defined(ENABLE_AVX512) && defined(ENABLE_BMI2) && (defined(__x86_64__) || defined(_M_X64))
#include "libOTe/Tools/Pprf/StationaryPprf.h"
#include "cryptoTools/Common/BitVector.h"
namespace osuCrypto::details {
		OC_NOINLINE inline void hashReceiverStreaming(const osuCrypto::AES& aes, const block* input,
			block* output, BitVector& choices, u64 count,u64 offset=0)
		{
			const pprfVaes::ZmmKey key(aes);
			const auto one = _mm512_set1_epi64(1);
			const block mask = AllOneBlock ^ OneBlock;
			// Peel up to three blocks to reach the next cache line. The bit
			// vector still starts at bit zero, so carry the peel across words.
			const u64 peel = ((64 - (reinterpret_cast<std::uintptr_t>(output) & 63)) & 63) / sizeof(block);
			u32 carry = 0;
			for (u64 i = 0; i < peel; ++i) {
				const auto raw = input[i];
				carry |= u32(raw.testc(OneBlock)) << i;
				output[i] = aes.hashBlock(raw & mask);
			}
			auto* bits = choices.data()+offset/8;
			u64 i = peel;
			for (; i + 32 <= count; i += 32) {
				__m512i x[8], a[8];
				u64 flags = 0;
				for (u64 j = 0; j < 8; ++j) {
					const auto raw = _mm512_loadu_si512(input + i + 4*j);
					flags |= u64(_mm512_test_epi64_mask(raw, one)) << (8*j);
					x[j] = pprfVaes::leafOutput<true>(raw);
					a[j] = _mm512_xor_si512(x[j], key.k[0]);
				}
				// PEXT selects the low 64-bit lane of each 128-bit block.
				const u64 packed = (_pext_u64(flags, 0x5555555555555555ULL) << peel) | carry;
				const u32 word = u32(packed);
				std::memcpy(bits, &word, sizeof(word));
				bits += sizeof(word);
				carry = u32(packed >> 32);
				for (u64 k = 1; k < 10; ++k)
					for (u64 j = 0; j < 8; ++j)
						a[j] = _mm512_aesenc_epi128(a[j], key.k[k]);
				for (u64 j = 0; j < 8; ++j) {
					const auto y = _mm512_xor_si512(_mm512_aesenclast_epi128(a[j], key.k[10]), x[j]);
					_mm512_stream_si512(reinterpret_cast<__m512i*>(output + i + 4*j), y);
				}
			}
			// Finish streaming before cached tail stores and caller readback.
			_mm_sfence();
			for (u64 j = 0; j < peel; ++j)
				choices[offset+i - peel + j] = (carry >> j) & 1;
			for (; i < count; ++i) {
				const block raw = input[i];
				choices[offset+i] = raw.testc(OneBlock);
				output[i] = aes.hashBlock(raw & mask);
			}
		}

}
#endif
