#include "Permutation_Tests.h"
#include "libOTe/Tools/BlkAccCode/Permutation.h"
#include "cryptoTools/Common/TestCollection.h"
#include "cryptoTools/Common/Timer.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include <array>
#include <string>
#include <algorithm>
#include <set>
#include <random>
#include <iomanip>

using namespace osuCrypto;

namespace tests_libOTe
{

    void Permutation_Audit_Test(const CLP&)
    {
        constexpr u64 size = 37;
        FeistelPerm perm(size, block(0x1234, 0x5678));
        auto iter = perm.begin();
        auto end = perm.end();
        std::set<u32> outputs;
        u64 count = 0;

        while (iter != end)
        {
            if (count == size)
                throw UnitTestFail("FeistelPerm iterator did not reach end" LOCATION);
            outputs.insert(*iter);
            ++iter;
            ++count;
        }

        if (count != size || outputs.size() != size)
            throw UnitTestFail("FeistelPerm iterator did not cover its domain" LOCATION);
    }

    namespace
    {
        const std::array<block, 4> feistelTestSeeds{ {
            block(34123421, 2134123), // the default seed
            block(0x1234, 0x5678),
            block(0x0123456789abcdefull, 0xfedcba9876543210ull),
            block(0, 0) } };
    }

    // The scalar, SIMD and portable-SIMD mixers, and the scalar and SIMD
    // Feistel maps built from them, must agree bit for bit. Sender and
    // receiver may take different paths through the chunked encoders.
    void Permutation_Feistel2K_simd_test(const CLP&)
    {
        PRNG prng(block(0x5eed, 0xfe157e1));
        for (u64 t = 0; t < 4096; ++t)
        {
            std::array<u32, 4> key, x;
            auto k = prng.get<u32>();
            key.fill(k);
            for (auto& v : x)
                v = prng.get<u32>();
            if (t < 4)
                x = { 0u, 1u, ~0u, 0x80000000u };

            std::array<u32, 4> fast = feistelMix32(block(key), block(x)).get<u32>();
            std::array<u32, 4> portable = feistelMix32Portable(block(key), block(x)).get<u32>();
            for (u64 j = 0; j < 4; ++j)
            {
                auto exp = feistelMix32(k, x[j]);
                if (fast[j] != exp || portable[j] != exp)
                    throw UnitTestFail("scalar and SIMD feistelMix32 disagree" LOCATION);
            }
        }

        // total bit counts 2, 3 (odd), 4, 9 (odd), 13 (odd), 16, 17 (odd).
        for (u64 bits : { 2, 3, 4, 9, 13, 16, 17 })
        {
            const u64 n = 1ull << bits;
            for (auto seed : feistelTestSeeds)
            {
                Feistel2KPerm perm(n, seed);
                for (u32 i = 0; i < n; i += 4)
                {
                    std::array<u32, 4> in{ i, i + 1, i + 2, i + 3 };
                    std::array<u32, 4> out = perm.feistelBijection(block(in)).get<u32>();
                    for (u64 j = 0; j < 4; ++j)
                        if (out[j] != perm.feistelBijection(in[j]))
                            throw UnitTestFail("scalar and SIMD feistelBijection disagree" LOCATION);
                }
            }
        }
    }

    void Permutation_Feistel2K_bijection_test(const CLP&)
    {
        if (Feistel2KPerm(1ull << 10).mKeys.size() < 6)
            throw UnitTestFail("Feistel2KPerm default round count is below six" LOCATION);
        if (FeistelPerm(1000).mFeistel.mKeys.size() < 6)
            throw UnitTestFail("FeistelPerm default round count is below six" LOCATION);

        for (u64 bits : { 1, 2, 3, 4, 5, 8, 11, 16, 19, 20 })
        {
            const u64 n = 1ull << bits;
            for (auto seed : feistelTestSeeds)
            {
                Feistel2KPerm perm(n, seed);
                std::vector<u8> seen(n);
                for (u64 i = 0; i < n; ++i)
                {
                    auto p = perm.feistelBijection(static_cast<u32>(i));
                    if (p >= n)
                        throw UnitTestFail("Feistel2KPerm output is out of range" LOCATION);
                    if (seen[p]++)
                        throw UnitTestFail("Feistel2KPerm is not a bijection" LOCATION);
                }
            }
        }
    }

    // A structured permutation makes the accumulate-permute rounds of the
    // block-accumulate code cancel. Require the map to look like a random
    // permutation to single-bit differentials: for a random permutation on
    // 2^20 points the most common output difference is shared by ~16 inputs.
    void Permutation_Feistel2K_differential_test(const CLP&)
    {
        constexpr u32 maxShared = 64;
        constexpr u32 maxRelation = 16;

        for (u64 bits : { 16, 20 })
        {
            const u64 n = 1ull << bits;
            // D = 2^ceil(bits/2), the lowest bit of the left half.
            const u32 D = 1u << (bits - bits / 2);
            std::vector<u32> P(n), hist(n);

            for (auto seed : feistelTestSeeds)
            {
                Feistel2KPerm perm(n, seed);
                for (u64 i = 0; i < n; ++i)
                    P[i] = perm.feistelBijection(static_cast<u32>(i));

                for (u64 b = 0; b < bits; ++b)
                {
                    std::fill(hist.begin(), hist.end(), 0);
                    u32 worst = 0;
                    for (u64 i = 0; i < n; ++i)
                        worst = std::max(worst, ++hist[P[i] ^ P[i ^ (1ull << b)]]);

                    if (worst > maxShared)
                        throw UnitTestFail("Feistel2KPerm has a high probability differential: " +
                            std::to_string(worst) + " of 2^" + std::to_string(bits) +
                            " inputs share one output difference for input bit " +
                            std::to_string(b) + ". " LOCATION);
                }

                // P(2t+1) == P(2t) ^ D
                u32 rel0 = 0;
                for (u64 t = 0; t < n / 2; ++t)
                    rel0 += (P[2 * t + 1] == (P[2 * t] ^ D));

                // P(x ^ 1 ^ D) == P(x) ^ 1
                u32 rel1 = 0;
                for (u64 x = 0; x < n; ++x)
                    rel1 += (P[x ^ 1 ^ D] == (P[x] ^ 1));

                if (rel0 > maxRelation || rel1 > maxRelation)
                    throw UnitTestFail("Feistel2KPerm satisfies a structured relation on " +
                        std::to_string(rel0) + " / " + std::to_string(rel1) +
                        " inputs of 2^" + std::to_string(bits) + ". " LOCATION);
            }
        }
    }

    void Permutation_bijection_test(const CLP& cmd)
    {
        // Test various sizes for both permutation types
        std::vector<u64> sizes = { 16, 64, 256, 1024, 4096 };
        
        for (auto size : sizes)
        {
            // Test Feistel2KPerm (power of 2 sizes only)
            Timer timer;
            auto seed = block(123456, 789012);
            
            timer.setTimePoint("start");
            Feistel2KPerm perm2k(size, seed);
            timer.setTimePoint("init2k");
            
            // Check bijection property (one-to-one mapping)
            std::set<u32> outputs;
            for (u32 i = 0; i < size; ++i)
            {
                u32 p = perm2k.feistelBijection(i);
                if (outputs.count(p) > 0)
                {
                    throw std::runtime_error("Feistel2KPerm failed bijection test: duplicate output found");
                }
                outputs.insert(p);
                
                // Ensure all outputs are within range
                if (p >= size)
                {
                    throw std::runtime_error("Feistel2KPerm failed range test: output exceeds domain");
                }
            }
            timer.setTimePoint("bijection2k");
            
            // Make sure all values in the domain are covered
            if (outputs.size() != size)
            {
                throw std::runtime_error("Feistel2KPerm failed coverage test: not all outputs covered");
            }
            
            //std::cout << "Feistel2KPerm size " << size << " passed bijection test" << std::endl;
            //std::cout << "  Init time: " << std::setw(8) << timer["init2k"] - timer["start"] << " ms" << std::endl;
            //std::cout << "  Check time: " << std::setw(8) << timer["bijection2k"] - timer["init2k"] << " ms" << std::endl;
        }
        
        // Test non-power-of-2 sizes for FeistelPerm
        std::vector<u64> nonPow2Sizes = { 10, 100, 1000, 3000, 4500 };
        
        for (auto size : nonPow2Sizes)
        {
            Timer timer;
            auto seed = block(123456, 789012);
            
            timer.setTimePoint("start");
            FeistelPerm perm(size, seed);
            timer.setTimePoint("init");
            
            // Check bijection property using iterator interface
            std::set<u32> outputs;
            auto iter = perm.begin();
            for (u64 i = 0; i < size; ++i)
            {
                u32 p = *iter;
                if (outputs.count(p) > 0)
                {
                    throw std::runtime_error("FeistelPerm failed bijection test: duplicate output found");
                }
                outputs.insert(p);
                
                // Ensure all outputs are within range
                if (p >= size)
                {
                    throw std::runtime_error("FeistelPerm failed range test: output exceeds domain");
                }
                
                ++iter;
            }
            timer.setTimePoint("bijection");
            
            // Make sure all values in the domain are covered
            if (outputs.size() != size)
            {
                throw std::runtime_error("FeistelPerm failed coverage test: not all outputs covered");
            }
            
            //std::cout << "FeistelPerm size " << size << " passed bijection test" << std::endl;
            //std::cout << "  Init time: " << std::setw(8) << timer["init"] - timer["start"] << " ms" << std::endl;
            //std::cout << "  Check time: " << std::setw(8) << timer["bijection"] - timer["init"] << " ms" << std::endl;
        }
    }

    void Permutation_data_test(const CLP& cmd)
    {
        // Test permuting actual data
        std::vector<u64> sizes = { 64, 1024, 4096 };
        
        for (auto size : sizes)
        {
            // Create test data
            std::vector<u32> data(size);
            for (u64 i = 0; i < size; ++i)
            {
                data[i] = static_cast<u32>(i);
            }
            
            std::vector<u32> output(size);
            
            // Test Feistel2KPerm
            {
                Feistel2KPerm perm2k(size);
                
                // Permute the data using dualEncode
                perm2k.dualEncode(span<const u32>(data), span<u32>(output));
                
                // Verify that the permutation contains all the original elements
                std::set<u32> uniqueValues;
                for (u64 i = 0; i < size; ++i)
                {
                    uniqueValues.insert(output[i]);
                }
                
                if (uniqueValues.size() != size)
                {
                    throw std::runtime_error("Feistel2KPerm data permutation failed: not all elements preserved");
                }
                
                //std::cout << "Feistel2KPerm size " << size << " passed data permutation test" << std::endl;
            }
            
            // Reset output for next test
            std::fill(output.begin(), output.end(), 0);
            
            // Test Feistel2KPerm iterator interface
            {
                Feistel2KPerm perm2k(size);
                
                // Use iterator interface to permute data
                auto iter = perm2k.begin(output.data());
                for (u64 i = 0; i < size; ++i)
                {
                    *iter = data[i];
                    ++iter;
                }
                
                // Verify permutation
                std::set<u32> uniqueValues;
                for (u64 i = 0; i < size; ++i)
                {
                    uniqueValues.insert(output[i]);
                }
                
                if (uniqueValues.size() != size)
                {
                    throw std::runtime_error("Feistel2KPerm iterator interface failed: not all elements preserved");
                }
                
                //std::cout << "Feistel2KPerm size " << size << " passed iterator interface test" << std::endl;
            }
        }
        
        // Test non-power-of-2 sizes with FeistelPerm
        std::vector<u64> nonPow2Sizes = { 100, 1000, 3000 };
        
        for (auto size : nonPow2Sizes)
        {
            // Create test data
            std::vector<u32> data(size);
            for (u64 i = 0; i < size; ++i)
            {
                data[i] = static_cast<u32>(i);
            }
            
            std::vector<u32> output(size);
            
            // Test FeistelPerm
            {
                FeistelPerm perm(size);
                
                // Permute the data using dualEncode
                perm.dualEncode(span<const u32>(data), span<u32>(output));
                
                // Verify that the permutation contains all the original elements
                std::set<u32> uniqueValues;
                for (u64 i = 0; i < size; ++i)
                {
                   if( uniqueValues.insert(output[i]).second == false )
                   {
                       throw std::runtime_error("FeistelPerm data permutation failed: duplicate element found");
				   }
                }
                
                if (uniqueValues.size() != size)
                {
                    throw std::runtime_error("FeistelPerm data permutation failed: not all elements preserved");
                }
                
                //std::cout << "FeistelPerm size " << size << " passed data permutation test" << std::endl;
            }
            
            // Reset output for next test
            std::fill(output.begin(), output.end(), 0);
            
            // Test FeistelPerm iterator interface
            {
                FeistelPerm perm(size);
                
                // Use iterator interface to permute data
                auto iter = perm.begin(output.data());
                for (u64 i = 0; i < size; ++i)
                {
                    *iter = data[i];
                    ++iter;
                }
                
                // Verify permutation
                std::set<u32> uniqueValues;
                for (u64 i = 0; i < size; ++i)
                {
                    uniqueValues.insert(output[i]);
                }
                
                if (uniqueValues.size() != size)
                {
                    throw std::runtime_error("FeistelPerm iterator interface failed: not all elements preserved");
                }
                
                //std::cout << "FeistelPerm size " << size << " passed iterator interface test" << std::endl;
            }
        }
    }

    void Permutation_chunk_test(const CLP& cmd)
    {
        // Test chunk functionality
        std::vector<u64> sizes = { 64, 1024, 4096 };
        
        for (auto size : sizes)
        {
            // Create test data
            std::vector<u32> data(size);
            for (u64 i = 0; i < size; ++i)
            {
                data[i] = static_cast<u32>(i);
            }
            
            std::vector<u32> output(size);
            
            // Test Feistel2KPerm chunk
            {
                Feistel2KPerm perm2k(size);
                
                // Use chunk interface to permute data
                auto iter = perm2k.begin(output.data());
                u64 processed = 0;
                
                while (processed < size)
                {
                    u64 remaining = size - processed;
                    if (remaining >= Feistel2KPerm::chunkSize)
                    {
                        perm2k.chunk(iter, data.data() + processed);
                        processed += Feistel2KPerm::chunkSize;
                    }
                    else
                    {
                        // Process remaining elements one by one
                        for (u64 i = 0; i < remaining; ++i)
                        {
                            *iter = data[processed + i];
                            ++iter;
                        }
                        processed += remaining;
                    }
                }
                
                // Verify permutation
                std::set<u32> uniqueValues;
                for (u64 i = 0; i < size; ++i)
                {
                    uniqueValues.insert(output[i]);
                }
                
                if (uniqueValues.size() != size)
                {
                    throw std::runtime_error("Feistel2KPerm chunk interface failed: not all elements preserved");
                }
                
                //std::cout << "Feistel2KPerm size " << size << " passed chunk interface test" << std::endl;
            }
        }
        
        // Test non-power-of-2 sizes with FeistelPerm
        std::vector<u64> nonPow2Sizes = { 100, 1000, 3000 };
        
        for (auto size : nonPow2Sizes)
        {
            // Create test data
            std::vector<u32> data(size);
            for (u64 i = 0; i < size; ++i)
            {
                data[i] = static_cast<u32>(i);
            }
            
            std::vector<u32> output(size);
            
            // Test FeistelPerm chunk
            {
                FeistelPerm perm(size);
                
                // Use chunk interface to permute data
                auto iter = perm.begin(output.data());
                u64 processed = 0;
                
                while (processed < size)
                {
                    u64 remaining = size - processed;
                    if (remaining >= FeistelPerm::chunkSize)
                    {
                        perm.chunk(iter, data.data() + processed);
                        processed += FeistelPerm::chunkSize;
                    }
                    else
                    {
                        // Process remaining elements one by one
                        for (u64 i = 0; i < remaining; ++i)
                        {
                            *iter = data[processed + i];
                            ++iter;
                        }
                        processed += remaining;
                    }
                }
                
                // Verify permutation
                std::set<u32> uniqueValues;
                for (u64 i = 0; i < size; ++i)
                {
                    uniqueValues.insert(output[i]);
                }
                
                if (uniqueValues.size() != size)
                {
                    throw std::runtime_error("FeistelPerm chunk interface failed: not all elements preserved");
                }
                
                //std::cout << "FeistelPerm size " << size << " passed chunk interface test" << std::endl;
            }
        }
    }

    void Permutation_performance_test(const CLP& cmd)
    {
        // Performance comparison for power-of-2 sizes
        std::vector<u64> sizes = { 1024, 4096, 16384, 65536 };
        
        std::cout << "\n=== Performance Comparison ===" << std::endl;
        std::cout << "Size      | Feistel2KPerm | FeistelPerm   | Ratio" << std::endl;
        std::cout << "----------|---------------|---------------|-------" << std::endl;
        
        for (auto size : sizes)
        {
            // Create test data
            std::vector<u32> data(size);
            for (u64 i = 0; i < size; ++i)
            {
                data[i] = static_cast<u32>(i);
            }
            
            std::vector<u32> output1(size), output2(size);
            
            // Measure Feistel2KPerm performance
            Timer timer;
            timer.setTimePoint("start");
            
            Feistel2KPerm perm2k(size);
            perm2k.dualEncode(span<const u32>(data), span<u32>(output1));
            
            timer.setTimePoint("feistel2k");
            
            // Measure FeistelPerm performance
            FeistelPerm perm(size);
            perm.dualEncode(span<const u32>(data), span<u32>(output2));
            
            timer.setTimePoint("feistel");
            
            // Calculate timings
            double time2k = std::chrono::duration_cast<std::chrono::microseconds>(timer["feistel2k"] - timer["start"]).count();
            double timePerm = std::chrono::duration_cast<std::chrono::microseconds>(timer["feistel"] - timer["feistel2k"]).count();
            double ratio = timePerm / time2k;
            
            std::cout << std::setw(10) << size << " | " 
                      << std::setw(13) << std::fixed << std::setprecision(3) << time2k << " ms | " 
                      << std::setw(13) << std::fixed << std::setprecision(3) << timePerm << " ms | " 
                      << std::setw(5) << std::fixed << std::setprecision(2) << ratio << "x" << std::endl;
        }
        
        // Performance comparison for non-power-of-2 sizes
        std::vector<u64> nonPow2Sizes = { 1000, 4000, 16000, 60000 };
        
        std::cout << "\n=== Non-Power-of-2 Performance ===" << std::endl;
        std::cout << "Size      | FeistelPerm" << std::endl;
        std::cout << "----------|-------------" << std::endl;
        
        for (auto size : nonPow2Sizes)
        {
            // Create test data
            std::vector<u32> data(size);
            for (u64 i = 0; i < size; ++i)
            {
                data[i] = static_cast<u32>(i);
            }
            
            std::vector<u32> output(size);
            
            // Measure FeistelPerm performance
            Timer timer;
            timer.setTimePoint("start");
            
            FeistelPerm perm(size);
            perm.dualEncode(span<const u32>(data), span<u32>(output));
            
            timer.setTimePoint("feistel");
            
            // Calculate timing
            double timePerm = std::chrono::duration_cast<std::chrono::microseconds>(timer["feistel"] - timer["start"]).count();
            
            std::cout << std::setw(10) << size << " | " 
                      << std::setw(11) << std::fixed << std::setprecision(3) << timePerm << " ms" << std::endl;
        }
    }
}
