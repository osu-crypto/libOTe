#include "EACode_Tests.h"
#include "libOTe/Tools/EACode/EACode.h"
#include <iomanip>
#include "libOTe/Tools/CoeffCtx.h"
#include "libOTe_Tests/ExConvCode_Tests.h"
#include "libOTe/Tools/ExConvCode/ExConvChecker.h"
#include "libOTe/TwoChooseOne/ConfigureCode.h"
#include <cmath>
#include <vector>
#include <algorithm>
#include "cryptoTools/Common/TestCollection.h"

namespace osuCrypto
{
    void EACode_encode_basic_test(const oc::CLP& cmd)
    {

        auto k = cmd.getOr("k", 16ull);
        auto R = cmd.getOr("R", 5.0);
        auto n = cmd.getOr("n", k * R);
        auto bw = cmd.getOr("bw", 7);



        EACode code;
        code.config(k, n, bw);

        //auto A = code.getA();
        //auto B = code.getB();
        //auto G = B * A;
        std::vector<block> m0(k), m1(k), c(n), c0(n), c1(n), a1(n);
        std::vector<u8> c2(n), m2(k);

        //if (v)
        //{
        //    std::cout << "B\n" << B << std::endl << std::endl;
        //    std::cout << "A'\n" << code.getAPar() << std::endl << std::endl;
        //    std::cout << "A\n" << A << std::endl << std::endl;
        //    std::cout << "G\n" << G << std::endl;

        //}


        PRNG prng(ZeroBlock);
        prng.get(c0.data(), c0.size());

        auto a0 = c0;
        code.accumulate<block, CoeffCtxGF128>(a0, {});
        CoeffCtxGF128 ctx;
        block sum = c0[0];
        for (u64 i = 0; i < a0.size(); ++i)
        {
            if (a0[i] != sum)
                throw RTE_LOC;

            if (i + 1 < a0.size())
            {
                sum ^= c0[i + 1];
                ctx.mulConst(sum, sum);
            }
        }

        u64 i = 0;
        detail::ExpanderModd expanderCoeff(code.mSeed, code.mCodeSize);
        auto main = k / 8 * 8;
        for (; i < main; i += 8)
        {
            for (u64 j = 0; j < code.mExpanderWeight; ++j)
            {
                for (u64 p = 0; p < 8; ++p)
                {
                    auto idx = expanderCoeff.get();
                    m0[i + p] = m0[i + p] ^ a0[idx];
                }
            }
        }

        for (; i < k; ++i)
        {
            for (u64 j = 0; j < code.mExpanderWeight; ++j)
            {
                auto idx = expanderCoeff.get();
                m0[i] = m0[i] ^ a0[idx];
            }
        }

        code.dualEncode<block, CoeffCtxGF128>(c0, m1, {});

        if (m0 != m1)
            throw RTE_LOC;

    }


    void EACode_weight_test(const oc::CLP& cmd)
    {
        u64  k = cmd.getOr("k", 1ull << cmd.getOr("kk", 6));
        u64 n = k * 2;
        u64 bw = cmd.getOr("bw", 21);
        bool verbose = cmd.isSet("v");

        EACode encoder;
        encoder.config(k, n, bw);
        auto threshold = n / 4 - 2 * std::sqrt(n);
        u64 min = 0;
        //if (cmd.isSet("x2"))
        //    min = getGeneratorWeightx2(encoder, verbose);
        //else
        min = getGeneratorWeight(encoder, verbose);

        if(verbose)
            std::cout << min << " / " << n << " = " << double(min) / n << std::endl;

        if (min < threshold)
        {
            throw RTE_LOC;
        }
    }

    void EACode_config_test(const oc::CLP&)
    {
        struct TestCase
        {
            MultType mType;
            u64 mExpanderWeight;
        };

        const TestCase tests[] = {
            { MultType::ExAcc40, 41 }
        };

        for (const auto& test : tests)
        {
            u64 scaler = 0;
            u64 expanderWeight = 0;
            double minDistance = 0;
            EAConfigure(test.mType, scaler, expanderWeight, minDistance);

            if (scaler != 5 || expanderWeight != test.mExpanderWeight ||
                minDistance != 0.12)
                throw RTE_LOC;
        }
    }

    // The configured pseudo distance has to be below the lightest single row
    // of the generator. A row of ExAcc40 is 41 uniform positions followed by
    // one accumulator, so its relative weight follows Beta(21, 21). Check on
    // the real expander that the lower tail is where that law puts it, and
    // that no row falls below the configured pseudo distance.
    void EACode_rowWeightTail_test(const oc::CLP& cmd)
    {
        u64 scaler = 0, expanderWeight = 0;
        double pseudoDistance = 0;
        EAConfigure(MultType::ExAcc40, scaler, expanderWeight, pseudoDistance);

        const u64 k = 1ull << cmd.getOr("kk", 16);
        const u64 n = k * scaler;
        const bool verbose = cmd.isSet("v");

        u64 below25 = 0, below30 = 0;
        double minRatio = 1;
        for (u64 trial = 0; trial < 2; ++trial)
        {
            EACode code;
            code.config(k, n, expanderWeight, block(0x7a11, trial));
            auto rows = code.getMatrix();

            std::vector<u64> pos;
            for (u64 i = 0; i < k; ++i)
            {
                pos.assign(rows[i].begin(), rows[i].end());
                std::sort(pos.begin(), pos.end());

                // positions hit an even number of times cancel.
                std::vector<u64> odd;
                for (u64 j = 0; j < pos.size();)
                {
                    u64 e = j;
                    while (e < pos.size() && pos[e] == pos[j])
                        ++e;
                    if ((e - j) & 1)
                        odd.push_back(pos[j]);
                    j = e;
                }

                // w_i = sum_p x_p with x the prefix sum of e, so e_l appears
                // in w_i iff an odd number of the positions are >= l.
                u64 weight = 0;
                for (u64 j = odd.size(); j-- > 0;)
                {
                    // going from the largest position down, the parity of
                    // #{p >= l} is one on (odd[j-1], odd[j]] for every other j.
                    if (((odd.size() - j) & 1))
                    {
                        const u64 lo = j ? odd[j - 1] + 1 : 0;
                        weight += odd[j] - lo + 1;
                    }
                }

                const double ratio = double(weight) / double(n);
                minRatio = std::min(minRatio, ratio);
                below25 += ratio < 0.25;
                below30 += ratio < 0.30;
            }
        }

        if (verbose)
            std::cout << "min " << minRatio << ", below 0.25: " << below25
            << ", below 0.30: " << below30 << std::endl;

        // Beta(21, 21): Pr[X < 0.30] = 0.0035699, Pr[X < 0.25] = 0.00027425.
        const double rowsTotal = 2.0 * double(k);
        const double exp30 = rowsTotal * 0.0035699;
        const double exp25 = rowsTotal * 0.00027425;
        if (std::abs(double(below30) - exp30) > 6 * std::sqrt(exp30) ||
            std::abs(double(below25) - exp25) > 6 * std::sqrt(exp25))
            throw UnitTestFail("ExAcc40 row weights do not follow Beta(21, 21). " LOCATION);

        if (minRatio < pseudoDistance)
            throw UnitTestFail("an ExAcc40 generator row is below the configured pseudo distance. " LOCATION);
    }

}
