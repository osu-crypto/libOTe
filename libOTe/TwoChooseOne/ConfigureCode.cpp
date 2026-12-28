#include "ConfigureCode.h"


#include "cryptoTools/Common/Range.h"
#include "libOTe/TwoChooseOne/TcoOtDefines.h"
#include "libOTe/Tools/Tools.h"
#include "libOTe/Tools/QuasiCyclicCode.h"
#include "libOTe/Tools/EACode/EACode.h"
#include "libOTe/Tools/ExConvCode/ExConvCode.h"
#include "libOTe/Tools/Spin/SpinCode.h"
#include <cmath>
namespace osuCrypto
{
#ifdef ENABLE_SPIN
    // SPIN noise: N = 2K and the fewest partitions (a multiple of 8, at least
    // 40) whose linear-attack bias reaches secParam. The tuning value 0.25
    // matches BAA; it is not a claim of 25% minimum distance (Turbo SPIN's
    // certificates show distance above N/10 at K = 2^14, 2^16, ..., 2^26).
    SdConfig SpinConfigure(u64 secParam, u64 requestSize, SdNoiseDistribution noiseType)
    {
        if (secParam > 1024 ||
            (noiseType != SdNoiseDistribution::Regular && noiseType != SdNoiseDistribution::Stationary))
            throw std::invalid_argument("Invalid SPIN noise configuration. " LOCATION);
        const u64 n = 2 * SpinCode::messageSize(requestSize);
        const double weight = std::floor(0.25 * double(n));
        const double multiplier = noiseType == SdNoiseDistribution::Regular ? 2 : 1;
        const double minimumParts = std::ceil(double(secParam) / -std::log2(1 - multiplier * weight / n));
        const u64 first = std::max<u64>(40, roundUpTo(u64(minimumParts), 8));
        const u64 last = std::min<u64>(n / 4, first + 8192);
        for (u64 parts = first; parts <= last; parts += 8)
        {
            // Padding outside the partitions does not count toward the weight.
            const u64 per = (n / parts) & ~u64(1), active = parts * per;
            const double effective = weight - double(n - active);
            if (effective <= 0)
                continue;
            const double ratio = effective / double(active);
            if (ratio < 0.5 && -double(parts) * std::log2(1 - multiplier * ratio) >= secParam)
                return { n, parts, per };
        }
        throw std::invalid_argument("SPIN noise configuration has no supported solution. " LOCATION);
    }
#endif

    // Parameter selection deliberately combines two different safeguards.
    //
    // First, delta is only a pseudo minimum-distance estimate for these
    // structured codes. We nevertheless require 64 bits of robustness against
    // the corresponding linear-character test. For stationary noise, a hit has
    // a uniform coefficient (including zero), giving bias (1-delta)^t. For
    // regular noise over F_q, the coefficient is uniform in F_q^*, giving
    // (1-q/(q-1)*delta)^t. Binary nonzero noise and odd noise over Z_(2^k)
    // both use the q=2 factor. This is why large-field regular noise approaches
    // stationary noise rather than the binary formula. Thus the pseudo-distance
    // floor is ceil(-64/log2(1-a*delta)), where a is the applicable factor.
    //
    // Second, pseudo distance does not model the best non-linear/algebraic
    // attacks. The caller supplies an independent noise-position floor:
    // secParam normally, or ceil(secParam/2) for quarter-rate chosen BAA.
    // Current regular-LPN estimates put the small binary N=2048, t=128 case
    // below 128 bits, so binary regular-noise sizes through 2048 use
    // ceil(9*noisePositionFloor/8) instead.
    //
    // For stationary noise, this floor counts the secret support positions,
    // not the nonzero coefficients in one sampled error vector. The SSD
    // algebraic analysis already models coefficients uniform in the field,
    // including zero. The former calibration from 107 support positions is
    // superseded by stronger RSD estimates (arxiv.org/abs/2610.29175).
    // Scaling this floor by
    // the reciprocal nonzero probability would instead partially reinstate a
    // 128-bit linear-test requirement: the effect of zero coefficients on
    // linear tests (including ISD-style tests) is already captured by the
    // stationary bias (1-delta)^t above.
    //
    // These attack floors are conservative calibrations, not proofs for every
    // structured or nonbinary LPN instance. Both the floors and the pseudo
    // distances should be revisited when tighter estimators become available.
    // The selected t is the maximum of the two safeguards and the legacy
    // small-instance implementation floor, rounded up to a multiple of eight.
    u64 getRegNoiseWeight(
        double pseudoMinDistRatio,
        u64 N,
        u64 noisePositionFloor,
        SdNoiseDistribution nd,
        SdNoiseSecurityModel securityModel)
    {
        constexpr u64 pseudoDistanceSecurity = 64;

        if (!std::isfinite(pseudoMinDistRatio) ||
            pseudoMinDistRatio > 1.0 || pseudoMinDistRatio <= 0)
            throw std::invalid_argument("Pseudo distance must be in (0, 1]. " LOCATION);
        if (!std::isfinite(securityModel.mRegularNoiseFactor) ||
            securityModel.mRegularNoiseFactor < 1.0 ||
            securityModel.mRegularNoiseFactor > 2.0)
            throw std::invalid_argument(
                "Regular-noise character factor must be in [1, 2]. " LOCATION);

        double hitFactor;
        if (nd == SdNoiseDistribution::Regular)
            hitFactor = securityModel.mRegularNoiseFactor;
        else if (nd == SdNoiseDistribution::Stationary)
            hitFactor = 1.0;
        else
            throw RTE_LOC;

        // Large-field distances may exceed 1/2. The supported character
        // bound requires nonnegative bias, so the limit depends on the noise
        // distribution (1/2 for binary regular noise, 1 for stationary noise).
        const auto decay = hitFactor * pseudoMinDistRatio;
        if (decay > 1.0)
            throw std::invalid_argument("Pseudo distance gives a negative character bias. " LOCATION);
        const auto requiredWeight = decay == 1.0 ? 1.0 : std::ceil(
            -double(pseudoDistanceSecurity) * std::log(2.0) / std::log1p(-decay));
        if (!std::isfinite(requiredWeight) || requiredWeight >= std::ldexp(1.0, 64))
            throw std::invalid_argument("Pseudo-distance noise weight exceeds the supported range. " LOCATION);
        const auto pseudoDistanceWeight = static_cast<u64>(requiredWeight);

        auto attackWeight = noisePositionFloor;
        if (nd == SdNoiseDistribution::Regular &&
            securityModel.mRegularNoiseFactor == 2.0 && N <= 2048)
            attackWeight = divCeil(noisePositionFloor * 9, u64{ 8 });

        auto t = std::max({ u64{ 40 }, pseudoDistanceWeight, attackWeight });
        if(N < 512)
            t = std::max<u64>(t, 64);

        return roundUpTo(t, 8);
    }


    void EAConfigure(
        MultType mMultType,
        u64& scaler,
        u64& expanderWeight,
        double& minDist
    )
    {
        scaler = 5;
        switch (mMultType)
        {
        case osuCrypto::MultType::ExAcc40:
            expanderWeight = 41;
            // Fixed-weight EA is asymptotically vulnerable to signature
            // collisions. Weight 41 is retained for practical dimensions.
            //
            // The pseudo distance must sit below the lightest single
            // generator row, since an attacker can simply pick that row. A
            // row is 41 uniform positions followed by one accumulator, so its
            // relative weight is the sum of 21 of the 42 uniform spacings,
            // i.e. Beta(21, 21): mean 1/2 but with a lower tail that the k
            // rows reach. The expected number of rows below 0.20 is about 9
            // at k=2^20 and 140 at k=2^24, so 0.20 was too high. Below 0.12
            // it is about 2^-10 at k=2^20, 2^-6 at k=2^24 and 2^-4 at k=2^26.
            minDist = 0.12;
            break;
        default:
            throw RTE_LOC;
            break;
        }
    }


    void ExConvConfigure(
        MultType mMultType,
        u64& scaler,
        u64& expanderWeight,
        u64& accumulatorWeight,
        double& minDist)
    {
        scaler = 2;

        switch (mMultType)
        {
        case osuCrypto::MultType::ExConv7x24:
            accumulatorWeight = 24;
            expanderWeight = 7;
            minDist = 0.15; // aggressive pseudo-distance estimate
            break;
        case osuCrypto::MultType::ExConv21x24:
            accumulatorWeight = 24;
            expanderWeight = 21;
            minDist = 0.20; // conservative pseudo-distance estimate
            break;
        default:
            throw RTE_LOC;
            break;
        }
    }
}
