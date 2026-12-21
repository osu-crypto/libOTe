#pragma once
#include "libOTe/Tools/Spin/SpinRandomOt.h"

#if defined(ENABLE_SILENTOT) && defined(ENABLE_SPIN) && defined(OC_ENABLE_VAES) && defined(ENABLE_AVX512) && defined(ENABLE_BMI2)
namespace osuCrypto::spin_ot::detail {

// The regular producer keeps tree numbers, base OT indices and wire order.
// Only the leaf destination wraps at the end of each eight-tree group.
struct RegularTiles {
    template<class Peer>
    static bool supported(const Peer& p) {
        if(p.mNoiseDist!=SdNoiseDistribution::Regular || p.mGenVar.index()!=0 ||
           p.mPprfFormat!=PprfOutputFormat::ByPhysicalIndex ||
           p.mNoiseVecSize!=2*p.mRequestNumOts || !p.mNumPartitions ||
           p.mNumPartitions%8 || p.mSizePer<16 || p.mSizePer>p.mNoiseVecSize/p.mNumPartitions)
            return false;
        const auto& g=std::get<0>(p.mGenVar);
        return g.mEagerSend && g.mDepth>3 && g.mDomain==p.mSizePer && g.mPntCount==p.mNumPartitions;
    }

    template<class G,class V,class Levels>
    static OC_NOINLINE void receive(G& g,V& tile,V& unused,Levels& levels,
        span<std::array<block,2>> sums,span<u8> leaves,const std::vector<u64>& points,
        u64 first,CoeffCtxGF2& ctx) {
        static_assert(std::contiguous_iterator<decltype(tile.begin())>);
        const u64 width=g.mDomain;
        for(u64 j=0;j<8;++j) {
            const auto point=points[first+j];
            g.template expandOne<PprfOutputFormat::ByPhysicalIndex,true,true>(
                first+j,true,levels,tile,unused,sums.subspan(j*(g.mDepth-1),g.mDepth-1),
                leaves.subspan(64*j,64),point,ctx,false);
            auto* row=tile.data()+j*width;
            // Both leaf kernels clear bit zero on store. Keep raw sums intact.
            row[pprf::physicalLeafIndex(width,point)]|=OneBlock;
        }
    }

    template<class Peer,class Hash>
    static task<> run(Peer& peer,Hash hash,PRNG& rng,Socket& socket) {
        constexpr bool sender=std::is_same_v<Peer,SilentOtExtSender>;
        if(!supported(peer) || peer.mDebug || peer.mSecurityType!=SilentSecType::SemiHonest ||
           !peer.hasBaseCors() || hash.count()!=peer.mRequestNumOts)
            throw std::logic_error("invalid regular binary session");
        auto& g=std::get<0>(peer.mGenVar);
        const auto width=peer.mSizePer;
        const auto pad=peer.mNoiseVecSize-width*peer.mNumPartitions;
        auto& tile=[&]() -> AlignedUnVector<block>& {
            if constexpr(sender) return peer.mB;
            else return peer.mA;
        }();
        tile.resize(std::max<u64>(8*width+pad,16384));
        CoeffCtxGF2 ctx;
        AlignedUnVector<block> unused;
        std::vector<span<AlignedArray<block,8>>> levels;
        pprf::allocateExpandTree(pprf::paddedDomain(width)/16,g.mTempBuffer,levels);
        std::vector<u64> points;
        block seed=ZeroBlock;
        if constexpr(sender) {
            seed=rng.get<block>();
            g.setValue(span<const block>(&hash.delta,1));
        } else points=g.getPoints(PprfOutputFormat::ByTreeIndex);

        Batch<Peer> batch{peer};
        auto stream=peer.mSpin->reverseStream();
        std::vector<u8> frame;
        span<std::array<block,2>> sums;
        span<u8> leaves;
        for(u64 first=0;first<peer.mNumPartitions;first+=8) {
            pprf::allocateExpandBuffer<block>(g.mDepth-1,8,true,frame,sums,leaves,ctx);
            if constexpr(sender) {
                g.template expandPhysicalEight<true>(seed,first,true,levels,tile,unused,sums,leaves,ctx);
                if(first+8==peer.mNumPartitions) co_await socket.send(frame);
                else co_await socket.send(std::move(frame));
            } else {
                co_await socket.recv(frame);
                receive(g,tile,unused,levels,sums,leaves,points,first,ctx);
            }
            auto n=8*width;
            if(first+8==peer.mNumPartitions) {
                std::fill_n(tile.data()+n,pad,ZeroBlock);
                n+=pad;
            }
            stream.push(std::span<const block>(tile.data(),n));
        }
        g.mBaseOTs={};
        stream.finish(std::span<block>(tile.data(),16384),hash);
        tile.resize(0);
        co_await socket.flush();
        batch.complete=true;
    }
};
} // namespace osuCrypto::spin_ot::detail
#endif
