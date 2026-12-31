#pragma once
#include "libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtSender.h"
#include "libOTe/Tools/OtPairHashVaes.h"
#include "libOTe/Tools/Pprf/StationaryPprf.h"
#include "libOTe/Tools/Spin/SpinCode.h"
#include "libOTe/Tools/Spin/ReceiverHash.h"
#include <algorithm>
#include <memory>
#include <span>

#if defined(ENABLE_SILENTOT) && defined(ENABLE_SPIN) && defined(OC_ENABLE_VAES) && defined(ENABLE_AVX512) && defined(ENABLE_BMI2)
namespace osuCrypto::spin_ot {

// Both peers must select this layout and agree on correctionsPerMessage.
// Tile sizes are local. Supply a ready stationary seed cache and fresh base
// correlations. As with silentSendInplace, keep peers, socket and caller
// buffers alive and exclusive until the returned task completes.
struct Schedule {
    u64 treesPerTile=16;
    u64 correctionsPerMessage=24;
    u64 outputBlocks=16384;
};

namespace detail {
// An rvalue sent through coproto owns a slice of the batch. Never mutate a
// published slice. There is no second queue or per-message payload copy.
struct Corrections {
    using value_type=u8;
    using size_type=size_t;
    std::shared_ptr<u8[]> storage;
    size_t offset,length;
    u8* data() { return storage.get()+offset; }
    size_t size() const { return length; }
};

struct SendHash {
    span<std::array<block,2>> out;
    block delta;
    u64 count() const { return out.size(); }

    template<bool Aligned> OC_NOINLINE void store(u64 offset,std::span<const block> in) const {
        const details::OtPairHashVaes hash(mAesFixedKey,delta);
        auto* dst=out.data()+offset;
        for(size_t j=0;j<in.size();j+=8)
            hash.hashEight<true,true,Aligned>(in.data()+j,dst+j);
    }
    void operator()(u64 offset,std::span<const block> in) const {
        if(reinterpret_cast<std::uintptr_t>(out.data())%32) store<false>(offset,in);
        else store<true>(offset,in);
    }
};

struct ReceiveHash {
    span<block> out;
    BitVector& choices;
    u64 count() const { return out.size(); }
    void prepare(u64 k) const { choices.resize(k); }
    void operator()(u64 offset,std::span<const block> in) const {
        details::hashReceiverStreaming(mAesFixedKey,in.data(),out.data()+offset,choices,in.size(),offset);
    }
};

// No suspension inside a tile. The generator sees only tree coordinates,
// seed material and a statically selected correction operation.
template<bool Receiver,class PerTree>
OC_NOINLINE void generate(u64 counter,const block* share,block* dst,
                          u64 first,u64 end,u64 width,PerTree perTree) {
    const AES aes(mAesFixedKey.hashBlock(block(24152452152341234,213423421546325324)^block(counter)));
    const pprfVaes::YmmKey y(aes);
    const pprfVaes::ZmmKey z(aes);
    for(u64 j=first;j<end;++j,dst+=width) {
        auto sum=pprf::stationaryTreeLeaves<false,Receiver,true>(aes,y,z,share+j*width,dst,width);
        perTree(j,dst,sum);
    }
}

// If an interrupted batch has advanced the PPRF, do not expose a half-used
// correlation or allow a retry with mismatched counters.
template<class Peer> struct Batch {
    Peer& peer;
    bool complete=false;
    ~Batch() { if(!complete) peer.clear(); }
};

template<class Peer,class Hash>
task<> run(Peer& peer,Hash hash,Socket& socket,Schedule cfg) {
    constexpr bool sending=std::is_same_v<Peer,SilentOtExtSender>;
    const auto trees=peer.mNumPartitions;
    const auto width=peer.mSizePer;
    const auto k=peer.mRequestNumOts;
    if(!peer.isConfigured() || peer.mSecurityType!=SilentSecType::SemiHonest ||
       peer.mDebug || peer.mNoiseDist!=SdNoiseDistribution::Stationary ||
       peer.mPprfFormat!=PprfOutputFormat::ByTreeIndex || peer.mLpnMultType!=MultType::Spin ||
       peer.mGenVar.index()!=1 || !peer.mSpin || !peer.mSpin->encoder().supports_reverse_stream() ||
       !peer.hasBaseCors() || !trees || !width || !cfg.treesPerTile ||
       !cfg.correctionsPerMessage || !cfg.outputBlocks || cfg.outputBlocks%128 ||
       k!=peer.mSpin->messageSize() || hash.count()!=k || peer.mNoiseVecSize!=2*k ||
       trees>peer.mNoiseVecSize/width)
        throw std::invalid_argument("SPIN random OT requires a prepared stationary packed batch");
    auto& g=std::get<1>(peer.mGenVar);
    if(!g.mExpanded || g.mShare.size()!=trees*width || g.mExpandCounter==~u64(0))
        throw std::logic_error("SPIN stationary seed cache unavailable");
    cfg.treesPerTile=std::min<u64>(cfg.treesPerTile,trees);
    cfg.correctionsPerMessage=std::min<u64>(cfg.correctionsPerMessage,trees);
    cfg.outputBlocks=std::min<u64>(cfg.outputBlocks,k);
    const u64 pad=peer.mNoiseVecSize-trees*width;
    auto& buffer=[&]() -> AlignedUnVector<block>& {
        if constexpr(sending) return peer.mB;
        else return peer.mA;
    }();
    if constexpr(sending) {
        if(!peer.mDelta || *peer.mDelta!=hash.delta) throw std::invalid_argument("SPIN delta mismatch");
        peer.setTimePoint("sender.expand.start");
    } else {
        peer.setTimePoint("recver.expand.start");
        peer.mC.resize(0);
        hash.prepare(k);
    }
    auto msg=std::make_shared_for_overwrite<u8[]>(trees*sizeof(block));
    std::vector<u64> points;
    if constexpr(!sending) {
        points=g.getPoints(PprfOutputFormat::ByTreeIndex);
        if(points.size()!=trees) throw std::logic_error("SPIN puncture count mismatch");
    }
    buffer.resize(std::max<u64>(cfg.treesPerTile*width+pad,cfg.outputBlocks));
    SpinCode::prepare(peer.mSpin,k,peer.mCodeSeed,peer.mNoiseDist);
    Batch<Peer> batch{peer};
    auto stream=peer.mSpin->reverseStream();
    const u64 counter=g.mExpandCounter++;
    u64 exchanged=0;
    for(u64 first=0;first<trees;first+=cfg.treesPerTile) {
        const u64 end=std::min<u64>(first+cfg.treesPerTile,trees);
        generate<!sending>(counter,g.mShare.data(),buffer.data(),first,end,width,
            [&](u64 j,block* tree,block sum) {
                if constexpr(sending) {
                    const block correction=sum^peer.mBaseB[j];
                    std::memcpy(msg.get()+16*j,&correction,16);
                } else tree[points[j]]^=sum^peer.mBaseA[j];
            });
        while(exchanged<end) {
            const u64 next=std::min<u64>(exchanged+cfg.correctionsPerMessage,trees);
            if constexpr(sending) {
                if(next>end) break;
                if(!exchanged) peer.setTimePoint("sender.first");
                Corrections frame{msg,16*exchanged,16*(next-exchanged)};
                // flush() drains the queue but does not rethrow a failed
                // buffered write. Await the last frame by reference so the
                // ordered send reports transport errors to the caller.
                if(next==trees) co_await socket.send(frame);
                else co_await socket.send(std::move(frame));
            } else {
                span<u8> frame(msg.get()+16*exchanged,16*(next-exchanged));
                co_await socket.recv(frame);
                if(!exchanged) peer.setTimePoint("receiver.first");
            }
            exchanged=next;
        }
        if constexpr(!sending) {
            for(u64 j=first;j<end;++j) {
                auto& leaf=buffer[(j-first)*width+points[j]];
                block value;
                std::memcpy(&value,msg.get()+16*j,16);
                leaf=((leaf^value)&(AllOneBlock^OneBlock))|block(peer.mBaseC[j]);
            }
        }
        u64 count=(end-first)*width;
        if(end==trees) {
            std::fill_n(buffer.data()+count,pad,ZeroBlock);
            count+=pad;
        }
        stream.push(std::span<const block>(buffer.data(),count));
    }
    stream.finish(std::span<block>(buffer.data(),cfg.outputBlocks),hash);
    if constexpr(sending) {
        _mm_sfence();
        co_await socket.flush();
        peer.mBaseB.resize(0);
    } else {
        peer.mBaseA.resize(0);
        peer.mBaseC.resize(0);
    }
    buffer.resize(0);
    peer.mCodeSeed=mAesFixedKey.hashBlock(peer.mCodeSeed);
    batch.complete=true;
}
} // namespace detail

inline task<> sendRandom(SilentOtExtSender& sender,span<std::array<block,2>> messages,
                         block delta,Socket& socket,Schedule schedule={}) {
    return detail::run(sender,detail::SendHash{messages,delta},socket,schedule);
}
inline task<> receiveRandom(SilentOtExtReceiver& receiver,BitVector& choices,span<block> messages,
                            Socket& socket,Schedule schedule={}) {
    return detail::run(receiver,detail::ReceiveHash{messages,choices},socket,schedule);
}
}
#endif
