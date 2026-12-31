#pragma once
#include "libOTe/Tools/Spin/RegularTiles.h"
#include <limits>

#if defined(ENABLE_SILENTOT) && defined(ENABLE_SPIN) && defined(OC_ENABLE_VAES) && defined(ENABLE_AVX512) && defined(ENABLE_BMI2)
namespace osuCrypto::spin_ot {

// B is empty for binary OLE. Each output block packs 128 shares.
struct BinaryOutput {
    span<block> a,b,c;
};

namespace detail {
// Preserve SilentOtTriple's two groups of eight OTs per eight triples.
// Each bit of a word represents one OT, in increasing position order.
template<bool Sender,bool Triple>
struct BinaryHash {
    BinaryOutput dst;
    block delta;
    u64 count() const { return dst.a.size()*(Triple?256:128); }
    void prepare(u64) const {}

    OC_FORCEINLINE void store16(u64 index,u16 x,u16 z) const {
        auto* a=reinterpret_cast<u8*>(dst.a.data());
        auto* c=reinterpret_cast<u8*>(dst.c.data());
        if constexpr(Triple) {
            auto* b=reinterpret_cast<u8*>(dst.b.data());
            const u8 lo=u8(x),hi=u8(x>>8);
            a[index]=Sender?lo:hi;
            b[index]=Sender?hi:lo;
            c[index]=(lo&hi)^u8(z)^u8(z>>8);
        } else {
            std::memcpy(a+2*index,&x,2);
            std::memcpy(c+2*index,&z,2);
        }
    }

    // Feed the packed bits directly to the output. No array of hashed OTs.
    OC_NOINLINE void operator()(u64 offset,std::span<const block> in) const {
        const pprfVaes::ZmmKey key(mAesFixedKey);
        const auto one=_mm512_set1_epi64(1);
        const auto d=_mm512_broadcast_i32x4((delta&(AllOneBlock^OneBlock)).mData);
        for(size_t i=0;i<in.size();i+=32) {
            __m512i x[8],a[8],b[8];
            u64 choices=0,z=0,y=0;
            for(unsigned j=0;j<8;++j) {
                const auto v=_mm512_loadu_si512(in.data()+i+4*j);
                if constexpr(!Sender) choices|=u64(_mm512_test_epi64_mask(v,one))<<(8*j);
                x[j]=pprfVaes::leafOutput<true>(v);
                a[j]=_mm512_xor_si512(x[j],key.k[0]);
                if constexpr(Sender) b[j]=_mm512_xor_si512(a[j],d);
            }
            for(unsigned k=1;k<10;++k) {
                for(unsigned j=0;j<8;++j) {
                    a[j]=_mm512_aesenc_epi128(a[j],key.k[k]);
                    if constexpr(Sender) b[j]=_mm512_aesenc_epi128(b[j],key.k[k]);
                }
            }
            for(unsigned j=0;j<8;++j) {
                const auto h=_mm512_xor_si512(_mm512_aesenclast_epi128(a[j],key.k[10]),x[j]);
                z|=u64(_mm512_test_epi64_mask(h,one))<<(8*j);
                if constexpr(Sender) {
                    const auto g=_mm512_xor_si512(_mm512_aesenclast_epi128(b[j],key.k[10]),_mm512_xor_si512(x[j],d));
                    y|=u64(_mm512_test_epi64_mask(g,one))<<(8*j);
                }
            }
            constexpr u64 lanes=0x5555555555555555ULL;
            const u32 product=_pext_u64(z,lanes);
            const u32 factor=_pext_u64(Sender?(y^z):choices,lanes);
            store16((offset+i)/16,u16(factor),u16(product));
            store16((offset+i)/16+1,u16(factor>>16),u16(product>>16));
        }
    }
};
} // namespace detail

// One object per endpoint and session. Run expansions sequentially. Use the
// same noise distribution and batch size on both peers. Each batch provisions its own base correlations.
template<bool Sender,bool Triple>
class BinarySession {
    using Peer=std::conditional_t<Sender,SilentOtExtSender,SilentOtExtReceiver>;
    Peer peer;
    u64 blocks;
    bool stream=false;
    bool first=true;
    bool ready=true;
public:
    BinarySession(const BinarySession&)=delete;
    BinarySession& operator=(const BinarySession&)=delete;
    explicit BinarySession(u64 n,SdNoiseDistribution noise=SdNoiseDistribution::Regular)
        :blocks(divCeil(n,128)) {
        if(!n || n>std::numeric_limits<u32>::max()/(Triple?2:1) ||
           blocks>std::numeric_limits<u32>::max()/(Triple?256:128))
            throw std::invalid_argument("binary batch out of range");
        const u64 k=blocks*(Triple?256:128);
        if(noise!=SdNoiseDistribution::Regular && noise!=SdNoiseDistribution::Stationary)
            throw std::invalid_argument("unknown noise distribution");
        peer.configure(k,2,1,SilentSecType::SemiHonest,noise,MultType::Spin);
    }
    SilentBaseCount baseCount() const {
        if(!ready) throw std::logic_error("binary session busy or aborted");
        return peer.baseCount();
    }
    // Keep the session, socket, PRNG and disjoint output spans alive and
    // exclusive through completion. Discard all shares on an interrupted call.
    task<> expand(BinaryOutput dst,PRNG& rng,Socket& socket) {
        if(!ready) throw std::logic_error("binary session busy or aborted");
        if(dst.a.size()!=blocks || dst.b.size()!=(Triple?blocks:0) || dst.c.size()!=blocks)
            throw std::invalid_argument("binary share length mismatch");
        const auto overlaps=[](span<block> x,span<block> y) {
            auto p=reinterpret_cast<std::uintptr_t>(x.data());
            auto q=reinterpret_cast<std::uintptr_t>(y.data());
            return (p<q?q-p:p-q)<x.size()*sizeof(block);
        };
        if(overlaps(dst.a,dst.c) || (Triple && (overlaps(dst.a,dst.b) || overlaps(dst.b,dst.c))))
            throw std::invalid_argument("overlapping binary shares");
        ready=false;
        const u64 k=peer.mRequestNumOts;
        const bool stationary=peer.mNoiseDist==SdNoiseDistribution::Stationary;
        // Regular SPIN uses one fixed full plan, including the first batch.
        if(first && !stationary) {
            const u8 local=spin::PreparedEncoder::supports_full_stream(k) &&
                detail::RegularTiles::supported(peer);
            co_await socket.send(u8(local));
            // The buffered offer travels while we build the fixed encoder.
            SpinCode::prepare(peer.mSpin,k,peer.mCodeSeed,peer.mNoiseDist);
            u8 remote=0;
            co_await socket.recv(remote);
            if(remote>1) throw std::runtime_error("unknown regular layout");
            stream=bool(remote) && local;
            first=false;
        }
        // The stationary base extension keeps its delta, with fresh VOLEs
        // each batch. Regular noise accepts a new delta on every call.
        if constexpr(Sender) {
            if(!stationary || !peer.mDelta) peer.mDelta=rng.get<block>();
            co_await peer.genBaseCors(peer.mDelta,rng,socket);
        } else co_await peer.genBaseCors(rng,socket);
        detail::BinaryHash<Sender,Triple> hash{dst,ZeroBlock};
        if constexpr(Sender) hash.delta=*peer.mDelta;
        if(stream) {
            if(stationary) co_await detail::run(peer,hash,socket,Schedule{16,24,16384});
            else co_await detail::RegularTiles::run(peer,hash,rng,socket);
        } else {
            if constexpr(Sender)
                co_await peer.silentSendInplace(peer.mDelta,k,rng,socket);
            else
                co_await peer.silentReceiveInplace(k,rng,socket,ChoiceBitPacking::True);

            // The initial stationary expansion prepares the encoder. Queue
            // one capability byte before hashing, then agree on the layout
            // before using different wire framing on subsequent batches.
            u8 local=0;
            if(first) {
                local=peer.mSpin && peer.mSpin->messageSize()==k &&
                      peer.mSpin->encoder().supports_reverse_stream();
                co_await socket.send(u8(local));
            }
            if constexpr(Sender) {
                hash(0,{peer.mB.data(),k});
                peer.mB.resize(0);
            } else {
                hash(0,{peer.mA.data(),k});
                peer.mA.resize(0);
            }
            if(first) {
                u8 remote=0;
                co_await socket.recv(remote);
                if(remote>1) throw std::runtime_error("unknown binary OT layout");
                stream=local && remote;
                first=false;
            }
            co_await socket.flush();
        }
        ready=true;
    }
};
using TripleSender=BinarySession<true,true>;
using TripleReceiver=BinarySession<false,true>;
using OleSender=BinarySession<true,false>;
using OleReceiver=BinarySession<false,false>;
} // namespace osuCrypto::spin_ot
#endif
