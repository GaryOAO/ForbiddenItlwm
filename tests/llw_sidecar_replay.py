#!/usr/bin/env python3
"""Offline Sidecar queue replay. Compiles the actual implementation with counted host doubles.
This never opens a radio, pcap, user conversation, or service. Only counts are retained.
Run without arguments for candidate assertions; --baseline <tree> checks the old path too.
"""
import argparse
from pathlib import Path
import subprocess, tempfile

ROOT = Path(__file__).resolve().parents[1]
def method(s, signature):
    i = s.index(signature)
    return s[i:s.index("\n}\n", i) + 2]

def compile_run(root, candidate, tmp):
    v2 = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
    aw = (root / "ForbiddenItlwm/AirportAWDLInterface.hpp").read_text()
    cases = [
        "UInt32 ItlLLWInterface::acceptTransmit(",
        "bool ItlLLWInterface::serviceTransmit()",
        "void ItlLLWInterface::drainTransmitDone()",
        "IOReturn AirportItlwm::buildAWDLTransmit(",
        "IOReturn AirportItlwm::buildAWDLTransmitFor(",
        "IOReturn ItlAWDLInterface::setAWDL_PEER_TRAFFIC_REGISTRATION(",
    ]
    avail = ""
    if candidate:
        i = aw.index("    bool hasTransmitForBuild()")
        avail = aw[i:aw.index("\n    }", i)+6]
    queued = next(l for l in aw.splitlines() if "unsigned queuedTransmit() const" in l)
    cpp = HOST.replace("@available@",queued+"\n"+avail).replace("@methods@", "\n".join(method(v2,sig) for sig in cases))
    exe = tmp / ("candidate" if candidate else "baseline")
    src = exe.with_suffix(".cpp")
    src.write_text(cpp)
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-O1",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-DCANDIDATE="+str(int(candidate)), str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True, timeout=35)

HOST = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <algorithm>
#include <utility>
using namespace std;
using UInt32 = uint32_t;
using IOReturn = int;
constexpr int kIOReturnSuccess=0, kIOReturnNotFound=1, kIOReturnNoMemory=2, kIOReturnNotReady=3, kIOReturnBadArgument=4, MBUF_DONTWAIT=0;
struct IOSkywalkPacket { unsigned id; uint8_t bytes[16]; unsigned len=16; };
struct ItlSkywalkPacketView;
static unsigned kicks;
static const uint8_t *itlPacketFrame(ItlSkywalkPacketView *p,UInt32 *length) {
    auto *pkt=reinterpret_cast<IOSkywalkPacket *>(p);
    if(!pkt) return nullptr;
    *length=pkt->len; return pkt->bytes;
}
static void itlAWDLKickDataTx(){++kicks;}
static unsigned moves; static size_t copyBytes;
static void *trackedMove(void *p,const void *s,size_t n){
    if(n){++moves;copyBytes+=n;}
    return std::memmove(p,s,n);
}
struct Parent {
    bool fail = false;
    bool enqueueLowLatencyTransmit(const uint8_t *, size_t){ return !fail; }
    bool enqueueLowLatencyTransmit(const void *llw,const uint8_t *,size_t){ assert(llw); return !fail; }
};
struct ItlLLWInterface {
    static constexpr unsigned transmitDoneCapacity=2048;
    Parent *parentAWDL=nullptr;
    bool dataTransmitEnabled=true;
    volatile bool stopping=false;
    IOSkywalkPacket *transmitDone[transmitDoneCapacity]={};
    unsigned transmitDoneCount=0;
    bool returningTx=false;
    unsigned addedQueues=2,txCompleteBatch=256;
    void *packetQueues[4]={};
    uint32_t txOffered=0,txAccepted=0,txDropped=0,txNotTaken=0,txCompletionErrors=0;
    unsigned publications=0,abandoned=0;
    void setProperty(const char *k,uint32_t val,unsigned){
        if(!strcmp(k,"ItlwmLLWTxOffered"))++publications;
        if(!strcmp(k,"ItlwmLLWTxAbandonedAtStop"))abandoned=val;
    }
    UInt32 acceptTransmit(IOSkywalkPacket *const *,UInt32);
    bool serviceTransmit();
    void drainTransmitDone();
};
static int failAt=-1;
static unsigned calls;
static vector<unsigned> done;
static ItlLLWInterface *nested;
static IOSkywalkPacket *late;
static int itlTxComplete(void *,void *const *ptrs,unsigned n,unsigned){
    assert(n>0 && n<=256);
    if(int(calls++)==failAt)return -1;
    if(nested) {
        auto *p=nested; nested=nullptr;
        assert(p->serviceTransmit());
        assert(p->acceptTransmit(&late,1)==1);
    }
    for(unsigned i=0;i<n;i++)done.push_back(static_cast<IOSkywalkPacket *>(ptrs[i])->id);
    return 0;
}
namespace ItlAWDL { struct TxPassList {}; }
struct Buffer { uint8_t blob[72]; };
using mbuf_t=Buffer*;
static Buffer pool;
static bool noMemory;
static uint64_t allocs, releases, failedAllocs;
static int mbuf_getpacket(int,mbuf_t *b){++allocs;if(noMemory){++failedAllocs;return 1;}*b=&pool;return 0;}
static void mbuf_freem(mbuf_t b){assert(b==&pool);++releases;}
static void *mbuf_data(mbuf_t b){return b->blob;}
static size_t mbuf_maxlen(mbuf_t b){return sizeof(b->blob);}
static void mbuf_setlen(mbuf_t,size_t){}
static void mbuf_pkthdr_setlen(mbuf_t,size_t){}
struct Gate { bool in=true; bool inGate()const{return in;} };
struct apple80211_awdl_peer_traffic_registration;
struct ItlAWDLInterface {
    unsigned transmitQueued=0,parkedQueued=0,refs=0;
    uint32_t transmitDepthBins[9]={};
    uint32_t peerTrafficRequests=0;
    struct {bool accept=true;} nativeState;
    void setProperty(const char *,uint32_t,unsigned){}
    int unsupported(const char *){return 5;}
    IOReturn setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration *);
    @available@
    void retain(){++refs;}
    void release(){assert(refs);--refs;}
    bool popTransmit(uint8_t *,size_t,size_t *n,const uint8_t *,bool,const ItlAWDL::TxPassList *,const ItlAWDL::TxPassList *){
        if(!queuedTransmit()){++transmitDepthBins[0];return false;}
        if(parkedQueued)--parkedQueued;else --transmitQueued;
        *n=54;return true;
    }
    bool popTransmitFor(uint8_t *,size_t,size_t *n,const uint8_t *,size_t){
        if(parkedQueued || !transmitQueued)return false;
        --transmitQueued;*n=54;return true;
    }
};
struct AirportItlwm {
   Gate *_fWorkloop;
   bool awdlManagementInputEnabled=true;
   ItlAWDLInterface *fAWDLInterface;
   IOReturn buildAWDLTransmit(mbuf_t *,const uint8_t *,bool,const ItlAWDL::TxPassList *,const ItlAWDL::TxPassList *);
   IOReturn buildAWDLTransmitFor(mbuf_t *,const uint8_t *,size_t);
};
#define memmove trackedMove
@methods@
#undef memmove
int main(){
    const char *label=CANDIDATE?"candidate":"baseline";
    Parent parent; ItlLLWInterface q; q.parentAWDL=&parent;q.packetQueues[1]=&parent;
    vector<IOSkywalkPacket> storage(2050);
    vector<IOSkywalkPacket*> ptrs;
    for(size_t i=0;i<storage.size();i++){storage[i].id=unsigned(i);ptrs.push_back(&storage[i]);}
    auto reset=[&](){calls=moves=kicks=0;copyBytes=0;failAt=-1;done.clear();};
    auto order=[&](unsigned n){assert(done.size()==n);for(unsigned i=0;i<n;i++)assert(done[i]==i);};
    // These are packet counts only, from the existing ~2.04s LLW sender sample (no payload).
    const unsigned bursts[]={1,5,111,1,111,1,5,1,2,1,111,1,5,111,1,5,1,2,1,111,1,5,111,1,111,1,5,1,2,1,99,1,2,105,1,105,1,2,111,1,5,1,2,1,111,1,5,1,111,1,5,1,2,1,111,1,5,111,1,5,1,2,1,99,1,2,105,1,105,1,2,1,111,1,5,1,2,1,36};
    unsigned packets=0;
    for(unsigned n:bursts) {
        done.clear(); assert(q.acceptTransmit(ptrs.data(),n)==n);
        assert(!q.serviceTransmit()); order(n); packets+=n;
    }
    assert(packets==2215 && q.txDropped==0 && q.publications==2);
    printf("%s trace: 79 bursts, %u packets, drops=%u, compact_bytes=%zu; fixed publication callbacks=%u\n",label,packets,q.txDropped,copyBytes,q.publications);
    Gate gate; ItlAWDLInterface aw; AirportItlwm ctrl{&gate,true,&aw}; mbuf_t out=nullptr;
    auto pop=[&](){return ctrl.buildAWDLTransmit(&out,nullptr,false,nullptr,nullptr);};
    // Replay only the *empty/nonempty* mix from the device's accumulated nine-bin depth snapshot.
    // The original ordering is not available and these are allocation counts, not CPU timings.
    for(unsigned i=0;i<2759090;i++)assert(pop()==kIOReturnNotFound && !out);
    assert(aw.transmitDepthBins[0]==2759090);
    for(unsigned i=0;i<2280797;i++){
        aw.transmitQueued=1; assert(pop()==0 && out==&pool); mbuf_freem(out);out=nullptr;
    }
    assert(releases==allocs && allocs==(CANDIDATE?2280797ULL:5039887ULL));
    printf("%s depth mix: probes=5039887 allocated=%llu released=%llu empty_pairs=%llu\n",label,(unsigned long long)allocs,(unsigned long long)releases,(unsigned long long)(allocs-2280797));
    gate.in=false;assert(pop()==kIOReturnNotReady);gate.in=true;
    aw.parkedQueued=1;noMemory=true;assert(pop()==kIOReturnNoMemory && aw.parkedQueued==1);
    noMemory=false;assert(pop()==0 && out);mbuf_freem(out);out=nullptr;
    uint8_t dest[6]={};
    assert(ctrl.buildAWDLTransmitFor(&out,dest,72)==kIOReturnNotFound && !out);
    aw.transmitQueued=1;assert(ctrl.buildAWDLTransmitFor(&out,dest,72)==0 && out);mbuf_freem(out);out=nullptr;
    assert(aw.refs==0 && failedAllocs==1 && releases+failedAllocs==allocs);
    reset(); assert(q.acceptTransmit(ptrs.data(),1023)==1023);assert(!q.serviceTransmit());order(1023);
    printf("%s stress_1023_batch_256: calls=%u compact_ops=%u compact_bytes=%zu\n",label,calls,moves,copyBytes);
    assert(calls==4 && copyBytes==(CANDIDATE?0U:1533*sizeof(void*)));
    unsigned schedules=0;
    for(unsigned batch:{32U,64U,128U,256U}) for(unsigned n:{1U,31U,32U,33U,60U,64U,128U,255U,256U,257U,511U,900U,1023U,2048U}) {
        q.txCompleteBatch=batch;
        for(unsigned f=0;f<(n+batch-1)/batch;f++){
           reset();failAt=int(f);assert(q.acceptTransmit(ptrs.data(),n)==n);
           assert(q.serviceTransmit());assert(q.transmitDoneCount==n-f*batch && q.transmitDone[0]==ptrs[f*batch]);
           if(CANDIDATE)assert(moves<=1);
           failAt=-1;assert(!q.serviceTransmit());order(n);++schedules;
        }
    }
    printf("%s backpressure schedules=%u; FIFO, no duplicate return, no omissions: PASS\n",label,schedules);
    reset();assert(q.acceptTransmit(ptrs.data(),2049)==2048);
    assert(!q.serviceTransmit());order(2048);
    if(CANDIDATE){
        assert(q.txNotTaken==1);
        reset(); q.txCompleteBatch=32;
        assert(q.acceptTransmit(ptrs.data(),96)==96);nested=&q;late=ptrs[96];
        assert(q.serviceTransmit());assert(q.transmitDoneCount==1);
        assert(!q.serviceTransmit());order(97);
        reset();q.acceptTransmit(ptrs.data(),64);failAt=1;q.drainTransmitDone();
        assert(q.transmitDoneCount==0 && q.abandoned==32);
        reset();parent.fail=true; auto drops=q.txDropped;
        assert(q.acceptTransmit(ptrs.data(),1)==1 && q.txDropped==drops+1);
        assert(!q.serviceTransmit());order(1);parent.fail=false;
        // Publication must survive variable-size callbacks and counter rollover.
        reset(); ItlLLWInterface stats; stats.parentAWDL=&parent; stats.packetQueues[1]=&parent;
        stats.txOffered=2040;assert(stats.acceptTransmit(ptrs.data(),60)==60 && stats.publications==1);
        stats.txOffered=UINT32_MAX-3;assert(stats.acceptTransmit(ptrs.data(),7)==7 && stats.publications==2);
        parent.fail=true; assert(stats.acceptTransmit(ptrs.data(),7)==7 && stats.publications==3);
        parent.fail=false; assert(!stats.serviceTransmit());
        reset();q.stopping=true;assert(!q.acceptTransmit(ptrs.data(),7)&&!kicks);
        assert(aw.setAWDL_PEER_TRAFFIC_REGISTRATION(nullptr)==kIOReturnBadArgument);
        // Only a present/absent request is observed. The method must not read the object.
        struct Envelope { alignas(8) unsigned char bytes[176] = {}; } env;
        auto *request=reinterpret_cast<apple80211_awdl_peer_traffic_registration *>(&env);
        aw.nativeState.accept=false;assert(aw.setAWDL_PEER_TRAFFIC_REGISTRATION(request)==5);
        aw.nativeState.accept=true;assert(aw.setAWDL_PEER_TRAFFIC_REGISTRATION(request)==0 && aw.peerTrafficRequests==1);
        puts("candidate nested submit, stop, drop, unconsumed suffix & registration-presence: PASS");
    }
    return 0;
}
'''
if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--baseline", type=Path)
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="sidecar-host-") as directory:
        if args.baseline:compile_run(args.baseline.resolve(),False,Path(directory))
        compile_run(ROOT,True,Path(directory))
