#!/usr/bin/env python3
"""Identical-input listener FIFO replay and recovery guard tests; no radio or driver is used."""
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / "tests/llw_sidecar_replay.py").read_text()
BURSTS = re.search(r"const unsigned bursts\[\]=\{([^}]+)\};", source)[1]
CPP = r'''
#include <AWDLLlwRecovery.hpp>
#include <AWDLBlockAck.hpp>
#include <cstring>
#include <libkern/OSByteOrder.h>
#define le16toh(x) OSSwapLittleToHostInt16(x)
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <string>
#include <vector>
using namespace ItlAWDL;

struct Pack { unsigned id; uint64_t born; bool ordinary; };
struct Stats {
    std::vector<uint64_t> wait, completion;
    std::vector<unsigned> done;
    unsigned maxHost=0, maxRing=0,drops=0,caps=0,ordinary=0, early=0;
    uint64_t saved=0;
    bool operator==(const Stats &b) const {
        return wait==b.wait && completion==b.completion && done==b.done &&
            maxHost==b.maxHost && maxRing==b.maxRing && drops==b.drops &&
            caps==b.caps && ordinary==b.ordinary && early==b.early && saved==b.saved;
    }
};
uint64_t pct(std::vector<uint64_t> x,unsigned p) {
    assert(x.size());std::sort(x.begin(),x.end());return x[(x.size()*p+99)/100-1];
}
static void guard() {
    const ListenerQueueOwner owner{7,2,13}, oldOwner{7,2,12}, oldGen{6,2,13}, otherQ{7,3,13};
    const LlwPauseWitness pause{owner,1000000,1500000};
    auto y=[&](ListenerQueueOwner who, bool allowed, bool ack,int boundary,int tail,int head,int prior,int after,
               uint64_t now=1100000,uint64_t end=1500000){
        return remainingAfterConfirmedLlwDrain(pause,end,now,who,allowed,ack,boundary,tail,head,prior,after);
    };
    assert(y(owner,true,true,0,0,0,2,0)==400000);
    assert(y(oldOwner,true,true,0,0,0,2,0)==0 && y(oldGen,true,true,0,0,0,2,0)==0);
    assert(y(otherQ,true,true,0,0,0,2,0)==0 && y(owner,false,true,0,0,0,2,0)==0);
    assert(y(owner,true,false,0,0,0,2,0)==0); // Bad/mismatched status is not the required success.
    assert(y(owner,true,true,0,1,0,2,0)==0); // Reclaim rejected: boundary not reached.
    assert(y(owner,true,true,0,0,1,2,0)==0); // Written head not drained.
    assert(y(owner,true,true,0,0,1,2,1)==0); // Partial progress is not recovery.
    assert(y(owner,true,true,0,0,0,0,0)==0); // Duplicate or no live slot freed.
    assert(y(owner,true,true,0,0,0,2,0,1500000)==0 && y(owner,true,true,0,0,0,2,0,999999)==0);
    assert(y(owner,true,true,0,0,0,2,0,1100000,0)==0 && y(owner,true,true,0,0,0,2,0,1100000,1400000)==0);
    assert(progressedListenerRing(0,0,2,0) && !progressedListenerRing(0,0,2,2));
    assert(!progressedListenerRing(0,1,2,0) && !progressedListenerRing(0,0,1,-1));
}

static std::vector<Pack> inputs(bool backlog) {
    std::vector<Pack> r;
    auto add=[&](uint64_t time,unsigned count){
        for(unsigned i=0;i<count;++i) {
            const unsigned id=unsigned(r.size());
            r.push_back({id,time,(id%17)==0});
        }
    };
    if(backlog) {
        // Bound from the new driver's 50-ms samples. Original per-packet arrival is unknown.
        add(102000,64);add(1110000,1089);add(1610000,129);
    } else {
        const unsigned counts[]={@BURSTS@};
        assert(sizeof(counts)/sizeof(counts[0])==79);
        for(unsigned i=0;i<79;++i)
            add(uint64_t(i)*2041000/78,counts[i]); // uniform placement across the existing capture's span, not a timed capture.
        assert(r.size()==2215);
    }
    return r;
}
static Stats replay(bool candidate,const std::string &mode,bool backlog) {
    const auto source=inputs(backlog);
    const ListenerQueueOwner thisOwner{3,2,97}, wrongOwner{3,2,96};
    const bool stall=mode!="normal";
    const uint64_t watchdog=1100000;
    uint64_t until=0;
    LlwPauseWitness witness;
    std::deque<Pack> host,ring;
    unsigned read=0,tail=220,head=220,partialCount=0; // Wrap an ordinary 256-entry ring.
    Stats st;
    auto arrived=[&](uint64_t now){
        while(read<source.size() && source[read].born<=now) {
            if(host.size()<2048) host.push_back(source[read]);
            else ++st.drops;
            ++read;
        }
        st.maxHost=std::max(st.maxHost,unsigned(host.size()));
    };
    auto arm=[&](uint64_t now){ until=now+500000; witness={thisOwner,now,until}; };
    for(uint64_t now=0;now<=5000000;now+=1000) {
        // One 1-ms model tick; a newly confirmed recovery can resume in this same tick.
        if(stall&&now==watchdog){assert(ring.size()==64);arm(now);}
        const auto release=[&](unsigned count){
            const int before=int(ring.size());
            while(count--&&!ring.empty()){
                const Pack p=ring.front();ring.pop_front();tail=(tail+1)%256;
                st.done.push_back(p.id);st.completion.push_back(now-p.born);
                if(p.ordinary)++st.ordinary;
            }
            if(candidate&&int(ring.size())<before){
                const auto who=mode=="wrong-token"?wrongOwner:thisOwner;
                const bool ack=mode!="unknown-status";
                const bool permitted=mode!="halted-early-window";
                const auto saved=remainingAfterConfirmedLlwDrain(witness,until,now,who,permitted,ack,
                        int(tail),int(tail),int(head),before,int(ring.size()));
                if(saved){until=0;st.saved=saved;++st.early;}
            }
        };
        const bool completeNormally=!stall||now<102000||
                              (mode=="no-completion"?now>=1720000:now>=1280000);
        if(completeNormally){
            if(mode=="partial"&&now>=1280000&&now<1700000){
                if(partialCount<18){release(1);++partialCount;}
            }else release(now%2000?1:2);
        }
        arrived(now);
        if(now>=until) {
            while(ring.size()<64&&!host.empty()){
                const auto p=host.front();host.pop_front();ring.push_back(p);head=(head+1)%256;
                st.wait.push_back(now-p.born);
            }
            if(ring.size()==64&&!host.empty())++st.caps;
        }
        st.maxRing=std::max(st.maxRing,unsigned(ring.size()));
        if(read==source.size()&&host.empty()&&ring.empty()&&(!stall||now>1800000))break;
    }
    assert(host.empty()&&ring.empty()&&read==source.size());
    assert(st.maxRing<=64&&st.done.size()+st.drops==source.size());
    for(size_t i=1;i<st.done.size();++i)assert(st.done[i-1]<st.done[i]);
    return st;
}
static void emit(const char *fixture,const char *variant,const Stats &x) {
    printf("%s %s dequeued=%zu ordinary=%u dropped=%u host_peak=%u ring_peak=%u cap_ticks=%u "
           "host_p95_ms=%.1f host_p99_ms=%.1f completion_p99_ms=%.1f early=%u saved_ms=%.1f\n",
           fixture,variant,x.wait.size(),x.ordinary,x.drops,x.maxHost,x.maxRing,x.caps,
           pct(x.wait,95)/1000.,pct(x.wait,99)/1000.,pct(x.completion,99)/1000.,x.early,x.saved/1000.);
}
@NATIVE_FIXTURE@
@WIRE_FIXTURE@
int main() {
    guard();
    native_integration::tests();
    wire_integration::tests();
    for (bool backlog : {false,true}) {
        if(!backlog) {
            auto a=replay(false,"normal",false),b=replay(true,"normal",false);
            assert(a==b);emit("79_burst_normal","both",a);
        }
        const auto old=replay(false,"recovered",backlog), current=replay(true,"recovered",backlog);
        assert(current.early==1 && current.saved>0);
        assert(old.done==current.done && old.ordinary==current.ordinary && old.drops==current.drops);
        assert(pct(current.wait,99)<pct(old.wait,99) && pct(current.completion,99)<pct(old.completion,99));
        emit(backlog?"1089_backlog_recovered":"79_burst_recovered","before",old);
        emit(backlog?"1089_backlog_recovered":"79_burst_recovered","after",current);
        for(const char *mode:{"partial","no-completion","wrong-token","unknown-status","halted-early-window"}){
            const auto a=replay(false,mode,backlog),b=replay(true,mode,backlog);
            assert(a==b);
        }
    }
    puts("PASS: unchanged normal sending and complete safeguards on partial, missing, stale, unknown and disabled recovery");
}
'''
CPP = CPP.replace("@BURSTS@", BURSTS)
prod = (ROOT / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
lo=prod.index("        // Decoding a plausible response is not proof")
hi=prod.index("        if (stationClock)",lo)
assert "iwx_ampdu_txq_advance(sc, ring, idx);" in prod[lo-110:lo]
CPP = CPP.replace("@NATIVE_FIXTURE@",'\n// Packets never exist in this fixture. It runs the native post-reclaim block extracted verbatim.\n#define ITL_AWDL_NATIVE 1\nnamespace native_integration {\nstruct Ring { int queued, tail, cur; unsigned ring_count=256; };\nstruct Soft { int sc_generation=7, sc_flags=0; struct { int ic_state=1; } sc_ic; };\nenum { IWX_FLAG_SHUTDOWN=1, IWX_FLAG_HW_ERR=2, IWX_FLAG_FW_ERR=4, IEEE80211_S_RUN=1 };\nstatic uint32_t awdlCoexToken=13,awdlCoexStuckStreak=1,awdlLlwPauseDrainedResumes=0;\nstatic uint64_t awdlCoexTxPauseUntilUS=1500000,awdlCoexLastCompletionUS=1000,clockNow=1100000;\nstatic LlwPauseWitness awdlLlwPauseWitness{{7,2,13},1000000,1500000};\nstatic bool awdlStopping=false,awdlCoexAdded=true,awdlCoexTxStaAdded=true,awdlCoexMovePending=false,\n    awdlCoexTxHalted=false,awdlCoexInFlight=false,awdlSchedSp=false,awdlSchedSpOff=false,\n    awdlCoexData=true,awdlCoexRtGate=true,active=true;\nstatic int awdlCoexBrokenGeneration=-1,awdlCoexRemovingGen=-1;\nstatic struct { int gen=-1; } awdlSchedCmdOff;\nstatic bool awdlCoexLlwTrafficActive(uint64_t){return active;}\nstatic bool awdlCoexQueueMatches(const Soft *s,int q){return q==2 && s->sc_generation==7;}\nstatic uint64_t awdlUptimeUS(){return clockNow;}\nstruct Loop { bool gate=true; bool inGate()const{return gate;} };\nstatic Loop work;\nstatic Loop *getMainWorkLoop(){return &work;}\nstatic uint32_t registerSaved=0;\nstruct IORegistryEntry {\n    static IORegistryEntry *getRegistryRoot(){ static IORegistryEntry root;return &root; }\n    void setProperty(const char *key,uint32_t value,int bits){\n        assert(bits==32);\n        if(std::string(key).find("SavedUS")!=std::string::npos)registerSaved=value;\n    }\n};\nstatic void observed(Soft *sc, Ring *ring, int queuedBefore, int idx, int qid,\n                     int listenerReplyGeneration,uint32_t listenerReplyToken,bool listenerIndexedSuccess){\n    const bool listenerCompletion=awdlCoexQueueMatches(sc,qid);\n@NATIVE_BLOCK@\n}\nstatic void tests() {\n    Soft sc;\n    Ring zero{0,0,512};\n    // Notification names the boundary but the actual ring hasn\'t released a descriptor.\n    observed(&sc,&zero,0,0,2,7,13,true);\n    assert(awdlCoexLastCompletionUS==1000 && awdlCoexStuckStreak==1 && awdlCoexTxPauseUntilUS==1500000);\n    observed(&sc,&zero,2,0,2,6,13,true);\n    assert(awdlCoexLastCompletionUS==1000 && awdlCoexStuckStreak==1 && awdlCoexTxPauseUntilUS==1500000);\n    observed(&sc,&zero,2,0,2,7,12,true);\n    assert(awdlCoexLastCompletionUS==1000 && awdlLlwPauseDrainedResumes==0);\n    observed(&sc,&zero,2,0,3,7,13,true);\n    assert(awdlCoexLastCompletionUS==1000 && awdlLlwPauseDrainedResumes==0);\n    Ring partial{1,0,1};\n    observed(&sc,&partial,2,0,2,7,13,true);\n    assert(awdlCoexLastCompletionUS==1100000 && awdlCoexStuckStreak==0 && awdlCoexTxPauseUntilUS==1500000);\n    awdlCoexTxHalted=true;\n    observed(&sc,&zero,2,0,2,7,13,true);\n    assert(awdlCoexTxPauseUntilUS==1500000 && awdlLlwPauseDrainedResumes==0);\n    awdlCoexTxHalted=false;\n    sc.sc_flags=IWX_FLAG_FW_ERR;\n    observed(&sc,&zero,2,0,2,7,13,true);\n    assert(awdlCoexTxPauseUntilUS==1500000 && awdlLlwPauseDrainedResumes==0);\n    sc.sc_flags=0;\n    work.gate=false;\n    observed(&sc,&zero,2,0,2,7,13,true);\n    assert(awdlCoexTxPauseUntilUS==1500000 && awdlLlwPauseDrainedResumes==0);\n    work.gate=true;\n    awdlCoexTxPauseUntilUS=0;  // setup retired the old deadline\n    observed(&sc,&zero,2,0,2,7,13,true);\n    assert(awdlLlwPauseDrainedResumes==0);\n    awdlCoexTxPauseUntilUS=1500000;\n    observed(&sc,&zero,2,0,2,7,13,false);\n    assert(awdlCoexTxPauseUntilUS==1500000 && awdlLlwPauseDrainedResumes==0);\n    observed(&sc,&zero,2,0,2,7,13,true);\n    assert(!awdlCoexTxPauseUntilUS && awdlLlwPauseDrainedResumes==1 && registerSaved==400000);\n    observed(&sc,&zero,2,0,2,7,13,true);\n    assert(awdlLlwPauseDrainedResumes==1);\n    puts("PASS: extracted native post-reclaim wiring guards; one publish on confirmed in-gate drain");\n}\n}\n'.replace("@NATIVE_BLOCK@",prod[lo:hi]))
wire_src = '// Extracted wire proof uses the same post-write DMA command fields; no firmware/device access.\nnamespace wire_integration {\n#define nitems(a) (sizeof(a) / sizeof((a)[0]))\nstruct iwx_softc { int sc_device_family; };\nenum { IWX_DEVICE_FAMILY_AX210=210 };\nstruct iwx_tx_cmd_gen2 { uint8_t bytes[20]; };\nstruct iwx_tx_cmd_gen3 { uint8_t bytes[36]; };\nstruct ieee80211_frame { uint8_t i_fc[2], others[20], i_seq[2]; };\nstruct iwx_tx_resp { uint16_t byte_cnt, frame_ctrl, seq_ctl; };\nstruct iwx_device_cmd { uint8_t data[320]; };\nstruct iwx_tx_ring {\n    int queued=0,tail=0,cur=0;\n    unsigned ring_count=256;\n    void *desc=nullptr;\n    iwx_device_cmd *cmd=nullptr;\n    struct { void *m=nullptr; } data[256];\n};\n@RECLAIM_GUARD@\n@RESP_PROOF@\nstatic void tests() {\n    const iwx_softc ax{IWX_DEVICE_FAMILY_AX210}, other{IWX_DEVICE_FAMILY_AX210-1};\n    iwx_device_cmd commands[256]{};\n    iwx_tx_ring ring;\n    ring.cmd=commands;\n    ring.desc=commands;\n    ring.queued=3;\n    ring.tail=254;\n    ring.cur=0xff01; // same written physical index (1) after many wraps\n    ring.data[254].m=&ring;\n    ring.data[255].m=&ring;\n    ring.data[0].m=&ring;\n    assert(listenerPhysicalSlot(ring.cur,ring.ring_count)==1);\n    assert(listenerPhysicalSlot(0xffff,ring.ring_count)==255);\n    assert(listenerPhysicalSlot(0,ring.ring_count)==0);\n    assert(listenerPhysicalSlot(512,ring.ring_count)==0);\n    assert(listenerPhysicalSlot(-1,ring.ring_count)==-1 && listenerPhysicalSlot(0,0)==-1 &&\n           listenerPhysicalSlot(0,255)==-1);\n    assert(iwx_txq_reclaim_ok(&ring,1) && !iwx_txq_reclaim_ok(&ring,2));\n    assert(reclaimStatusSlot(254,3,256,254)==254 && reclaimStatusSlot(254,3,256,0)==0);\n    assert(reclaimStatusSlot(254,3,256,1)==-1);\n    const iwx_tx_resp ok{1228,0x0008,0xffe0}, wrongSeq{1228,0x0008,0xfff0},\n        wrongCount{1227,0x0008,0xffe0}, wrongType{1228,0x00d0,0xffe0};\n    auto place=[&](size_t offset,const iwx_tx_resp& x){\n        memcpy(commands[0].data,&x.byte_cnt,2);\n        memcpy(commands[0].data+offset,&x.frame_ctrl,2);\n        memcpy(commands[0].data+offset+22,&x.seq_ctl,2);\n    };\n    place(sizeof(iwx_tx_cmd_gen3),ok);\n    assert(awdlCoexIndexedDrainSuccess(&ax,&ring,&ok,0,1));\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&wrongSeq,0,1));\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&wrongCount,0,1));\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&wrongType,0,1));\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&ok,255,1)); // an earlier completion cannot prove the final slot\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&ok,-1,1)); // indexed outside reclaim window\n    ring.data[0].m=nullptr;\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&ok,0,1));\n    ring.data[0].m=&ring;\n    ring.cmd=nullptr;\n    assert(!awdlCoexIndexedDrainSuccess(&ax,&ring,&ok,0,1));\n    ring.cmd=commands;\n    place(sizeof(iwx_tx_cmd_gen2),ok);\n    assert(awdlCoexIndexedDrainSuccess(&other,&ring,&ok,0,1));\n    puts("PASS: actual wire/reclaim guards on 256 slots, AX210 pointer wraps, stale-shaped/empty/out-of-span replies rejected");\n}\n#undef nitems\n}\n'
rlo = prod.index('static bool\niwx_txq_reclaim_ok(')
rhi = prod.index('// A host token bounds the pause', rlo)
wlo = prod.index('static bool\nawdlCoexIndexedDrainSuccess(')
whi = prod.index('#endif', wlo)
CPP = CPP.replace('@WIRE_FIXTURE@', wire_src.replace('@RECLAIM_GUARD@', prod[rlo:rhi]).replace('@RESP_PROOF@', prod[wlo:whi]))
with tempfile.TemporaryDirectory(prefix="llw-recovery-replay-") as temp:
    path = Path(temp)
    (path / "replay.cpp").write_text(CPP)
    subprocess.run(["xcrun","clang++","-std=c++14","-O1","-Wall","-Wextra","-Werror","-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all","-I",str(ROOT/"include"),str(path/"replay.cpp"),"-o",str(path/"replay")],
                   timeout=30,check=True)
    subprocess.run([str(path/"replay")],timeout=15,check=True)
