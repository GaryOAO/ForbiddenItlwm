#!/usr/bin/env python3
"""ASan/UBSan host test for the production LLW pump observer (no device or radio)."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CODE = r'''
#include <cassert>
#include <cstdint>
#include <AWDLLLWPumpMeter.hpp>
using namespace ItlAWDL;

int main() {
    LLWPumpMeter m;
    PumpWaitCounts totals;
    LLWPumpWindow result;
    unsigned reads=0, writes=0;
    bool available=true;
    uint32_t gen=1, token=1;
    auto read=[&](PumpWaitCounts &out){ ++reads; out=totals; return available; };
    auto emit=[&](const LLWPumpWindow &w){ ++writes; result=w; };
    auto obs=[&](uint64_t now, bool backlog, bool full) {
        m.sample(now,gen,token,backlog,full,read,emit);
    };
    totals.bins[0]=UINT32_MAX-1;
    obs(100000,true,true);
    assert(reads==1 && writes==0);
    obs(101000,true,true); m.capStop();
    obs(105000,true,true); m.capStop();
    obs(130000,true,true); m.capStop();
    obs(131000,false,true);  // ring full but host empty: no pressure
    obs(134000,true,true);
    obs(138000,true,true);
    // This 962-ms unsampled gap belongs to the pump histogram, not pressure.
    totals.bins[0]=3; totals.bins[7]=7;
    obs(1100000,true,false);
    assert(reads==2 && writes==1);
    assert(result.version==1 && result.sequence==1);
    assert(result.beginUS==100000 && result.endUS==1100000 && result.pumpSamples==7);
    assert(result.backlogSamples==6 && result.fullSamples==5 && result.capStops==3);
    assert(result.fullBracketUS==9000 && result.fullRunMaxUS==5000 && result.wideFullGaps==1);
    assert(result.gapMaxUS==962000 && result.gapBins[3]==2 && result.gapBins[4]==3 &&
           result.gapBins[7]==1 && result.gapBins[9]==1);
    assert(result.waitDelta[0]==5 && result.waitDelta[7]==7);  // uint32 rollover
    // Exactly 5ms qualifies; a gap one microsecond longer is left ambiguous.
    obs(1100001,true,true); obs(1105001,true,true); obs(1110002,true,true);
    obs(2100000,true,false);
    assert(writes==2 && reads==3 && result.sequence==2);
    assert(result.beginUS==1100000 && result.endUS==2100000 && result.fullBracketUS==5000);
    assert(result.wideFullGaps==1 && !result.waitDelta[0] && !result.waitDelta[7] && !result.capStops);
    // Reset on idle, generation/listener changes and clock regressions; no cross-session delta.
    m.idle(); obs(3100000,true,true);
    assert(reads==4 && writes==2);
    ++gen; obs(4100000,true,true);
    ++token; obs(5100000,true,true);
    obs(5000000,true,true);
    assert(reads==7 && writes==2);
    totals.bins[9]=3;
    obs(6000000,true,true);
    assert(writes==3 && reads==8 && result.gapMaxUS==1000000 && result.fullBracketUS==0 &&
           result.waitDelta[9]==3);
    available=false; obs(7000000,false,false);
    available=true; obs(8000000,false,false);
    assert(writes==3 && reads==10);
    obs(9000000,false,false);
    assert(writes==4 && reads==11 && result.beginUS==8000000 && result.endUS==9000000);
    // A rebuilt AWDL object can reset counters without changing the listener token.
    ++totals.instance; totals.bins[0]=0;
    obs(10000000,false,false);
    assert(writes==4 && reads==12);
    totals.bins[0]=37; obs(11000000,true,false);
    assert(writes==5 && reads==13 && result.waitDelta[0]==37);
    // Even at a nominal 1 kHz, the reader runs only at initial/closing boundaries.
    static_assert(sizeof(LLWPumpMeter)<=256,"meter must stay compact");
    LLWPumpMeter busy;
    unsigned fastReads=0, fastWindows=0;
    auto fastRead=[&](PumpWaitCounts &out){ ++fastReads; out=totals; return true; };
    auto receipt=[&](const LLWPumpWindow &w){ ++fastWindows; assert(w.pumpSamples==1000); };
    for (uint64_t i=0;i<=3000;++i) busy.sample(i*1000,1,1,true,false,fastRead,receipt);
    assert(fastReads==4 && fastWindows==3);
    LLWPumpMeter callbacks;
    unsigned nestedPublications=0;
    auto forbid=[&](const LLWPumpWindow &){ assert(false); };
    auto reenter=[&](const LLWPumpWindow &w){
        ++nestedPublications;
        callbacks.sample(w.endUS+1,1,1,true,false,fastRead,forbid);
    };
    callbacks.sample(1,1,1,true,false,fastRead,reenter);
    callbacks.sample(1000001,1,1,true,false,fastRead,reenter);
    assert(nestedPublications==1);
    return 0;
}
'''

if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="llw-pump-sample-") as tmp:
        path = Path(tmp)
        (path / "case.cpp").write_text(CODE)
        subprocess.run(
            ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Werror",
             "-O1", "-fno-sanitize-recover=all", "-fsanitize=address,undefined",
             "-I", str(ROOT / "include"), str(path / "case.cpp"), "-o", str(path / "case")],
            check=True, timeout=45)
        subprocess.run([str(path / "case")], check=True, timeout=10)
    print("llw_pump_window: PASS (same-window counts, cap/long gap split, rollover, idle/epoch/clock reset)")
