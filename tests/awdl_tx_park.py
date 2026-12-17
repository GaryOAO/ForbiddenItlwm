"""The real popTransmit with its queues mocked: frames held for one peer wait in their order while others go."""
from pathlib import Path
import subprocess, tempfile
root = Path(__file__).resolve().parents[1]
source = (root / 'ForbiddenItlwm/AirportItlwmV2.cpp').read_text()
a = source.index('void ItlAWDLInterface::retireLlwCopies(')
b = source.index('\nbool ItlAWDLInterface::serviceTransmit()', a)
program = r'''
#include <AWDLDataFrame.hpp>
#include <AWDLPeerProbe.hpp>
#include <AWDLObservation.hpp>
#include <AWDLTxPass.hpp>
#include <AWDLLlwRetire.hpp>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
static unsigned max(unsigned x, unsigned y) { return x > y ? x : y; }
static uint64_t testClockUS;
static uint64_t itlAWDLUptimeUS() { return testClockUS; }
struct ItlAWDLInterface {
    struct TransmitFrame { uint64_t enqueueUS; uint16_t length, next; uint32_t order, llwEpoch; uint8_t lowLatency, bytes[1514]; };
    unsigned transmitFrameCount = 8, parkedFrameCount = 4;
    TransmitFrame transmitStore[8], parkedStore[8];   // the pass-list cases use 8 (parkedFrameCount)
    TransmitFrame *transmitFrames = transmitStore, *parkedFrames = parkedStore;
    unsigned transmitHead = 0, transmitQueued = 0, transmitDropped = 0, transmitHeldShort = 0;
    unsigned transmitPopped = 0, transmitHeldMark = 0;
    unsigned parkedHead = 0, parkedQueued = 0, parkedPeak = 0, transmitParked = 0, transmitPassed = 0;
    uint8_t parkedPeer[6] = {};
    static constexpr unsigned parkedPeerMax = 3;   // small, so the table-full case is reachable
    struct ParkedPeer { uint8_t addr[6]; uint16_t first, last; uint32_t count; };
    ParkedPeer parkedPeerTable[parkedPeerMax] = {};
    unsigned parkedPeerCount = 0, parkedUsed = 0, parkedTableFull = 0;
    uint32_t parkedSerial = 0;
    uint32_t transmitDepthBins[9] = {};
    uint32_t llwWaitBins[10] = {}, llwWaitSamples = 0, llwWaitPeakUS = 0;
    uint64_t llwPumpWaitInstance = 0;
    uint32_t llwTxEpoch=1,llwRetiredTx=0,llwRetiredPublished=0,llwRetireParkedInvalid=0;
    bool isRetiredLlw(const TransmitFrame &f) const {return f.lowLatency && f.llwEpoch!=llwTxEpoch;}
    void retireLlwCopies();
    void discardRetiredLlwHead();
    void publishLlwRetired();
    void setProperty(const char *,uint32_t,unsigned){}
    void noteLlwWait(const TransmitFrame &);
    uint16_t transmitSequence = 0;
    uint8_t localFrameAddress[6] = {2, 0, 0, 0, 0, 1};
    bool popTransmit(uint8_t *, size_t, size_t *, const uint8_t *holdPayloadFor, bool holdEverySize = false,
                     const ItlAWDL::TxPassList *pass = nullptr, const ItlAWDL::TxPassList *holdList = nullptr);
    bool popTransmitFor(uint8_t *, size_t, size_t *, const uint8_t *destination, size_t maxLength);
    // An IPv6 frame from us to `to`, `size` bytes of payload, its id in the payload.
    void push(const uint8_t *to, uint8_t id, size_t size) {
        assert(transmitQueued < transmitFrameCount);
        auto &f = transmitFrames[(transmitHead + transmitQueued++) % transmitFrameCount];
        f.enqueueUS = 0;
        f.llwEpoch = 0;
        f.lowLatency = 0;
        memset(f.bytes, 0, sizeof(f.bytes));
        memcpy(f.bytes, to, 6); memcpy(f.bytes + 6, localFrameAddress, 6);
        f.bytes[12] = 0x86; f.bytes[13] = 0xdd;
        uint8_t *ip = f.bytes + 14;
        ip[0] = 0x60; ip[4] = uint8_t(size >> 8); ip[5] = uint8_t(size); ip[6] = 17; ip[7] = 64;
        ip[8] = 0xfe; ip[9] = 0x80; ip[24] = 0xfe; ip[25] = 0x80;
        memcpy(ip + 40, "PARK", 4); ip[44] = id;
        f.length = uint16_t(14 + 40 + size);
    }
    void pushLlw(const uint8_t *to,uint8_t id,unsigned len=100) {
        push(to,id,len);
        auto &f=transmitFrames[(transmitHead+transmitQueued-1)%transmitFrameCount];
        f.lowLatency=1; f.llwEpoch=llwTxEpoch;
    }
};
'''
program += source[a:b]
program += r'''
static const uint8_t P[6] = {6, 1, 1, 1, 1, 1}, Q[6] = {6, 2, 2, 2, 2, 2}, G[6] = {0x33, 0x33, 0, 0, 0, 1};
static uint8_t out[2048];
// The id of the frame popped, or -1 for none, and its 802.11 sequence number.
static int pop(ItlAWDLInterface &t, const uint8_t *hold, bool every = false, unsigned *sequence = nullptr,
               const ItlAWDL::TxPassList *pass = nullptr, const ItlAWDL::TxPassList *holdList = nullptr) {
    size_t written = 0;
    if (!t.popTransmit(out, sizeof(out), &written, hold, every, pass, holdList)) return -1;
    if (sequence) *sequence = ItlAWDL::read16(out + 22) >> 4;
    for (size_t i = 0; i + 5 <= written; ++i)
        if (!memcmp(out + i, "PARK", 4)) return out[i + 4];
    assert(!"popped frame has no id");
    return -2;
}
int main() {
    {   // Real retirement on both wrapped rings; leave regular data and release old held capacity.
        ItlAWDLInterface t;
        t.transmitHead = 7; t.parkedHead = 3; t.parkedSerial = UINT32_MAX - 1; t.llwTxEpoch = UINT32_MAX;
        ItlAWDL::TxPassList hold;
        assert(hold.add(P) && hold.add(Q));
        t.pushLlw(P, 1); t.push(Q, 2, 100); t.push(P, 3, 100); t.pushLlw(Q, 4);
        assert(pop(t, nullptr, false, nullptr, nullptr, &hold) == -1 && t.parkedUsed == 4);
        // An arbitrary old tag may numerically match the wrapped new tag; teardown still removes it.
        t.parkedFrames[t.parkedHead].llwEpoch = 1;
        t.pushLlw(P, 5); t.push(P, 6, 100); t.pushLlw(Q, 7); t.push(Q, 8, 100);
        t.transmitHeldMark = t.transmitPopped + 1;
        t.llwPumpWaitInstance = 42;
        t.retireLlwCopies();
        assert(t.llwTxEpoch == 1 && !t.llwPumpWaitInstance);
        assert(t.llwRetiredTx==4 && t.transmitDropped==4 && t.transmitQueued==2 && t.transmitHeldMark==0);
        assert(t.parkedUsed==2 && t.parkedQueued==2 && t.parkedPeerCount==2 && !memcmp(t.parkedPeer,Q,6));
        assert(t.transmitPopped==0 && t.transmitSequence==0 && t.llwWaitSamples==0);
        t.pushLlw(Q, 9);
        assert(pop(t, nullptr)==2 && pop(t, nullptr)==3 && pop(t, nullptr)==6 && pop(t, nullptr)==8);
        assert(pop(t, nullptr)==9 && pop(t, nullptr)==-1);
        assert(t.transmitPopped==5 && t.transmitSequence==5 && t.llwRetiredTx==4);
        t.retireLlwCopies();
        assert(t.llwRetiredTx==4 && t.transmitDropped==4);
    }
    {   // Defensive guard: remove old parked LLW even while that peer remains held.
        ItlAWDLInterface t;
        t.pushLlw(P, 1); t.push(Q, 2, 100);
        assert(pop(t, P, true)==2 && t.parkedQueued==1);
        ++t.llwTxEpoch;
        assert(pop(t, P, true)==-1 && !t.parkedQueued && t.llwRetiredTx==1);
    }
    {   // Defensive guard in both FIFO exits: no copied frame or sequence leaks across epochs.
        ItlAWDLInterface t;
        t.pushLlw(P, 1); t.push(P, 2, 100);
        ++t.llwTxEpoch;
        size_t written=0;
        assert(t.popTransmitFor(out,sizeof(out),&written,P,1500) && t.transmitSequence==1);
        assert(t.llwRetiredTx==1 && t.transmitPopped==2 && !t.transmitQueued);
        t.pushLlw(Q, 3); t.push(Q, 4, 100);
        ++t.llwTxEpoch;
        assert(pop(t,nullptr)==4 && pop(t,nullptr)==-1 && t.transmitSequence==2 && t.llwRetiredTx==2);
    }
    {   // Do not mutably repair an inconsistent parked list under teardown.
        ItlAWDLInterface t;
        t.pushLlw(P, 1); t.push(P, 2, 100);
        assert(pop(t, P, true)==-1 && t.parkedQueued==2);
        const auto index=t.parkedPeerTable[0].first;
        t.parkedFrames[index].next=index;  // invalid cycle, preflight should leave both copies intact
        t.retireLlwCopies();
        assert(t.llwRetireParkedInvalid==1 && t.parkedQueued==2 && t.parkedUsed==2);
        assert(t.parkedFrames[index].next==index && !t.llwRetiredTx);
    }
    {   // A parked LLW packet retains its original clock; ordinary traffic adds no LLW samples.
        ItlAWDLInterface t;
        t.push(P, 1, 1300); t.push(Q, 2, 100);
        t.transmitStore[0].lowLatency = 1; t.transmitStore[0].llwEpoch = t.llwTxEpoch; t.transmitStore[0].enqueueUS = 400;
        testClockUS = 420;
        assert(pop(t, P, true) == 2 && t.parkedQueued == 1 && !t.llwWaitSamples);
        testClockUS = 21400;
        assert(pop(t, nullptr) == 1 && !t.parkedQueued);
        assert(t.llwWaitSamples == 1 && t.llwWaitBins[7] == 1 && t.llwWaitPeakUS == 21000);
        t.push(P, 3, 100); auto &f = t.transmitStore[t.transmitHead];
        f.lowLatency = 1; f.llwEpoch=t.llwTxEpoch; f.enqueueUS = 22000; testClockUS = 22249;
        assert(pop(t, nullptr) == 3 && t.llwWaitBins[0] == 1 && t.llwWaitSamples == 2);
    }
    {   // No hold: the FIFO as it was.
        ItlAWDLInterface t;
        t.push(P, 1, 1300); t.push(Q, 2, 100); t.push(G, 3, 100);
        assert(pop(t, nullptr) == 1 && pop(t, nullptr) == 2 && pop(t, nullptr) == 3 && pop(t, nullptr) == -1);
        assert(!t.transmitParked && t.transmitPopped == 3);
    }
    {   // P held: its payload frames and every later frame of its own wait, in order; Q's and the group's go.
        ItlAWDLInterface t;
        t.push(P, 1, 1300); t.push(P, 2, 1300); t.push(Q, 3, 1300); t.push(P, 4, 100); t.push(G, 5, 100);
        t.push(Q, 6, 100);
        unsigned s1, s2, s3;
        assert(pop(t, P, false, &s1) == 3 && pop(t, P, false, &s2) == 5 && pop(t, P, false, &s3) == 6);
        assert(s2 == s1 + 1 && s3 == s2 + 1);
        assert(pop(t, P) == -1 && t.parkedQueued == 3 && t.transmitParked == 3 && t.transmitPassed == 3);
        assert(t.transmitHeldShort == 1 && t.parkedPeak == 3);
        // P's new frames join the parked ones while it is still held, even short ones.
        t.push(P, 7, 50);
        assert(pop(t, P) == -1 && t.parkedQueued == 4);
        // Released: P's frames in their order, numbered after what already went.
        unsigned s;
        assert(pop(t, nullptr, false, &s) == 1 && s == s3 + 1);
        assert(pop(t, nullptr) == 2 && pop(t, nullptr) == 4 && pop(t, nullptr) == 7 && pop(t, nullptr) == -1);
        assert(!t.parkedQueued && !t.transmitQueued && t.transmitPopped == 7 && !t.transmitDropped);
    }
    {   // A short frame for P at the head goes while nothing of P's is parked and every size isn't held.
        ItlAWDLInterface t;
        t.push(P, 1, 100); t.push(Q, 2, 100);
        assert(pop(t, P) == 1 && pop(t, P) == 2 && !t.transmitParked);
        // With holdEverySize it is held too.
        t.push(P, 3, 100); t.push(Q, 4, 100);
        assert(pop(t, P, true) == 4 && t.parkedQueued == 1 && pop(t, nullptr) == 3);
    }
    {   // The hold moves from P to Q: P's parked frames leave first, then Q's are parked behind nothing.
        ItlAWDLInterface t;
        t.push(P, 1, 1300); t.push(Q, 2, 1300);
        assert(pop(t, P) == 2 && t.parkedQueued == 1);
        t.push(Q, 3, 1300); t.push(P, 4, 1300);
        assert(pop(t, Q) == 1);            // P's parked frame first: P is no longer held.
        assert(pop(t, Q) == 4);            // Q's frame is parked, P's goes.
        assert(pop(t, Q) == -1 && t.parkedQueued == 1 && !memcmp(t.parkedPeer, Q, 6));
        assert(pop(t, nullptr) == 3 && pop(t, nullptr) == -1);
    }
    {   // The parking is full: the head waits with what is behind it, as before, and nothing is lost.
        ItlAWDLInterface t;
        for (uint8_t i = 1; i <= 5; ++i) t.push(P, i, 1300);
        t.push(Q, 6, 100);
        assert(pop(t, P) == -1 && t.parkedQueued == 4 && t.transmitQueued == 2);
        assert(pop(t, P) == -1 && t.transmitQueued == 2);
        for (uint8_t i = 1; i <= 6; ++i) assert(pop(t, nullptr) == i);
        assert(pop(t, nullptr) == -1 && !t.transmitDropped);
    }
    {   // Without parking storage, the old behaviour exactly.
        ItlAWDLInterface t; t.parkedFrames = nullptr;
        t.push(P, 1, 1300); t.push(Q, 2, 100);
        assert(pop(t, P) == -1 && t.transmitQueued == 2 && pop(t, nullptr) == 1 && pop(t, nullptr) == 2);
    }
    {   // The parking ring wraps.
        ItlAWDLInterface t;
        for (unsigned round = 0; round < 5; ++round) {
            t.push(P, uint8_t(10 * round + 1), 1300); t.push(P, uint8_t(10 * round + 2), 1300);
            t.push(Q, uint8_t(10 * round + 3), 100);
            assert(pop(t, P) == int(10 * round + 3));
            assert(pop(t, nullptr) == int(10 * round + 1) && pop(t, nullptr) == int(10 * round + 2));
        }
    }
    static const uint8_t R[6] = {6, 3, 3, 3, 3, 3}, S[6] = {6, 4, 4, 4, 4, 4};
    {   // -itlschedsecond pass list: only Q goes while on its channel; P's and R's frames of every size park, each
        // peer's in order, and the group frame too. Back home (no list), the oldest parked frame goes first.
        ItlAWDLInterface t; t.parkedFrameCount = 8;
        ItlAWDL::TxPassList onlyQ; onlyQ.active = true; onlyQ.add(Q);
        t.push(P, 1, 100); t.push(R, 2, 1300); t.push(Q, 3, 100); t.push(P, 4, 1300); t.push(G, 5, 100);
        t.push(R, 6, 50);
        assert(pop(t, nullptr, false, nullptr, &onlyQ) == 3);
        assert(pop(t, nullptr, false, nullptr, &onlyQ) == -1 && t.parkedQueued == 4 && t.parkedPeerCount == 3 &&
               t.transmitQueued == 1);   // half the ring (4 of 8) taken by the pass list: R's second frame waits
        assert(!memcmp(t.parkedPeer, P, 6));
        // home again: everything in the order it was queued, the group frame included
        assert(pop(t, nullptr) == 1 && pop(t, nullptr) == 2 && pop(t, nullptr) == 4 && pop(t, nullptr) == 5);
        assert(pop(t, nullptr) == 6);
        assert(pop(t, nullptr) == -1 && !t.parkedQueued && !t.parkedUsed && !t.parkedPeerCount);
    }
    {   // Released one at a time: R released first goes first, from the middle of the ring; P's still wait.
        // The empty slots are reused once the head passes them.
        ItlAWDLInterface t; t.parkedFrameCount = 8;
        ItlAWDL::TxPassList none; none.active = true;   // no peer on this channel
        t.push(P, 1, 1300); t.push(R, 2, 1300); t.push(P, 3, 1300); t.push(R, 4, 1300);
        assert(pop(t, nullptr, false, nullptr, &none) == -1 && t.parkedQueued == 4 && t.parkedUsed == 4);
        // slots 1 and 3 are now empty but behind P's live slot 0: still in use
        assert(pop(t, P) == 2 && pop(t, P) == 4 && t.parkedQueued == 2 && t.parkedUsed == 4);
        assert(!memcmp(t.parkedPeer, P, 6));
        // a new P frame (held by holdPayloadFor, not the pass list) still parks: the half-ring cap is the pass list's
        t.push(P, 5, 1300);
        assert(pop(t, P) == -1 && t.parkedQueued == 3 && !t.transmitQueued);
        // P released: its frames in order; taking slot 0 lets the head pass the empty slot 1
        assert(pop(t, nullptr) == 1 && t.parkedUsed == 3);
        assert(pop(t, nullptr) == 3 && t.parkedUsed == 1);
        assert(pop(t, nullptr) == 5 && pop(t, nullptr) == -1 && !t.parkedUsed);
        // the ring is reusable after wrapping
        t.push(R, 6, 1300); t.push(R, 7, 1300); t.push(Q, 8, 100);
        assert(pop(t, R) == 8 && t.parkedUsed == 2 && pop(t, nullptr) == 6 && pop(t, nullptr) == 7);
        assert(!t.parkedQueued && !t.parkedUsed && !t.transmitDropped);
    }
    {   // A frame for a peer with parked frames joins them even when that peer isn't held any more.
        ItlAWDLInterface t; t.parkedFrameCount = 8;
        ItlAWDL::TxPassList onlyQ; onlyQ.active = true; onlyQ.add(Q);
        t.push(P, 1, 1300);
        assert(pop(t, nullptr, false, nullptr, &onlyQ) == -1 && t.parkedQueued == 1);
        t.push(P, 2, 100);
        assert(pop(t, nullptr) == 1 && pop(t, nullptr) == 2);   // in order
    }
    {   // More held peers than table entries: the head waits (nothing lost), as with a full ring.
        ItlAWDLInterface t; t.parkedFrameCount = 8;
        ItlAWDL::TxPassList none; none.active = true;
        t.push(P, 1, 1300); t.push(Q, 2, 1300); t.push(R, 3, 1300); t.push(S, 4, 1300);
        assert(pop(t, nullptr, false, nullptr, &none) == -1 && t.parkedPeerCount == 3 && t.transmitQueued == 1);
        assert(t.parkedTableFull >= 1);
        for (uint8_t i = 1; i <= 4; ++i) assert(pop(t, nullptr) == i);
        assert(pop(t, nullptr) == -1 && !t.transmitDropped);
    }
    {   // The pass list may fill only half the ring; a frame held by holdPayloadFor may use the rest.
        ItlAWDLInterface t; t.parkedFrameCount = 8;
        ItlAWDL::TxPassList none; none.active = true;
        for (uint8_t i = 1; i <= 6; ++i) t.push(i <= 5 ? R : P, i, 1300);
        assert(pop(t, nullptr, false, nullptr, &none) == -1 && t.parkedQueued == 4 && t.transmitQueued == 2);
        // home, R held by its schedule: R's next frame parks beyond the half (not the pass list's), P's goes
        assert(pop(t, R) == 6 && t.parkedQueued == 5 && !t.transmitQueued);
        for (uint8_t i = 1; i <= 5; ++i) assert(pop(t, nullptr) == i);
        assert(!t.parkedQueued && !t.parkedUsed && !t.transmitDropped);
    }
    {   // -itlawdlamsdutx: popTransmitFor takes the head only for that peer, within the length, with nothing parked;
        // otherwise nothing changes and popTransmit returns the same frame next.
        ItlAWDLInterface t;
        t.push(P, 1, 1300); t.push(Q, 2, 100); t.push(P, 3, 100);
        size_t w = 0;
        assert(!t.popTransmitFor(out, sizeof(out), &w, Q, 2000) && t.transmitQueued == 3);   // head is P's
        assert(!t.popTransmitFor(out, sizeof(out), &w, P, 1300 + 40) && t.transmitQueued == 3);   // too long
        const unsigned before = t.transmitSequence;
        assert(t.popTransmitFor(out, sizeof(out), &w, P, 2000) && w == 14 + 40 + 1300 + 26 && t.transmitQueued == 2);
        assert(t.transmitSequence == before + 1 && out[0] == 0x08 && !memcmp(out + 4, P, 6));
        unsigned s;
        assert(pop(t, nullptr, false, &s) == 2 && s == before + 1);   // numbering continues in order
        assert(t.popTransmitFor(out, sizeof(out), &w, P, 2000) && t.transmitQueued == 0);
        assert(!t.popTransmitFor(out, sizeof(out), &w, P, 2000));                             // empty
        // a group frame at the head is never taken
        t.push(G, 4, 100);
        assert(!t.popTransmitFor(out, sizeof(out), &w, G, 2000) && pop(t, nullptr) == 4);
        // parked frames pending: nothing taken (they come first)
        t.push(P, 5, 1300); t.push(Q, 6, 1300);
        assert(pop(t, P) == 6 && t.parkedQueued == 1);
        t.push(P, 7, 100);
        assert(!t.popTransmitFor(out, sizeof(out), &w, P, 2000) && t.transmitQueued == 1);
        assert(pop(t, nullptr) == 5 && pop(t, nullptr) == 7);
        // an invalid frame at the head is left for popTransmit, which drops it as before
        t.push(P, 8, 100); t.transmitFrames[t.transmitHead].bytes[12] = 0x08;   // not IPv6
        assert(!t.popTransmitFor(out, sizeof(out), &w, P, 2000) && t.transmitQueued == 1);
        assert(pop(t, nullptr) == -1 && t.transmitDropped == 1);
    }
    {   // -itlawdlmultipeer hold list: a further slot whose own hold is full parks every size, in order, and may use
        // the whole ring (not the pass list's half); the others and group frames go. Released, its frames come back
        // oldest first.
        ItlAWDLInterface t;
        ItlAWDL::TxPassList full;
        assert(full.add(P));
        for (uint8_t i = 1; i <= 6; ++i)
            t.push(i % 2 ? P : Q, i, i % 3 ? 1300 : 100);   // P 1,3,5  Q 2,4,6
        t.push(G, 7, 100);
        assert(pop(t, nullptr, false, nullptr, nullptr, &full) == 2 && pop(t, nullptr, false, nullptr, nullptr, &full) == 4);
        assert(pop(t, nullptr, false, nullptr, nullptr, &full) == 6 && pop(t, nullptr, false, nullptr, nullptr, &full) == 7);
        assert(pop(t, nullptr, false, nullptr, nullptr, &full) == -1 && t.parkedQueued == 3);   // 1, 3 (short), 5
        assert(pop(t, nullptr) == 1 && pop(t, nullptr) == 3 && pop(t, nullptr) == 5 && pop(t, nullptr) == -1);
    }
    {   // Differential validation of the eager compactor over varied legal mixed-peer ring shapes.
        uint32_t rng=0x41ca3321;
        auto rnd=[&](){ rng^=rng<<13; rng^=rng>>17; rng^=rng<<5; return rng; };
        for (unsigned round=0;round<2200;++round) {
            using Frame=ItlAWDLInterface::TransmitFrame;
            using Peer=ItlAWDLInterface::ParkedPeer;
            Frame ring[8]={}; Peer peers[3]={};
            const unsigned head=rnd()%8;
            unsigned used=1+rnd()%8, queued=0, peerCount=3, retired=0;
            uint8_t oldest[6]={};
            std::vector<unsigned> ordinary;
            std::vector<unsigned> want[3];
            for (unsigned p=0;p<peerCount;++p) {
                peers[p].first=peers[p].last=0xffff;
                peers[p].addr[0]=uint8_t(p+1);
            }
            for (unsigned i=0;i<used;++i) {
                if ((rnd()%5)==0) continue;
                const unsigned p=rnd()%3, ix=(head+i)%8;
                auto &f=ring[ix]; auto &peer=peers[p];
                f.length=56; f.next=0xffff; f.order=UINT32_MAX-3+i;
                f.bytes[0]=uint8_t(i+1); f.lowLatency=rnd()%2;
                if (peer.count)
                    ring[peer.last].next=uint16_t(ix);
                else
                    peer.first=uint16_t(ix);
                peer.last=uint16_t(ix); ++peer.count; ++queued;
                if (f.lowLatency)
                    ++retired;
                else {
                    ordinary.push_back(i+1);
                    want[p].push_back(i+1);
                }
            }
            unsigned pn=0;
            for (unsigned p=0;p<3;++p) if(peers[p].count) peers[pn++]=peers[p];
            peerCount=pn;
            assert(ItlAWDL::retireParkedLlw<3>(ring,8,head,used,queued,peers,peerCount,oldest)==int(retired));
            assert(queued==ordinary.size());
            if (!retired) continue;
            assert(used==ordinary.size());
            for (unsigned i=0;i<used;++i) assert(ring[(head+i)%8].bytes[0]==ordinary[i]);
            unsigned expectedPeers=0;
            for (auto &p:want) if(!p.empty()) ++expectedPeers;
            assert(peerCount==expectedPeers);
            for (unsigned p=0;p<peerCount;++p) {
                const auto &s=want[peers[p].addr[0]-1];
                unsigned ix=peers[p].first;
                assert(s.size()==peers[p].count);
                for(unsigned j=0;j<s.size();++j) {
                    assert(ix<8 && ring[ix].bytes[0]==s[j] && (j+1==s.size()?peers[p].last==ix:true));
                    ix=ring[ix].next;
                }
                assert(ix==0xffff);
            }
        }
    }
    puts("LLW epoch retirement, 2200 mixed-peer rings, normal FIFO, held peers, A-MSDU and inconsistent queue: passed (host mocks only)");
}
'''
with tempfile.TemporaryDirectory(prefix='awdl-tx-park-') as directory:
    p = Path(directory) / 'test.cpp'; p.write_text(program); e = Path(directory) / 'test'
    subprocess.run(['xcrun', 'clang++', '-std=c++14', '-I' + str(root / 'include'), '-fsanitize=address,undefined',
                    str(p), '-o', str(e)], check=True)
    subprocess.run([str(e)], check=True)
