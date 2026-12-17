// What repeated firmware faults turn off, so that a fault which keeps coming back cannot restart the card forever
// (2026-12-15: every join's send agreement made firmware 77 assert, and the card restarted 390 times). Only restarts
// after a fault count (isFaultRestartSite); joins, Wi-Fi toggles and wakes never do.
//
// One fault, one count: a fault is often seen by several restart sites before the restart runs (an assert's interrupt,
// the command it timed out, the queue it stalled), and each queues the same restart task. The first site notes it
// (noteFault), the restart takes it once (takeFault), and what the teardown of the faulted firmware still sees is the
// same fault (dropPending).
//
// First the station's new send queues, the setup that looped, and only for faults that follow one (isTxAggFault: within
// kTxAggFaultWindowUS of the station's last send-agreement start). The AirDrop scheduler's rule (SchedFaultPolicy): 3
// such faults in 30 minutes pause them for 10 minutes; one right after the pause, for 30; after that the old faults
// have aged out, and 3 more in 30 minutes keep them off until the next boot (7 faults in all for a steady loop).
// Meanwhile each TID's frames go to the default queue, unaggregated; nothing else changes.
//
// A station send-aggregation queue that stopped making progress (the TX watchdog found no completion freeing its frames
// for its whole timeout: noteFault with txAggStall) is the send queues' own fault whenever their agreement started:
// such a queue can only be freed by restarting the firmware. Each one pauses new send queues by a step of the same
// ladder at once, without waiting for three: 10 minutes, then 30, then off until the next boot. It was off at the
// first one until 2026-12-15, when the stalls that looked like send aggregation's own turned out to be the radio
// environment (the extension channel busy, ItlCcaWidth.hpp): one such moment cost aggregation for the rest of the boot,
// about 19 Mbit/s up instead of several hundred. Whether the default queue then keeps going (ItlwmStaTxProgress) tells
// a send-aggregation fault from the whole send path stalling.
//
// Then the restarts themselves, for any fault: kHaltFaults faults within kHaltWindowUS stop them, as Windows and Linux
// stop a device that keeps failing. The card stays stopped (no DMA) until the interface is brought up again (Wi-Fi
// turned off and on), which clears the halt and the faults that led to it. That takes a fault a minute for ten
// minutes; a fault now and then never comes close.
//
// One policy per boot, as the crash records and the AirDrop scheduler's restart limit (ItlIwx.cpp): the driver's
// fault state is global, for the one card a Mac has.
#pragma once
#include <stdint.h>
#include "AWDLSchedRestart.hpp"

namespace ItlAWDL {

constexpr unsigned kHaltFaults = 10;
constexpr uint64_t kHaltWindowUS = 10ULL * 60 * 1000000;
constexpr uint64_t kTxAggFaultWindowUS = 10ULL * 1000000;

// A fault at faultUS follows the station's last send-agreement start (its queue added, or taken again and the first
// aggregated frames sent) at lastStartUS (0 = none this boot).
constexpr bool isTxAggFault(uint64_t faultUS, uint64_t lastStartUS) {
    return lastStartUS && faultUS >= lastStartUS && faultUS - lastStartUS < kTxAggFaultWindowUS;
}

// What one fault changed (FwDegradePolicy::onFault, takeFault). kDegradeFault: takeFault found a fault to count.
enum : unsigned { kDegradeTxAggPaused = 1, kDegradeTxAggOff = 2, kDegradeHalted = 4, kDegradeFault = 8 };

struct FwDegradePolicy {
    SchedFaultPolicy txAgg;               // the send-queue stage's faults, window and pauses
    uint64_t txAggResumeUS = 0;           // new send queues paused until then (0 = no pause yet)
    bool txAggOff = false;                // off until the next boot
    uint64_t faultUS[kHaltFaults] = {};   // the last faults' times, for the halt (0 = none)
    unsigned next = 0;
    bool halted = false;
    uint32_t halts = 0;                   // halts this boot
    uint32_t faults = 0;                  // faults counted this boot (once each)
    uint32_t txAggFaults = 0;             // the ones that followed a send-agreement start (or were a stalled queue's)
    uint32_t txAggStalls = 0;             // send-aggregation queues that stopped making progress
    uint64_t pendingUS = 0;               // a fault noted, its restart not yet run (0 = none)
    unsigned pendingSite = 0;             // the first site that saw it
    bool pendingTxAggStall = false;       // the noted fault is a send-aggregation queue that stopped making progress

    unsigned faultsInHaltWindow(uint64_t now) const {
        unsigned n = 0;
        for (uint64_t t : faultUS)
            n += t && now >= t && now - t < kHaltWindowUS;
        return n;
    }

    // A restart site saw a fault at now (microseconds since boot) and queued the restart. Only the first site before
    // the restart runs is noted (a queue stalling after an assert is the assert's doing). txAggStall: the fault is a
    // station send-aggregation queue that stopped making progress.
    void noteFault(unsigned site, uint64_t now, bool txAggStall = false) {
        if (pendingUS)
            return;
        pendingUS = now ? now : 1;
        pendingSite = site;
        pendingTxAggStall = txAggStall;
    }

    // The restart begins: the fault it is for, if one was noted, counted once at the time it was noted.
    // lastTxAggStartUS: the station's last send-agreement start. Returns onFault's changes plus kDegradeFault, or 0.
    unsigned takeFault(uint64_t lastTxAggStartUS, unsigned *site = nullptr, uint64_t *at = nullptr) {
        if (!pendingUS)
            return 0;
        const uint64_t when = pendingUS;
        if (site)
            *site = pendingSite;
        if (at)
            *at = when;
        pendingUS = 0;
        const bool stall = pendingTxAggStall;
        pendingTxAggStall = false;
        unsigned changed = kDegradeFault | onFault(when, stall || isTxAggFault(when, lastTxAggStartUS));
        if (stall) {
            ++txAggStalls;
            // One step of the ladder per stall, unless this fault already took one as the third in the window.
            if (!txAggOff && !(changed & (kDegradeTxAggPaused | kDegradeTxAggOff))) {
                if (txAgg.pauses >= kSchedPauses) {
                    txAggOff = true;
                    changed |= kDegradeTxAggOff;
                } else {
                    txAggResumeUS = when + kSchedPauseUS[txAgg.pauses++];
                    changed |= kDegradeTxAggPaused;
                }
            }
        }
        return changed;
    }

    // The faulted firmware's teardown is over: a fault it noted meanwhile is the one just taken.
    void dropPending() {
        pendingUS = 0;
        pendingTxAggStall = false;
    }

    // A fault at now (microseconds since boot); txAggRelated: it followed a send-agreement start.
    unsigned onFault(uint64_t now, bool txAggRelated) {
        if (!now)
            now = 1;
        unsigned changed = 0;
        ++faults;
        uint64_t resumeAt = 0;
        const SchedGenAction act =
            txAggRelated ? txAgg.onNewGeneration(true, true, now, &resumeAt) : SchedGenAction::Resume;
        txAggFaults += txAggRelated;
        switch (act) {
            case SchedGenAction::Pause:
                if (!txAggOff) {
                    txAggResumeUS = resumeAt;
                    changed |= kDegradeTxAggPaused;
                }
                break;
            case SchedGenAction::Stop:
                if (!txAggOff) {
                    txAggOff = true;
                    changed |= kDegradeTxAggOff;
                }
                break;
            default:
                break;
        }
        faultUS[next] = now;
        next = (next + 1) % kHaltFaults;
        if (!halted && faultsInHaltWindow(now) >= kHaltFaults) {
            halted = true;
            ++halts;
            changed |= kDegradeHalted;
        }
        return changed;
    }

    bool txAggPaused(uint64_t now) const {
        return txAggOff || (txAggResumeUS && now < txAggResumeUS);
    }

    // The interface brought up again (Wi-Fi turned on): restarts resume with no faults counted against them, and a
    // fault whose restart the interface going down cancelled is dropped. The send-queue stage keeps its state (a pause
    // runs out on its own; off stays off until the next boot).
    void onInterfaceUp() {
        halted = false;
        for (uint64_t &t : faultUS)
            t = 0;
        next = 0;
        pendingUS = 0;
        pendingTxAggStall = false;
    }
};

}  // namespace ItlAWDL
