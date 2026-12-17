// Host checks for what repeated firmware faults turn off (ItlFwDegrade.hpp). No firmware or radio.
#include <ItlFwDegrade.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlAWDL;

static constexpr uint64_t SEC = 1000000;
static constexpr uint64_t MIN = 60 * SEC;

// One restart for a fault seen by `sites` restart sites at `at`; the station's last send-agreement start at lastStart.
static unsigned restart(FwDegradePolicy &p, uint64_t at, uint64_t lastStart, unsigned sites = 1) {
    for (unsigned i = 0; i < sites; ++i)
        p.noteFault(7 + i, at + i * 1000);
    const unsigned changed = p.takeFault(lastStart);
    assert(changed & kDegradeFault);
    return changed;
}

int main() {
    unsigned cases = 0;

    // Which faults follow a send-agreement start: within 10 s after it, none before it, none with no start yet.
    assert(!isTxAggFault(5 * SEC, 0));
    assert(isTxAggFault(5 * SEC, 5 * SEC));
    assert(isTxAggFault(5 * SEC + 9999999, 5 * SEC));
    assert(!isTxAggFault(15 * SEC, 5 * SEC));
    assert(!isTxAggFault(4 * SEC, 5 * SEC));
    cases += 5;

    {
        // One fault, many sites (the assert's interrupt, the command it timed out, the stalled queue): counted once,
        // at the first site's time, with the first site's number. Nothing to take without a fault.
        FwDegradePolicy p;
        assert(p.takeFault(0) == 0 && p.faults == 0);
        p.noteFault(7, 100 * SEC);
        p.noteFault(4, 102 * SEC);
        p.noteFault(1, 103 * SEC);
        unsigned site = 0;
        uint64_t at = 0;
        assert(p.takeFault(0, &site, &at) == kDegradeFault);
        assert(site == 7 && at == 100 * SEC && p.faults == 1 && p.faultsInHaltWindow(100 * SEC) == 1);
        assert(p.takeFault(0) == 0 && p.faults == 1);
        // What the faulted firmware's teardown sees is the same fault.
        p.noteFault(4, 104 * SEC);
        p.dropPending();
        assert(p.takeFault(0) == 0 && p.faults == 1);
        // A fault after the restart is a new one.
        p.noteFault(9, 130 * SEC);
        assert(p.takeFault(0) == kDegradeFault && p.faults == 2);
        // A note at time 0 still counts.
        p.noteFault(3, 0);
        assert(p.pendingUS == 1 && p.takeFault(0) == kDegradeFault && p.faults == 3);
        cases += 10;
    }
    {
        // A loop of faults not after an agreement start (one every 10 s, each seen by three sites): the 10th within
        // 10 minutes halts the restarts, once; the send queues are never paused.
        FwDegradePolicy p;
        for (unsigned i = 0; i < 9; ++i, ++cases)
            assert(!(restart(p, (60 + 10 * i) * SEC, 0, 3) & kDegradeHalted) && !p.halted);
        assert(restart(p, 150 * SEC, 0, 3) == (kDegradeFault | kDegradeHalted));
        assert(p.halted && p.halts == 1 && p.faults == 10 && p.txAggFaults == 0 && !p.txAggPaused(150 * SEC));
        assert(!(restart(p, 160 * SEC, 0) & kDegradeHalted) && p.halts == 1);   // reported once
        cases += 3;
        // Wi-Fi turned off and on: restarts resume with no faults counted, and a fault whose restart was cancelled
        // is dropped. Nine more don't halt; the tenth does.
        p.noteFault(7, 170 * SEC);
        p.onInterfaceUp();
        assert(!p.halted && p.faultsInHaltWindow(170 * SEC) == 0 && p.takeFault(0) == 0);
        for (unsigned i = 0; i < 9; ++i, ++cases)
            assert(!(restart(p, (200 + 10 * i) * SEC, 0) & kDegradeHalted));
        assert(restart(p, 290 * SEC, 0) & kDegradeHalted);
        assert(p.halts == 2);
        cases += 3;
    }
    {
        // A fault a minute for ten minutes halts; one every 67 s never does (nine fit in the window), nor one an hour
        // for a day.
        FwDegradePolicy a, b, c;
        for (unsigned i = 0; i < 10; ++i)
            restart(a, (1 + i) * MIN, 0);
        assert(a.halted);
        for (unsigned i = 0; i < 1000; ++i)
            assert(!(restart(b, (1 + 67 * uint64_t(i)) * SEC, 0) & kDegradeHalted));
        for (unsigned h = 1; h <= 24; ++h)
            restart(c, h * 60 * MIN, 0);
        assert(!b.halted && !c.halted && b.halts == 0 && c.halts == 0);
        cases += 3;
    }
    {
        // Faults after agreement starts: 3 in 30 minutes pause new send queues for 10 minutes; one right after the
        // pause, for 30; after that the old faults have aged out and 3 more in 30 minutes keep them off until the next
        // boot. Each change is reported once.
        FwDegradePolicy p;
        assert(restart(p, 1 * MIN, 1 * MIN - SEC) == kDegradeFault);
        assert(restart(p, 2 * MIN, 2 * MIN - SEC) == kDegradeFault);
        assert(restart(p, 3 * MIN, 3 * MIN - SEC) == (kDegradeFault | kDegradeTxAggPaused));
        assert(p.txAggResumeUS == 13 * MIN && p.txAggPaused(3 * MIN) && p.txAggPaused(13 * MIN - 1));
        assert(!p.txAggPaused(13 * MIN) && p.txAggFaults == 3);
        assert(restart(p, 14 * MIN, 14 * MIN - SEC) == (kDegradeFault | kDegradeTxAggPaused));
        assert(p.txAggResumeUS == 44 * MIN && p.txAggPaused(43 * MIN));
        assert(restart(p, 45 * MIN, 45 * MIN - SEC) == kDegradeFault && !p.txAggPaused(45 * MIN));
        assert(restart(p, 46 * MIN, 46 * MIN - SEC) == kDegradeFault && !p.txAggPaused(46 * MIN));
        assert(restart(p, 47 * MIN, 47 * MIN - SEC) == (kDegradeFault | kDegradeTxAggOff));
        assert(p.txAggOff && p.txAggPaused(1000 * MIN));
        assert(restart(p, 50 * MIN, 50 * MIN - SEC) == kDegradeFault);         // off is reported once
        // Wi-Fi off and on doesn't bring them back (until the next boot), and the faults never halted the card.
        p.onInterfaceUp();
        assert(p.txAggOff && p.txAggPaused(2000 * MIN) && !p.halted && p.halts == 0);
        cases += 10;
    }
    {
        // Faults that didn't follow an agreement start (any number, spaced so as not to halt) never pause the send
        // queues, and don't use up the send queues' faults: three that do follow one still pause them.
        FwDegradePolicy p;
        for (unsigned i = 0; i < 100; ++i)
            assert(!(restart(p, (1 + 2 * uint64_t(i)) * MIN, (2 * uint64_t(i)) * MIN) & kDegradeTxAggPaused));
        assert(!p.txAggPaused(300 * MIN) && p.txAggFaults == 0 && p.faults == 100);
        const uint64_t t = 400 * MIN;
        restart(p, t, t - SEC);
        restart(p, t + MIN, t + MIN - SEC);
        assert(restart(p, t + 2 * MIN, t + 2 * MIN - SEC) & kDegradeTxAggPaused);
        cases += 3;
    }
    {
        // 2026-12-15 replayed: every join's agreement start made the firmware assert a fraction of a second later, the
        // next join 8 s after each restart. With the policy, the starts stop after 3 faults (10 min), then 1 (30 min),
        // then 3 (off): 7 faults in all instead of 390, no halt; the link stays up, unaggregated, from then on.
        FwDegradePolicy p;
        uint64_t now = 10 * SEC;
        unsigned faults = 0, refusals = 0;
        for (int join = 0; join < 2000; ++join, now += 8 * SEC) {
            if (p.txAggPaused(now)) {
                ++refusals;
                continue;
            }
            const uint64_t start = now;
            p.noteFault(9, start + 200000);                      // the assert
            p.noteFault(4, start + 2 * SEC);                     // the command it timed out
            p.takeFault(start);
            p.noteFault(1, start + 3 * SEC);                     // the teardown's stalled queue
            p.dropPending();
            ++faults;
        }
        assert(faults == 7 && p.faults == 7 && p.txAggOff && !p.halted && refusals == 2000 - 7);
        cases += 1;
    }
    {
        // The same loop but not after agreement starts (another cause): the restarts halt after 10, a little over a
        // minute and a half in; the send queues stay as they were.
        FwDegradePolicy p;
        uint64_t now = 10 * SEC;
        unsigned restarts = 0;
        for (int join = 0; join < 2000 && !p.halted; ++join, now += 10 * SEC) {
            p.noteFault(9, now);
            p.takeFault(0);
            ++restarts;
        }
        assert(restarts == 10 && p.halted && !p.txAggPaused(now) && p.txAggFaults == 0);
        cases += 1;
    }

    {
        // A send-aggregation queue that stopped making progress (the watchdog, codex P0-2): new send queues paused at
        // once, however long ago its agreement started, a step of the ladder per stall (10 min, 30 min, then off until
        // reboot); counted as a fault like any other. Until 2026-12-15 the first one turned them off for the boot.
        FwDegradePolicy p;
        unsigned changed = [&] { p.noteFault(4, 30 * MIN, true); return p.takeFault(0); }();
        assert((changed & kDegradeFault) && (changed & kDegradeTxAggPaused) && !(changed & kDegradeTxAggOff));
        assert(!p.txAggOff && p.txAggStalls == 1 && p.faults == 1 && !p.pendingTxAggStall && !p.halted);
        assert(p.txAggPaused(30 * MIN) && p.txAggPaused(40 * MIN - 1) && !p.txAggPaused(40 * MIN));
        assert(p.txAggResumeUS == 30 * MIN + kSchedPauseUS[0]);
        // A second one, hours later all the same: the longer pause.
        p.noteFault(4, 300 * MIN, true);
        changed = p.takeFault(0);
        assert((changed & kDegradeTxAggPaused) && !(changed & kDegradeTxAggOff) && p.txAggStalls == 2 && !p.txAggOff);
        assert(p.txAggResumeUS == 300 * MIN + kSchedPauseUS[1] && p.txAggPaused(329 * MIN) && !p.txAggPaused(330 * MIN));
        // The third: off until reboot.
        p.noteFault(4, 400 * MIN, true);
        changed = p.takeFault(0);
        assert((changed & kDegradeTxAggOff) && !(changed & kDegradeTxAggPaused) && p.txAggOff && p.txAggStalls == 3);
        // A fourth: counted, nothing more to change.
        p.noteFault(4, 410 * MIN, true);
        assert(!(p.takeFault(0) & (kDegradeTxAggOff | kDegradeTxAggPaused)) && p.txAggStalls == 4 && p.txAggOff);
        // Wi-Fi turned on again doesn't bring it back (until reboot).
        p.onInterfaceUp();
        assert(p.txAggOff);
        cases += 8;
    }
    {
        // A stall that is also the third send-agreement fault in the window: the window's own pause, one step, not two.
        FwDegradePolicy p;
        p.noteFault(7, 10 * MIN); p.takeFault(10 * MIN - SEC);
        p.noteFault(7, 11 * MIN); p.takeFault(11 * MIN - SEC);
        assert(!p.txAggPaused(11 * MIN) && p.txAggFaults == 2);
        p.noteFault(4, 12 * MIN, true);
        const unsigned changed = p.takeFault(0);
        assert((changed & kDegradeTxAggPaused) && p.txAgg.pauses == 1 && p.txAggResumeUS == 12 * MIN + kSchedPauseUS[0]);
        cases += 2;
    }
    {
        // Another queue (the management queue) timing out: a fault, send aggregation left alone.
        FwDegradePolicy p;
        p.noteFault(4, 30 * MIN, false);
        const unsigned changed = p.takeFault(0);
        assert((changed & kDegradeFault) && !(changed & (kDegradeTxAggOff | kDegradeTxAggPaused)));
        assert(!p.txAggOff && p.txAggStalls == 0);
        cases += 1;
    }
    {
        // Only the first site before the restart is noted: an assert's stalled queue after it isn't a stall.
        FwDegradePolicy p;
        p.noteFault(7, 30 * MIN);
        p.noteFault(4, 30 * MIN + SEC, true);
        p.takeFault(0);
        assert(!p.txAggOff && p.txAggStalls == 0);
        // A stall noted during the faulted firmware's teardown is dropped with it.
        p.noteFault(4, 31 * MIN, true);
        p.dropPending();
        assert(p.takeFault(0) == 0 && !p.txAggOff && !p.pendingTxAggStall);
        // ... and one noted before Wi-Fi is turned on again.
        p.noteFault(4, 32 * MIN, true);
        p.onInterfaceUp();
        assert(!p.pendingTxAggStall && p.takeFault(0) == 0 && !p.txAggOff);
        cases += 3;
    }

    std::printf("fw_degrade: %u cases passed (one count per fault, send-queue stage after agreement starts only, "
                "halt after 10 faults in 10 min, a stalled send-aggregation queue pauses it a step at once)\n", cases);
    return 0;
}
