// Host checks for the scheduler's restart rule (AWDLSchedRestart.hpp). No firmware or radio.
#include <AWDLSchedRestart.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlAWDL;

static constexpr uint64_t MIN = 60ULL * 1000000;

int main() {
    unsigned cases = 0;
    uint64_t at = 0;
    // Only 2, 6, 10, 12 and 16 are not faults.
    for (unsigned site = 0; site < 20; ++site, ++cases)
        assert(isFaultRestartSite(site) == !(site == 2 || site == 6 || site == 10 || site == 12 || site == 16));
    {
        // 2026-11-27: two joins, then a crash at the third join, then a join: the joins are free.
        SchedFaultPolicy p;
        assert(p.onNewGeneration(false, true, 1 * MIN, &at) == SchedGenAction::Resume);
        assert(p.onNewGeneration(false, true, 2 * MIN, &at) == SchedGenAction::Resume);
        assert(p.onNewGeneration(true, true, 3 * MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(false, true, 4 * MIN, &at) == SchedGenAction::Resume);
        assert(p.faults == 1 && p.pauses == 0);
        cases += 5;
    }
    {
        // Any number of joins, toggles and wakes never stop or pause it.
        SchedFaultPolicy p;
        for (int i = 0; i < 1000; ++i, ++cases)
            assert(p.onNewGeneration(false, true, uint64_t(i) * MIN, &at) == SchedGenAction::Resume);
        assert(p.faults == 0);
    }
    {
        // A crash now and then (not the scheduler's) never stops it: one an hour for a day.
        SchedFaultPolicy p;
        for (int h = 1; h <= 24; ++h, ++cases)
            assert(p.onNewGeneration(true, true, uint64_t(h) * 60 * MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.pauses == 0 && p.faults == 24);
    }
    {
        // A crash loop: three in a few minutes pause it 10 min; one more right after pauses it 30 min; after that the
        // old faults have aged out, and three more stop it for the boot. 7 crashes in all.
        SchedFaultPolicy p;
        uint64_t t = 5 * MIN;
        assert(p.onNewGeneration(true, true, t, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(false, true, t + MIN / 2, &at) == SchedGenAction::Resume);   // a join between
        assert(p.onNewGeneration(true, true, t + MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(true, true, t + 2 * MIN, &at) == SchedGenAction::Pause && at == t + 12 * MIN);
        t = at;
        assert(p.onNewGeneration(true, true, t + MIN, &at) == SchedGenAction::Pause && at == t + 31 * MIN);
        t = at;
        assert(p.onNewGeneration(true, true, t + MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(true, true, t + 2 * MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(true, true, t + 3 * MIN, &at) == SchedGenAction::Stop);
        assert(p.faults == 7 && p.pauses == 2);
        cases += 9;
    }
    {
        // Faults spread wider than the window: three in 40 min resume each time.
        SchedFaultPolicy p;
        assert(p.onNewGeneration(true, true, 0 * MIN + 1, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(true, true, 20 * MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.onNewGeneration(true, true, 40 * MIN, &at) == SchedGenAction::ResumeAfterFault);
        assert(p.inWindow(40 * MIN) == 2);
        cases += 4;
    }
    {
        // Without -itlschedsafe the first fault stops it; a join still doesn't.
        SchedFaultPolicy p;
        assert(p.onNewGeneration(false, false, MIN, &at) == SchedGenAction::Resume);
        assert(p.onNewGeneration(true, false, 2 * MIN, &at) == SchedGenAction::Stop);
        cases += 2;
    }
    {
        // A refused command (SchedCmdOff): off for its own generation, over in the next, once.
        SchedCmdOff c;
        assert(!c.pending() && !c.over(3) && c.count == 0);
        c.refused(-1);                                   // no generation yet: nothing to wait for
        assert(!c.pending());
        c.refused(7);
        assert(c.pending() && c.gen == 7 && c.count == 1);
        c.refused(7);                                    // the handle and then the session, same generation: one
        assert(c.count == 1);
        assert(!c.over(7) && c.pending());               // still that generation
        assert(c.over(8) && !c.pending());               // the next one: over
        assert(!c.over(8) && !c.over(9));                // once
        c.refused(9);
        assert(c.pending() && c.count == 2);
        c.refused(10);                                   // not yet seen over and refused again in the next
        assert(c.gen == 10 && c.count == 3 && !c.over(10) && c.over(11));
        cases += 12;
    }
    {
        // 2026-12-15: the handle's removal failed at a leave; the scheduler stayed off for the rest of the boot.
        // With the refusal as one fault of the policy: resumes at the next join; a loop of them pauses, then stops.
        SchedFaultPolicy p;
        SchedCmdOff c;
        uint64_t now = 93 * MIN;
        c.refused(21);
        assert(c.over(22) && p.onNewGeneration(true, true, now, &at) == SchedGenAction::ResumeAfterFault);
        c.refused(22);
        assert(c.over(23) && p.onNewGeneration(true, true, now += MIN, &at) == SchedGenAction::ResumeAfterFault);
        c.refused(23);
        assert(c.over(24) && p.onNewGeneration(true, true, now += MIN, &at) == SchedGenAction::Pause);
        assert(at == now + kSchedPauseUS[0]);
        c.refused(24);
        assert(c.over(25) && p.onNewGeneration(true, true, now += 11 * MIN, &at) == SchedGenAction::Pause);
        assert(at == now + kSchedPauseUS[1]);
        c.refused(25);
        assert(c.over(26) && p.onNewGeneration(true, true, now += 12 * MIN, &at) == SchedGenAction::Stop);
        assert(c.count == 5 && p.faults == 5);
        cases += 8;
    }
    printf("awdl_sched_restart: %u cases passed\n", cases);
    return 0;
}
