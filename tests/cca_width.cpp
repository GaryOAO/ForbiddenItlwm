// Host checks for the channel width step-down on the firmware's EXT_CCA notification (ItlCcaWidth.hpp). No firmware
// or radio.
#include <ItlCcaWidth.hpp>
#include <cassert>
#include <cstdio>
using namespace ItlAWDL;

static constexpr uint64_t SEC = 1000000;
static constexpr uint64_t MIN = 60 * SEC;

int main() {
    unsigned cases = 0;
    const uint8_t A[6] = {2, 0, 0, 0, 0, 1}, B[6] = {2, 0, 0, 0, 0, 2};

    // One step narrower: 160 and 80 to 40, 40 to 20, nothing under 20.
    assert(ccaNarrower(160) == 40 && ccaNarrower(80) == 40 && ccaNarrower(40) == 20 && ccaNarrower(20) == 0);
    cases += 4;

    {
        // The 2026-12-15 capture: 80 MHz, queues stopped, a notification about every 4 s. One notification is not
        // enough; the second, with a queue 3 s without progress, steps down. Traffic still flowing: nothing.
        CcaWidthPolicy p;
        p.noteExtCca(100 * SEC);
        assert(p.recent(100 * SEC) == 1 && !p.shouldStepDown(100 * SEC, 80, 10 * SEC));
        p.noteExtCca(104 * SEC);
        assert(!p.shouldStepDown(104 * SEC, 80, 0));
        assert(!p.shouldStepDown(104 * SEC, 80, 2 * SEC));
        assert(p.shouldStepDown(104 * SEC, 80, 3 * SEC));
        assert(!p.shouldStepDown(104 * SEC, 20, 30 * SEC));   // 20 MHz has no extension channel
        // Notifications age out of the window.
        assert(p.recent(112 * SEC) == 1 && p.recent(116 * SEC) == 0);
        assert(!p.shouldStepDown(113 * SEC, 80, 30 * SEC));
        cases += 9;
    }
    {
        // 80 -> 40 for that BSS only, for 10 minutes; the notifications heard at 80 don't count at 40.
        CcaWidthPolicy p;
        p.noteExtCca(100 * SEC);
        p.noteExtCca(104 * SEC);
        assert(p.stepDown(104 * SEC, A, 80) == 40 && p.stepDowns == 1 && p.episodes == 1);
        assert(p.recent(104 * SEC) == 0);
        assert(p.capAtJoin(105 * SEC, A) == 40);
        assert(p.capAtJoin(105 * SEC, B) == 0);
        assert(p.holdLeftSeconds(104 * SEC) == 600);
        // Still delayed at 40: 20, the same episode, the hold starts again.
        p.noteExtCca(120 * SEC);
        p.noteExtCca(124 * SEC);
        assert(p.shouldStepDown(124 * SEC, 40, 5 * SEC));
        assert(p.stepDown(124 * SEC, A, 40) == 20 && p.episodes == 1 && p.stepDowns == 2);
        assert(p.capAtJoin(125 * SEC, A) == 20);
        assert(p.holdLeftSeconds(124 * SEC) == 600);
        // No step under 20.
        p.noteExtCca(130 * SEC);
        p.noteExtCca(134 * SEC);
        assert(!p.shouldStepDown(134 * SEC, 20, 30 * SEC));
        assert(p.stepDown(134 * SEC, A, 20) == 20 && p.stepDowns == 2);
        // The hold over: the next join is wide again, once.
        assert(p.capAtJoin(124 * SEC + 10 * MIN - 1, A) == 20);
        assert(p.capAtJoin(124 * SEC + 10 * MIN, A) == 0 && p.expiries == 1 && p.cap == 0);
        assert(p.capAtJoin(124 * SEC + 11 * MIN, A) == 0 && p.expiries == 1);
        cases += 15;
    }
    {
        // The same BSS again and again: 10 min, 30 min, 2 h, 2 h. Another BSS, or six quiet hours, starts over.
        CcaWidthPolicy p;
        uint64_t t = 1000 * SEC;
        const uint64_t holds[] = {10 * MIN, 30 * MIN, 120 * MIN, 120 * MIN};
        for (unsigned i = 0; i < 4; ++i) {
            assert(p.stepDown(t, A, 80) == 40);
            assert(p.holdLeftSeconds(t) == holds[i] / SEC);
            t += holds[i];
            assert(p.capAtJoin(t, A) == 0);
            t += MIN;
        }
        assert(p.episodes == 4);
        assert(p.stepDown(t, B, 80) == 40 && p.episodes == 1 && p.holdLeftSeconds(t) == 600);
        t += 7 * 3600 * SEC;
        assert(p.capAtJoin(t, B) == 0);
        assert(p.stepDown(t, B, 80) == 40 && p.episodes == 1);
        cases += 4 * 3 + 5;
    }
    {
        // The watchdog's question: a stopped queue with the notifications repeating in the window is this condition
        // while a narrower width exists; with none, with a single one (they also come on an idle link, and then a
        // real fault within the window must stay a fault), or at 20 MHz, it is a fault like any other.
        CcaWidthPolicy p;
        assert(!p.stallIsCca(50 * SEC, 80));
        p.noteExtCca(40 * SEC);
        assert(!p.stallIsCca(50 * SEC, 80) && !p.stallIsCca(50 * SEC, 40));
        p.noteExtCca(44 * SEC);
        assert(p.stallIsCca(50 * SEC, 80) && p.stallIsCca(50 * SEC, 40) && !p.stallIsCca(50 * SEC, 20));
        assert(!p.stallIsCca(53 * SEC, 80));                // the first one left the window: one again
        assert(!p.stallIsCca(57 * SEC, 80));
        cases += 8;
    }
    {
        // By hand: every BSS, no expiry, the automatic rule stands aside; 0 clears it. Only 0, 20 and 40 are taken.
        CcaWidthPolicy p;
        assert(!p.setManual(80) && !p.setManual(10) && p.cap == 0);
        assert(p.setManual(40) && p.manual);
        assert(p.capAtJoin(1 * SEC, A) == 40 && p.capAtJoin(100000 * SEC, B) == 40);
        p.noteExtCca(10 * SEC);
        p.noteExtCca(14 * SEC);
        assert(!p.shouldStepDown(14 * SEC, 40, 30 * SEC) && !p.stallIsCca(14 * SEC, 40));
        assert(p.stepDown(14 * SEC, A, 40) == 40 && p.stepDowns == 0);
        assert(p.holdLeftSeconds(14 * SEC) == 0);
        assert(p.setManual(0) && !p.manual && p.capAtJoin(15 * SEC, A) == 0);
        // Clearing by hand ends an automatic cap too.
        p.stepDown(20 * SEC, A, 80);
        assert(p.capAtJoin(21 * SEC, A) == 40);
        assert(p.setManual(0) && p.capAtJoin(22 * SEC, A) == 0);
        cases += 13;
    }
    {
        // Time 0 is still a time (the notification list uses 0 for "none").
        CcaWidthPolicy p;
        p.noteExtCca(0);
        p.noteExtCca(0);
        assert(p.recent(0) == 0 && p.recent(1) == 2 && p.notifs == 2);
        cases += 3;
    }

    std::printf("cca_width: %u cases passed (EXT_CCA with a starved queue steps the BSS down 80->40->20, held 10/30/120 "
                "min, expiring at the next join)\n", cases);
    return 0;
}
