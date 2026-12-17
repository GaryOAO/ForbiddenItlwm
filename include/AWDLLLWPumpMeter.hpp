// Observations only. No packets, identities, timestamps from the peer, or control actions.
#pragma once
#include <stdint.h>
#include <AWDLObservation.hpp>

namespace ItlAWDL {
struct PumpWaitCounts {
    uint64_t instance = 0; // Local instance serial; never serialized to IORegistry.
    uint32_t bins[10] = {};
};

// IORegistry wire format v1 (native x86_64 little endian, 152 bytes).
// A completed [beginUS,endUS] observation window, not air time.
struct LLWPumpWindow {
    uint64_t beginUS = 0, endUS = 0, fullBracketUS = 0, fullRunMaxUS = 0, gapMaxUS = 0;
    uint32_t version = 1, sequence = 0, pumpSamples = 0, backlogSamples = 0, fullSamples = 0;
    uint32_t capStops = 0, wideFullGaps = 0, reserved = 0;
    uint32_t gapBins[10] = {}, waitDelta[10] = {};
};
static_assert(sizeof(LLWPumpWindow) == 152, "keep the published pump window wire format stable");

class LLWPumpMeter {
    LLWPumpWindow window;
    PumpWaitCounts startWait;
    uint64_t lastUS = 0, fullRunUS = 0;
    uint32_t generation = 0, listener = 0, sequence = 0;
    bool tracking = false, previousFull = false, haveWait = false;

public:
    static constexpr uint64_t periodUS = 1000000;
    static constexpr uint64_t maxBracketUS = 5000;

    void idle() { tracking = false; }

    // Runs only under the shared gate. Reader is called to seed the window and at most
    // once per completed window. Nothing here allocates, sleeps, or runs per packet.
    template <typename ReadWait, typename Publish>
    void sample(uint64_t now, uint32_t gen, uint32_t token, bool backlog, bool ringFull,
                ReadWait readWait, Publish publish)
    {
        const bool full = backlog && ringFull;
        if (!tracking || now < lastUS || generation != gen || listener != token) {
            window = LLWPumpWindow{};
            window.beginUS = now;
            generation = gen;
            listener = token;
            tracking = true;
            haveWait = readWait(startWait);
            lastUS = now;
            previousFull = full;
            fullRunUS = 0;
            return;
        }
        const uint64_t gap = now - lastUS;
        ++window.pumpSamples;
        if (backlog)
            ++window.backlogSamples;
        if (full)
            ++window.fullSamples;
        ++window.gapBins[flightBin(gap)];
        if (gap > window.gapMaxUS)
            window.gapMaxUS = gap;
        if (full && previousFull && gap <= maxBracketUS) {
            // Two samples bracket an interval; this is not proof it stayed full between them.
            // A long scheduling gap must not be charged to ring pressure without observations.
            window.fullBracketUS += gap;
            fullRunUS += gap;
            if (fullRunUS > window.fullRunMaxUS)
                window.fullRunMaxUS = fullRunUS;
        } else {
            if (full && previousFull)
                ++window.wideFullGaps;
            fullRunUS = 0;
        }
        lastUS = now;
        previousFull = full;
        if (now - window.beginUS < periodUS)
            return;
        PumpWaitCounts endWait;
        const bool valid = readWait(endWait);
        const bool complete = valid && haveWait && endWait.instance == startWait.instance;
        if (complete) {
            for (unsigned i = 0; i < 10; ++i)
                window.waitDelta[i] = endWait.bins[i] - startWait.bins[i];
            window.endUS = now;
            window.sequence = ++sequence;
        }
        const LLWPumpWindow ended = window;
        haveWait = valid;
        if (valid)
            startWait = endWait;
        window = LLWPumpWindow{};
        window.beginUS = now;
        fullRunUS = 0; // No peak from before this window is carried into the next one.
        if (complete)
            publish(ended); // Commit the window boundary before a registry callback can reenter.
    }

    // Real opportunity stopped at the existing ring budget; only if backlog is still queued.
    void capStop() { if (tracking) ++window.capStops; }
};
} // namespace ItlAWDL
