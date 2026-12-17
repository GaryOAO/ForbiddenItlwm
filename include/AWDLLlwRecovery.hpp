// Host-side recovery only. Firmware ownership and the original watchdog stay authoritative.
#pragma once
#include <stdint.h>

namespace ItlAWDL {

struct ListenerQueueOwner {
    int generation = -1, queue = -1;
    uint32_t token = 0;

    bool matches(const ListenerQueueOwner &other) const {
        return queue >= 0 && generation == other.generation && queue == other.queue && token == other.token;
    }
};

struct LlwPauseWitness {
    ListenerQueueOwner owner;
    uint64_t startUS = 0, deadlineUS = 0;
};

// A validated notification alone is not progress: the reclaim itself has to reach the boundary
// and release at least one occupied slot.
inline bool progressedListenerRing(int boundary, int tail, int queuedBefore, int queuedNow) {
    return boundary == tail && queuedNow >= 0 && queuedNow < queuedBefore;
}
// Firmware on AX210 advances a 16-bit write pointer while reclaim stores a
// physical ring slot. Compare physical slots, not their distinct epochs.
inline int listenerPhysicalSlot(int logical, unsigned count) {
    return logical >= 0 && count && !(count & (count - 1)) ? int(unsigned(logical) & (count - 1)) : -1;
}


// Return the remaining host cooldown only after the existing queue completed a known
// successful frame and drained all of its old descriptors. Unknown, partial and failed
// completions leave the complete original cooldown in force.
inline uint64_t remainingAfterConfirmedLlwDrain(const LlwPauseWitness &pause,
    uint64_t deadlineUS, uint64_t nowUS, const ListenerQueueOwner &owner,
    bool sendingPermitted, bool indexedSuccess, int boundary, int tail,
    int writeHead, int queuedBefore, int queuedNow)
{
    if (!deadlineUS || deadlineUS != pause.deadlineUS || nowUS < pause.startUS || nowUS >= deadlineUS ||
        !pause.owner.matches(owner) || !sendingPermitted || !indexedSuccess || queuedNow != 0 ||
        tail != writeHead || !progressedListenerRing(boundary, tail, queuedBefore, queuedNow))
        return 0;
    return deadlineUS - nowUS;
}

} // namespace ItlAWDL
