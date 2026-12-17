// Optional observation for one fresh AWDL TX BA queue. Not part of the scheduler or reclamation decision.
#pragma once
#include <stdint.h>

namespace ItlAWDL {
struct NativeBaOwner {
    int generation = -1;
    uint32_t listener = 0;
    uint32_t peerEpoch = 0;
    int queue = -1;
    uint8_t station = 0xff, tid = 0xff, slot = 0xff;
    bool valid() const { return generation >= 0 && queue >= 0 && queue < 512 && station < 32 && tid < 8 && slot < 16; }
    bool matches(const NativeBaOwner &x) const {
        return valid() && x.valid() && generation == x.generation && listener == x.listener &&
            peerEpoch == x.peerEpoch && queue == x.queue && station == x.station && tid == x.tid && slot == x.slot;
    }
};
enum class NativeBaResult : uint8_t { Unwatched, Stale, WrongStationTid, MultiTfd, NoAdvance, NotAggregate, Proven };
struct NativeBaNotice {
    unsigned station, tid, queue, tfdCount;
    unsigned txed, acked;
    bool aggregate;
    int queuedBefore, queuedAfter, tail, boundary;
};
struct NativeBaEvidence {
    uint32_t schema = 1, state = 0; // 0 waiting, 1 armed, 2 retired
    int32_t generation = -1, queue = -1;
    uint32_t listener = 0, peerEpoch = 0, station = 255, tid = 255, slot = 255;
    uint32_t notices = 0, multi = 0, proven = 0, sent = 0, acked = 0, freed = 0;
    uint32_t wrong = 0, stale = 0, noAdvance = 0, notAggregate = 0;
};
static_assert(sizeof(NativeBaEvidence) == 76, "NativeBaEvidence schema changed");

class NativeBaTrial {
public:
    // Called for every successfully decoded firmware allocation reply, even if
    // the host subsequently rejects it. A late wire notification has no host
    // epoch/cookie: no proof on a qid that has ever been recycled this generation.
    bool allocated(int generation, int queue) {
        if (generation < 0 || queue < 0 || queue >= 512)
            return false;
        if (generation != s.generation) {
            for (auto &word : seen)
                word = 0;
            trusted = {};
            s = {};
            s.generation = generation;
        }
        const unsigned id = unsigned(queue);
        const uint32_t bit = 1U << (id % 32U);
        const bool first = !(seen[id / 32U] & bit);
        seen[id / 32U] |= bit;
        if (!first && s.state == 1 && trusted.queue == queue)
            s.state = 2;
        return first;
    }

    bool arm(const NativeBaOwner &owner, bool fresh, bool modernAbi) {
        if (!fresh || !modernAbi || !owner.valid() || owner.generation != s.generation || s.state != 0)
            return false;
        trusted = owner;
        s.state = 1; s.queue = owner.queue; s.listener = owner.listener; s.peerEpoch = owner.peerEpoch;
        s.station = owner.station; s.tid = owner.tid; s.slot = owner.slot;
        return true;
    }

    bool retirePeer(int generation, uint32_t listener, uint32_t peerEpoch, uint8_t slot) {
        if (s.state != 1 || s.generation != generation || s.listener != listener ||
            s.peerEpoch != peerEpoch || s.slot != slot)
            return false;
        s.state = 2;
        return true;
    }

    bool watching(int qid) const { return s.state == 1 && s.queue == qid; }
    const NativeBaEvidence &evidence() const { return s; }

    NativeBaResult observe(const NativeBaOwner &before, const NativeBaOwner &after, const NativeBaNotice &n) {
        if (s.state != 1 || n.queue != unsigned(s.queue))
            return NativeBaResult::Unwatched;
        add(s.notices, 1);
        if (!before.matches(trusted) || !after.matches(trusted)) {
            add(s.stale, 1);
            return NativeBaResult::Stale;
        }
        if (n.station != unsigned(s.station) || n.tid != unsigned(s.tid)) {
            add(s.wrong, 1);
            return NativeBaResult::WrongStationTid;
        }
        // txed/done are totals for the whole notice, not each TFD.
        if (n.tfdCount != 1) {
            add(s.multi, 1);
            return NativeBaResult::MultiTfd;
        }
        if (n.tail != n.boundary || n.queuedAfter < 0 || n.queuedBefore <= n.queuedAfter) {
            add(s.noAdvance, 1);
            return NativeBaResult::NoAdvance;
        }
        const unsigned freed = unsigned(n.queuedBefore - n.queuedAfter);
        if (!n.aggregate || n.txed < 2 || n.acked < 2 || n.acked > n.txed || n.acked > freed) {
            add(s.notAggregate, 1);
            return NativeBaResult::NotAggregate;
        }
        add(s.proven, 1); add(s.sent, n.txed); add(s.acked, n.acked); add(s.freed, freed);
        return NativeBaResult::Proven;
    }

private:
    static void add(uint32_t &v, unsigned count) { v = count > UINT32_MAX - v ? UINT32_MAX : v + count; }
    NativeBaOwner trusted{};
    NativeBaEvidence s{};
    uint32_t seen[16]{};
};
} // namespace ItlAWDL
