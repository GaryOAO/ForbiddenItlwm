// LLW companion lifecycle: forget only copied LLW frames while preserving ordinary AWDL order.
// Caller owns the existing shared workloop gate. No allocation or locking here.
#pragma once
#include <stdint.h>
#include <string.h>

namespace ItlAWDL {
inline uint32_t nextLlwTxEpoch(uint32_t current) {
    return current == 0xffffffffU ? 1U : current + 1U;
}

template <typename Frame>
inline unsigned retireQueuedLlw(Frame *ring, unsigned capacity, unsigned head, unsigned &queued) {
    if (!ring || !capacity || !queued)
        return 0;
    unsigned kept = 0;
    for (unsigned i = 0; i < queued; ++i) {
        const unsigned from = (head + i) % capacity;
        const auto &frame = ring[from];
        if (frame.lowLatency)
            continue;
        const unsigned to = (head + kept++) % capacity;
        if (to != from)
            ring[to] = frame;
    }
    const unsigned retired = queued - kept;
    queued = kept;
    return retired;
}

// A parked peer's linked list follows the physical ring's insertion order from head.
// Validate before moving anything; on failure the caller still has the epoch guard at dequeue.
// Rebuild the lists while compacting, so stale slots do not keep held peers' space hostage.
template <unsigned PeerCapacity, typename Frame, typename Peer>
inline int retireParkedLlw(Frame *ring, unsigned capacity, unsigned head, unsigned &used, unsigned &queued,
                           Peer *peers, unsigned &peerCount, uint8_t (&oldestPeer)[6]) {
    constexpr uint16_t none = 0xffff;
    if (!used)
        return 0;
    if (!ring || !capacity || capacity >= none || used > capacity || head >= capacity ||
        queued > used || peerCount > PeerCapacity)
        return -1;
    unsigned retiring = 0;
    for (unsigned i = 0; i < used; ++i) {
        const auto &f = ring[(head + i) % capacity];
        if (f.length && f.lowLatency)
            ++retiring;
    }
    if (!retiring)
        return 0;
    uint16_t cursor[PeerCapacity];
    uint16_t remaining[PeerCapacity];
    for (unsigned i = 0; i < peerCount; ++i) {
        if (!peers[i].count || peers[i].count > used || peers[i].first >= capacity || peers[i].last >= capacity)
            return -1;
        cursor[i] = peers[i].first;
        remaining[i] = uint16_t(peers[i].count);
    }
    auto owner = [&](unsigned index) {
        unsigned found = PeerCapacity;
        for (unsigned p = 0; p < peerCount; ++p) {
            if (cursor[p] != index)
                continue;
            if (found != PeerCapacity)
                return PeerCapacity;
            found = p;
        }
        return found;
    };
    unsigned seen = 0;
    for (unsigned i = 0; i < used; ++i) {
        const unsigned index = (head + i) % capacity;
        const auto &frame = ring[index];
        if (!frame.length)
            continue;
        const unsigned p = owner(index);
        if (p == PeerCapacity || !remaining[p])
            return -1;
        cursor[p] = frame.next;
        if (--remaining[p] == 0 ? (frame.next != none || peers[p].last != index) : frame.next >= capacity)
            return -1;
        ++seen;
    }
    if (seen != queued)
        return -1;
    for (unsigned p = 0; p < peerCount; ++p)
        if (remaining[p])
            return -1;
    for (unsigned p = 0; p < peerCount; ++p) {
        cursor[p] = peers[p].first;
        peers[p].first = peers[p].last = none;
        peers[p].count = 0;
    }
    unsigned kept = 0;
    memset(oldestPeer, 0, 6);
    for (unsigned i = 0; i < used; ++i) {
        const unsigned from = (head + i) % capacity;
        const auto &frame = ring[from];
        if (!frame.length)
            continue;
        const unsigned p = owner(from);  // Preflight proved the list, and we only overwrite earlier slots.
        cursor[p] = frame.next;
        if (frame.lowLatency)
            continue;
        if (!kept)
            memcpy(oldestPeer, peers[p].addr, 6);
        const unsigned to = (head + kept++) % capacity;
        if (to != from)
            ring[to] = frame;
        ring[to].next = none;
        auto &peer = peers[p];
        if (peer.count)
            ring[peer.last].next = uint16_t(to);
        else
            peer.first = uint16_t(to);
        peer.last = uint16_t(to);
        ++peer.count;
    }
    unsigned keptPeers = 0;
    for (unsigned p = 0; p < peerCount; ++p)
        if (peers[p].count)
            peers[keptPeers++] = peers[p];
    peerCount = keptPeers;
    used = queued = kept;
    return int(retiring);
}
} // namespace ItlAWDL
