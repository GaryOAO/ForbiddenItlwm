// What the station does when the firmware reports that the extension part of a wide channel keeps delaying its
// transmissions (MONITOR_NOTIF type EXT_CCA, "frequent CCA delays caused by the extension channel"). No firmware or
// radio here: the driver (ItlIwx.cpp) feeds it and acts on what it returns.
//
// The firmware checks the whole operating width before it sends. Energy on the secondary channels (another network
// that overlaps only them, or broadband noise from the computer's own cables next to the antenna) holds every frame
// back while the primary channel, where the beacons and the first 20 MHz frames of a join go, stays usable: nothing
// fails on air, the queues just stop, and a firmware restart changes nothing. Linux answers this notification on
// 2.4 GHz by leaving the 40 MHz channel (iwlwifi cca_40mhz_workaround). The same idea for any wide channel: join the
// same BSS again one step narrower (80 or wider to 40, 40 to 20), keep that cap for a while, then try wide again at the
// next join.
//
// When: at least kCcaNotifsToAct notifications inside kCcaNotifWindowUS (the firmware repeats one about every 4 s
// while the delays last) and a station send queue that has made no progress for kCcaStarvedUS. A notification with
// traffic still flowing changes nothing. The send watchdog asks too (stallIsCca): a queue that stopped with the
// notifications repeating is this condition, not a firmware fault, so it steps down instead of counting toward the
// fault limits (ItlFwDegrade.hpp).
//
// How long: kCcaHoldUS, longer each time the same BSS needs it again (10 min, 30 min, 2 h). The cap is looked up when
// a join starts (capAtJoin); a working link is never dropped just to widen it. A cap set by hand (the itlwm_bwcap
// boot argument or sysctl) holds for every BSS until it is cleared, and the automatic rule stands aside.
#pragma once
#include <stdint.h>
#include <string.h>

namespace ItlAWDL {

constexpr uint64_t kCcaNotifWindowUS = 12ULL * 1000000;
constexpr unsigned kCcaNotifsToAct = 2;
constexpr uint64_t kCcaStarvedUS = 3ULL * 1000000;
constexpr unsigned kCcaHolds = 3;
constexpr uint64_t kCcaHoldUS[kCcaHolds] = {10ULL * 60 * 1000000, 30ULL * 60 * 1000000, 120ULL * 60 * 1000000};
// With no step-down for this long, the next one starts from the shortest hold again.
constexpr uint64_t kCcaForgetUS = 6ULL * 3600 * 1000000;

// One step narrower than an operating width in MHz, or 0 when there is none (20 MHz has no extension channel).
constexpr uint8_t ccaNarrower(unsigned widthMHz) {
    return widthMHz >= 80 ? 40 : widthMHz == 40 ? 20 : 0;
}

struct CcaWidthPolicy {
    uint64_t notifUS[4] = {};   // the last notifications' times (0 = none)
    unsigned next = 0;
    uint8_t bssid[6] = {};      // the BSS the automatic cap is for
    uint8_t cap = 0;            // 0 (none), 40 or 20 MHz
    bool manual = false;        // set by hand: every BSS, no expiry
    uint64_t capUntilUS = 0;    // the automatic cap holds until then
    uint64_t lastStepUS = 0;
    uint8_t episodes = 0;       // step-down episodes for this BSS (picks the hold)
    uint32_t notifs = 0, stepDowns = 0, ccaStalls = 0, expiries = 0;

    void noteExtCca(uint64_t now) {
        notifUS[next] = now ? now : 1;
        next = (next + 1) % 4;
        ++notifs;
    }
    unsigned recent(uint64_t now) const {
        unsigned n = 0;
        for (uint64_t t : notifUS)
            n += t && now >= t && now - t < kCcaNotifWindowUS;
        return n;
    }
    // On a notification: starvedUS is how long the station's longest-waiting send queue has gone without progress
    // (0 = nothing waiting).
    bool shouldStepDown(uint64_t now, unsigned widthMHz, uint64_t starvedUS) const {
        return !manual && ccaNarrower(widthMHz) && recent(now) >= kCcaNotifsToAct && starvedUS >= kCcaStarvedUS;
    }
    // The watchdog found a station send queue stopped: is it this condition? Only with the notifications repeating
    // (the firmware sends one about every 4 s while it lasts, so several fall in the watchdog's timeout): a single
    // one, which also comes on an idle link, must not turn a real fault into a width change.
    bool stallIsCca(uint64_t now, unsigned widthMHz) const {
        return !manual && ccaNarrower(widthMHz) && recent(now) >= kCcaNotifsToAct;
    }
    // Cap this BSS one step under widthMHz. Returns the cap (unchanged when there is no narrower width).
    uint8_t stepDown(uint64_t now, const uint8_t *b, unsigned widthMHz) {
        const uint8_t to = ccaNarrower(widthMHz);
        if (!to || manual)
            return cap;
        if (!now)
            now = 1;
        const bool sameBss = memcmp(bssid, b, 6) == 0;
        const bool continuing = cap && sameBss && now < capUntilUS;   // 40 wasn't enough: the same episode
        if (!continuing) {
            if (!sameBss || (lastStepUS && now - lastStepUS >= kCcaForgetUS))
                episodes = 0;
            if (episodes < 255)
                ++episodes;
        }
        memcpy(bssid, b, 6);
        cap = to;
        const unsigned hold = episodes > kCcaHolds ? kCcaHolds - 1 : episodes - 1;
        capUntilUS = now + kCcaHoldUS[hold];
        lastStepUS = now;
        ++stepDowns;
        // The next step needs notifications of its own, heard at the new width.
        for (uint64_t &t : notifUS)
            t = 0;
        return cap;
    }
    // A join to BSS b starts: the cap to join with (0, 20 or 40). An automatic cap whose hold is over ends here.
    uint8_t capAtJoin(uint64_t now, const uint8_t *b) {
        if (!cap)
            return 0;
        if (manual)
            return cap;
        if (now >= capUntilUS) {
            cap = 0;
            ++expiries;
            return 0;
        }
        return memcmp(bssid, b, 6) == 0 ? cap : 0;
    }
    // By hand: 20 or 40 caps every BSS until cleared; 0 clears it (and any automatic cap) and the automatic rule runs.
    bool setManual(unsigned widthMHz) {
        if (widthMHz != 0 && widthMHz != 20 && widthMHz != 40)
            return false;
        cap = uint8_t(widthMHz);
        manual = widthMHz != 0;
        capUntilUS = 0;
        memset(bssid, manual ? 0xff : 0, 6);
        for (uint64_t &t : notifUS)
            t = 0;
        return true;
    }
    // Seconds the automatic cap still holds (0 = none, or set by hand).
    uint32_t holdLeftSeconds(uint64_t now) const {
        return cap && !manual && now < capUntilUS ? uint32_t((capUntilUS - now) / 1000000) : 0;
    }
};

}  // namespace ItlAWDL
