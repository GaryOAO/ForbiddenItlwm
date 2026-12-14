// Phase A6 host tests: WCL 0x4c SupplicantEvent, IOLinkActiveCount medium/speed,
// channelSpec 80 MHz width encoding, Sequoia link-down clear, and AW_START +0x04 role.
#include <WCL.hpp>
#include <ItlLinkMedium.hpp>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

constexpr uint32_t kLinkValid = 0x1;
constexpr uint32_t kLinkActive = ItlLinkMedium::kLinkActiveFlag;
constexpr uint32_t kMediumIEEE80211 = 0x80;

struct PostedMessage {
    uint32_t id;
    std::vector<uint8_t> payload;
};

struct MockState {
    bool stopping = false;
    bool rsnOn = false;
    bool enterprise = false;
    bool portValid = false;
    bool portAuthorizedNotified = false;
    bool linkUp = false;
    bool rsnDoneProperty = false;
    uint16_t txKeyPendingMask = 0;
    std::vector<PostedMessage> posted;

    void notifyWCLPortAuthorized(bool rekey) {
        if (stopping || !rsnOn)
            return;
        if (!rekey && portAuthorizedNotified)
            return;
        portAuthorizedNotified = true;
        struct AirportWCL::SupplicantEvent ev = AirportWCL::makeSupplicantEvent(enterprise, rekey, true);
        std::vector<uint8_t> bytes(sizeof(ev));
        memcpy(bytes.data(), &ev, sizeof(ev));
        posted.push_back({AirportWCL::SupplicantEvent, bytes});
        rsnDoneProperty = true;
    }

    void handleWCLLink(bool up) {
        linkUp = up;
        if (!up) {
            portAuthorizedNotified = false;
            portValid = false;
            txKeyPendingMask = 0;
            rsnDoneProperty = false;
        }
    }

    void sequoiaLinkStateUpdate(bool up) {
        if (!up) {
            rsnDoneProperty = false;
            portAuthorizedNotified = false;
        }
    }

    void setPTK(bool asyncBusy) {
        if (asyncBusy)
            txKeyPendingMask |= (1U << 4);
    }

    void setGTK(uint8_t kid, bool asyncBusy, bool updated) {
        if (asyncBusy) {
            txKeyPendingMask |= (1U << (kid & 3));
            return;
        }
        if (txKeyPendingMask == 0) {
            bool wasValid = portValid;
            portValid = true;
            if (!wasValid || updated)
                notifyWCLPortAuthorized(wasValid);
        }
    }

    void completeAsyncKey(uint16_t bit, bool isGroup) {
        txKeyPendingMask &= ~bit;
        if (txKeyPendingMask == 0) {
            bool wasValid = portValid;
            portValid = true;
            if (!wasValid || isGroup)
                notifyWCLPortAuthorized(wasValid);
        }
    }
};

struct AirportWCL::SupplicantEvent unpackEvent(const PostedMessage &m) {
    assert(m.id == AirportWCL::SupplicantEvent);
    assert(m.payload.size() == 0x28);
    struct AirportWCL::SupplicantEvent ev{};
    memcpy(&ev, m.payload.data(), sizeof(ev));
    return ev;
}

}  // namespace

int main() {
    // 1. Open / WEP link-up -> ZERO 0x4c events.
    {
        MockState st;
        st.rsnOn = false;
        st.handleWCLLink(true);
        st.notifyWCLPortAuthorized(false);
        st.notifyWCLPortAuthorized(true);
        assert(st.posted.empty());
        assert(!st.rsnDoneProperty);
    }

    // 2. 802.1X Enterprise: pre-EAP handleWCLLink(true) -> ZERO 0x4c;
    //    async setPTK+setGTK completion -> 0x4c (0xe0820406, 0xe0822c00, flags=0, mode=0);
    //    subsequent 802.1X GTK rekey -> 0x4c (0xe0822c15).
    {
        MockState st;
        st.rsnOn = true;
        st.enterprise = true;
        st.handleWCLLink(true);  // pre-EAP link up
        assert(st.posted.empty());

        st.setPTK(true);
        st.setGTK(1, true, true);
        assert(st.posted.empty() && !st.portValid);

        st.completeAsyncKey(1U << 4, false);  // PTK finishes, GTK still pending
        assert(st.posted.empty() && !st.portValid);

        st.completeAsyncKey(1U << 1, true);   // GTK finishes -> initial auth 0x4c
        assert(st.portValid);
        assert(st.posted.size() == 1);
        auto ev0 = unpackEvent(st.posted[0]);
        assert(ev0.status == 0xe0820406U);
        assert(ev0.reason == 0xe0822c00U);
        assert(ev0.flags == 0U);
        assert(ev0.transDisabledFlags == 0U);
        assert(ev0.mode == 0U);

        // Subsequent 802.1X GTK rekey (both async and sync paths).
        st.setGTK(2, true, true);
        assert(st.posted.size() == 1);
        st.completeAsyncKey(1U << 2, true);
        assert(st.posted.size() == 2);
        auto ev1 = unpackEvent(st.posted[1]);
        assert(ev1.status == 0xe0820406U);
        assert(ev1.reason == 0xe0822c15U);
        assert(ev1.flags == 0U);
        assert(ev1.mode == 0U);

        // Synchronous ItlIwm/ItlIwn 802.1X setPTK+setGTK.
        MockState syncSt;
        syncSt.rsnOn = true;
        syncSt.enterprise = true;
        syncSt.handleWCLLink(true);
        syncSt.setPTK(false);
        assert(syncSt.posted.empty());
        syncSt.setGTK(1, false, true);
        assert(syncSt.posted.size() == 1);
        assert(unpackEvent(syncSt.posted[0]).reason == 0xe0822c00U);
        syncSt.setGTK(2, false, true);
        assert(syncSt.posted.size() == 2);
        assert(unpackEvent(syncSt.posted[1]).reason == 0xe0822c15U);
    }

    // 3. Personal WPA2/WPA3: 0x4c once on port auth (0xe0822c00), again on GTK rekey (0xe0822c15);
    //    link-down & Sequoia __MAC_15_2 clear state.
    {
        MockState st;
        st.rsnOn = true;
        st.enterprise = false;
        st.notifyWCLPortAuthorized(false);
        st.notifyWCLPortAuthorized(false);  // duplicate non-rekey suppressed
        assert(st.posted.size() == 1);
        auto ev0 = unpackEvent(st.posted[0]);
        assert(ev0.status == 0xe0820406U);
        assert(ev0.reason == 0xe0822c00U);
        assert(ev0.flags == 0U);
        assert(ev0.mode == 1U);

        st.notifyWCLPortAuthorized(true);   // GTK rekey
        assert(st.posted.size() == 2);
        auto ev1 = unpackEvent(st.posted[1]);
        assert(ev1.status == 0xe0820406U);
        assert(ev1.reason == 0xe0822c15U);
        assert(ev1.flags == 0U);
        assert(ev1.mode == 1U);

        st.sequoiaLinkStateUpdate(false);
        assert(!st.rsnDoneProperty);
        assert(!st.portAuthorizedNotified);

        st.notifyWCLPortAuthorized(false);  // new join after link-down
        assert(st.posted.size() == 3);
        assert(unpackEvent(st.posted[2]).reason == 0xe0822c00U);
    }

    // Explicit failure SupplicantEvent layout check.
    {
        auto failEv = AirportWCL::makeSupplicantEvent(false, false, false, 0x35);
        assert(failEv.status == 0xe0820401U);
        assert(failEv.flags == 0x35U);
        assert(failEv.mode == 1U);
    }

    // 4. setLinkStatus(..., speed = 0) resolves speed > 0 with kIOMediumIEEE80211Auto ((medium & 0xe0) == 0x80).
    {
        uint32_t med = 0;
        uint64_t spd = 0;
        ItlLinkMedium::resolveMediumAndSpeed(kLinkValid | kLinkActive, kMediumIEEE80211, 0, 866700000ULL, med, spd);
        assert(med == ItlLinkMedium::kMediumIEEE80211Auto);
        assert((med & 0xe0U) == 0x80U);
        assert(spd == 866700000ULL);

        // Non-802.11 / zero / None medium while active promotes to kMediumIEEE80211Auto (0x80).
        ItlLinkMedium::resolveMediumAndSpeed(kLinkValid | kLinkActive, 0x20U, 0, 866700000ULL, med, spd);
        assert(med == ItlLinkMedium::kMediumIEEE80211Auto);
        assert((med & 0xe0U) == 0x80U);
        assert(spd == 866700000ULL);

        ItlLinkMedium::resolveMediumAndSpeed(kLinkValid | kLinkActive, 0, 0, 0, med, spd);
        assert(med == ItlLinkMedium::kMediumIEEE80211Auto);
        assert((med & 0xe0U) == 0x80U);
        assert(spd > 0);

        ItlLinkMedium::resolveMediumAndSpeed(kLinkValid, ItlLinkMedium::kMediumIEEE80211Auto, 1000, 866700000ULL, med, spd);
        assert(med == ItlLinkMedium::kMediumIEEE80211None);
        assert(med == 0x82U);
        assert((med & 0xe0U) == 0x80U);
        assert(spd == 0);
    }

    // 5. channelSpec width matches 80 MHz (ni_chw == 80) and AW_START +0x04 emits 1 (Master) / 2 (Follower).
    {
        const uint16_t spec80 = AirportWCL::encodeChannelSpec(149, true, 80, 155);
        assert((spec80 & 0xc000U) == 0xc000U);
        assert((spec80 & 0x3800U) == 0x2000U);
        assert(AirportWCL::channelFromSpec(spec80) == 149U);

        const uint16_t spec80b = AirportWCL::encodeChannelSpec(44, true, 80, 42);
        assert((spec80b & 0x3800U) == 0x2000U);
        assert(AirportWCL::channelFromSpec(spec80b) == 44U);

        const uint16_t spec160 = AirportWCL::encodeChannelSpec(36, true, 160, 50);
        assert((spec160 & 0x3800U) == 0x2800U);
        assert(AirportWCL::channelFromSpec(spec160) == 36U);

        const uint16_t spec40 = AirportWCL::encodeChannelSpec(6, false, 40, 8, true);
        assert((spec40 & 0xc000U) == 0x0000U);
        assert((spec40 & 0x3800U) == 0x1800U);
        assert(AirportWCL::channelFromSpec(spec40) == 6U);

        const uint16_t spec20 = AirportWCL::encodeChannelSpec(36, true, 20, 36);
        assert((spec20 & 0x3800U) == 0x1000U);
        assert(AirportWCL::channelFromSpec(spec20) == 36U);

        assert(AirportWCL::awdlAwStartRole(false) == 1U);
        assert(AirportWCL::awdlAwStartRole(true) == 2U);
    }

    puts("WCL link datapath (0x4c, IOLinkActiveCount medium/speed, 80MHz channelSpec, AW_START role): passed");
    return 0;
}
