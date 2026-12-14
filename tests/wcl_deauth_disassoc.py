"""Exercise production ieee80211_recv_deauth / ieee80211_recv_disassoc validation and WCL teardown.

Extracts the real net80211 management handlers and WCL deauth/link-down cleanup blocks and runs them
under ASan/UBSan in both AIRPORT_WCL and non-WCL builds.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
input_src = (root / "itl80211/openbsd/net80211/ieee80211_input.c").read_text()
wcl_src = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()


def extract_c_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


deauth_fn = extract_c_fn(input_src, "void\nieee80211_recv_deauth(")
disassoc_fn = extract_c_fn(input_src, "void\nieee80211_recv_disassoc(")
wcl_link_fn = extract_c_fn(wcl_src, "void AirportItlwmSkywalkInterface::resetWCLAssociation(") + "\n" + extract_c_fn(wcl_src, "void AirportItlwmSkywalkInterface::handleWCLLink(")
deauth_case_start = wcl_src.index("case IEEE80211_EVT_STA_DEAUTH: {")
deauth_case = extract_c_fn(wcl_src[deauth_case_start:], "case IEEE80211_EVT_STA_DEAUTH:")

program = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <vector>

using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using IOReturn = int;

#define IEEE80211_STA_ONLY 1
static inline void swallowLog(...) {}
#define XYLog(...) swallowLog(__VA_ARGS__)
#define DPRINTF(x) ((void)0)
#define LE_READ_2(p) (uint16_t((p)[0]) | (uint16_t((p)[1]) << 8))
#define IEEE80211_ADDR_EQ(a, b) (memcmp((a), (b), 6) == 0)
#define IEEE80211_IS_MULTICAST(a) (((a)[0] & 0x01) != 0)
#define mtod(m, t) reinterpret_cast<t>((m)->data)
#define explicit_bzero(p, n) memset((p), 0, (n))

enum {
    IEEE80211_M_STA = 1,
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
    IEEE80211_F_BGSCAN = 1 << 0,
    IEEE80211_F_DISABLE_BG_AUTO_CONNECT = 1 << 1,
    IEEE80211_F_STAYAUTH = 1 << 2,
    IEEE80211_F_PSK = 1 << 3,
    IEEE80211_F_DESBSSID = 1 << 4,
    IEEE80211_FC0_SUBTYPE_DISASSOC = 0xa0,
    IEEE80211_FC0_SUBTYPE_AUTH = 0xb0,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_EVT_STA_DEAUTH = 2,
};

struct Mbuf {
    uint8_t *data;
    size_t len;
};
using mbuf_t = Mbuf *;
static size_t mbuf_len(mbuf_t m) { return m->len; }

struct ieee80211_frame {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
};

struct ieee80211_node {
    uint8_t ni_bssid[6] = {};
    int ni_fails = 0;
};

struct ieee80211_stats {
    uint32_t is_rx_deauth = 0;
    uint32_t is_rx_disassoc = 0;
    uint32_t is_rx_wrongbss = 0;
};

struct ieee80211com {
    int ic_opmode = IEEE80211_M_STA;
    int ic_state = IEEE80211_S_RUN;
    unsigned ic_flags = 0;
    unsigned ic_userflags = 0;
    uint16_t ic_deauth_reason = 0;
    uint8_t ic_myaddr[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    ieee80211_node *ic_bss = nullptr;
    ieee80211_stats ic_stats{};
    void (*ic_event_handler)(ieee80211com *, int, void *) = nullptr;
    bool ic_wcl_join_requested = false;
    bool ic_wcl_enterprise = false;
    unsigned ic_wcl_scan_preempt = 0;
    unsigned ic_wcl_join_channel = 0;
    uint8_t ic_psk[32] = {};
    unsigned ic_des_esslen = 0;
    uint8_t ic_des_essid[32] = {};
    unsigned rsnDisabled = 0;
    unsigned wepDisabled = 0;
    std::vector<std::pair<int, int>> transitions;
};

static int ieee80211_new_state(ieee80211com *ic, int nstate, int arg) {
    ic->transitions.push_back({nstate, arg});
    ic->ic_state = nstate;
    return 0;
}
#ifdef AIRPORT_WCL
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnOffline = -1;
static void ieee80211_disable_rsn(ieee80211com *ic) { ++ic->rsnDisabled; }
static void ieee80211_disable_wep(ieee80211com *ic) { ++ic->wepDisabled; }
#endif

// DEAUTH_FN
// DISASSOC_FN

#ifdef AIRPORT_WCL
namespace AirportWCL {
enum EventId : uint32_t { LinkStatus = 1, FirstBeacon = 2, Deauth = 3, ConnectComplete = 4 };
struct LinkStatusEvent { uint8_t bssid[6]; uint8_t up; uint16_t reason; };
struct FirstBeaconEvent { struct { uint8_t bssid[6]; } peer; };
struct DeauthEvent { uint16_t reason; uint8_t bssid[6]; };
static bool zeroAddress(const uint8_t a[6]) {
    static const uint8_t z[6] = {};
    return memcmp(a, z, 6) == 0;
}
template <typename F>
static void resetLinkQuality(int32_t &reported, F &&fn) {
    reported = 0;
    fn(0);
}
}  // namespace AirportWCL

class IOSkywalkNetworkInterface {};
static void itlReportLinkQuality(IOSkywalkNetworkInterface *, uint32_t) {}

struct HalService {
    ieee80211com *ic = nullptr;
    ieee80211com *get80211Controller() { return ic; }
};

class AirportItlwmSkywalkInterface : public IOSkywalkNetworkInterface {
public:
    HalService *fHalService = nullptr;
    bool wclStopping = false;
    bool portAuthorized = false;
    bool wclPortAuthorizedNotified = false;
    bool wclScanAbortPending = false;
    bool wclFirstBeaconHeld = false;
    bool firstBeaconNotified = false;
    bool wclLinkIndicated = false;
    bool wclBssValid = false;
    bool joinPending = false;
    bool assocNotified = false;
    bool earlyBssidPending = false;
    uint32_t wclAssociatedBeacons = 0;
    uint64_t wclLqmLastPostNs = 0;
    int32_t wclLinkQualityReported = 100;
    uint8_t joinBSSID[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    unsigned pmksaCleared = 0;
    unsigned deauthPosted = 0;
    unsigned linkDownPosted = 0;
    unsigned joinFinished = 0;
    uint16_t lastDeauthReason = 0;
    uint8_t lastDeauthBssid[6] = {};

    void wclPost(uint32_t id, const void *buf, size_t, bool) {
        if (id == AirportWCL::Deauth) {
            ++deauthPosted;
            const auto *ev = static_cast<const AirportWCL::DeauthEvent *>(buf);
            lastDeauthReason = ev->reason;
            memcpy(lastDeauthBssid, ev->bssid, 6);
        } else if (id == AirportWCL::LinkStatus) {
            const auto *ev = static_cast<const AirportWCL::LinkStatusEvent *>(buf);
            if (!ev->up) ++linkDownPosted;
        }
    }
    void updateWCLLinkQuality(bool) {}
    void clearWCLPMKSA() { ++pmksaCleared; }
    bool inDhcpGraceWindow() { return false; }
    void startDhcpGraceWindow() {}
    void clearDhcpGraceWindow() {}
    void finishWCLJoin(uint16_t status, uint16_t, IOReturn) {
        if (!joinPending) return;
        joinPending = false;
        ++joinFinished;
        if (status) {
            portAuthorized = false;
            ieee80211com *ic = fHalService->get80211Controller();
            ic->ic_wcl_join_requested = false;
            clearWCLPMKSA();
            ic->ic_wcl_enterprise = false;
            explicit_bzero(ic->ic_psk, sizeof(ic->ic_psk));
        }
    }
    void resetWCLAssociation();
    void handleWCLLink(bool up);
    void handleDeauthEvent(ieee80211com *ic) {
        switch (IEEE80211_EVT_STA_DEAUTH) {
        // WCL_DEAUTH_CASE
        }
    }
};

// WCL_LINK_FN

static AirportItlwmSkywalkInterface *gWcl = nullptr;
static void onWclEvent(ieee80211com *ic, int code, void *) {
    if (code == IEEE80211_EVT_STA_DEAUTH && gWcl)
        gWcl->handleDeauthEvent(ic);
}
#endif

static void buildMgmt(uint8_t (&buf)[26], uint8_t subtype, const uint8_t a1[6],
                      const uint8_t a2[6], const uint8_t a3[6], uint16_t reason) {
    memset(buf, 0, sizeof(buf));
    buf[0] = subtype;
    memcpy(buf + 4, a1, 6);
    memcpy(buf + 10, a2, 6);
    memcpy(buf + 16, a3, 6);
    buf[24] = uint8_t(reason & 0xff);
    buf[25] = uint8_t(reason >> 8);
}

int main() {
    const uint8_t ourBssid[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    const uint8_t otherBssid[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x61};
    const uint8_t otherSta[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
    const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

    ieee80211_node bss{};
    memcpy(bss.ni_bssid, ourBssid, 6);
    ieee80211com ic{};
    ic.ic_bss = &bss;

    // 1. Off-BSS and other-STA unicast Deauth/Disassoc frames must be ignored.
    uint8_t raw[26];
    Mbuf m{raw, sizeof(raw)};
    for (uint8_t sub : {uint8_t(IEEE80211_FC0_SUBTYPE_DEAUTH), uint8_t(IEEE80211_FC0_SUBTYPE_DISASSOC)}) {
        ic = ieee80211com{};
        ic.ic_bss = &bss;
        ic.ic_state = IEEE80211_S_RUN;
        // Wrong SA (addr2)
        buildMgmt(raw, sub, ic.ic_myaddr, otherBssid, ourBssid, 7);
        if (sub == IEEE80211_FC0_SUBTYPE_DEAUTH) ieee80211_recv_deauth(&ic, &m, &bss);
        else ieee80211_recv_disassoc(&ic, &m, &bss);
        assert(ic.ic_state == IEEE80211_S_RUN && ic.transitions.empty() && ic.ic_stats.is_rx_wrongbss == 1);

        // Wrong BSSID (addr3) even on broadcast RA
        buildMgmt(raw, sub, bcast, ourBssid, otherBssid, 7);
        if (sub == IEEE80211_FC0_SUBTYPE_DEAUTH) ieee80211_recv_deauth(&ic, &m, &bss);
        else ieee80211_recv_disassoc(&ic, &m, &bss);
        assert(ic.ic_state == IEEE80211_S_RUN && ic.transitions.empty() && ic.ic_stats.is_rx_wrongbss == 2);

        // Unicast addressed to another STA in our own BSS
        buildMgmt(raw, sub, otherSta, ourBssid, ourBssid, 7);
        if (sub == IEEE80211_FC0_SUBTYPE_DEAUTH) ieee80211_recv_deauth(&ic, &m, &bss);
        else ieee80211_recv_disassoc(&ic, &m, &bss);
        assert(ic.ic_state == IEEE80211_S_RUN && ic.transitions.empty());
    }

    // 2. Pre-AUTH deauth and pre-ASSOC disassoc are ignored.
    ic = ieee80211com{};
    ic.ic_bss = &bss;
    ic.ic_state = IEEE80211_S_SCAN;
    buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DEAUTH, ic.ic_myaddr, ourBssid, ourBssid, 3);
    ieee80211_recv_deauth(&ic, &m, &bss);
    assert(ic.ic_state == IEEE80211_S_SCAN && ic.transitions.empty());

    ic.ic_state = IEEE80211_S_AUTH;
    buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DISASSOC, ic.ic_myaddr, ourBssid, ourBssid, 8);
    ieee80211_recv_disassoc(&ic, &m, &bss);
    assert(ic.ic_state == IEEE80211_S_AUTH && ic.transitions.empty());

#ifdef AIRPORT_WCL
    // 3. WCL established link (joinPending == false): both Deauth and Disassoc transition to S_SCAN
    //    and clear ic_wcl_join_requested + credentials so net80211 cannot zombie-rejoin into S_RUN.
    for (uint8_t sub : {uint8_t(IEEE80211_FC0_SUBTYPE_DEAUTH), uint8_t(IEEE80211_FC0_SUBTYPE_DISASSOC)}) {
        ic = ieee80211com{};
        ic.ic_bss = &bss;
        ic.ic_state = IEEE80211_S_RUN;
        ic.ic_event_handler = onWclEvent;
        ic.ic_wcl_join_requested = true;
        ic.ic_wcl_enterprise = true;
        ic.ic_flags = IEEE80211_F_PSK | IEEE80211_F_DESBSSID;
        ic.ic_psk[0] = 0x42;
        ic.ic_des_esslen = 4;
        memcpy(ic.ic_des_essid, "test", 4);

        HalService hal{&ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        memcpy(wcl.joinBSSID, ourBssid, 6);
        wcl.joinPending = false;
        wcl.portAuthorized = true;
        wcl.wclLinkIndicated = true;
        wcl.assocNotified = true;
        wcl.firstBeaconNotified = true;
        wcl.wclBssValid = true;
        wcl.wclAssociatedBeacons = 12;
        gWcl = &wcl;

        buildMgmt(raw, sub, sub == IEEE80211_FC0_SUBTYPE_DEAUTH ? ic.ic_myaddr : bcast, ourBssid, ourBssid, 6);
        if (sub == IEEE80211_FC0_SUBTYPE_DEAUTH) ieee80211_recv_deauth(&ic, &m, &bss);
        else ieee80211_recv_disassoc(&ic, &m, &bss);

        assert(ic.ic_state == IEEE80211_S_SCAN);
        assert(ic.transitions.size() == 1 && ic.transitions[0].first == IEEE80211_S_SCAN);
        assert(!ic.ic_wcl_join_requested && !ic.ic_wcl_enterprise);
        assert((ic.ic_flags & (IEEE80211_F_PSK | IEEE80211_F_DESBSSID)) == 0);
        assert(ic.ic_psk[0] == 0 && ic.ic_des_esslen == 0 && ic.ic_des_essid[0] == 0);
        assert(wcl.deauthPosted == 1 && wcl.lastDeauthReason == 6);
        assert(memcmp(wcl.lastDeauthBssid, ourBssid, 6) == 0);
        assert(!wcl.portAuthorized && !wcl.assocNotified && !wcl.firstBeaconNotified && !wcl.wclBssValid);

        // And subsequent link-down posts LinkStatus(up=0) with joinBSSID preserved.
        wcl.handleWCLLink(false);
        assert(wcl.linkDownPosted == 1 && !wcl.wclLinkIndicated);
        gWcl = nullptr;
    }

    // A late link-down from the previous network must leave a pending join intact.
    {
        ic = ieee80211com{};
        HalService hal{&ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.joinPending = wcl.wclLinkIndicated = ic.ic_wcl_join_requested = true;
        ic.ic_psk[0] = 0x55;
        ic.ic_des_esslen = 3;
        wcl.handleWCLLink(false);
        wcl.handleWCLLink(false);
        assert(wcl.linkDownPosted == 1 && wcl.joinPending && ic.ic_wcl_join_requested);
        assert(ic.ic_psk[0] == 0x55 && ic.ic_des_esslen == 3 && !wcl.pmksaCleared);
    }

    // 4. Beacon-miss link-down (no Deauth frame) also clears ic_wcl_join_requested when !joinPending.
    {
        ic = ieee80211com{};
        ic.ic_bss = &bss;
        ic.ic_state = IEEE80211_S_SCAN;
        ic.ic_wcl_join_requested = true;
        ic.ic_flags = IEEE80211_F_PSK | IEEE80211_F_DESBSSID;
        ic.ic_psk[0] = 0x77;
        ic.ic_des_esslen = 4;
        memcpy(ic.ic_des_essid, "test", 4);

        HalService hal{&ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.joinPending = false;
        wcl.wclLinkIndicated = true;
        wcl.portAuthorized = true;
        wcl.handleWCLLink(false);
        assert(wcl.linkDownPosted == 1 && !ic.ic_wcl_join_requested);
        assert((ic.ic_flags & (IEEE80211_F_PSK | IEEE80211_F_DESBSSID)) == 0);
        assert(ic.ic_psk[0] == 0 && ic.ic_des_esslen == 0);
    }

    // 5. [P2-5] Wake-from-sleep stale-session Deauth/Disassoc in S_AUTH / S_ASSOC retries boundedly
    //    without aborting the WCL join, and fails cleanly to S_SCAN once retries are exhausted.
    {
        for (int initialState : {int(IEEE80211_S_AUTH), int(IEEE80211_S_ASSOC)}) {
            bss = ieee80211_node{};
            memcpy(bss.ni_bssid, ourBssid, 6);
            ic = ieee80211com{};
            ic.ic_bss = &bss;
            ic.ic_state = initialState;
            ic.ic_event_handler = onWclEvent;
            ic.ic_wcl_join_requested = true;
            ic.ic_flags = IEEE80211_F_PSK | IEEE80211_F_DESBSSID;
            ic.ic_psk[0] = 0x99;
            ic.ic_des_esslen = 4;
            memcpy(ic.ic_des_essid, "wake", 4);

            HalService hal{&ic};
            AirportItlwmSkywalkInterface wcl{};
            wcl.fHalService = &hal;
            memcpy(wcl.joinBSSID, ourBssid, 6);
            wcl.joinPending = true;
            gWcl = &wcl;

            buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DEAUTH, ic.ic_myaddr, ourBssid, ourBssid, 7);
            for (int attempt = 1; attempt <= 3; ++attempt) {
                ic.ic_state = initialState;
                ieee80211_recv_deauth(&ic, &m, &bss);
                assert(bss.ni_fails == attempt);
                assert(ic.ic_state == IEEE80211_S_AUTH);
                assert(ic.transitions.back().first == IEEE80211_S_AUTH);
                assert(ic.transitions.back().second == IEEE80211_FC0_SUBTYPE_AUTH);
                assert(wcl.joinPending && ic.ic_wcl_join_requested);
                assert(wcl.joinFinished == 0 && wcl.deauthPosted == 0);
                assert(ic.ic_psk[0] == 0x99 && ic.ic_des_esslen == 4);
            }

            // 4th deauth exhausts retries -> emits EVT_STA_DEAUTH -> S_SCAN, finishes join, resets association.
            ic.ic_state = initialState;
            ieee80211_recv_deauth(&ic, &m, &bss);
            assert(ic.ic_state == IEEE80211_S_SCAN);
            assert(ic.transitions.back().first == IEEE80211_S_SCAN);
            assert(!wcl.joinPending && wcl.joinFinished == 1 && !ic.ic_wcl_join_requested);
            assert(wcl.deauthPosted == 0);
            assert(ic.ic_psk[0] == 0 && ic.ic_des_esslen == 0);
            gWcl = nullptr;
        }

        // Disassoc in S_ASSOC also retries via S_AUTH up to 3 times before aborting to S_SCAN.
        bss = ieee80211_node{};
        memcpy(bss.ni_bssid, ourBssid, 6);
        ic = ieee80211com{};
        ic.ic_bss = &bss;
        ic.ic_state = IEEE80211_S_ASSOC;
        ic.ic_event_handler = onWclEvent;
        ic.ic_wcl_join_requested = true;
        ic.ic_flags = IEEE80211_F_PSK | IEEE80211_F_DESBSSID;
        ic.ic_psk[0] = 0xaa;
        ic.ic_des_esslen = 4;
        memcpy(ic.ic_des_essid, "wake", 4);

        HalService hal{&ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        memcpy(wcl.joinBSSID, ourBssid, 6);
        wcl.joinPending = true;
        gWcl = &wcl;

        buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DISASSOC, ic.ic_myaddr, ourBssid, ourBssid, 8);
        for (int attempt = 1; attempt <= 3; ++attempt) {
            ic.ic_state = IEEE80211_S_ASSOC;
            ieee80211_recv_disassoc(&ic, &m, &bss);
            assert(bss.ni_fails == attempt);
            assert(ic.ic_state == IEEE80211_S_AUTH);
            assert(ic.transitions.back().first == IEEE80211_S_AUTH);
            assert(ic.transitions.back().second == IEEE80211_FC0_SUBTYPE_AUTH);
            assert(wcl.joinPending && ic.ic_wcl_join_requested && wcl.joinFinished == 0);
        }
        ic.ic_state = IEEE80211_S_ASSOC;
        ieee80211_recv_disassoc(&ic, &m, &bss);
        assert(ic.ic_state == IEEE80211_S_SCAN);
        assert(!wcl.joinPending && wcl.joinFinished == 1 && !ic.ic_wcl_join_requested);
        assert(wcl.deauthPosted == 0 && ic.ic_psk[0] == 0 && ic.ic_des_esslen == 0);
        gWcl = nullptr;

        // Deauth in S_AUTH after leaveWCLNetwork cleared ic_wcl_join_requested must not retry.
        bss = ieee80211_node{};
        memcpy(bss.ni_bssid, ourBssid, 6);
        ic = ieee80211com{};
        ic.ic_bss = &bss;
        ic.ic_state = IEEE80211_S_AUTH;
        ic.ic_event_handler = onWclEvent;
        ic.ic_wcl_join_requested = false;
        wcl = AirportItlwmSkywalkInterface{};
        wcl.fHalService = &hal;
        gWcl = &wcl;
        buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DEAUTH, ic.ic_myaddr, ourBssid, ourBssid, 3);
        ieee80211_recv_deauth(&ic, &m, &bss);
        assert(ic.ic_state == IEEE80211_S_SCAN);
        assert(bss.ni_fails == 0);
        gWcl = nullptr;
    }
#else
    // Non-WCL builds keep OpenBSD's S_AUTH / S_ASSOC transitions on valid frames from our BSS.
    ic = ieee80211com{};
    ic.ic_bss = &bss;
    ic.ic_state = IEEE80211_S_RUN;
    buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DEAUTH, ic.ic_myaddr, ourBssid, ourBssid, 2);
    ieee80211_recv_deauth(&ic, &m, &bss);
    assert(ic.ic_state == IEEE80211_S_AUTH);

    ic.ic_state = IEEE80211_S_RUN;
    buildMgmt(raw, IEEE80211_FC0_SUBTYPE_DISASSOC, ic.ic_myaddr, ourBssid, ourBssid, 8);
    ieee80211_recv_disassoc(&ic, &m, &bss);
    assert(ic.ic_state == IEEE80211_S_ASSOC);
#endif
    puts("WCL deauth/disassoc BSSID/RA validation and teardown: passed (ASan/UBSan; host fixture)");
    return 0;
}
"""

program = (
    program.replace("// DEAUTH_FN", deauth_fn)
    .replace("// DISASSOC_FN", disassoc_fn)
    .replace("// WCL_DEAUTH_CASE", deauth_case)
    .replace("// WCL_LINK_FN", wcl_link_fn)
)

with tempfile.TemporaryDirectory(prefix="wcl-deauth-disassoc-") as directory:
    src = Path(directory) / "test.cpp"
    src.write_text(program)
    for mode in ("wcl", "non-wcl"):
        exe = Path(directory) / mode
        cmd = ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
               "-fsanitize=address,undefined"]
        if mode == "wcl":
            cmd.append("-DAIRPORT_WCL=1")
        subprocess.run(cmd + [str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
