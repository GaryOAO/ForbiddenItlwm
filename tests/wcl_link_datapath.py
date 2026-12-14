#!/usr/bin/env python3
"""Exercise production WCL port authorization dedup/clear and 11n link speed resolution.

Extracts real production methods from ForbiddenItlwm/WCL/WCL.cpp,
ForbiddenItlwm/AirportItlwmV2.cpp, and itl80211/openbsd/net80211/ieee80211.c
and runs them under ASan/UBSan for both Tahoe and Sequoia targets.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
wcl_src = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()
v2_src = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
ieee_c = (root / "itl80211/openbsd/net80211/ieee80211.c").read_text()


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


wcl_fns = "\n\n".join([
    extract_fn(wcl_src, "void AirportItlwmSkywalkInterface::resetWCLAssociation("),
    extract_fn(wcl_src, "void AirportItlwmSkywalkInterface::notifyWCLPortAuthorized("),
    extract_fn(wcl_src, "void AirportItlwmSkywalkInterface::handleWCLLink("),
    extract_fn(wcl_src, "IOReturn AirportItlwmSkywalkInterface::setWCL_LINK_STATE_UPDATE("),
])

deauth_start = wcl_src.index("case IEEE80211_EVT_STA_DEAUTH:")
deauth_end = wcl_src.index("default: break;", deauth_start)
deauth_case = wcl_src[deauth_start:deauth_end]

resolve_speed_fn = extract_fn(v2_src, "UInt64 AirportItlwm::resolveLinkSpeed()")

ht_table_start = ieee_c.index("const struct ieee80211_ht_rateset ieee80211_std_ratesets_11n[]")
ht_table_end = ieee_c.index("\n};", ht_table_start) + 3
ht_table = ieee_c[ht_table_start:ht_table_end]

program = r"""
#include <WCL.hpp>
#include <ItlLinkMedium.hpp>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

using UInt64 = uint64_t;
using IOReturn = int;
using IOSkywalkNetworkInterface = void;
struct ether_addr { uint8_t octet[6]; };
struct apple80211_wcl_update_link_state { uint8_t bytes[32]; };

constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnBadArgument = -4;
constexpr IOReturn kIOReturnOffline = -9;
constexpr int kIO80211NetworkLinkDown = 0;
constexpr int kIO80211NetworkLinkUp = 1;
static const int kOSBooleanFalse = 0;
#define __MAC_15_2 150200
#define __MAC_26_0 260000
#define explicit_bzero(p, n) memset((p), 0, (n))
#define bzero(p, n) memset((p), 0, (n))

enum {
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_F_PSK = 1 << 22,
    IEEE80211_F_DESBSSID = 1 << 11,
    IEEE80211_NODE_HE = 1 << 20,
    IEEE80211_MODE_AUTO = 0,
    IEEE80211_MODE_11N = 4,
    IEEE80211_MODE_11AC = 5,
    IEEE80211_CHAN_WIDTH_20 = 20,
    IEEE80211_CHAN_WIDTH_40 = 40,
    IEEE80211_CHAN_WIDTH_80 = 80,
    IEEE80211_CHAN_WIDTH_80P80 = 81,
    IEEE80211_CHAN_WIDTH_160 = 160,
    IEEE80211_HT_RATESET_MIMO4_SGI = 7,
    IEEE80211_HT_NUM_RATESETS = 16,
    IEEE80211_VHT_NUM_RATESETS = 16,
    IEEE80211_RATE_VAL = 0x7f,
    IEEE80211_EVT_STA_DEAUTH = 2,
};

struct ieee80211_rateset {
    uint8_t rs_nrates = 0;
    uint8_t rs_rates[16] = {};
};
struct ieee80211_ht_rateset {
    unsigned nrates;
    unsigned rates[8];
    unsigned mask;
    unsigned low;
    unsigned high;
    unsigned sgi;
};
struct ieee80211_vht_rateset {
    unsigned nrates;
    unsigned rates[10];
};
// HT_TABLE
static const struct ieee80211_vht_rateset ieee80211_std_ratesets_11ac[IEEE80211_VHT_NUM_RATESETS] = {};

struct ieee80211_node {
    uint8_t ni_bssid[6] = {};
    uint32_t ni_flags = 0;
    uint32_t ni_he_txrate_kbps = 0;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20;
    int ni_txmcs = 0;
    int ni_txrate = 0;
    bool sgi = false;
    struct ieee80211_rateset ni_rates;
};
static bool ieee80211_node_supports_sgi(struct ieee80211_node *ni) { return ni->sgi; }

struct ieee80211com {
    uint32_t ic_flags = 0;
    uint16_t ic_curmode = IEEE80211_MODE_11N;
    struct ieee80211_node *ic_bss = nullptr;
    uint8_t ic_psk[32] = {};
    uint8_t ic_des_esslen = 0;
    uint8_t ic_des_essid[32] = {};
    uint16_t ic_deauth_reason = 0;
    bool ic_wcl_enterprise = false;
    bool ic_wcl_join_requested = false;
    unsigned ic_wcl_join_channel = 0;
    unsigned ic_wcl_scan_preempt = 0;
};

static void ieee80211_disable_rsn(struct ieee80211com *) {}
static void ieee80211_disable_wep(struct ieee80211com *) {}

struct DriverInfoMock {
    int getTxNSS() { return 2; }
};
struct HalServiceMock {
    struct ieee80211com *ic = nullptr;
    DriverInfoMock info;
    explicit HalServiceMock(struct ieee80211com *c) : ic(c) {}
    struct ieee80211com *get80211Controller() { return ic; }
    DriverInfoMock *getDriverInfo() { return &info; }
};

class IO80211InfraInterface {
public:
    static int g_super_calls;
    static IOReturn setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state *) {
        ++g_super_calls;
        return kIOReturnSuccess;
    }
};
int IO80211InfraInterface::g_super_calls = 0;

static IOReturn itlReportLinkQuality(IOSkywalkNetworkInterface *, unsigned int) { return kIOReturnSuccess; }

struct PostedEvent {
    uint32_t id;
    std::vector<uint8_t> data;
};

class AirportItlwmSkywalkInterface {
public:
    HalServiceMock *fHalService = nullptr;
    bool wclStopping = false;
    bool portAuthorized = false;
    bool wclPortAuthorizedNotified = false;
    bool wclScanAbortPending = false;
    bool wclBssValid = false;
    bool wclLinkIndicated = false;
    bool joinPending = false;
    bool assocNotified = false;
    bool firstBeaconNotified = false;
    bool wclFirstBeaconHeld = false;
    bool earlyBssidPending = false;
    uint32_t wclAssociatedBeacons = 0;
    int32_t wclLinkQualityReported = 0;
    uint64_t wclLqmLastPostNs = 0;
    uint8_t joinBSSID[6] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60};
    int currentLinkState = kIO80211NetworkLinkDown;
    bool apAddrSet = false;
    int rsnDoneProp = 1;
    std::vector<PostedEvent> posted;

    void wclPost(uint32_t id, const void *buf, unsigned long len, bool) {
        PostedEvent e{id, {}};
        if (buf && len) {
            e.data.resize(len);
            memcpy(e.data.data(), buf, len);
        }
        posted.push_back(std::move(e));
    }
    void updateWCLLinkQuality(bool) {}
    void clearWCLPMKSA() {}
    void finishWCLJoin(uint16_t, uint16_t, IOReturn) { joinPending = false; }
    void setCurrentApAddress(ether_addr *addr) { apAddrSet = (addr != nullptr); }
    void setLinkState(int s, int, bool, uint32_t) { currentLinkState = s; }
    void setProperty(const char *, int val) { rsnDoneProp = val; }

    void resetWCLAssociation();
    void notifyWCLPortAuthorized(bool rekey);
    void handleWCLLink(bool up);
    IOReturn setWCL_LINK_STATE_UPDATE(apple80211_wcl_update_link_state *data);
    void handleDeauthEvent() {
        ieee80211com *ic = fHalService->get80211Controller();
        switch (IEEE80211_EVT_STA_DEAUTH) {
        // DEAUTH_CASE
        default: break;
        }
    }
};

// WCL_FNS

class AirportItlwm {
public:
    HalServiceMock *fHalService = nullptr;
    UInt64 resolveLinkSpeed() const;
};

// RESOLVE_SPEED_FN

static struct AirportWCL::SupplicantEvent unpack4c(const PostedEvent &e) {
    assert(e.id == AirportWCL::SupplicantEvent);
    assert(e.data.size() == sizeof(struct AirportWCL::SupplicantEvent));
    struct AirportWCL::SupplicantEvent ev{};
    memcpy(&ev, e.data.data(), sizeof(ev));
    return ev;
}

int main() {
    // 1. Initial vs rekey 0x4c dedup + open/stopping guards.
    {
        ieee80211com ic{};
        HalServiceMock hal{&ic};
        AirportItlwmSkywalkInterface wcl;
        wcl.fHalService = &hal;

        // Open network: 0 events
        ic.ic_flags = 0;
        wcl.notifyWCLPortAuthorized(false);
        wcl.notifyWCLPortAuthorized(true);
        assert(wcl.posted.empty() && !wcl.wclPortAuthorizedNotified);

        // RSN personal: initial posts once, duplicate non-rekey suppressed, rekey posts 0xe0822c15
        ic.ic_flags = IEEE80211_F_RSNON;
        ic.ic_wcl_enterprise = false;
        wcl.notifyWCLPortAuthorized(false);
        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.posted.size() == 1);
        auto ev0 = unpack4c(wcl.posted[0]);
        assert(ev0.status == 0xe0820406u && ev0.reason == 0xe0822c00u && ev0.mode == 1u);

        wcl.notifyWCLPortAuthorized(true);
        assert(wcl.posted.size() == 2);
        auto ev1 = unpack4c(wcl.posted[1]);
        assert(ev1.status == 0xe0820406u && ev1.reason == 0xe0822c15u && ev1.mode == 1u);

        // Stopping suppresses
        wcl.wclStopping = true;
        wcl.notifyWCLPortAuthorized(true);
        assert(wcl.posted.size() == 2);
    }

    // 2. Link-down clearing in setWCL_LINK_STATE_UPDATE (both __MAC_15_2 and Tahoe #else).
    {
        ieee80211com ic{};
        ic.ic_flags = IEEE80211_F_RSNON;
        HalServiceMock hal{&ic};
        AirportItlwmSkywalkInterface wcl;
        wcl.fHalService = &hal;

        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.wclPortAuthorizedNotified && wcl.posted.size() == 1);

        // Link UP update must NOT clear wclPortAuthorizedNotified
        apple80211_wcl_update_link_state up{};
        up.bytes[6] = 1;
        up.bytes[7] = 1;
        up.bytes[8] = 1;
        assert(wcl.setWCL_LINK_STATE_UPDATE(&up) == kIOReturnSuccess);
        assert(wcl.wclPortAuthorizedNotified);
        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.posted.size() == 1);

        // Link DOWN update (bytes[6] == 0) MUST clear wclPortAuthorizedNotified
        apple80211_wcl_update_link_state down{};
        down.bytes[6] = 0;
        assert(wcl.setWCL_LINK_STATE_UPDATE(&down) == kIOReturnSuccess);
        assert(!wcl.wclPortAuthorizedNotified);

        // Subsequent join can notify initial 0x4c again
        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.posted.size() == 2);
        assert(unpack4c(wcl.posted[1]).reason == 0xe0822c00u);
    }

    // 3. Deauth event and resetWCLAssociation() clear wclPortAuthorizedNotified.
    {
        ieee80211com ic{};
        ieee80211_node bss{};
        ic.ic_bss = &bss;
        ic.ic_flags = IEEE80211_F_RSNON;
        HalServiceMock hal{&ic};
        AirportItlwmSkywalkInterface wcl;
        wcl.fHalService = &hal;

        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.wclPortAuthorizedNotified);
        wcl.resetWCLAssociation();
        assert(!wcl.wclPortAuthorizedNotified);

        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.wclPortAuthorizedNotified && wcl.posted.size() == 2);
        wcl.handleDeauthEvent();
        assert(!wcl.wclPortAuthorizedNotified);
        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.posted.size() == 3);
    }

    // 4. handleWCLLink(false) resets association and clears wclPortAuthorizedNotified.
    {
        ieee80211com ic{};
        ic.ic_flags = IEEE80211_F_RSNON;
        HalServiceMock hal{&ic};
        AirportItlwmSkywalkInterface wcl;
        wcl.fHalService = &hal;
        wcl.wclLinkIndicated = true;
        wcl.notifyWCLPortAuthorized(false);
        assert(wcl.wclPortAuthorizedNotified);
        wcl.handleWCLLink(false);
        assert(!wcl.wclPortAuthorizedNotified && !wcl.portAuthorized && !wcl.wclLinkIndicated);
    }

    // 5. AirportItlwm::resolveLinkSpeed 11n MCS 0..23 across 20/40 MHz and SGI 0/1.
    {
        ieee80211_node ni{};
        ieee80211com ic{};
        ic.ic_curmode = IEEE80211_MODE_11N;
        ic.ic_bss = &ni;
        HalServiceMock hal{&ic};
        AirportItlwm drv;
        drv.fHalService = &hal;

        for (int width : {IEEE80211_CHAN_WIDTH_20, IEEE80211_CHAN_WIDTH_40}) {
            for (int gi : {0, 1}) {
                for (int mcs = 0; mcs < 24; ++mcs) {
                    ni.ni_chw = uint8_t(width);
                    ni.sgi = (gi != 0);
                    ni.ni_txmcs = mcs;
                    uint64_t expected = 0;
                    const int lo = width == IEEE80211_CHAN_WIDTH_20 ? 0 : 8;
                    const int hi = width == IEEE80211_CHAN_WIDTH_20 ? 8 : 16;
                    for (int i = lo; i < hi; ++i) {
                        const auto &row = ieee80211_std_ratesets_11n[i];
                        if (row.sgi == unsigned(gi) && (row.mask & (1u << mcs)))
                            expected = row.rates[mcs - row.low] * 500000ULL;
                    }
                    assert(expected != 0);
                    assert(drv.resolveLinkSpeed() == expected);
                }
            }
        }
    }

    puts("WCL link datapath (0x4c dedup/clear + 11n resolveLinkSpeed): passed (ASan/UBSan)");
    return 0;
}
"""

program = (
    program
    .replace("// HT_TABLE", ht_table)
    .replace("// WCL_FNS", wcl_fns)
    .replace("// DEAUTH_CASE", deauth_case)
    .replace("// RESOLVE_SPEED_FN", resolve_speed_fn)
)

with tempfile.TemporaryDirectory(prefix="wcl-link-datapath-") as d:
    cpp = Path(d) / "test.cpp"
    cpp.write_text(program)
    for target, macro in (("tahoe", "__MAC_26_0"), ("sequoia", "__MAC_15_2")):
        exe = Path(d) / target
        subprocess.run([
            "xcrun", "clang++", "-std=c++14",
            "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-unused-function",
            f"-D__IO80211_TARGET={macro}",
            "-I" + str(root / "include"),
            "-I" + str(root / "ForbiddenItlwm" / "WCL"),
            "-fsanitize=address,undefined",
            str(cpp), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)
