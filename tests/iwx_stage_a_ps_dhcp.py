#!/usr/bin/env python3
"""Exercise Stage A power-save deferral, DHCP grace CAM gating, and PS promotion across iwx/iwm/iwn.

Extracts real production functions from hal_iwx/ItlIwx.cpp, hal_iwm/power.cpp, and hal_iwn/ItlIwn.cpp
and runs them under ASan/UBSan.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
iwx_reg = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()
iwm_pwr = (root / "itlwm/hal_iwm/power.cpp").read_text()
iwn_src = (root / "itlwm/hal_iwn/ItlIwn.cpp").read_text()
sky_src = (root / "ForbiddenItlwm/AirportItlwmSkywalkInterface.cpp").read_text()
wcl_src = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


pmgt_start = iwx_reg.index("static const struct iwx_pmgt")
pmgt_end = iwx_reg.index("};", pmgt_start) + 2
pmgt_block = iwx_reg[pmgt_start:pmgt_end]

iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_pslevel("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_effective_pslevel("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_run("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_try_promote_port_on_run("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_setkey_task("),
    extract_fn(iwx_src, "IOReturn ItlIwx::\nsetPowerSaveMode("),
    extract_fn(iwx_src, "void ItlIwx::\nsetDhcpGraceActive("),
])

iwm_fns = "\n\n".join([
    extract_fn(iwm_pwr, "static bool\niwm_ps_allowed("),
    extract_fn(iwm_pwr, "void ItlIwm::\niwm_power_build_cmd("),
    extract_fn(iwm_pwr, "int ItlIwm::\niwm_power_update_device("),
    extract_fn(iwm_pwr, "void ItlIwm::\niwm_power_task("),
    extract_fn(iwm_pwr, "IOReturn ItlIwm::\nsetPowerSaveMode("),
    extract_fn(iwm_pwr, "void ItlIwm::\nsetDhcpGraceActive("),
])

iwn_fns = "\n\n".join([
    extract_fn(iwn_src, "int ItlIwn::\niwn_set_pslevel("),
    extract_fn(iwn_src, "void ItlIwn::\niwn_apply_power_state("),
    extract_fn(iwn_src, "IOReturn ItlIwn::\nsetPowerSaveMode("),
    extract_fn(iwn_src, "void ItlIwn::\nsetDhcpGraceActive("),
])

sky_fns = "\n\n".join([
    extract_fn(sky_src, "bool AirportItlwmSkywalkInterface::refreshDhcpGraceWindow()"),
    extract_fn(sky_src, "bool AirportItlwmSkywalkInterface::inDhcpGraceWindow()"),
    extract_fn(sky_src, "void AirportItlwmSkywalkInterface::startDhcpGraceWindow()"),
    extract_fn(sky_src, "void AirportItlwmSkywalkInterface::clearDhcpGraceWindow()"),
])

# Verify P1-5 / P2-1 call sites in setGTK and WCL EVT_PORT_AUTHORIZED
assert "ni_port_valid = 1;" in sky_src and "startDhcpGraceWindow();" in extract_fn(sky_src, "void AirportItlwmSkywalkInterface::setGTK(")
port_auth_block = wcl_src[wcl_src.index("case IEEE80211_EVT_PORT_AUTHORIZED:"):wcl_src.index("case IEEE80211_EVT_STA_DEAUTH:")]
assert "startDhcpGraceWindow();" in port_auth_block

program = r"""
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/queue.h>
#include <vector>

using IOReturn = int;
using OSObject = void;
using pcireg_t = uint32_t;
using u_int = unsigned int;
using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using u_int32_t = uint32_t;

constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnError = -1;

#define __packed __attribute__((packed))
#define XYLog(...) ((void)0)
#define DPRINTF(x) ((void)0)
#define DEVNAME(sc) "dev0"
#define splassert(x) ((void)0)
#define splnet() 0
#define splx(s) ((void)(s))
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#define isset(a, i) (((a)[(i) / 8] & (1U << ((i) % 8))) != 0)
#define explicit_bzero(p, n) memset((p), 0, (n))
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define container_of(ptr, type, member) \
    (_Pragma("clang diagnostic push") _Pragma("clang diagnostic ignored \"-Winvalid-offsetof\"") \
     reinterpret_cast<type *>(reinterpret_cast<char *>(ptr) - offsetof(type, member)) \
     _Pragma("clang diagnostic pop"))

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};
enum ieee80211_opmode {
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 8,
};
enum ieee80211_cipher {
    IEEE80211_CIPHER_NONE = 0,
    IEEE80211_CIPHER_USEGROUP = 1,
    IEEE80211_CIPHER_CCMP = 8,
};

enum {
    IEEE80211_F_PMGTON = 0x00000400,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_C_TX_M4_ACK_WAIT = 0x00400000,
    IEEE80211_NODE_HT = 0x0001,
    IEEE80211_NODE_VHT = 0x0004,
    IEEE80211_NODE_HE = 0x0008,
    IEEE80211_NODE_TXRXPROT = 1 << 11,
    IEEE80211_CHAN_WIDTH_80P80 = 81,
    IEEE80211_CHAN_WIDTH_20 = 21,
    IEEE80211_PROTO_WPA = 1 << 1,
    IEEE80211_WEP_NKID = 4,
    IEEE80211_KEY_GROUP = 0x01,
    IEEE80211_EVT_PORT_AUTHORIZED = 10,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    LINK_STATE_UP = 1,
    IFF_RUNNING = 0x40,
};

#define IEEE80211_SEND_MGMT(ic, ni, sub, rsn) ((void)0)
#define IC2IFP(ic) (&(ic)->ic_ac.ac_if)

struct _ifnet {
    void *if_softc = nullptr;
    unsigned int if_flags = IFF_RUNNING;
};
struct arpcom { struct _ifnet ac_if; };
struct ieee80211_channel { uint16_t ic_freq = 5180; uint32_t ic_flags = 0; };
struct ieee80211_key { enum ieee80211_cipher k_cipher = IEEE80211_CIPHER_CCMP; u_int k_flags = 0; };
struct ieee80211_node {
    uint16_t ni_intval = 100;
    uint8_t ni_dtimperiod = 1;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20;
    uint32_t ni_flags = 0;
    int ni_port_valid = 0;
    int ni_assoc_fail = 0;
    u_int ni_rsnprotos = 0;
    enum ieee80211_cipher ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
    uint16_t ni_tx_key_pending_mask = 0;
    uint8_t ni_group_msg2_pending = 0;
    uint32_t ni_m4_gen = 0;
    uint8_t ni_m4_acked = 0;
    uint8_t ni_m4_wait_ticks = 0;
    int ni_txrate = 0;
    int ni_txmcs = 0;
    ieee80211_channel *ni_chan = nullptr;
};
struct ieee80211com {
    arpcom ic_ac;
    _ifnet ic_if;
    void *ic_softc = nullptr;
    enum ieee80211_opmode ic_opmode = IEEE80211_M_STA;
    enum ieee80211_state ic_state = IEEE80211_S_RUN;
    uint32_t ic_flags = IEEE80211_F_PMGTON;
    uint32_t ic_caps = 0;
    ieee80211_node *ic_bss = nullptr;
    ieee80211_key ic_nw_keys[IEEE80211_WEP_NKID] = {};
    enum ieee80211_cipher ic_rsngroupcipher = IEEE80211_CIPHER_NONE;
    void (*ic_event_handler)(ieee80211com *, int, void *) = nullptr;
    bool ic_he = false;
};

struct IOWorkLoop {
    bool in_gate = true;
    bool inGate() { return in_gate; }
};
struct IOCommandGate {
    IOWorkLoop *wl = nullptr;
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       void *a0 = nullptr, void *a1 = nullptr, void *a2 = nullptr, void *a3 = nullptr) {
        bool prev = wl->in_gate;
        wl->in_gate = true;
        IOReturn r = fn(nullptr, a0, a1, a2, a3);
        wl->in_gate = prev;
        return r;
    }
};

struct taskq {};
static taskq g_systq;
static taskq *const systq = &g_systq;
static int g_link_state = 0;
static void ieee80211_set_link_state(ieee80211com *, int s) { g_link_state = s; }
static int ieee80211_new_state(ieee80211com *ic, enum ieee80211_state s, int) { ic->ic_state = s; return 0; }
static int ieee80211_send_group_msg2(ieee80211com *, ieee80211_node *, const ieee80211_key *) { return 0; }

// ================= HAL IWX =================
namespace HalIwxTest {
enum {
    IWX_FLAG_MAC_ACTIVE = 1 << 0,
    IWX_FLAG_STA_ACTIVE = 1 << 1,
    IWX_FLAG_SHUTDOWN = 1 << 2,
    IWX_FLAG_HW_ERR = 1 << 3,
    IWX_FLAG_RFKILL = 1 << 4,
    IWX_FLAG_TE_ACTIVE = 1 << 5,
    IWX_FLAG_FW_ERR = 1 << 6,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_SF_FULL_ON = 1,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 1,
    IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA = 2,
    IWX_POWER_TABLE_CMD = 0x77,
    IWX_MAC_PM_POWER_TABLE = 0xa9,
    IWX_NDTIMRANGES = 3,
    IWX_NPOWERLEVELS = 6,
    IWX_POWER_KEEP_ALIVE_PERIOD_SEC = 25,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK = 1 << 0,
    IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK = 1 << 1,
    IWX_POWER_FLAGS_SKIP_OVER_DTIM_MSK = 1 << 2,
    IWX_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK = 1 << 0,
};
static int itlPsBootMode = -1;
static int itlPsLevel = 3;
struct iwx_device_power_cmd { uint16_t flags; uint16_t reserved; } __packed;
struct iwx_mac_power_cmd {
    uint32_t id_and_color;
    uint16_t flags;
    uint16_t keep_alive_seconds;
    uint32_t rx_data_timeout;
    uint32_t tx_data_timeout;
    uint32_t rx_data_timeout_uapsd;
    uint32_t tx_data_timeout_uapsd;
    uint8_t lprx_rssi_threshold;
    uint8_t skip_dtim_periods;
    uint16_t snooze_interval;
    uint16_t snooze_window;
    uint8_t snooze_step;
    uint8_t qndp_tid;
    uint8_t uapsd_ac_flags;
    uint8_t uapsd_max_sp;
    uint8_t heavy_tx_thld_packets;
    uint8_t heavy_rx_thld_packets;
    uint8_t heavy_tx_thld_percentage;
    uint8_t heavy_rx_thld_percentage;
    uint8_t limited_ps_threshold;
    uint8_t reserved;
} __packed;
""" + pmgt_block + r"""
static inline uint32_t IWX_FW_CMD_ID_AND_COLOR(uint16_t id, uint16_t color) {
    return (uint32_t(id) & 0xffffU) | ((uint32_t(color) & 0xffffU) << 16);
}
struct iwx_phy_ctxt { int id = 0; };
struct iwx_node {
    ieee80211_node in_ni;
    uint16_t in_id = 0;
    uint16_t in_color = 0;
};
struct iwx_setkey_item {
    TAILQ_ENTRY(iwx_setkey_item) next;
    ieee80211_node *ni = nullptr;
    ieee80211_key k = {};
    int gen = 0;
    uint32_t assoc_gen = 0;
};
struct iwx_softc {
    ieee80211com sc_ic;
    int sc_flags = IWX_FLAG_MAC_ACTIVE | IWX_FLAG_STA_ACTIVE;
    int sc_generation = 1;
    uint32_t sc_assoc_gen = 1;
    enum ieee80211_state ns_nstate = IEEE80211_S_RUN;
    struct { int uc_ok = 1; } sc_uc;
    uint8_t sc_enabled_capa[16] = {};
    iwx_phy_ctxt sc_phyctxt[1] = {};
    uint32_t sc_fw_key_table = 0;
    TAILQ_HEAD(, iwx_setkey_item) sc_setkey_q;
    bool sc_ps_requested = true;
    bool sc_dhcp_grace_active = false;
};
struct SentCmd {
    uint32_t id;
    uint32_t flags;
    std::vector<uint8_t> payload;
};
class ItlIwx {
public:
    IOWorkLoop wl;
    IOCommandGate gate;
    iwx_softc com;
    std::vector<SentCmd> cmds;
    int awdl_starts = 0;
    ItlIwx() {
        gate.wl = &wl;
        TAILQ_INIT(&com.sc_setkey_q);
        com.sc_ic.ic_softc = &com;
        com.sc_ic.ic_ac.ac_if.if_softc = &com;
    }
    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }
    int iwx_send_cmd_pdu(iwx_softc *, uint32_t id, uint32_t flags, uint16_t len, const void *data) {
        cmds.push_back({id, flags, std::vector<uint8_t>((const uint8_t *)data, (const uint8_t *)data + len)});
        return 0;
    }
    int iwx_mimo_enabled(iwx_softc *) { return 1; }
    int iwx_auth(iwx_softc *) { return 0; }
    int iwx_phy_ctxt_update(iwx_softc *, iwx_phy_ctxt *, ieee80211_channel *, int, int, int) { return 0; }
    int iwx_mac_ctxt_cmd(iwx_softc *, iwx_node *, int, int) { return 0; }
    int iwx_cancel_session_protection(iwx_softc *, iwx_node *) { return 0; }
    int iwx_sf_config(iwx_softc *, int) { return 0; }
    int iwx_allow_mcast(iwx_softc *) { return 0; }
    int iwx_update_quotas(iwx_softc *, iwx_node *, int) { return 0; }
    int iwx_add_sta_cmd(iwx_softc *, iwx_node *, int) { return 0; }
    int iwx_config_he_sta(iwx_softc *, ieee80211_node *) { return 0; }
    int iwx_rs_init(iwx_softc *, iwx_node *, bool) { return 0; }
    int iwx_update_beacon_abort(iwx_softc *, iwx_node *, int) { return 0; }
    void iwx_start_task_unused() {}
    void iwx_drain_setkey_q(iwx_softc *) {}
    int iwx_install_key_sync(iwx_softc *, const iwx_setkey_item *) { return 0; }
    void awdlCoexScheduleStart(iwx_softc *) { ++awdl_starts; }
    static void iwx_port_authorized(ieee80211com *) {}
    void iwx_rs_set_rx_mcs_unused() {}
    int iwx_set_pslevel(iwx_softc *, int, int, int);
    int iwx_effective_pslevel(iwx_softc *);
    int iwx_run(iwx_softc *);
    void iwx_try_promote_port_on_run(iwx_softc *);
    static void iwx_setkey_task(void *);
    IOReturn setPowerSaveMode(bool enabled);
    void setDhcpGraceActive(bool active);
};
""" + "\n" + iwx_fns + r"""
static void runIwxTests() {
    for (int he : {0, 1}) {
        // 1. WPA2/WPA3/802.1X: iwx_run with ni_port_valid == 0 keeps CAM (level 0)
        {
            ItlIwx drv;
            iwx_softc *sc = &drv.com;
            iwx_node bss{};
            ieee80211_channel ch{};
            bss.in_ni.ni_chan = &ch;
            bss.in_ni.ni_flags = he ? IEEE80211_NODE_HE : IEEE80211_NODE_VHT;
            bss.in_ni.ni_port_valid = 0;
            sc->sc_ic.ic_he = (he != 0);
            sc->sc_ic.ic_flags = IEEE80211_F_PMGTON | IEEE80211_F_RSNON;
            sc->sc_ic.ic_bss = &bss.in_ni;

            assert(drv.iwx_effective_pslevel(sc) == 0);
            assert(drv.iwx_run(sc) == 0);
            assert(drv.cmds.size() == 2);
            auto *dcmd = (const iwx_device_power_cmd *)drv.cmds[0].payload.data();
            auto *mcmd = (const iwx_mac_power_cmd *)drv.cmds[1].payload.data();
            assert(dcmd->flags == 0);
            assert(mcmd->flags == 0);

            // setPowerSaveMode(true) before ni_port_valid still holds CAM
            drv.cmds.clear();
            assert(drv.setPowerSaveMode(false) == kIOReturnSuccess);
            assert(drv.setPowerSaveMode(true) == kIOReturnSuccess);
            assert(drv.iwx_effective_pslevel(sc) == 0);
            auto *mcmd2 = (const iwx_mac_power_cmd *)drv.cmds.back().payload.data();
            assert(mcmd2->flags == 0);

            // 2. Promotion via iwx_try_promote_port_on_run while DHCP grace active -> still CAM, then clears -> PS 3
            drv.cmds.clear();
            sc->sc_ic.ic_caps |= IEEE80211_C_TX_M4_ACK_WAIT;
            sc->sc_dhcp_grace_active = true;
            bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT;
            drv.iwx_try_promote_port_on_run(sc);
            assert(bss.in_ni.ni_port_valid == 1);
            assert(drv.cmds.size() == 2);
            assert(((const iwx_mac_power_cmd *)drv.cmds[1].payload.data())->flags == 0);

            drv.cmds.clear();
            drv.setDhcpGraceActive(false);
            assert(drv.cmds.size() == 2);
            auto *mcmd3 = (const iwx_mac_power_cmd *)drv.cmds[1].payload.data();
            assert(mcmd3->flags == (IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK | IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));
            assert(mcmd3->rx_data_timeout == 50U * 1024U);
            assert(mcmd3->tx_data_timeout == 100U * 1024U);
        }

        // 3. Promotion via iwx_setkey_task (0 -> 1) promotes PS to level 3
        {
            ItlIwx drv;
            iwx_softc *sc = &drv.com;
            iwx_node bss{};
            bss.in_ni.ni_port_valid = 0;
            bss.in_ni.ni_flags = (he ? IEEE80211_NODE_HE : IEEE80211_NODE_VHT) | IEEE80211_NODE_TXRXPROT;
            sc->sc_ic.ic_he = (he != 0);
            sc->sc_ic.ic_flags = IEEE80211_F_PMGTON | IEEE80211_F_RSNON;
            sc->sc_ic.ic_bss = &bss.in_ni;
            sc->sc_fw_key_table = 0x2; // group key installed
            auto *item = (iwx_setkey_item *)calloc(1, sizeof(iwx_setkey_item));
            item->ni = &bss.in_ni;
            item->gen = sc->sc_generation;
            item->assoc_gen = sc->sc_assoc_gen;
            TAILQ_INSERT_TAIL(&sc->sc_setkey_q, item, next);

            ItlIwx::iwx_setkey_task(sc);
            assert(bss.in_ni.ni_port_valid == 1);
            assert(drv.cmds.size() == 2);
            auto *mcmd = (const iwx_mac_power_cmd *)drv.cmds[1].payload.data();
            assert(mcmd->flags == (IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK | IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));
        }

        // 4. Open network: DHCP grace holds CAM on iwx_run, clears on IPv4/7s -> PS 3, setPowerSaveMode(false/true)
        {
            ItlIwx drv;
            iwx_softc *sc = &drv.com;
            iwx_node bss{};
            ieee80211_channel ch{};
            bss.in_ni.ni_chan = &ch;
            bss.in_ni.ni_flags = he ? IEEE80211_NODE_HE : IEEE80211_NODE_VHT;
            bss.in_ni.ni_port_valid = 0;
            sc->sc_ic.ic_he = (he != 0);
            sc->sc_ic.ic_flags = IEEE80211_F_PMGTON; // Open: no RSNON
            sc->sc_ic.ic_bss = &bss.in_ni;
            sc->sc_dhcp_grace_active = true;

            assert(drv.iwx_run(sc) == 0);
            assert(drv.cmds.size() == 2);
            assert(((const iwx_mac_power_cmd *)drv.cmds[1].payload.data())->flags == 0);

            drv.cmds.clear();
            drv.setDhcpGraceActive(false);
            assert(drv.cmds.size() == 2);
            assert(((const iwx_mac_power_cmd *)drv.cmds[1].payload.data())->flags ==
                   (IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK | IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));

            drv.cmds.clear();
            drv.wl.in_gate = false; // test cross-thread gate dispatch
            assert(drv.setPowerSaveMode(false) == kIOReturnSuccess);
            assert(drv.cmds.size() == 2);
            assert(drv.cmds[0].flags == IWX_CMD_ASYNC);
            assert(drv.cmds[1].flags == IWX_CMD_ASYNC);
            assert((sc->sc_ic.ic_flags & IEEE80211_F_PMGTON) == 0);
            assert(((const iwx_device_power_cmd *)drv.cmds[0].payload.data())->flags == 0);
            assert(((const iwx_mac_power_cmd *)drv.cmds[1].payload.data())->flags == 0);

            drv.cmds.clear();
            assert(drv.setPowerSaveMode(true) == kIOReturnSuccess);
            assert(drv.cmds.size() == 2);
            assert(drv.cmds[0].flags == IWX_CMD_ASYNC);
            assert(drv.cmds[1].flags == IWX_CMD_ASYNC);
            assert((sc->sc_ic.ic_flags & IEEE80211_F_PMGTON) != 0);
            assert(((const iwx_device_power_cmd *)drv.cmds[0].payload.data())->flags == 1);

            // P1-1 / P1-2: unchanged bool still re-applies when RUN && MAC_ACTIVE && ic_bss != NULL
            drv.cmds.clear();
            assert(drv.setPowerSaveMode(true) == kIOReturnSuccess);
            assert(drv.cmds.size() == 2);
            assert(drv.cmds[0].flags == IWX_CMD_ASYNC);
            assert(drv.cmds[1].flags == IWX_CMD_ASYNC);
        }
    }
}
} // namespace HalIwxTest

// ================= HAL IWM =================
namespace HalIwmTest {
enum {
    IWM_FLAG_MAC_ACTIVE = 1 << 0,
    IWM_FLAG_SHUTDOWN = 1 << 1,
    IWM_FLAG_HW_ERR = 1 << 2,
    IWM_POWER_TABLE_CMD = 0x77,
    IWM_MAC_PM_POWER_TABLE = 0xa9,
    IWM_POWER_KEEP_ALIVE_PERIOD_SEC = 25,
    IWM_POWER_FLAGS_POWER_SAVE_ENA_MSK = 1 << 0,
    IWM_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK = 1 << 1,
    IWM_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK = 1 << 0,
};
static inline uint32_t IWM_FW_CMD_ID_AND_COLOR(uint16_t id, uint16_t color) {
    return (uint32_t(id) & 0xffffU) | ((uint32_t(color) & 0xffffU) << 16);
}
struct iwm_device_power_cmd { uint16_t flags; uint16_t reserved; } __packed;
struct iwm_mac_power_cmd {
    uint32_t id_and_color;
    uint16_t flags;
    uint16_t keep_alive_seconds;
    uint32_t rx_data_timeout;
    uint32_t tx_data_timeout;
    uint32_t reserved[6];
} __packed;
struct iwm_node {
    ieee80211_node in_ni;
    uint16_t in_id = 0;
    uint16_t in_color = 0;
};
struct iwm_softc {
    ieee80211com sc_ic;
    int sc_flags = IWM_FLAG_MAC_ACTIVE;
    int power_task = 0;
    bool sc_ps_requested = true;
    bool sc_dhcp_grace_active = false;
    bool sc_bt_coex_active = false;
    bool sc_ps_boot_off = false;
    bool sc_bt_coex_boot_off = false;
};
struct SentCmd { uint32_t id; std::vector<uint8_t> payload; };
class ItlIwm {
public:
    IOWorkLoop wl;
    IOCommandGate gate;
    iwm_softc com;
    bool dmaDetaching = false;
    int added_power_tasks = 0;
    std::vector<SentCmd> cmds;
    ItlIwm() { gate.wl = &wl; }
    bool isShutDown() const { return false; }
    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }
    void iwm_add_task(iwm_softc *, taskq *, int *t) {
        if (t == &com.power_task)
            ++added_power_tasks;
    }
    int iwm_send_cmd_pdu(iwm_softc *, uint32_t id, uint32_t, uint16_t len, const void *data) {
        cmds.push_back({id, std::vector<uint8_t>((const uint8_t *)data, (const uint8_t *)data + len)});
        return 0;
    }
    int iwm_power_mac_update_mode(iwm_softc *sc, iwm_node *in) {
        iwm_mac_power_cmd cmd{};
        iwm_power_build_cmd(sc, in, &cmd);
        return iwm_send_cmd_pdu(sc, IWM_MAC_PM_POWER_TABLE, 0, sizeof(cmd), &cmd);
    }
    void iwm_power_build_cmd(iwm_softc *, iwm_node *, iwm_mac_power_cmd *);
    int iwm_power_update_device(iwm_softc *);
    static void iwm_power_task(void *);
    IOReturn setPowerSaveMode(bool enabled);
    void setDhcpGraceActive(bool active);
};
""" + "\n" + iwm_fns + r"""
static void runIwmTests() {
    ItlIwm drv;
    iwm_softc *sc = &drv.com;
    iwm_node bss{};
    bss.in_ni.ni_intval = 100;
    bss.in_ni.ni_dtimperiod = 1;
    bss.in_ni.ni_port_valid = 0;
    sc->sc_ic.ic_flags = IEEE80211_F_RSNON;
    sc->sc_ic.ic_bss = &bss.in_ni;

    // Pre-ni_port_valid: CAM, keep_alive still populated
    iwm_mac_power_cmd mcmd{};
    drv.iwm_power_build_cmd(sc, &bss, &mcmd);
    assert(mcmd.keep_alive_seconds == 25);
    assert(mcmd.flags == 0);
    assert(drv.iwm_power_update_device(sc) == 0);
    assert(((const iwm_device_power_cmd *)drv.cmds.back().payload.data())->flags == 0);

    // P1-3: Authorized + DHCP grace -> setDhcpGraceActive queues power_task, does not synchronously send cmd
    drv.cmds.clear();
    drv.added_power_tasks = 0;
    bss.in_ni.ni_port_valid = 1;
    sc->sc_dhcp_grace_active = true;
    drv.setDhcpGraceActive(false);
    assert(drv.added_power_tasks == 1);
    assert(drv.cmds.empty());
    ItlIwm::iwm_power_task(sc);
    assert(drv.cmds.size() == 2);
    assert(((const iwm_device_power_cmd *)drv.cmds[0].payload.data())->flags == IWM_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK);
    auto *pm = (const iwm_mac_power_cmd *)drv.cmds[1].payload.data();
    assert(pm->flags == (IWM_POWER_FLAGS_POWER_SAVE_ENA_MSK | IWM_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));
    assert(pm->rx_data_timeout == 50U * 1024U);
    assert(pm->tx_data_timeout == 100U * 1024U);

    // P1-3: setPowerSaveMode(false/true) schedules power_task without direct workloop firmware cmd
    drv.cmds.clear();
    drv.added_power_tasks = 0;
    assert(drv.setPowerSaveMode(false) == kIOReturnSuccess);
    assert(drv.added_power_tasks == 1);
    assert(drv.cmds.empty());
    drv.wl.in_gate = false; // also verify off-gate iwm_power_task marshals into command gate
    ItlIwm::iwm_power_task(sc);
    drv.wl.in_gate = true;
    assert(drv.cmds.size() == 2);
    assert(((const iwm_device_power_cmd *)drv.cmds[0].payload.data())->flags == 0);
    assert(((const iwm_mac_power_cmd *)drv.cmds[1].payload.data())->flags == 0);

    drv.cmds.clear();
    drv.added_power_tasks = 0;
    assert(drv.setPowerSaveMode(true) == kIOReturnSuccess);
    assert(drv.added_power_tasks == 1);
    assert(drv.cmds.empty());
    ItlIwm::iwm_power_task(sc);
    assert(drv.cmds.size() == 2);
    assert(((const iwm_device_power_cmd *)drv.cmds[0].payload.data())->flags == IWM_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK);
}
} // namespace HalIwmTest

// ================= HAL IWN =================
namespace HalIwnTest {
enum {
    IWN_CMD_SET_POWER_MODE = 0x77,
    IWN_PS_ALLOW_SLEEP = 1 << 0,
    IWN_PS_FAST_PD = 1 << 1,
    IWN_PS_SLEEP_OVER_DTIM = 1 << 2,
    IWN_PS_PCI_PMGT = 1 << 3,
    IWN_CALIB_STATE_RUN = 4,
    PCI_PCIE_LCSR = 0x10,
    PCI_PCIE_LCSR_ASPM_L0S = 0x01,
};
struct iwn_pmgt_cmd {
    uint16_t flags;
    uint16_t reserved;
    uint32_t rxtimeout;
    uint32_t txtimeout;
    uint32_t intval[5];
} __packed;
struct iwn_pmgt {
    uint32_t rxtimeout;
    uint32_t txtimeout;
    uint32_t skip_dtim;
    uint32_t intval[5];
};
static const iwn_pmgt iwn_pmgt[3][6] = {
    { {0, 0, 0, {1,1,1,1,1}}, {200, 500, 0, {1,1,1,1,1}}, {200, 300, 0, {1,1,1,1,1}}, {50, 100, 0, {1,1,1,1,1}}, {25, 25, 1, {2,2,2,2,2}}, {25, 25, 2, {3,3,3,3,3}} },
    { {0, 0, 0, {1,1,1,1,1}}, {200, 500, 0, {1,1,1,1,1}}, {200, 300, 0, {1,1,1,1,1}}, {50, 100, 0, {1,1,1,1,1}}, {25, 25, 1, {2,2,2,2,2}}, {25, 25, 2, {3,3,3,3,3}} },
    { {0, 0, 0, {1,1,1,1,1}}, {200, 500, 0, {1,1,1,1,1}}, {200, 300, 0, {1,1,1,1,1}}, {50, 100, 0, {1,1,1,1,1}}, {25, 25, 1, {2,2,2,2,2}}, {25, 25, 2, {3,3,3,3,3}} },
};
static pcireg_t pci_conf_read(void *, int, int) { return PCI_PCIE_LCSR_ASPM_L0S; }
struct iwn_softc {
    ieee80211com sc_ic;
    void *sc_pct = nullptr;
    int sc_pcitag = 0;
    int sc_cap_off = 0;
    struct { int state = IWN_CALIB_STATE_RUN; } calib;
};
struct SentCmd { uint16_t flags; uint32_t rxtimeout; uint32_t txtimeout; int async; };
class ItlIwn {
public:
    IOWorkLoop wl;
    IOCommandGate gate;
    iwn_softc com;
    bool dmaDetaching = false;
    bool psRequested = false;
    bool dhcpGraceActive = false;
    bool psBootOff = false;
    std::vector<SentCmd> cmds;
    ItlIwn() { gate.wl = &wl; }
    bool isShutDown() const { return false; }
    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }
    int iwn_cmd(iwn_softc *, int code, const void *buf, int size, int async) {
        assert(code == IWN_CMD_SET_POWER_MODE && size == sizeof(iwn_pmgt_cmd));
        auto *p = (const iwn_pmgt_cmd *)buf;
        cmds.push_back({p->flags, p->rxtimeout, p->txtimeout, async});
        return 0;
    }
    int iwn_set_pslevel(iwn_softc *, int, int, int);
    void iwn_apply_power_state();
    IOReturn setPowerSaveMode(bool enabled);
    void setDhcpGraceActive(bool active);
};
""" + "\n" + iwn_fns + r"""
static void runIwnTests() {
    ItlIwn drv;
    drv.setDhcpGraceActive(true);
    assert(drv.cmds.size() == 1 && drv.cmds.back().flags == 0);
    drv.cmds.clear();
    assert(drv.setPowerSaveMode(true) == kIOReturnSuccess);
    assert(drv.cmds.size() == 1);
    assert(drv.cmds.back().flags == 0);
    assert((drv.com.sc_ic.ic_flags & IEEE80211_F_PMGTON) == 0);

    drv.cmds.clear();
    drv.setDhcpGraceActive(false);
    assert(drv.cmds.size() == 1);
    assert((drv.cmds.back().flags & IWN_PS_ALLOW_SLEEP) != 0);
    assert(drv.cmds.back().rxtimeout == 50U * 1024U);
    assert((drv.com.sc_ic.ic_flags & IEEE80211_F_PMGTON) != 0);

    drv.cmds.clear();
    assert(drv.setPowerSaveMode(false) == kIOReturnSuccess);
    assert(drv.cmds.size() == 1 && drv.cmds.back().flags == 0);
}
} // namespace HalIwnTest

// ================= SKYWALK DHCP GRACE / PORT AUTH =================
namespace SkywalkDhcpTest {
static constexpr uint64_t kDhcpGraceWindowNs = 7000000000ULL;
static uint64_t g_uptime_ns = 1000000000ULL;
static uint64_t skywalkUptimeNs() { return g_uptime_ns; }
static bool g_dhcp_grace_disabled = false;
static bool dhcpGraceDisabled() { return g_dhcp_grace_disabled; }

struct MockInstance {
    bool ipv4 = false;
    bool hasConfiguredIpv4() const { return ipv4; }
};
struct MockHalService {
    ieee80211com ic{};
    std::vector<bool> grace_calls;
    ieee80211com *get80211Controller() { return &ic; }
    void setDhcpGraceActive(bool active) { grace_calls.push_back(active); }
};
class AirportItlwmSkywalkInterface {
public:
    MockInstance *instance = nullptr;
    MockHalService *fHalService = nullptr;
    bool dhcpGraceActive = false;
    uint64_t dhcpGraceStartNs = 0;
    int apply_ps_calls = 0;
    void applyPowerSaveState() { ++apply_ps_calls; }
    bool refreshDhcpGraceWindow();
    bool inDhcpGraceWindow();
    void startDhcpGraceWindow();
    void clearDhcpGraceWindow();
};
""" + "\n" + sky_fns + r"""
static void runSkywalkDhcpTests() {
    MockInstance inst;
    MockHalService hal;
    ieee80211_node bss{};
    hal.ic.ic_state = IEEE80211_S_RUN;
    hal.ic.ic_flags = IEEE80211_F_RSNON;
    hal.ic.ic_bss = &bss;

    AirportItlwmSkywalkInterface iface;
    iface.instance = &inst;
    iface.fHalService = &hal;

    // P1-5 / P2-1: 802.1X pre-ni_port_valid link-up MUST NOT start DHCP grace
    g_uptime_ns = 10000000000ULL;
    iface.startDhcpGraceWindow();
    assert(!iface.dhcpGraceActive);
    assert(iface.dhcpGraceStartNs == 0);
    assert(hal.grace_calls.empty());
    assert(iface.apply_ps_calls == 1);

    // Once ni_port_valid == 1 (setGTK / EVT_PORT_AUTHORIZED), startDhcpGraceWindow starts 7 s window & applies PS
    bss.ni_port_valid = 1;
    g_uptime_ns = 20000000000ULL;
    iface.startDhcpGraceWindow();
    assert(iface.dhcpGraceActive);
    assert(iface.dhcpGraceStartNs == 20000000000ULL);
    assert(hal.grace_calls.size() == 1 && hal.grace_calls.back() == true);
    assert(iface.apply_ps_calls == 2);

    // Rekey / EVT_PORT_AUTHORIZED restarts the 7 s grace window
    g_uptime_ns = 25000000000ULL;
    iface.startDhcpGraceWindow();
    assert(iface.dhcpGraceActive);
    assert(iface.dhcpGraceStartNs == 25000000000ULL);
    assert(hal.grace_calls.size() == 2 && hal.grace_calls.back() == true);
    assert(iface.apply_ps_calls == 3);

    // Still active at +6s, expires at +7s and applies PS
    g_uptime_ns = 31000000000ULL;
    assert(iface.inDhcpGraceWindow());
    g_uptime_ns = 32000000000ULL;
    assert(!iface.inDhcpGraceWindow());
    assert(hal.grace_calls.back() == false);
    assert(iface.apply_ps_calls == 4);
}
} // namespace SkywalkDhcpTest

int main() {
    HalIwxTest::runIwxTests();
    HalIwmTest::runIwmTests();
    HalIwnTest::runIwnTests();
    SkywalkDhcpTest::runSkywalkDhcpTests();
    std::puts("iwx_stage_a_ps_dhcp: passed (ASan/UBSan)");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-stage-a-ps-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
