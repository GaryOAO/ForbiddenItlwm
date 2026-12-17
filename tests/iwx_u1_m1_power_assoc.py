#!/usr/bin/env python3
"""Verify U1-M1 extracted ItlIwx routines under ASan/UBSan.

Covers:
1. iwx_set_pslevel (d0ae1ddd670): monitor skip, level 0 CAM vs level 3/4 PS,
   skip_dtim, beacon abort update, MAC_ACTIVE gating.
2. iwx_fill_probe_req (be47d0a5f00): 5 GHz band_data[1].len includes VHT caps,
   remain accounting, non-VHT fallback.
3. iwx_mac_ctxt_cmd_fill_sta / iwx_mac_ctxt_cmd / iwx_mac_ctxt_cmd_common
   (d9ffb22261a, 36837274ec4): IEEE80211_AID masking, assoc-guarded DTIM fields,
   always-fill STA in STA mode, AWDL monitor IBSS/BA and 11ax filter preservation.
4. iwx_mac_ctxt_task / iwx_update* (5134a99ff3a): newstate_task pending guards.
5. iwx_auth (a08da3bef5a): 900 TU session protection and rm_mgmt_queue cleanup.
6. iwx_ioctl (d0ae1ddd670): SIOCS80211POWER runtime level 3 <-> 0 toggle.
"""
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_cpp = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
iwx_reg = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()


def extract_fn(signature):
    start = iwx_cpp.index(signature)
    depth = 0
    in_body = False
    i = start
    while i < len(iwx_cpp):
        c = iwx_cpp[i]
        if c == "{":
            depth += 1
            in_body = True
        elif c == "}":
            depth -= 1
            if in_body and depth == 0:
                return iwx_cpp[start : i + 1]
        i += 1
    raise ValueError(f"Unterminated function: {signature}")


# The receive timestamp net80211 keeps as ni_rstamp, which iwx_mac_ctxt_cmd_fill_sta sends as dtim_time and
# assoc_beacon_arrive_time below, is the device's clock (GP2), not the AP's TSF (Linux iwl_mvm_set_fw_dtim_tbtt,
# OpenBSD if_iwx.c): both descriptor layouts.
rx_mq = extract_fn("void ItlIwx::\niwx_rx_mpdu_mq(")
assert rx_mq.count("rxi.rxi_tstamp") == 1 and "rxi.rxi_tstamp = device_timestamp;" in rx_mq, "rxi_tstamp must be GP2"
assert "tsf_on_air_rise" not in rx_mq
assert "device_timestamp = le32toh(desc->v3.gp2_on_air_rise);" in rx_mq
assert "device_timestamp = le32toh(desc->v1.gp2_on_air_rise);" in rx_mq
assert rx_mq.index("rxi.rxi_tstamp = device_timestamp;") > rx_mq.index("device_timestamp = le32toh(desc->v1.gp2_on_air_rise);")

pmgt_start = iwx_reg.index("#define IWX_DEFAULT_PS_TX_DATA_TIMEOUT")
pmgt_end = iwx_reg.index("};", pmgt_start) + 2
pmgt_block = iwx_reg[pmgt_start:pmgt_end]

mac_sta_start = iwx_reg.index("struct iwx_mac_data_sta {")
mac_sta_end = iwx_reg.index("iwx_reciprocal(uint32_t v)", mac_sta_start)
mac_sta_end = iwx_reg.index("}", mac_sta_end) + 1
# Extract only struct iwx_mac_data_sta and iwx_reciprocal
mac_sta_struct = iwx_reg[mac_sta_start : iwx_reg.index(";", mac_sta_start + 1) + 1]
# Find closing brace of struct iwx_mac_data_sta
b_end = iwx_reg.index("} __packed;", mac_sta_start)
mac_sta_struct = iwx_reg[mac_sta_start:b_end] + "} __packed;"
recip_start = iwx_reg.index("static inline uint32_t iwx_reciprocal(")
recip_fn = iwx_reg[recip_start : iwx_reg.index("\n}", recip_start) + 2]

extracted_fns = "\n\n".join([
    extract_fn("void ItlIwx::\niwx_mac_ctxt_task("),
    extract_fn("void ItlIwx::\niwx_updateprot("),
    extract_fn("void ItlIwx::\niwx_updateslot("),
    extract_fn("void ItlIwx::\niwx_updateedca("),
    extract_fn("void ItlIwx::\niwx_updatedtim("),
    extract_fn("int ItlIwx::\niwx_set_pslevel("),
    extract_fn("int ItlIwx::\niwx_fill_probe_req("),
    extract_fn("void ItlIwx::\niwx_mac_ctxt_cmd_common("),
    extract_fn("void ItlIwx::\niwx_mac_ctxt_cmd_fill_sta("),
    extract_fn("int ItlIwx::\niwx_mac_ctxt_cmd("),
    extract_fn("int ItlIwx::\niwx_disable_mgmt_queue("),
    extract_fn("int ItlIwx::\niwx_auth("),
    extract_fn("int ItlIwx::\niwx_ioctl("),
])

# Replace macOS-specific container_of / gate / __packed / header idioms minimally in test harness
extracted_fns = extracted_fns.replace(
    "uint8_t ucode_ac = iwx_mvm_mac80211_ac_to_ucode_ac((enum ieee80211_edca_ac)i);",
    "uint8_t ucode_ac = (uint8_t)i;"
)

program = r"""
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <vector>

#define __packed __attribute__((packed))
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define htole16(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define htole64(x) ((uint64_t)(x))
#define letoh64(x) ((uint64_t)(x))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#define isset(a, i) (((a)[(i) / 8] & (1U << ((i) % 8))) != 0)
#define setbit(a, i) ((a)[(i) / 8] |= (1U << ((i) % 8)))
#define splnet() 0
#define splx(s) ((void)(s))
#define splassert(x) ((void)0)
#define DEVNAME(sc) "iwx0"
#define XYLog(...) ((void)0)
#define printf(...) ((void)0)
#define panic(...) abort()
#define IC2IFP(ic) (&(ic)->ic_ac.ac_if)
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))

#ifndef ENOTSUP
#define ENOTSUP EOPNOTSUPP
#endif
#ifndef ENETRESET
#define ENETRESET 102
#endif

typedef int IOReturn;
#define kIOReturnSuccess 0
class OSObject {};
struct IOWorkLoop {
    bool in_gate = true;
    bool inGate() const { return in_gate; }
};
struct IOCommandGate {
    IOWorkLoop *wl = nullptr;
    int run_action_calls = 0;
    template <typename Fn>
    IOReturn runAction(Fn fn, void *a0 = nullptr, void *a1 = nullptr, void *a2 = nullptr, void *a3 = nullptr) {
        ++run_action_calls;
        bool prev = wl ? wl->in_gate : true;
        if (wl) wl->in_gate = true;
        IOReturn r = fn(nullptr, a0, a1, a2, a3);
        if (wl) wl->in_gate = prev;
        return r;
    }
};

static uint8_t etherbroadcastaddr[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static uint8_t etheranyaddr[6] = {0, 0, 0, 0, 0, 0};

#define IEEE80211_ADDR_LEN 6
#define ETHER_ADDR_LEN 6
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), IEEE80211_ADDR_LEN)
#define IEEE80211_AID(b) ((b) & ~0xc000)
#define IEEE80211_DUR_TU 1024
#define IEEE80211_FC0_VERSION_0 0x00
#define IEEE80211_FC0_TYPE_MGT 0x00
#define IEEE80211_FC0_SUBTYPE_PROBE_REQ 0x40
#define IEEE80211_FC1_DIR_NODS 0x00
#define IEEE80211_ELEMID_SSID 0
#define IEEE80211_ELEMID_RATES 1
#define IEEE80211_ELEMID_DSPARMS 3
#define IEEE80211_ELEMID_HTCAPS 45
#define IEEE80211_ELEMID_XRATES 50
#define IEEE80211_ELEMID_VHT_CAP 191
#define IEEE80211_RATE_SIZE 8

enum ieee80211_state { IEEE80211_S_INIT = 0, IEEE80211_S_SCAN = 1, IEEE80211_S_AUTH = 2, IEEE80211_S_ASSOC = 3, IEEE80211_S_RUN = 4 };
enum ieee80211_opmode { IEEE80211_M_STA = 1, IEEE80211_M_MONITOR = 8 };
enum ieee80211_htprot { IEEE80211_HTPROT_NONE = 0, IEEE80211_HTPROT_NONMEMBER = 1, IEEE80211_HTPROT_20MHZ = 2, IEEE80211_HTPROT_NONHT_MIXED = 3 };
enum ieee80211_edca_ac { EDCA_AC_BE = 0, EDCA_AC_BK = 1, EDCA_AC_VI = 2, EDCA_AC_VO = 3, EDCA_NUM_AC = 4 };
#define IEEE80211_HTOP1_PROT_MASK 0x0003
#define IEEE80211_CHAN_WIDTH_20_NOHT 0
#define IEEE80211_CHAN_WIDTH_20 1
#define IEEE80211_CHAN_WIDTH_40 2

#define IEEE80211_F_SHPREAMBLE 0x00000100
#define IEEE80211_F_SHSLOT     0x00000200
#define IEEE80211_F_PMGTON     0x00000400
#define IEEE80211_F_USEPROT    0x00001000
#define IEEE80211_F_HTON       0x00010000
#define IEEE80211_F_VHTON      0x00020000
#define IEEE80211_C_PMGT       0x00000004

#define IEEE80211_NODE_HT  0x0001
#define IEEE80211_NODE_QOS 0x0002
#define IEEE80211_NODE_VHT 0x0004
#define IEEE80211_NODE_HE  0x0008
#define IEEE80211_NODE_HT_SGI20 0x0010
#define IEEE80211_NODE_HT_SGI40 0x0020
#define IEEE80211_NODE_VHT_SGI80 0x0040
#define IEEE80211_NODE_VHT_SGI160 0x0080

#define SIOCSIFADDR 1
#define SIOCSIFFLAGS 2
#define SIOCS80211POWER 3
#define IFF_UP 0x1
#define IFF_RUNNING 0x2

#define TASK_ONQUEUE 1
struct task { int t_flags = 0; };
struct taskq {};
static taskq taskq_sys;
static taskq *const systq = &taskq_sys;
#define task_pending(_t) ((_t)->t_flags & TASK_ONQUEUE)

struct ieee80211_rateset {
    uint8_t rs_nrates;
    uint8_t rs_rates[12];
};
enum { IEEE80211_MODE_11A = 1, IEEE80211_MODE_11B = 2, IEEE80211_MODE_11G = 3 };

struct ieee80211_ie_htcap { uint8_t bytes[28]; } __packed;
struct ieee80211_ie_vhtcap { uint8_t bytes[14]; } __packed;

struct ieee80211_channel { uint16_t ic_freq; uint32_t ic_flags; };
struct ieee80211_edca_ac_params { uint8_t ac_ecwmin, ac_ecwmax, ac_aifsn; uint16_t ac_txoplimit; };

struct ieee80211_node {
    uint8_t ni_macaddr[6];
    uint8_t ni_bssid[6];
    uint8_t ni_tstamp[8];
    uint32_t ni_rstamp;
    uint16_t ni_intval;
    uint8_t ni_dtimcount;
    uint8_t ni_dtimperiod;
    uint16_t ni_associd;
    uint32_t ni_flags;
    uint16_t ni_htop1;
    uint8_t ni_chw;
    ieee80211_channel *ni_chan;
};

struct _ifnet {
    void *if_softc = nullptr;
    unsigned int if_flags = 0;
};
struct arpcom { struct _ifnet ac_if; };

struct ieee80211com {
    arpcom ic_ac;
    void *ic_softc = nullptr;
    uint8_t ic_myaddr[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    enum ieee80211_opmode ic_opmode = IEEE80211_M_STA;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = IEEE80211_C_PMGT;
    ieee80211_node *ic_bss = nullptr;
    ieee80211_channel *ic_ibss_chan = nullptr;
    ieee80211_rateset ic_sup_rates[5] = {};
    ieee80211_edca_ac_params ic_edca_ac[EDCA_NUM_AC] = {};
};

struct ieee80211_frame {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
} __packed;

static uint8_t *ieee80211_add_rates(uint8_t *frm, const ieee80211_rateset *rs) {
    uint8_t n = rs->rs_nrates > IEEE80211_RATE_SIZE ? IEEE80211_RATE_SIZE : rs->rs_nrates;
    *frm++ = IEEE80211_ELEMID_RATES;
    *frm++ = n;
    memcpy(frm, rs->rs_rates, n);
    return frm + n;
}
static uint8_t *ieee80211_add_xrates(uint8_t *frm, const ieee80211_rateset *rs) {
    uint8_t n = rs->rs_nrates - IEEE80211_RATE_SIZE;
    *frm++ = IEEE80211_ELEMID_XRATES;
    *frm++ = n;
    memcpy(frm, rs->rs_rates + IEEE80211_RATE_SIZE, n);
    return frm + n;
}
static uint8_t *ieee80211_add_vhtcaps(uint8_t *frm, ieee80211com *) {
    *frm++ = IEEE80211_ELEMID_VHT_CAP;
    *frm++ = sizeof(ieee80211_ie_vhtcap) - 2;
    memset(frm, 0xaa, sizeof(ieee80211_ie_vhtcap) - 2);
    return frm + sizeof(ieee80211_ie_vhtcap) - 2;
}
static uint8_t *ieee80211_add_htcaps(uint8_t *frm, ieee80211com *) {
    *frm++ = IEEE80211_ELEMID_HTCAPS;
    *frm++ = sizeof(ieee80211_ie_htcap) - 2;
    memset(frm, 0x55, sizeof(ieee80211_ie_htcap) - 2);
    return frm + sizeof(ieee80211_ie_htcap) - 2;
}
static int ieee80211_ioctl(struct _ifnet *ifp, u_long cmd, caddr_t data) {
    struct { int i_enabled; } *p = (decltype(p))data;
    struct ieee80211com *real_ic = *(struct ieee80211com **)ifp->if_softc;
    if (cmd == SIOCS80211POWER) {
        if (p->i_enabled) {
            if ((real_ic->ic_flags & IEEE80211_F_PMGTON) == 0) {
                real_ic->ic_flags |= IEEE80211_F_PMGTON;
                return ENETRESET;
            }
            return 0;
        } else {
            if (real_ic->ic_flags & IEEE80211_F_PMGTON) {
                real_ic->ic_flags &= ~IEEE80211_F_PMGTON;
                return ENETRESET;
            }
            return 0;
        }
    }
    return 0;
}

#define IWX_POWER_KEEP_ALIVE_PERIOD_SEC 25
#define IWX_POWER_TABLE_CMD 0x77
#define IWX_MAC_PM_POWER_TABLE 0xa9
#define IWX_MAC_CONTEXT_CMD 0x28
#define IWX_SCD_QUEUE_CFG 0x1d
#define IWX_DATA_PATH_GROUP 0x5
#define IWX_SCD_QUEUE_CONFIG_CMD 0x17
#define IWX_SCD_QUEUE_REMOVE 1
#define IWX_FW_CMD_VER_UNKNOWN 255
#define IWX_WIDE_ID(g, o) (((g) << 8) | (o))
#define IWX_CMD_ASYNC (1 << 0)
#define IWX_CMD_WANT_RESP (1 << 1)
#define IWX_STATION_ID 0
#define IWX_MONITOR_STA_ID 2
#define IWX_MGMT_TID 15
#define IWX_DQA_INJECT_MONITOR_QUEUE 4
#define IWX_DEFAULT_QUEUE_SIZE 64
#define IWX_FLAG_SHUTDOWN (1 << 0)
#define IWX_FLAG_MAC_ACTIVE (1 << 1)
#define IWX_FLAG_BINDING_ACTIVE (1 << 2)
#define IWX_FLAG_STA_ACTIVE (1 << 3)
#define IWX_FW_CTXT_ACTION_ADD 1
#define IWX_FW_CTXT_ACTION_MODIFY 2
#define IWX_FW_CTXT_ACTION_REMOVE 3
#define IWX_FW_MAC_TYPE_BSS_STA 5
#define IWX_FW_MAC_TYPE_IBSS 4
#define IWX_FW_MAC_TYPE_LISTENER 7
#define IWX_TSF_ID_A 0
#define IWX_FW_CMD_ID_AND_COLOR(id, color) (((id) & 0xffff) | (((color) & 0xffff) << 16))
#define IWX_MAC_FLG_SHORT_PREAMBLE (1 << 0)
#define IWX_MAC_FLG_SHORT_SLOT (1 << 1)
#define IWX_MAC_QOS_FLG_UPDATE_EDCA (1 << 0)
#define IWX_MAC_QOS_FLG_TGN (1 << 1)
#define IWX_MAC_PROT_FLG_TGG_PROTECT (1 << 0)
#define IWX_MAC_PROT_FLG_HT_PROT (1 << 1)
#define IWX_MAC_PROT_FLG_FAT_PROT (1 << 2)
#define IWX_MAC_FILTER_IN_PROMISC (1 << 0)
#define IWX_MAC_FILTER_IN_CONTROL_AND_MGMT (1 << 1)
#define IWX_MAC_FILTER_ACCEPT_GRP (1 << 2)
#define IWX_MAC_FILTER_IN_BEACON (1 << 3)
#define IWX_MAC_FILTER_IN_PROBE_REQUEST (1 << 4)
#define IWX_MAC_FILTER_IN_CRC32 (1 << 5)
#define IWX_MAC_FILTER_IN_11AX (1 << 6)
#define IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT 42
#define IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD 65
#define IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK (1 << 0)
#define IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK (1 << 1)
#define IWX_POWER_FLAGS_SKIP_OVER_DTIM_MSK (1 << 2)
#define IWX_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK (1 << 0)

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

""" + pmgt_block + "\n" + mac_sta_struct + "\n" + recip_fn + r"""

struct iwx_ac_qos {
    uint16_t cw_min;
    uint16_t cw_max;
    uint8_t aifsn;
    uint8_t fifos_mask;
    uint16_t edca_txop;
} __packed;
struct iwx_mac_data_ibss {
    uint32_t beacon_time;
    uint64_t beacon_tsf;
    uint32_t bi;
    uint32_t reserved;
    uint32_t beacon_template;
} __packed;
struct iwx_mac_ctx_cmd {
    uint32_t id_and_color;
    uint32_t action;
    uint32_t mac_type;
    uint32_t tsf_id;
    uint8_t node_addr[6];
    uint16_t reserved_for_node_addr;
    uint8_t bssid_addr[6];
    uint16_t reserved_for_bssid_addr;
    uint32_t cck_rates;
    uint32_t ofdm_rates;
    uint32_t protection_flags;
    uint32_t cck_short_preamble;
    uint32_t short_slot;
    uint32_t filter_flags;
    uint32_t qos_flags;
    iwx_ac_qos ac[5];
    union {
        iwx_mac_data_sta sta;
        iwx_mac_data_ibss ibss;
    };
} __packed;

struct iwx_scan_probe_segment { uint16_t offset; uint16_t len; } __packed;
struct iwx_scan_probe_req {
    iwx_scan_probe_segment mac_header;
    iwx_scan_probe_segment band_data[2];
    iwx_scan_probe_segment common_data;
    uint8_t buf[512];
} __packed;

struct iwx_tx_queue_cfg_cmd {
    uint8_t sta_id;
    uint8_t tid;
    uint16_t flags;
    uint32_t cb_size;
    uint64_t byte_cnt_addr;
    uint64_t tfdq_addr;
} __packed;
struct iwx_scd_queue_cfg_cmd {
    uint32_t operation;
    union {
        struct { uint32_t sta_mask; uint32_t tid; } __packed remove;
    } __packed u;
} __packed;
struct iwx_tx_queue_cfg_rsp { uint16_t queue_number; uint16_t write_pointer; } __packed;
enum { IWX_CMD_FAILED_MSK = 0x40 };
struct iwx_rx_packet { struct { uint8_t group_id = 0; } hdr; uint8_t data[1]; };
struct iwx_host_cmd {
    uint32_t id;
    uint16_t len[2];
    const void *data[2];
    uint32_t flags;
    size_t resp_pkt_len;
    iwx_rx_packet *resp_pkt;
};

struct iwx_phy_ctxt { uint16_t id; uint16_t color; ieee80211_channel *channel; };
struct iwx_tx_ring { int ring_count = 64; };
struct iwx_nvm_data { int sku_cap_band_52GHz_enable = 1; };
struct iwx_node {
    ieee80211_node in_ni{};
    iwx_phy_ctxt *in_phyctxt = nullptr;
    uint8_t in_macaddr[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint16_t in_id = 0;
    uint16_t in_color = 0;
};
struct iwx_softc {
    ieee80211com *ic_ptr = nullptr; // offset 0 for ieee80211_ioctl mock
    ieee80211com sc_ic;
    int sc_flags = 0;
    int sc_generation = 1;
    int first_data_qid = 2;
    uint8_t sc_enabled_capa[16] = {};
    int sc_capaflags = 0;
    iwx_nvm_data sc_nvm;
    iwx_phy_ctxt sc_phyctxt[1] = {};
    iwx_tx_ring txq[8] = {};
    task mac_ctxt_task;
    task newstate_task;
    bool sc_ps_requested = true;
    bool sc_dhcp_grace_active = false;
};

static const int iwx_ac_to_tx_fifo[4] = {3, 2, 1, 0};
static int awdlBaMacType = 0, awdlBaMacAdds = 0, awdlBaMacFellBack = 0;
static const int kAwdlBaMacAddsMax = 4;
static uint8_t awdlMacOverride[6] = {};
static bool awdlBaProbe = false, awdlBaFilterOff = false, awdlRx = false, awdlQueueProbe = false, awdlQueueProbeAttempted = false;
static int awdlMonitorQueue = -1, awdlMonitorGeneration = -1;
static bool awdlMonitorProbeStarted = false, awdlMonitorTxAttempted = false, awdlMonitorTxArmed = false, awdlBackgroundScanActive = false;
static unsigned awdlMonitorReadinessPolls = 0, awdlDataInFlight = 0;
struct { void reset() {} } awdlBurst, awdlMulticastRepeats;
namespace ItlAWDL {
    struct ResendState {};
    enum class AckProbe { None };
    static bool knownAddress(const uint8_t *a) { return a[0] != 0; }
    static bool monitorQueueShouldAllocate(bool, int, int, int) { return false; }
}
static ItlAWDL::ResendState awdlResend;
static ItlAWDL::AckProbe awdlAckPending = ItlAWDL::AckProbe::None;
static void *awdlDeferredMulticast = nullptr;
static bool awdlMacTried = false;
static uint8_t kAwdlBssid[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x73};
static uint8_t awdlBaBssid[6] = {};
static int dummy;
#define PE_parse_boot_argn(...) false
#define mbuf_freem(...) ((void)0)
#define awdlLog(...) ((void)0)

struct SentCmd {
    uint32_t id;
    uint32_t flags;
    std::vector<uint8_t> payload;
};

// The channel width cap read as a join starts (ItlCcaWidth.hpp, tests/cca_width.cpp): the seam only.
static unsigned g_cca_at_join;
static const uint8_t *g_cca_at_join_bssid;
static void itlCcaWidthAtJoin(iwx_softc *, const uint8_t *bssid) { ++g_cca_at_join; g_cca_at_join_bssid = bssid; }

class ItlIwx {
public:
    IOWorkLoop workloop;
    IOCommandGate gate;
    iwx_softc com;
    std::vector<SentCmd> cmds;
    std::vector<std::string> calls;
    int last_beacon_abort = -1;
    uint32_t last_protect_duration = 0;
    int clear_stats_err = 0;
    int sched_prot_err = 0;
    int he_sta_err = 0;
    int mac_ctxt_err = 0;
    int next_assoc_seen = -1;

    ItlIwx() {
        gate.wl = &workloop;
        com.ic_ptr = &com.sc_ic;
        com.sc_ic.ic_softc = &com;
        com.sc_ic.ic_ac.ac_if.if_softc = &com;
    }

    IOWorkLoop *getMainWorkLoop() { return &workloop; }
    IOCommandGate *getMainCommandGate() { return &gate; }

    int iwx_send_cmd_pdu(iwx_softc *, uint32_t id, uint32_t flags, uint16_t len, const void *data) {
        SentCmd c{id, flags, std::vector<uint8_t>((const uint8_t *)data, (const uint8_t *)data + len)};
        cmds.push_back(c);
        if (id == IWX_MAC_CONTEXT_CMD && mac_ctxt_err) return mac_ctxt_err;
        return 0;
    }
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *hcmd) {
        SentCmd c{hcmd->id, hcmd->flags, {}};
        if (hcmd->data[0] && hcmd->len[0])
            c.payload.assign((const uint8_t *)hcmd->data[0], (const uint8_t *)hcmd->data[0] + hcmd->len[0]);
        cmds.push_back(c);
        if (hcmd->flags & IWX_CMD_WANT_RESP)
            hcmd->resp_pkt = new iwx_rx_packet{};
        return 0;
    }
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *hcmd) {
        delete hcmd->resp_pkt;
        hcmd->resp_pkt = nullptr;
    }
    int iwx_lookup_cmd_ver(iwx_softc *, int, int) { return IWX_FW_CMD_VER_UNKNOWN; }
    void iwx_reset_tx_ring(iwx_softc *, iwx_tx_ring *) { calls.push_back("reset_tx_ring"); }
    int iwx_update_beacon_abort(iwx_softc *, iwx_node *, int enable) { last_beacon_abort = enable; return 0; }
    void iwx_ack_rates(iwx_softc *, iwx_node *, int *cck, int *ofdm) { *cck = 0xf; *ofdm = 0xff; }
    void iwx_add_task(iwx_softc *, taskq *, task *t) { t->t_flags |= TASK_ONQUEUE; calls.push_back("add_mac_ctxt_task"); }
    int iwx_config_he_sta(iwx_softc *, ieee80211_node *) { calls.push_back("config_he_sta"); return he_sta_err; }
    void iwx_unprotect_session(iwx_softc *, iwx_node *) { calls.push_back("unprotect_session"); }
    int iwx_phy_ctxt_update(iwx_softc *, iwx_phy_ctxt *p, ieee80211_channel *c, uint8_t, uint8_t, uint32_t) {
        p->channel = c;
        calls.push_back("phy_ctxt_update");
        return 0;
    }
    int iwx_binding_cmd(iwx_softc *, iwx_node *, uint32_t action) {
        calls.push_back(action == IWX_FW_CTXT_ACTION_ADD ? "binding_add" : "binding_remove");
        return 0;
    }
    int iwx_add_sta_cmd(iwx_softc *sc, iwx_node *, int) {
        sc->sc_flags |= IWX_FLAG_STA_ACTIVE;
        calls.push_back("add_sta");
        return 0;
    }
    int iwx_rm_sta_cmd(iwx_softc *sc, iwx_node *) {
        sc->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        calls.push_back("rm_sta_cmd");
        return 0;
    }
    int iwx_tvqm_enable_txq(iwx_softc *, int, int, uint32_t, int) { return 0; }
    int iwx_enable_txq(iwx_softc *, int, int, int, int) { return 0; }
    int iwx_enable_mgmt_queue(iwx_softc *) { calls.push_back("enable_mgmt_queue"); return 0; }
    int iwx_clear_statistics(iwx_softc *) { calls.push_back("clear_statistics"); return clear_stats_err; }
    int iwx_schedule_protect_session(iwx_softc *, iwx_node *, uint32_t d) {
        last_protect_duration = d;
        calls.push_back("schedule_protect_session");
        return sched_prot_err;
    }
    void iwx_protect_session(iwx_softc *, iwx_node *, uint32_t d, uint32_t) {
        last_protect_duration = d;
        calls.push_back("protect_session");
    }
    int iwx_init(_ifnet *) { calls.push_back("iwx_init"); return 0; }
    void iwx_stop(_ifnet *) { calls.push_back("iwx_stop"); }

    static void iwx_mac_ctxt_task(void *);
    static void iwx_updateprot(ieee80211com *);
    static void iwx_updateslot(ieee80211com *);
    static void iwx_updateedca(ieee80211com *);
    static void iwx_updatedtim(ieee80211com *);
    int iwx_set_pslevel(iwx_softc *, int, int, int);
    int iwx_effective_pslevel(iwx_softc *sc) { return (sc->sc_ic.ic_flags & IEEE80211_F_PMGTON) && sc->sc_ps_requested ? 3 : 0; }
    int iwx_fill_probe_req(iwx_softc *, iwx_scan_probe_req *);
    void iwx_mac_ctxt_cmd_common(iwx_softc *, iwx_node *, iwx_mac_ctx_cmd *, uint32_t);
    void iwx_mac_ctxt_cmd_fill_sta(iwx_softc *, iwx_node *, iwx_mac_data_sta *, int);
    int iwx_mac_ctxt_cmd(iwx_softc *, iwx_node *, uint32_t, int);
    int iwx_disable_mgmt_queue(iwx_softc *);
    int iwx_auth(iwx_softc *);
    static int iwx_ioctl(_ifnet *, u_long, caddr_t);
};

""" + extracted_fns + r"""

int main() {
    // 1. iwx_set_pslevel tests
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        bss.in_ni.ni_intval = 100;
        bss.in_ni.ni_dtimperiod = 1;
        sc->sc_ic.ic_bss = &bss.in_ni;

        // Monitor mode skips power commands completely (awdlRx invariant)
        sc->sc_ic.ic_opmode = IEEE80211_M_MONITOR;
        assert(drv.iwx_set_pslevel(sc, 0, 3, 0) == 0);
        assert(drv.cmds.empty());

        // Invalid level rejected
        sc->sc_ic.ic_opmode = IEEE80211_M_STA;
        assert(drv.iwx_set_pslevel(sc, 0, -1, 0) == EINVAL);
        assert(drv.iwx_set_pslevel(sc, 0, 6, 0) == EINVAL);

        // init_hw style: MAC_ACTIVE == 0, level 3, sync
        assert(drv.iwx_set_pslevel(sc, 0, 3, 0) == 0);
        assert(drv.cmds.size() == 1);
        assert(drv.cmds[0].id == IWX_POWER_TABLE_CMD && drv.cmds[0].flags == 0);
        auto *dcmd = (const iwx_device_power_cmd *)drv.cmds[0].payload.data();
        assert(dcmd->flags == IWX_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK);

        // run style: MAC_ACTIVE == 1, level 3, async
        drv.cmds.clear();
        sc->sc_flags |= IWX_FLAG_MAC_ACTIVE;
        assert(drv.iwx_set_pslevel(sc, 0, 3, 1) == 0);
        assert(drv.cmds.size() == 2);
        assert(drv.cmds[0].id == IWX_POWER_TABLE_CMD && drv.cmds[0].flags == IWX_CMD_ASYNC);
        assert(drv.cmds[1].id == IWX_MAC_PM_POWER_TABLE && drv.cmds[1].flags == IWX_CMD_ASYNC);
        auto *mcmd = (const iwx_mac_power_cmd *)drv.cmds[1].payload.data();
        assert(mcmd->flags == (IWX_POWER_FLAGS_POWER_SAVE_ENA_MSK | IWX_POWER_FLAGS_POWER_MANAGEMENT_ENA_MSK));
        assert(mcmd->rx_data_timeout == 50U * 1024U);
        assert(mcmd->tx_data_timeout == 100U * 1024U);
        assert(mcmd->skip_dtim_periods == 0);
        assert(mcmd->keep_alive_seconds == 25);
        assert(drv.last_beacon_abort == 1);

        // level 4 with dtim 2 -> skip_dtim = 1 -> skip_dtim_periods = 2
        drv.cmds.clear();
        assert(drv.iwx_set_pslevel(sc, 2, 4, 0) == 0);
        mcmd = (const iwx_mac_power_cmd *)drv.cmds[1].payload.data();
        assert(mcmd->flags & IWX_POWER_FLAGS_SKIP_OVER_DTIM_MSK);
        assert(mcmd->skip_dtim_periods == 2);
        assert(mcmd->tx_data_timeout == 25U * 1024U);

        // level 0 (CAM) clears device & MAC PS flags and disables beacon abort
        drv.cmds.clear();
        assert(drv.iwx_set_pslevel(sc, 0, 0, 0) == 0);
        dcmd = (const iwx_device_power_cmd *)drv.cmds[0].payload.data();
        mcmd = (const iwx_mac_power_cmd *)drv.cmds[1].payload.data();
        assert(dcmd->flags == 0);
        assert(mcmd->flags == 0);
        assert(drv.last_beacon_abort == 0);
    }

    // 2. iwx_fill_probe_req 5 GHz VHT length & bounds test
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        sc->sc_ic.ic_sup_rates[IEEE80211_MODE_11G].rs_nrates = 12;
        sc->sc_ic.ic_sup_rates[IEEE80211_MODE_11A].rs_nrates = 8;
        setbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT);
        sc->sc_ic.ic_flags = IEEE80211_F_HTON | IEEE80211_F_VHTON;
        iwx_scan_probe_req preq{};
        assert(drv.iwx_fill_probe_req(sc, &preq) == 0);
        // 5 GHz rates = 2 + 8 = 10, VHT cap = 14 => total 24
        assert(preq.band_data[1].len == 24);
        assert(preq.buf[preq.band_data[1].offset + 10] == IEEE80211_ELEMID_VHT_CAP);
        assert(preq.buf[preq.band_data[1].offset + 11] == 12);
        assert(preq.common_data.offset == preq.band_data[1].offset + 24);
        assert(preq.common_data.len == sizeof(ieee80211_ie_htcap));

        // Without VHTON -> only rates (10)
        sc->sc_ic.ic_flags = IEEE80211_F_HTON;
        assert(drv.iwx_fill_probe_req(sc, &preq) == 0);
        assert(preq.band_data[1].len == 10);
    }

    // 3. iwx_mac_ctxt_cmd_fill_sta / iwx_mac_ctxt_cmd / iwx_mac_ctxt_cmd_common
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        bss.in_ni.ni_intval = 100;
        bss.in_ni.ni_dtimperiod = 2;
        bss.in_ni.ni_dtimcount = 1;
        bss.in_ni.ni_rstamp = 123456;
        bss.in_ni.ni_associd = 0xc007;
        uint64_t tsf = 0x1000000ULL;
        memcpy(bss.in_ni.ni_tstamp, &tsf, sizeof(tsf));
        bss.in_ni.ni_flags = IEEE80211_NODE_HE | IEEE80211_NODE_HT;
        bss.in_ni.ni_htop1 = IEEE80211_HTPROT_NONHT_MIXED;
        sc->sc_ic.ic_bss = &bss.in_ni;

        // Unassoc call: always fills STA, masks AID, zeroes DTIM timestamps, keeps FILTER_IN_BEACON & 11AX
        assert(drv.iwx_mac_ctxt_cmd(sc, &bss, IWX_FW_CTXT_ACTION_ADD, 0) == 0);
        auto *cmd = (const iwx_mac_ctx_cmd *)drv.cmds.back().payload.data();
        assert(cmd->filter_flags & IWX_MAC_FILTER_IN_BEACON);
        assert(cmd->filter_flags & IWX_MAC_FILTER_IN_11AX);
        assert(cmd->protection_flags == (IWX_MAC_PROT_FLG_HT_PROT | IWX_MAC_PROT_FLG_FAT_PROT));
        assert(cmd->sta.is_assoc == 0);
        assert(cmd->sta.assoc_id == 7);
        assert(cmd->sta.bi == 100);
        assert(cmd->sta.dtim_time == 0);
        assert(cmd->sta.dtim_tsf == 0);
        assert(cmd->sta.assoc_beacon_arrive_time == 0);
        assert(cmd->sta.listen_interval == 10);
        assert(cmd->sta.reserved1 == 0);
        assert(cmd->sta.data_policy == 0);

        // Assoc call with missing dtimperiod: still fills STA + keeps FILTER_IN_BEACON
        bss.in_ni.ni_dtimperiod = 0;
        assert(drv.iwx_mac_ctxt_cmd(sc, &bss, IWX_FW_CTXT_ACTION_MODIFY, 1) == 0);
        cmd = (const iwx_mac_ctx_cmd *)drv.cmds.back().payload.data();
        assert(cmd->filter_flags & IWX_MAC_FILTER_IN_BEACON);
        assert(cmd->sta.is_assoc == 1);
        assert(cmd->sta.assoc_id == 7);
        assert(cmd->sta.assoc_beacon_arrive_time == 123456);
        assert(cmd->sta.dtim_time == 123456 + 100 * IEEE80211_DUR_TU);
        assert(cmd->sta.reserved1 == 0);
        assert(cmd->sta.data_policy == 0);

        // Assoc call with dtimperiod = 3 (dtim_interval = 300): no FILTER_IN_BEACON, VER_2 data_policy == 0
        bss.in_ni.ni_dtimperiod = 3;
        assert(drv.iwx_mac_ctxt_cmd(sc, &bss, IWX_FW_CTXT_ACTION_MODIFY, 1) == 0);
        cmd = (const iwx_mac_ctx_cmd *)drv.cmds.back().payload.data();
        assert((cmd->filter_flags & IWX_MAC_FILTER_IN_BEACON) == 0);
        assert(cmd->sta.dtim_interval == 300);
        assert(cmd->sta.reserved1 == 0);
        assert(cmd->sta.data_policy == 0);
        assert(cmd->sta.dtim_time == 123456 + 100 * IEEE80211_DUR_TU);
        assert(cmd->sta.dtim_tsf == tsf + 100 * IEEE80211_DUR_TU);
    }

    // 4. iwx_mac_ctxt_task and iwx_update* newstate_task guards
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        iwx_phy_ctxt phy{};
        bss.in_phyctxt = &phy;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_ic.ic_state = IEEE80211_S_RUN;
        sc->sc_flags = IWX_FLAG_STA_ACTIVE;

        // Pending newstate_task blocks update* and mac_ctxt_task
        sc->newstate_task.t_flags = TASK_ONQUEUE;
        ItlIwx::iwx_updateprot(&sc->sc_ic);
        ItlIwx::iwx_updateslot(&sc->sc_ic);
        ItlIwx::iwx_updateedca(&sc->sc_ic);
        ItlIwx::iwx_updatedtim(&sc->sc_ic);
        assert((sc->mac_ctxt_task.t_flags & TASK_ONQUEUE) == 0);
        ItlIwx::iwx_mac_ctxt_task(sc);
        assert(drv.calls.empty() && drv.cmds.empty());

        // Clear pending newstate_task -> update* queues and task runs
        sc->newstate_task.t_flags = 0;
        ItlIwx::iwx_updatedtim(&sc->sc_ic);
        assert(sc->mac_ctxt_task.t_flags & TASK_ONQUEUE);
        ItlIwx::iwx_mac_ctxt_task(sc);
        assert(drv.cmds.size() == 1 && drv.cmds[0].id == IWX_MAC_CONTEXT_CMD);
        assert(drv.calls[0] == "add_mac_ctxt_task");
        assert(drv.calls[1] == "config_he_sta");
        assert(drv.calls[2] == "unprotect_session");
    }

    // 5. iwx_auth 900 TU and rm_mgmt_queue error cleanup
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        ieee80211_channel ch{5180, 0};
        bss.in_ni.ni_chan = &ch;
        bss.in_ni.ni_intval = 100;
        sc->sc_ic.ic_bss = &bss.in_ni;
        setbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD);

        const unsigned joinsBefore = g_cca_at_join;
        assert(drv.iwx_auth(sc) == 0);
        assert(g_cca_at_join == joinsBefore + 1 && g_cca_at_join_bssid != nullptr);   // once per join, with its BSSID
        assert(drv.last_protect_duration == 900);

        // Zero ni_intval defaults to 900
        ItlIwx drv2;
        iwx_node bss2{};
        bss2.in_ni.ni_chan = &ch;
        bss2.in_ni.ni_intval = 0;
        drv2.com.sc_ic.ic_bss = &bss2.in_ni;
        setbit(drv2.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD);
        assert(drv2.iwx_auth(&drv2.com) == 0);
        assert(drv2.last_protect_duration == 900);

        // Failure in iwx_clear_statistics triggers rm_mgmt_queue -> rm_sta -> rm_binding -> rm_mac_ctxt
        ItlIwx drv3;
        iwx_node bss3{};
        bss3.in_ni.ni_chan = &ch;
        drv3.com.sc_ic.ic_bss = &bss3.in_ni;
        drv3.clear_stats_err = EIO;
        assert(drv3.iwx_auth(&drv3.com) == EIO);
        assert(!drv3.cmds.empty());
        bool saw_disable_mgmt = false;
        for (const auto &c : drv3.cmds) {
            if (c.id == IWX_SCD_QUEUE_CFG) {
                auto *qcmd = (const iwx_tx_queue_cfg_cmd *)c.payload.data();
                if (qcmd->tid == IWX_MGMT_TID && qcmd->flags == 0)
                    saw_disable_mgmt = true;
            }
        }
        assert(saw_disable_mgmt);
        assert((drv3.com.sc_flags & (IWX_FLAG_STA_ACTIVE | IWX_FLAG_BINDING_ACTIVE | IWX_FLAG_MAC_ACTIVE)) == 0);
    }

    // 6. iwx_ioctl SIOCS80211POWER runtime toggle
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        bss.in_ni.ni_intval = 100;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_ic.ic_state = IEEE80211_S_RUN;
        sc->sc_ic.ic_flags = IEEE80211_F_PMGTON;
        sc->sc_flags = IWX_FLAG_MAC_ACTIVE;

        struct { int i_enabled; } pwr{0};
        drv.workloop.in_gate = false;
        assert(ItlIwx::iwx_ioctl(&sc->sc_ic.ic_ac.ac_if, SIOCS80211POWER, (caddr_t)&pwr) == 0);
        assert(drv.gate.run_action_calls == 1);
        assert((sc->sc_ic.ic_flags & IEEE80211_F_PMGTON) == 0);
        assert(drv.cmds.size() == 2);
        auto *dcmd = (const iwx_device_power_cmd *)drv.cmds[0].payload.data();
        assert(dcmd->flags == 0);

        drv.cmds.clear();
        pwr.i_enabled = 1;
        assert(ItlIwx::iwx_ioctl(&sc->sc_ic.ic_ac.ac_if, SIOCS80211POWER, (caddr_t)&pwr) == 0);
        assert(sc->sc_ic.ic_flags & IEEE80211_F_PMGTON);
        assert(drv.cmds.size() == 2);
        dcmd = (const iwx_device_power_cmd *)drv.cmds[0].payload.data();
        assert(dcmd->flags == IWX_DEVICE_POWER_FLAGS_POWER_SAVE_ENA_MSK);
    }

    std::puts("PASS: iwx_u1_m1_power_assoc");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="forbidden-u1m1-") as tmpdir:
    cpp = Path(tmpdir) / "test.cpp"
    exe = Path(tmpdir) / "test"
    cpp.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        "-Wall", "-Wextra", "-Wno-unused-function", "-Wno-unused-variable", "-Wno-unused-parameter", "-Wno-address-of-packed-member",
        str(cpp), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
