#!/usr/bin/env python3
"""Exercise Stage A fragmented scan timing, UMAC dwell v10/v11/v12/v14/v17, DHCP grace scan filter, and BT coex."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
iwm_scan_src = (root / "itlwm/hal_iwm/scan.cpp").read_text()
sky_src = (root / "ForbiddenItlwm/AirportItlwmSkywalkInterface.cpp").read_text()
v2_src = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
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


iwx_umac_v1_block = iwx_src[
    iwx_src.index("#ifndef AIRPORT_WCL\nint ItlIwx::iwx_umac_scan(") :
    iwx_src.index("\n\nint ItlIwx::\niwx_umac_scan_v12(")
]

iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "bool ItlIwx::\niwx_scan_bt_coex_2g("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_dwell_v10("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_dwell_v11("),
    iwx_umac_v1_block,
    extract_fn(iwx_src, "int ItlIwx::\niwx_umac_scan_v12("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_umac_scan_v14("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_umac_scan_v17("),
    extract_fn(iwx_src, "bool ItlIwx::\nawdlSchedCh6Ensure("),
])

iwm_fns = "\n\n".join([
    extract_fn(iwm_scan_src, "static bool\niwm_scan_bt_coex_2g("),
    extract_fn(iwm_scan_src, "int ItlIwm::\niwm_lmac_scan("),
    extract_fn(iwm_scan_src, "int ItlIwm::\niwm_umac_scan_size("),
    extract_fn(iwm_scan_src, "struct iwm_scan_umac_chan_param *ItlIwm::\niwm_get_scan_req_umac_chan_param("),
    extract_fn(iwm_scan_src, "void *ItlIwm::\niwm_get_scan_req_umac_data("),
    extract_fn(iwm_scan_src, "int ItlIwm::\niwm_umac_scan("),
])

v2_frag_global = extract_fn(v2_src, "namespace AirportWCL {\nbool itlDisableFragScan")

sky_fns = "\n\n".join([
    v2_frag_global,
    extract_fn(v2_src, "bool AirportItlwm::hasConfiguredIpv4() const"),
    extract_fn(sky_src, "bool AirportItlwmSkywalkInterface::refreshDhcpGraceWindow()"),
    extract_fn(sky_src, "bool AirportItlwmSkywalkInterface::inDhcpGraceWindow()"),
    extract_fn(sky_src, "void AirportItlwmSkywalkInterface::startDhcpGraceWindow()"),
    extract_fn(sky_src, "void AirportItlwmSkywalkInterface::clearDhcpGraceWindow()"),
    extract_fn(sky_src, "void AirportItlwmSkywalkInterface::applyPowerSaveState()"),
    extract_fn(wcl_src, "IOReturn AirportItlwmSkywalkInterface::startWCLScan("),
])

program = r"""
#include <WCL.hpp>
#ifndef AIRPORT_WCL
#include <ItlNativeScan.hpp>
#endif
#include <arpa/inet.h>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <vector>

using IOReturn = int;
using OSObject = void;
using u_int = unsigned int;
using ifnet_t = struct _ifnet *;
using ifaddr_t = struct _ifaddr *;

constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnError = -1;
constexpr IOReturn kIOReturnBusy = -2;
constexpr IOReturn kIOReturnUnsupported = -3;
constexpr IOReturn kIOReturnBadArgument = -4;
constexpr IOReturn kIOReturnNotReady = -5;
constexpr IOReturn kIOReturnNoMemory = -6;
constexpr IOReturn kIOReturnAborted = -7;
constexpr IOReturn kIOReturnOffline = -9;

#define __packed __attribute__((packed))
#define XYLog(...) ((void)0)
#define DEVNAME(sc) "iwx0"
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#ifndef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#endif
#ifndef NBBY
#define NBBY 8
#endif
#define isset(a, i) (((a)[(i) / NBBY] & (1U << ((i) % NBBY))) != 0)
#define setbit(a, i) ((a)[(i) / NBBY] |= (1U << ((i) % NBBY)))
#define bzero(p, n) memset((p), 0, (n))
#define ERANGE 34
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define cpu_to_le16(x) static_cast<uint16_t>(x)
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};
enum {
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_2GHZ = 0x01,
    IEEE80211_CHAN_5GHZ = 0x02,
    IEEE80211_CHAN_PASSIVE = 0x04,
    IEEE80211_CHAN_DFS = 0x08,
    IEEE80211_ELEMID_SSID = 0,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_F_PMGTON = 1 << 10,
    IEEE80211_F_BGSCAN = 1 << 0,
    IEEE80211_F_ASCAN = 1 << 1,
    IEEE80211_F_SCAN_ALL = 1 << 2,
    IEEE80211_C_SCAN_PREEMPT = 0x00800000,
    IEEE80211_EVT_SCAN_DONE = 4,
    IFF_RUNNING = 0x40,
    M_NOWAIT = 1,
    M_WAITOK = 2,
    M_ZERO = 4,
};
enum {
    APPLE80211_POWERSAVE_MODE_DISABLED = 0,
    APPLE80211_POWERSAVE_MODE_80211 = 1,
};

enum {
    IWX_LONG_GROUP = 1,
    IWX_SCAN_REQ_UMAC = 0x0d,
    IWX_FW_CMD_VER_UNKNOWN = 0xff,
    IWX_SCAN_REQ_UMAC_SIZE_V1 = 36,
    IWX_SCAN_REQ_UMAC_SIZE_V7 = 48,
    IWX_SCAN_REQ_UMAC_SIZE_V8 = 64,
    IWX_SCAN_REQ_UMAC_SIZE_V9 = 64,
    IWX_MAX_CMD_PAYLOAD_SIZE = 4096,
    IWX_SCAN_PRIORITY_HIGH = 2,
    IWX_UMAC_SCAN_GEN_FLAGS_PASS_ALL = 1 << 1,
    IWX_UMAC_SCAN_GEN_FLAGS_ITER_COMPLETE = 1 << 2,
    IWX_UMAC_SCAN_GEN_FLAGS_FRAGMENTED = 1 << 3,
    IWX_UMAC_SCAN_GEN_FLAGS_LMAC2_FRAGMENTED = 1 << 4,
    IWX_UMAC_SCAN_GEN_FLAGS_EXTENDED_DWELL = 1 << 6,
    IWX_UMAC_SCAN_GEN_FLAGS_PRE_CONNECT = 1 << 7,
    IWX_UMAC_SCAN_GEN_FLAGS_PASSIVE = 1 << 8,
    IWX_UMAC_SCAN_GEN_FLAGS_ADAPTIVE_DWELL = 1 << 11,
    IWX_UMAC_SCAN_GEN_FLAGS_RRM_ENABLED = 1 << 14,
    IWX_UMAC_SCAN_GEN_FLAGS2_ALLOW_CHNL_REORDER = 1 << 1,
    IWX_UCODE_TLV_API_ADAPTIVE_DWELL = 34,
    IWX_UCODE_TLV_API_ADWELL_HB_DEF_N_AP = 43,
    IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT = 31,
    IWX_UCODE_TLV_CAPA_WFA_TPC_REP_IE_SUPPORT = 32,
    IWX_MAC_CONTEXT_CMD = 0x28,
    IWX_BINDING_CONTEXT_CMD = 0x2b,
    IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_FW_CTXT_INVALID = 0xffffffffU,
    IWX_MAX_MACS_IN_BINDING = 4,
    IWX_LMAC_24G_INDEX = 0,
    IWX_FW_MAC_TYPE_P2P_DEVICE = 6,
    IWX_TSF_ID_D = 3,
    IWX_MAC_FILTER_IN_PROMISC = 1 << 0,
    IWX_MAC_FILTER_IN_CONTROL_AND_MGMT = 1 << 1,
    IWX_MAC_FILTER_ACCEPT_GRP = 1 << 2,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_UCODE_TLV_API_FRAGMENTED_SCAN = 8,
    IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2 = 42,
    IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER = 58,
    IWX_NUM_UCODE_TLV_API = 128,
    IWX_UCODE_TLV_CAPA_CDB_SUPPORT = 40,
    IWX_NUM_UCODE_TLV_CAPA = 128,
    IWX_SCAN_LB_LMAC_IDX = 0,
    IWX_SCAN_HB_LMAC_IDX = 1,
    IWX_SCAN_PRIORITY_EXT_6 = 6,
    IWX_SCAN_MAX_NUM_CHANS_V3 = 67,
    IWX_SCAN_SHORT_SSID_MAX_SIZE = 8,
    IWX_SCAN_BSSID_MAX_SIZE = 16,
    IWX_PROBE_OPTION_MAX = 20,
    IWL_SCAN_DWELL_ACTIVE = 10,
    IWL_SCAN_DWELL_PASSIVE = 110,
    IWL_SCAN_DWELL_FRAGMENTED = 44,
    IWL_SCAN_DWELL_EXTENDED = 90,
    IWX_SCAN_ADWELL_MAX_BUDGET_FULL_SCAN = 300,
    IWX_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN = 100,
    IWX_SCAN_ADWELL_DEFAULT_HB_N_APS = 8,
    IWX_SCAN_ADWELL_DEFAULT_LB_N_APS = 2,
    IWX_SCAN_ADWELL_DEFAULT_N_APS_SOCIAL = 10,
    IWX_SCAN_ADWELL_N_APS_GO_FRIENDLY = 10,
    IWX_SCAN_ADWELL_N_APS_SOCIAL_CHS = 2,
    IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER = 1 << 0,
    IWL_SCAN_NUM_OF_FRAGS = 3,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL = 1 << 1,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_NTFY_ITER_COMPLETE = 1 << 2,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC1 = 1 << 3,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC2 = 1 << 4,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL = 1 << 7,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE = 1 << 11,
    kAwdlSchedCh6MacId = 3,
    kAwdlSchedCh6PhyId = 2,
    kAwdlSchedCh6Channel = 6,
};

#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
#define IEEE80211_CHAN_ANYC reinterpret_cast<ieee80211_channel *>(-1)
#define iwx_cmd_id(sub, grp, ver) (((uint32_t)(grp) << 8) | ((uint32_t)(sub) & 0xff))
#define IWX_FW_CMD_ID_AND_COLOR(id, color) ((uint32_t(id) & 0xffff) | ((uint32_t(color) & 0xffff) << 16))
#define malloc(len, type, flags) calloc(1, (len))

static uint8_t etheranyaddr[6] = {};
struct ieee80211_channel { uint16_t ic_freq = 0; uint32_t ic_flags = 0; };
struct ieee80211_node { ieee80211_channel *ni_chan = nullptr; int ni_port_valid = 1; };
struct iwx_phy_ctxt { uint16_t id = 0; uint16_t color = 0; ieee80211_channel *channel = nullptr; };
struct iwx_node { ieee80211_node in_ni; iwx_phy_ctxt *in_phyctxt = nullptr; };
struct _ifnet { void *if_softc = nullptr; unsigned if_flags = IFF_RUNNING; };
struct _ifaddr { struct sockaddr_in addr{}; };

static std::vector<uint32_t> g_if_ipv4_addrs;
static int ifnet_get_address_list_family(ifnet_t, ifaddr_t **addrs, int family) {
    if (family != AF_INET) return EINVAL;
    ifaddr_t *list = (ifaddr_t *)calloc(g_if_ipv4_addrs.size() + 1, sizeof(ifaddr_t));
    for (size_t i = 0; i < g_if_ipv4_addrs.size(); ++i) {
        auto *a = new _ifaddr();
        a->addr.sin_family = AF_INET;
        a->addr.sin_addr.s_addr = htonl(g_if_ipv4_addrs[i]);
        list[i] = a;
    }
    *addrs = list;
    return 0;
}
static int ifaddr_address(ifaddr_t addr, struct sockaddr *sa, size_t len) {
    if (!addr || len < sizeof(struct sockaddr_in)) return EINVAL;
    memcpy(sa, &addr->addr, sizeof(struct sockaddr_in));
    return 0;
}
static void ifnet_free_address_list(ifaddr_t *addrs) {
    if (!addrs) return;
    for (size_t i = 0; addrs[i] != nullptr; ++i) delete addrs[i];
    free(addrs);
}

struct ieee80211com {
    _ifnet ic_if;
    void *ic_softc = nullptr;
    enum ieee80211_state ic_state = IEEE80211_S_RUN;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = 0;
    uint8_t ic_myaddr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x10};
    ieee80211_node *ic_bss = nullptr;
    ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    int ic_des_esslen = 0;
    uint8_t ic_des_essid[32] = {};
    int ic_wcl_scan_requested = 0;
    int ic_wcl_scan_active = 0;
    int ic_wcl_scan_restricted = 0;
    uint32_t ic_wcl_scan_away_time_ms = 0;
    int ic_wcl_scan_ssid_length = 0;
    uint8_t ic_wcl_scan_ssid[32] = {};
    uint8_t ic_wcl_scan_channels[32] = {};
    int ic_wcl_join_requested = 0;
    unsigned ic_wcl_join_channel = 0;
    unsigned ic_wcl_scan_preempt = 0;
    int (*ic_newstate)(ieee80211com *, enum ieee80211_state, int) = nullptr;
};
static int ieee80211_chan2ieee(ieee80211com *ic, ieee80211_channel *c) {
    return int(c - ic->ic_channels);
}
static int ieee80211_new_state(ieee80211com *ic, enum ieee80211_state ns, int a) {
    return ic->ic_newstate ? ic->ic_newstate(ic, ns, a) : 0;
}

struct iwx_scan_umac_chan_param { uint8_t flags, count; uint16_t reserved; } __packed;
struct iwx_scan_channel_cfg_umac { uint32_t flags; uint32_t v; } __packed;
struct iwx_scan_channel_cfg_umac_v5 { uint32_t flags; uint8_t ch, psd, ic, ii; } __packed;
struct iwx_scan_general_params_v10 {
    uint16_t flags; uint8_t reserved, scan_start_mac_id, active_dwell[2], adwell_default_2g, adwell_default_5g, adwell_default_social_chn, reserved1;
    uint16_t adwell_max_budget; uint32_t max_out_of_time[2], suspend_time[2], scan_priority; uint8_t passive_dwell[2], num_of_fragments[2];
} __packed;
struct iwx_scan_general_params_v11 {
    uint16_t flags; uint8_t reserved, scan_start_mac_or_link_id, active_dwell[2], adwell_default_2g, adwell_default_5g, adwell_default_social_chn, flags2;
    uint16_t adwell_max_budget; uint32_t max_out_of_time[2], suspend_time[2], scan_priority; uint8_t passive_dwell[2], num_of_fragments[2];
} __packed;
struct iwx_scan_channel_params_v4 { uint8_t flags, count, num_of_aps_override, reserved; iwx_scan_channel_cfg_umac channel_config[67]; uint8_t adwell_ch_override_bitmap[16]; } __packed;
struct iwx_scan_channel_params_v6 { uint8_t flags, count, n_aps_override[2]; iwx_scan_channel_cfg_umac channel_config[67]; } __packed;
struct iwx_scan_channel_params_v7 { uint8_t flags, count, n_aps_override[2]; iwx_scan_channel_cfg_umac_v5 channel_config[67]; } __packed;
struct iwx_scan_umac_schedule { uint16_t interval; uint8_t iter_count, reserved; } __packed;
struct iwx_scan_periodic_parms_v1 { iwx_scan_umac_schedule schedule[2]; uint16_t delay, reserved; } __packed;
struct iwx_scan_probe_req { uint8_t buf[64]; } __packed;
struct iwx_ssid_ie { uint8_t id, len, ssid[32]; } __packed;
struct iwx_scan_probe_params_v3 {
    iwx_scan_probe_req preq; uint8_t ssid_num, bssid_num; uint16_t reserved; iwx_ssid_ie direct_scan[20]; uint32_t short_ssid[8]; uint8_t bssid_array[16][6];
} __packed;
struct iwx_scan_probe_params_v4 {
    iwx_scan_probe_req preq; uint8_t short_ssid_num, bssid_num; uint16_t reserved; iwx_ssid_ie direct_scan[20]; uint32_t short_ssid[8]; uint8_t bssid_array[16][6];
} __packed;
struct iwx_scan_req_params_v12 {
    iwx_scan_general_params_v10 general_params; iwx_scan_channel_params_v4 channel_params;
    iwx_scan_periodic_parms_v1 periodic_params; iwx_scan_probe_params_v3 probe_params;
} __packed;
struct iwx_scan_req_params_v14 {
    iwx_scan_general_params_v10 general_params; iwx_scan_channel_params_v6 channel_params;
    iwx_scan_periodic_parms_v1 periodic_params; iwx_scan_probe_params_v4 probe_params;
} __packed;
struct iwx_scan_req_params_v17 {
    iwx_scan_general_params_v11 general_params; iwx_scan_channel_params_v7 channel_params;
    iwx_scan_periodic_parms_v1 periodic_params; iwx_scan_probe_params_v4 probe_params;
} __packed;
struct iwx_scan_req_umac_tail_v1 {
    iwx_scan_umac_schedule schedule[2]; uint16_t delay, reserved; iwx_scan_probe_req preq; iwx_ssid_ie direct_scan[20];
} __packed;
struct iwx_scan_req_umac_tail_v2 {
    iwx_scan_umac_schedule schedule[2]; uint16_t delay, reserved; iwx_scan_probe_req preq; iwx_ssid_ie direct_scan[20];
} __packed;
struct iwx_scan_req_umac {
    uint32_t flags, uid, ooc_priority;
    uint16_t general_flags;
    uint8_t reserved, scan_start_mac_id;
    union {
        struct {
            uint8_t extended_dwell, active_dwell, passive_dwell, fragmented_dwell;
            uint32_t max_out_time, suspend_time, scan_priority;
            iwx_scan_umac_chan_param channel;
            uint8_t data[];
        } v1;
        struct {
            uint8_t extended_dwell, active_dwell, passive_dwell, fragmented_dwell;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            iwx_scan_umac_chan_param channel;
            uint8_t data[];
        } v6;
        struct {
            uint8_t active_dwell, passive_dwell, fragmented_dwell, adwell_default_n_aps, adwell_default_n_aps_social, reserved3;
            uint16_t adwell_max_budget;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            iwx_scan_umac_chan_param channel;
            uint8_t data[];
        } v7;
        struct {
            uint8_t active_dwell[2], reserved2, adwell_default_n_aps, adwell_default_n_aps_social, general_flags2;
            uint16_t adwell_max_budget;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            uint8_t passive_dwell[2], num_of_fragments[2];
            iwx_scan_umac_chan_param channel;
            uint8_t data[];
        } v8;
        struct {
            uint8_t active_dwell[2], adwell_default_hb_n_aps, adwell_default_lb_n_aps, adwell_default_n_aps_social, general_flags2;
            uint16_t adwell_max_budget;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            uint8_t passive_dwell[2], num_of_fragments[2];
            iwx_scan_umac_chan_param channel;
            uint8_t data[];
        } v9;
    };
} __packed;
struct iwx_scan_req_umac_v12 { uint32_t uid, ooc_priority; iwx_scan_req_params_v12 scan_params; } __packed;
struct iwx_scan_req_umac_v14 { uint32_t uid, ooc_priority; iwx_scan_req_params_v14 scan_params; } __packed;
struct iwx_scan_req_umac_v17 { uint32_t uid, ooc_priority; iwx_scan_req_params_v17 scan_params; } __packed;
struct iwx_host_cmd { uint32_t id; uint16_t len[2]; const void *data[2]; uint32_t flags; };
struct iwx_mac_ctx_cmd {
    uint32_t id_and_color, action, mac_type, tsf_id;
    uint8_t node_addr[6], bssid_addr[6];
    uint32_t cck_rates, ofdm_rates, filter_flags;
};
struct iwx_binding_cmd {
    uint32_t id_and_color, action, phy, macs[IWX_MAX_MACS_IN_BINDING], lmac_id;
};

struct iwx_softc {
    ieee80211com sc_ic;
    int sc_generation = 1;
    uint32_t sc_capa_n_scan_channels = 8;
    uint32_t sc_flags = 0;
    uint32_t sc_scan_uid = 0;
    uint32_t sc_scan_next_uid = 0;
    uint32_t sc_wcl_scan_uid = 0;
    uint8_t sc_ucode_api[howmany(IWX_NUM_UCODE_TLV_API, NBBY)] = {};
    uint8_t sc_enabled_capa[howmany(IWX_NUM_UCODE_TLV_CAPA, NBBY)] = {};
    iwx_phy_ctxt sc_phyctxt[4] = {};
    bool sc_bt_coex_active = false;
    uint32_t sc_bt_coex_profile_mask = 0;
};

static bool itlBtCoexOff = false;
static uint32_t itlScanMaxOutTU = 0;
static bool awdlBackgroundScanActive = false;
static int awdlCountryDiscovery = 0;
static bool awdlSchedCh6Off = false, awdlSchedCh6Added = false, awdlSchedCh6Tx = false, awdlCh6TxOff = false;
static bool awdlCh6TxStaAdded = false, awdlSchedHandleAdded = false, awdlCoexMultiActive = false;
static bool awdlCoexMovePending = false, awdlCoexPhyShared = false;
static int awdlSchedCh6Gen = -1, awdlCh6TxGen = -1, awdlSchedHandleGen = -1;
static unsigned awdlCoexChannel = 149;
static uint32_t awdlSchedCh6Err = 0, awdlSchedCh6Adds = 0;

struct SentCmd { uint32_t id; std::vector<uint8_t> payload; };

class ItlIwx {
public:
    std::vector<SentCmd> cmds;
    int ch6_removes = 0;
    bool ch6_tx_setup_called = false;
    uint8_t mock_scan_ver = IWX_FW_CMD_VER_UNKNOWN;
#ifndef AIRPORT_WCL
    struct {
        bool pending = false;
        uint32_t uid = 0;
        ItlNativeScan::Request request{};
        bool busy() const { return false; }
    } nativeScan;
    bool nativeNormalScanInFlight = false;
    int iwx_umac_scan_owned(iwx_softc *, int, bool);
#endif
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, int, int) { return mock_scan_ver; }
    int iwx_umac_scan_size(iwx_softc *) { return 4096; }
    int iwx_fill_probe_req(iwx_softc *, iwx_scan_probe_req *) { return 0; }
    int iwx_fill_probe_req_v1(iwx_softc *, iwx_scan_probe_req *) { return 0; }
    void iwx_scan_umac_fill_ch_p_v6(iwx_softc *, iwx_scan_channel_params_v6 *cp, uint32_t, int) { cp->count = 1; }
    void iwx_scan_umac_fill_ch_p_v7(iwx_softc *, iwx_scan_channel_params_v7 *cp, uint32_t, int) { cp->count = 1; }
    uint8_t iwx_umac_scan_fill_channels(iwx_softc *, iwx_scan_channel_cfg_umac *, int, int) { return 1; }
    uint8_t iwx_umac_scan_fill_channels_bounded(iwx_softc *, iwx_scan_channel_cfg_umac *, size_t, int, int) { return 1; }
    iwx_scan_umac_chan_param *iwx_get_scan_req_umac_chan_param(iwx_softc *, iwx_scan_req_umac *req) { return &req->v8.channel; }
    void *iwx_get_scan_req_umac_data(iwx_softc *, iwx_scan_req_umac *req) { return req->v8.data; }
    uint16_t iwx_scan_umac_flags_v2(iwx_softc *, int) { return IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL; }
    void iwx_scan_umac_fill_general_p_v10(iwx_softc *sc, iwx_scan_general_params_v10 *gp, uint16_t gf, int bg) {
        gp->flags = gf;
        iwx_scan_umac_dwell_v10(sc, gp, bg);
    }
    void iwx_scan_umac_fill_general_p_v11(iwx_softc *sc, iwx_scan_general_params_v11 *gp, uint16_t gf, int bg) {
        gp->flags = gf;
        iwx_scan_umac_dwell_v11(sc, gp, bg);
    }
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *h) {
        cmds.push_back({h->id, std::vector<uint8_t>((const uint8_t *)h->data[0], (const uint8_t *)h->data[0] + h->len[0])});
        return 0;
    }
    int iwx_send_cmd_pdu(iwx_softc *, uint32_t id, uint32_t, uint16_t len, const void *d) {
        cmds.push_back({id, std::vector<uint8_t>((const uint8_t *)d, (const uint8_t *)d + len)});
        return 0;
    }
    int iwx_send_cmd_pdu_status(iwx_softc *, uint32_t id, uint16_t len, const void *d, uint32_t *status) {
        if (status) *status = 0;
        cmds.push_back({id, std::vector<uint8_t>((const uint8_t *)d, (const uint8_t *)d + len)});
        return 0;
    }
    int iwx_phy_ctxt_cmd(iwx_softc *, iwx_phy_ctxt *, uint8_t, uint8_t, uint32_t, uint32_t) { return 0; }
    void awdlSchedCh6Remove(iwx_softc *) { ++ch6_removes; awdlSchedCh6Added = false; }
    int awdlCh6TxSetup(iwx_softc *) { ch6_tx_setup_called = true; return 0; }

    bool iwx_scan_bt_coex_2g(iwx_softc *, int);
    void iwx_scan_umac_dwell_v10(iwx_softc *, iwx_scan_general_params_v10 *, int);
    void iwx_scan_umac_dwell_v11(iwx_softc *, iwx_scan_general_params_v11 *, int);
    int iwx_umac_scan(iwx_softc *, int);
    int iwx_umac_scan_v12(iwx_softc *, int);
    int iwx_umac_scan_v14(iwx_softc *, int);
    int iwx_umac_scan_v17(iwx_softc *, int);
    bool awdlSchedCh6Ensure(iwx_softc *);
};
""" + "\n" + iwx_fns + r"""

// ================= HAL IWM SCAN (P2-4 WCL + non-WCL) =================
namespace HalIwmScanTest {
enum {
    IWM_SCAN_OFFLOAD_REQUEST_CMD = 0x51,
    IWM_SCAN_REQ_UMAC = 0x0d,
    IWM_LONG_GROUP = 1,
    IWM_CMD_ASYNC = 1 << 0,
    IWM_PHY_BAND_24 = 1 << 0,
    IWM_PHY_BAND_5 = 1 << 1,
    IWM_MAC_FILTER_ACCEPT_GRP = 1 << 2,
    IWM_MAC_FILTER_IN_BEACON = 1 << 0,
    IWM_TX_CMD_FLG_SEQ_CTL = 1 << 0,
    IWM_TX_CMD_FLG_BT_DIS = 1 << 1,
    IWM_AUX_STA_ID = 1,
    IWM_SCAN_PRIORITY_HIGH = 2,
    IWM_SCAN_LB_LMAC_IDX = 0,
    IWM_SCAN_ADWELL_DEFAULT_N_APS_SOCIAL = 10,
    IWM_SCAN_ADWELL_DEFAULT_LB_N_APS = 2,
    IWM_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN = 100,
    IWM_SCAN_ADWELL_MAX_BUDGET_FULL_SCAN = 300,
    IWM_MAX_CMD_PAYLOAD_SIZE = 4096,
    IWM_SCAN_REQ_UMAC_SIZE_V1 = 36,
    IWM_SCAN_REQ_UMAC_SIZE_V7 = 48,
    IWM_SCAN_REQ_UMAC_SIZE_V8 = 64,
    IWM_UCODE_TLV_API_FRAGMENTED_SCAN = 8,
    IWM_UCODE_TLV_API_ADAPTIVE_DWELL = 34,
    IWM_UCODE_TLV_API_ADAPTIVE_DWELL_V2 = 42,
    IWM_UCODE_TLV_API_SCAN_EXT_CHAN_VER = 58,
    IWM_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT = 31,
    IWM_UCODE_TLV_CAPA_WFA_TPC_REP_IE_SUPPORT = 32,
    IWM_LMAC_SCAN_FLAG_PASS_ALL = 1 << 0,
    IWM_LMAC_SCAN_FLAG_ITER_COMPLETE = 1 << 1,
    IWM_LMAC_SCAN_FLAG_FRAGMENTED = 1 << 2,
    IWM_LMAC_SCAN_FLAG_EXTENDED_DWELL = 1 << 3,
    IWM_LMAC_SCAN_FLAG_PASSIVE = 1 << 4,
    IWM_LMAC_SCAN_FLAG_PRE_CONNECTION = 1 << 5,
    IWM_LMAC_SCAN_FLAGS_RRM_ENABLED = 1 << 6,
    IWM_UMAC_SCAN_GEN_FLAGS_PASS_ALL = 1 << 1,
    IWM_UMAC_SCAN_GEN_FLAGS_ITER_COMPLETE = 1 << 2,
    IWM_UMAC_SCAN_GEN_FLAGS_FRAGMENTED = 1 << 3,
    IWM_UMAC_SCAN_GEN_FLAGS_EXTENDED_DWELL = 1 << 6,
    IWM_UMAC_SCAN_GEN_FLAGS_PRE_CONNECT = 1 << 7,
    IWM_UMAC_SCAN_GEN_FLAGS_PASSIVE = 1 << 8,
    IWM_UMAC_SCAN_GEN_FLAGS_ADAPTIVE_DWELL = 1 << 11,
    IWM_UMAC_SCAN_GEN_FLAGS_RRM_ENABLED = 1 << 14,
    IWM_UMAC_SCAN_GEN_FLAGS2_ALLOW_CHNL_REORDER = 1 << 1,
    M_DEVBUF = 0,
};
#define iwm_cmd_id(sub, grp, ver) (((uint32_t)(grp) << 8) | ((uint32_t)(sub) & 0xff))
struct iwm_scan_req_tx_cmd { uint32_t tx_flags, rate_n_flags, sta_id; } __packed;
struct iwm_scan_channel_cfg_lmac { uint32_t flags, channel_num; } __packed;
struct iwm_scan_channel_cfg_umac { uint32_t flags, v; } __packed;
struct iwm_scan_probe_req_v1 { uint8_t buf[64]; } __packed;
struct iwm_scan_probe_req { uint8_t buf[64]; } __packed;
struct iwm_ssid_ie { uint8_t id, len, ssid[32]; } __packed;
struct iwm_scan_schedule_lmac { uint8_t iterations, full_scan_mul; } __packed;
struct iwm_scan_channel_opt { uint16_t non_ebs_ratio, reserved; } __packed;
struct iwm_scan_req_lmac {
    uint32_t reserved1;
    uint8_t n_channels, active_dwell, passive_dwell, fragmented_dwell, extended_dwell, reserved2;
    uint16_t rx_chain_select;
    uint32_t scan_flags, max_out_time, suspend_time, flags, filter_flags;
    iwm_scan_req_tx_cmd tx_cmd[2];
    iwm_ssid_ie direct_scan[20];
    uint32_t scan_prio, iter_num, delay;
    iwm_scan_schedule_lmac schedule[2];
    iwm_scan_channel_opt channel_opt[2];
    uint8_t data[];
} __packed;
struct iwm_scan_umac_schedule { uint16_t interval; uint8_t iter_count, reserved; } __packed;
struct iwm_scan_req_umac_tail_v1 {
    iwm_scan_umac_schedule schedule[2]; uint16_t delay, reserved; iwm_scan_probe_req_v1 preq; iwm_ssid_ie direct_scan[20];
} __packed;
struct iwm_scan_req_umac_tail_v2 {
    iwm_scan_umac_schedule schedule[2]; uint16_t delay, reserved; iwm_scan_probe_req preq; iwm_ssid_ie direct_scan[20];
} __packed;
struct iwm_scan_umac_chan_param { uint8_t flags, count; uint16_t reserved; } __packed;
struct iwm_scan_req_umac {
    uint32_t flags, uid, ooc_priority;
    uint16_t general_flags;
    uint8_t reserved, scan_start_mac_id;
    union {
        struct {
            uint8_t extended_dwell, active_dwell, passive_dwell, fragmented_dwell;
            uint32_t max_out_time, suspend_time, scan_priority;
            iwm_scan_umac_chan_param channel;
            uint8_t data[];
        } v1;
        struct {
            uint8_t extended_dwell, active_dwell, passive_dwell, fragmented_dwell;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            iwx_scan_umac_chan_param channel;
            uint8_t data[];
        } v6;
        struct {
            uint8_t active_dwell, passive_dwell, fragmented_dwell, adwell_default_n_aps, adwell_default_n_aps_social, reserved3;
            uint16_t adwell_max_budget;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            iwm_scan_umac_chan_param channel;
            uint8_t data[];
        } v7;
        struct {
            uint8_t active_dwell[2], reserved2, adwell_default_n_aps, adwell_default_n_aps_social, general_flags2;
            uint16_t adwell_max_budget;
            uint32_t max_out_time[2], suspend_time[2], scan_priority;
            uint8_t passive_dwell[2], num_of_fragments[2];
            iwm_scan_umac_chan_param channel;
            uint8_t data[];
        } v8;
    };
} __packed;
struct iwm_host_cmd { uint32_t id; uint16_t len[2]; const void *data[2]; uint32_t flags; };
struct iwm_softc {
    ieee80211com sc_ic;
    uint32_t sc_capa_n_scan_channels = 8;
    struct { int sku_cap_band_52GHz_enable = 1; } sc_nvm;
    uint8_t sc_ucode_api[16] = {};
    uint8_t sc_enabled_capa[16] = {};
    bool sc_bt_coex_active = false;
};
class ItlIwm {
public:
    std::vector<SentCmd> cmds;
    uint16_t iwm_scan_rx_chain(iwm_softc *) { return 1; }
    uint32_t iwm_scan_rate_n_flags(iwm_softc *, int, int) { return 0; }
    uint8_t iwm_lmac_scan_fill_channels(iwm_softc *, iwm_scan_channel_cfg_lmac *, int, int) { return 1; }
    uint8_t iwm_umac_scan_fill_channels(iwm_softc *, iwm_scan_channel_cfg_umac *, int, int) { return 1; }
    int iwm_fill_probe_req(iwm_softc *, iwm_scan_probe_req *) { return 0; }
    int iwm_fill_probe_req_v1(iwm_softc *, iwm_scan_probe_req_v1 *) { return 0; }
    int iwm_send_cmd(iwm_softc *, iwm_host_cmd *h) {
        cmds.push_back({h->id, std::vector<uint8_t>((const uint8_t *)h->data[0], (const uint8_t *)h->data[0] + h->len[0])});
        return 0;
    }
    int iwm_lmac_scan(iwm_softc *, int);
    int iwm_umac_scan_size(iwm_softc *);
    iwm_scan_umac_chan_param *iwm_get_scan_req_umac_chan_param(iwm_softc *, iwm_scan_req_umac *);
    void *iwm_get_scan_req_umac_data(iwm_softc *, iwm_scan_req_umac *);
    int iwm_umac_scan(iwm_softc *, int);
};
""" + "\n" + iwm_fns + r"""
static void runIwmScanTests() {
    ItlIwm drv;
    iwm_softc sc{};
    setbit(sc.sc_ucode_api, IWM_UCODE_TLV_API_FRAGMENTED_SCAN);
    setbit(sc.sc_ucode_api, IWM_UCODE_TLV_API_ADAPTIVE_DWELL);
    setbit(sc.sc_ucode_api, IWM_UCODE_TLV_API_ADAPTIVE_DWELL_V2);
    sc.sc_ic.ic_channels[6].ic_freq = 2437;
    sc.sc_ic.ic_channels[6].ic_flags = IEEE80211_CHAN_2GHZ;
    sc.sc_ic.ic_channels[36].ic_freq = 5180;
    sc.sc_ic.ic_channels[36].ic_flags = IEEE80211_CHAN_5GHZ;
    ieee80211_node bss2g{&sc.sc_ic.ic_channels[6]};
    ieee80211_node bss5g{&sc.sc_ic.ic_channels[36]};

    // Associated 5 GHz (no 2.4G BT trigger on WCL channel-6 restricted or pure 5G): 50/110 fragmented
    sc.sc_ic.ic_bss = &bss5g;
    sc.sc_bt_coex_active = false;
    drv.cmds.clear();
    assert(drv.iwm_lmac_scan(&sc, 1) == 0);
    auto *lmac = (const iwm_scan_req_lmac *)drv.cmds.back().payload.data();
    assert(lmac->max_out_time == 50 && lmac->suspend_time == 110);
    assert((lmac->scan_flags & IWM_LMAC_SCAN_FLAG_FRAGMENTED) != 0);

    drv.cmds.clear();
    assert(drv.iwm_umac_scan(&sc, 1) == 0);
    auto *umac = (const iwm_scan_req_umac *)drv.cmds.back().payload.data();
    assert(umac->v8.max_out_time[0] == 50 && umac->v8.suspend_time[0] == 110);
    assert((umac->general_flags & IWM_UMAC_SCAN_GEN_FLAGS_FRAGMENTED) != 0);

    // Associated 2.4 GHz + sc_bt_coex_active -> 44/120 on both WCL and !AIRPORT_WCL
    sc.sc_ic.ic_bss = &bss2g;
    sc.sc_bt_coex_active = true;
    drv.cmds.clear();
    assert(drv.iwm_lmac_scan(&sc, 1) == 0);
    lmac = (const iwm_scan_req_lmac *)drv.cmds.back().payload.data();
    assert(lmac->max_out_time == 44 && lmac->suspend_time == 120);

    drv.cmds.clear();
    assert(drv.iwm_umac_scan(&sc, 1) == 0);
    umac = (const iwm_scan_req_umac *)drv.cmds.back().payload.data();
    assert(umac->v8.max_out_time[0] == 44 && umac->v8.suspend_time[0] == 120);
}
} // namespace HalIwmScanTest
// Skywalk + DHCP grace filter fixtures
static uint64_t g_uptime_ns = 1000000000ULL;
static uint64_t skywalkUptimeNs() { return g_uptime_ns; }
static bool g_dhcp_grace_disabled = false;
static bool dhcpGraceDisabled() { return g_dhcp_grace_disabled; }
static uint32_t wclUptimeMs() { return uint32_t(g_uptime_ns / 1000000ULL); }
static bool itlScanDiagOn = false;
static struct {
    void begin(uint32_t, uint32_t, const uint8_t *, uint32_t, const uint8_t *, bool, uint32_t) {}
    void finish(int32_t, uint32_t) {}
} itlScanDiag;
static struct {
    uint32_t requests, accepted, badArg, notReady, busyPending, busyJoin, busyBgscan, busyAuth, noChannel,
        bgscanFailed, stateError, doneEvents, doneSkipped, completedOk, completedTimeout, beaconsWhilePending, reposted;
} wclScanStats;
static void wclScanPublish(void *, const char *) {}
static uint32_t wclScanPreempts = 0;
static void ieee80211_begin_cache_bgscan(_ifnet *ifp) {
    auto *ic = static_cast<ieee80211com *>(ifp->if_softc);
    if (ic) ic->ic_flags |= IEEE80211_F_BGSCAN;
}
static void itlWCLTrace(char, uint32_t, uint32_t, uint32_t) {}
static uint32_t itlAwdlSchedMask() { return 0; }
static int PE_parse_boot_argn(const char *, void *, int) { return 0; }

struct BSDMock {
    _ifnet ifn;
    ifnet_t getIfnet() { return &ifn; }
};
struct HalServiceMock {
    ieee80211com *ic = nullptr;
    bool psAllowed = true;
    bool dhcpGrace = false;
    std::vector<bool> psCalls;
    std::vector<bool> graceCalls;
    ieee80211com *get80211Controller() { return ic; }
    void setPowerSaveMode(bool p) { psAllowed = p; psCalls.push_back(p); }
    void setDhcpGraceActive(bool g) { dhcpGrace = g; graceCalls.push_back(g); }
};
struct AirportItlwm {
    BSDMock *bsdInterface = nullptr;
    bool hasConfiguredIpv4() const;
    void setProperty(const char *, const char *) {}
    void setProperty(const char *, uint32_t, int) {}
};
struct TimerMock { void setTimeoutMS(int) {} void cancelTimeout() {} };
struct apple80211ScanRequest { uint8_t bytes[0x1550]; };
class AirportItlwmSkywalkInterface {
public:
    static constexpr uint64_t kDhcpGraceWindowNs = 7000000000ULL;
    AirportItlwm *instance = nullptr;
    HalServiceMock *fHalService = nullptr;
    TimerMock *scanSource = nullptr;
    bool wclStopping = false;
    bool scanPending = false;
    bool scanCompleted = false;
    bool scanSkipCompletion = false;
    bool wclScanAbortPending = false;
    bool joinPending = false;
    bool dhcpGraceActive = false;
    uint64_t dhcpGraceStartNs = 0;
    uint32_t wclPowersaveLevel = APPLE80211_POWERSAVE_MODE_80211;
    uint32_t pmMode = 1;
    bool pmModeUnset = true;
    bool realTimeModeActive = false;
    void wclPost(uint32_t, const void *, size_t, bool) {}
    void clearWCLScanResults() {}
    void finishWCLScan(IOReturn) { scanPending = false; }
    bool refreshDhcpGraceWindow();
    bool inDhcpGraceWindow();
    void startDhcpGraceWindow();
    void clearDhcpGraceWindow();
    void applyPowerSaveState();
    IOReturn startWCLScan(apple80211ScanRequest *request);
};
""" + "\n" + sky_fns + r"""
static apple80211ScanRequest makeWclScan(const uint8_t *ssid, uint8_t ssidLen, const std::vector<uint32_t> &chans) {
    apple80211ScanRequest req{};
    auto write32 = [&](size_t off, uint32_t v) { memcpy(req.bytes + off, &v, 4); };
    write32(0x00, 1); // identifier
    write32(0x1c, ssidLen);
    if (ssid && ssidLen)
        memcpy(req.bytes + 0x20, ssid, ssidLen);
    write32(0x40, 1); // active
    write32(0x54, uint32_t(chans.size()));
    for (size_t i = 0; i < chans.size(); ++i) {
        write32(0x58 + i * 12U + 0U, 1);
        write32(0x58 + i * 12U + 4U, chans[i]);
    }
    return req;
}

int main() {
    // 1. AirportWCL::scanTiming defaults, itlwm_scanout override, disableFragScan, and BT coex 2.4G clamp
    {
        const auto t_def = AirportWCL::scanTiming(0, true, true, 0, false);
        assert(t_def.fragmented == true);
        assert(t_def.maxOutTU >= 44 && t_def.maxOutTU <= 60);
        assert(t_def.maxOutTU == 50);
        assert(t_def.suspendTU >= 95);

        const auto t_240 = AirportWCL::scanTiming(0, true, true, 240, false);
        assert(!t_240.fragmented && t_240.maxOutTU == 240 && t_240.suspendTU == 120);

        const auto t_nofrag = AirportWCL::scanTiming(400, true, true, 0, false, true);
        assert(!t_nofrag.fragmented && t_nofrag.maxOutTU == 120 && t_nofrag.suspendTU == 120);

        const auto t_nofrag_bt = AirportWCL::scanTiming(400, true, true, 0, true, true);
        assert(!t_nofrag_bt.fragmented && t_nofrag_bt.maxOutTU == 60 && t_nofrag_bt.suspendTU == 120);

        const auto t_nofrag_240 = AirportWCL::scanTiming(400, true, true, 240, false, true);
        assert(!t_nofrag_240.fragmented && t_nofrag_240.maxOutTU == 240 && t_nofrag_240.suspendTU == 120);

        const auto t_bt = AirportWCL::scanTiming(0, true, true, 0, true);
        assert(t_bt.fragmented && t_bt.maxOutTU == 44 && t_bt.suspendTU == 120);

        // Verify kernel global AirportWCL::itlDisableFragScan linkage & toggle
        AirportWCL::itlDisableFragScan = true;
        const auto t_glob_off = AirportWCL::scanTiming(0, true, true, 0, false);
        assert(!t_glob_off.fragmented && t_glob_off.maxOutTU == 120 && t_glob_off.suspendTU == 120);
        AirportWCL::itlDisableFragScan = false;
    }

    // 2. hal_iwx dwell v10/v11 & iwx_umac_scan* + BT coex 2.4G vs 5G (both WCL and !AIRPORT_WCL)
    {
        ItlIwx drv;
        iwx_softc sc{};
        setbit(sc.sc_ucode_api, IWX_UCODE_TLV_API_FRAGMENTED_SCAN);
        for (int c = 1; c <= 11; ++c) {
            sc.sc_ic.ic_channels[c].ic_freq = 2407 + c * 5;
            sc.sc_ic.ic_channels[c].ic_flags = IEEE80211_CHAN_2GHZ;
        }
        sc.sc_ic.ic_channels[36].ic_freq = 5180;
        sc.sc_ic.ic_channels[36].ic_flags = IEEE80211_CHAN_5GHZ;
        iwx_node bss5{};
        bss5.in_ni.ni_chan = &sc.sc_ic.ic_channels[36];
        sc.sc_ic.ic_bss = &bss5.in_ni;

        iwx_scan_general_params_v10 gp10{};
        drv.iwx_scan_umac_dwell_v10(&sc, &gp10, 1);
        assert(gp10.max_out_of_time[0] == 50 && gp10.suspend_time[0] == 110);

        iwx_scan_general_params_v11 gp11{};
        drv.iwx_scan_umac_dwell_v11(&sc, &gp11, 1);
        assert(gp11.max_out_of_time[0] == 50 && gp11.suspend_time[0] == 110);

        // v12 / v14 / v17 with btCoexActive on 2.4G scan -> maxOutTU == 44, suspendTU == 120, FRAGMENTED_LMAC1
        sc.sc_bt_coex_active = true;
#ifdef AIRPORT_WCL
        sc.sc_ic.ic_wcl_scan_requested = 1;
        sc.sc_ic.ic_wcl_scan_restricted = 1;
        setbit(sc.sc_ic.ic_wcl_scan_channels, 6);
#else
        drv.nativeScan.pending = true;
        drv.nativeScan.request.active = true;
        drv.nativeScan.request.restricted = true;
        drv.nativeScan.request.channels[6 / 8] |= (1U << (6 % 8));
#endif

        drv.cmds.clear(); sc.sc_scan_uid = 0; drv.mock_scan_ver = 12;
        assert(drv.iwx_umac_scan(&sc, 1) == 0);
        auto *r12 = (const iwx_scan_req_umac_v12 *)drv.cmds.back().payload.data();
        assert(r12->scan_params.general_params.max_out_of_time[0] == 44);
        assert(r12->scan_params.general_params.suspend_time[0] == 120);
        assert((r12->scan_params.general_params.flags & IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC1) != 0);

        drv.cmds.clear(); sc.sc_scan_uid = 0; drv.mock_scan_ver = 14;
        assert(drv.iwx_umac_scan(&sc, 1) == 0);
        auto *r14 = (const iwx_scan_req_umac_v14 *)drv.cmds.back().payload.data();
        assert(r14->scan_params.general_params.max_out_of_time[0] == 44);
        assert(r14->scan_params.general_params.suspend_time[0] == 120);

        drv.cmds.clear(); sc.sc_scan_uid = 0; drv.mock_scan_ver = 17;
        assert(drv.iwx_umac_scan(&sc, 1) == 0);
        auto *r17 = (const iwx_scan_req_umac_v17 *)drv.cmds.back().payload.data();
        assert(r17->scan_params.general_params.max_out_of_time[0] == 44);
        assert(r17->scan_params.general_params.suspend_time[0] == 120);

        // Pure 5 GHz scan while STA on 5 GHz -> btCoexActive does NOT throttle 5 GHz to 44
#ifdef AIRPORT_WCL
        memset(sc.sc_ic.ic_wcl_scan_channels, 0, sizeof(sc.sc_ic.ic_wcl_scan_channels));
        setbit(sc.sc_ic.ic_wcl_scan_channels, 36);
#else
        memset(drv.nativeScan.request.channels, 0, sizeof(drv.nativeScan.request.channels));
        drv.nativeScan.request.channels[36 / 8] |= (1U << (36 % 8));
#endif
        drv.cmds.clear(); sc.sc_scan_uid = 0; drv.mock_scan_ver = 17;
        assert(drv.iwx_umac_scan(&sc, 1) == 0);
        r17 = (const iwx_scan_req_umac_v17 *)drv.cmds.back().payload.data();
        assert(r17->scan_params.general_params.max_out_of_time[0] == 50);
        assert(r17->scan_params.general_params.suspend_time[0] == 110);

        // awdlSchedCh6Ensure removes/yields Ch 6 when sc_bt_coex_active == true, while 5G AWDL stays untouched
        awdlSchedCh6Added = true;
        awdlSchedCh6Gen = sc.sc_generation;
        assert(!drv.awdlSchedCh6Ensure(&sc));
        assert(!awdlSchedCh6Added && drv.ch6_removes == 1);
    }

    // 2b. hal_iwm iwm_lmac_scan / iwm_umac_scan fragmented timing & 2.4G BT protection (WCL + !AIRPORT_WCL)
    HalIwmScanTest::runIwmScanTests();

    // 3. DHCP grace window + hasConfiguredIpv4 + WCL scan deferral
    {
        ieee80211com ic{};
        ic.ic_if.if_softc = &ic;
        ic.ic_channels[6].ic_freq = 2437;
        ic.ic_channels[6].ic_flags = IEEE80211_CHAN_2GHZ;
        ic.ic_channels[36].ic_freq = 5180;
        ic.ic_channels[36].ic_flags = IEEE80211_CHAN_5GHZ;
        ic.ic_newstate = [](ieee80211com *, enum ieee80211_state, int) { return 0; };

        BSDMock bsd{};
        AirportItlwm ctrl{&bsd};
        HalServiceMock hal{&ic};
        TimerMock scanSrc{};
        AirportItlwmSkywalkInterface wcl{};
        wcl.instance = &ctrl;
        wcl.fHalService = &hal;
        wcl.scanSource = &scanSrc;

        // 0.0.0.0 & link-local 169.254.1.2 do NOT satisfy hasConfiguredIpv4
        g_if_ipv4_addrs = {0x00000000U, 0xa9fe0102U};
        assert(!ctrl.hasConfiguredIpv4());
        wcl.startDhcpGraceWindow();
        assert(wcl.inDhcpGraceWindow() && hal.dhcpGrace && !hal.psAllowed);

        // Wildcard background scan is deferred (kIOReturnBusy)
        auto bgWildcard = makeWclScan(nullptr, 0, {6, 36});
        assert(wcl.startWCLScan(&bgWildcard) == kIOReturnBusy);

        // Directed SSID scan and single-channel probe are permitted
        const uint8_t ssidBytes[4] = {0x54, 0x65, 0x73, 0x74};
        auto directed = makeWclScan(ssidBytes, 4, {36});
        assert(wcl.startWCLScan(&directed) == kIOReturnSuccess);
        wcl.scanPending = false; ic.ic_flags &= ~IEEE80211_F_BGSCAN;
        auto singleCh = makeWclScan(nullptr, 0, {36});
        assert(wcl.startWCLScan(&singleCh) == kIOReturnSuccess);
        wcl.scanPending = false; ic.ic_flags &= ~IEEE80211_F_BGSCAN;

        // Valid non-169.254 IPv4 clears grace window immediately and restores PS + bgscan
        g_if_ipv4_addrs.push_back(0xc0a8010aU); // 192.168.1.10
        assert(ctrl.hasConfiguredIpv4());
        assert(!wcl.inDhcpGraceWindow());
        assert(!hal.dhcpGrace && hal.psAllowed);
        assert(wcl.startWCLScan(&bgWildcard) == kIOReturnSuccess);
        wcl.scanPending = false; ic.ic_flags &= ~IEEE80211_F_BGSCAN;

        // 7-second expiry clears grace window when no IPv4 arrives
        g_if_ipv4_addrs = {0xa9fe0102U};
        g_uptime_ns = 1000000000ULL;
        wcl.startDhcpGraceWindow();
        assert(wcl.inDhcpGraceWindow());
        g_uptime_ns += 7000000000ULL;
        assert(!wcl.inDhcpGraceWindow());
        assert(!hal.dhcpGrace && hal.psAllowed);
        assert(wcl.startWCLScan(&bgWildcard) == kIOReturnSuccess);
    }

    std::puts("iwx_stage_a_scan_btcoex: passed (ASan/UBSan)");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-stage-a-scan-") as d:
    src = Path(d) / "test.cpp"
    src.write_text(program)
    for variant, extra_defs in [("wcl", ["-DAIRPORT_WCL=1"]), ("non-wcl", [])]:
        exe = Path(d) / f"test-{variant}"
        subprocess.run([
            "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
            "-I" + str(root / "ForbiddenItlwm/WCL"),
            "-I" + str(root / "include"),
            "-DITL_TEST_KERNEL_SCAN_GLOBALS=1",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
            *extra_defs,
            str(src), "-o", str(exe),
        ], check=True)
        subprocess.run([str(exe)], check=True)
