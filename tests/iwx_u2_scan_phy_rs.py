#!/usr/bin/env python3
"""Verify Stage U2-5B + 5C: UMAC scan v14/v15/v17, reduced scan cfg v5, PHY v3/v4, RLC v2, Lazy PHY + AWDL, RS v3/v4, stats v1, MCC v4."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
reg_src = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()

# Quick source pins matching U2 spec
assert "iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_SCAN_CFG_CMD)" in iwx_src
assert "IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_RLC_CONFIG_CMD)" in iwx_src
assert "IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_CMD)" in iwx_src
assert "IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_END_NOTIF)" in iwx_src
assert "#define IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT 89" in reg_src
assert "#define IWX_RLC_CONFIG_CMD    0x08" in reg_src


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


# Extract only the target functions cleanly
iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_umac_scan_fill_channels_bounded("),
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_umac_scan_fill_channels_v5("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_config_umac_scan_reduced("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_config_umac_scan("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_umac_scan_size("),
    extract_fn(iwx_src, "struct iwx_scan_umac_chan_param *ItlIwx::\niwx_get_scan_req_umac_chan_param("),
    extract_fn(iwx_src, "void *ItlIwx::\niwx_get_scan_req_umac_data("),
    extract_fn(iwx_src, "uint16_t ItlIwx::\niwx_scan_umac_flags_v2("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_dwell_v10("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_dwell_v11("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_fill_general_p_v10("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_fill_general_p_v11("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_fill_ch_p_v6("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_scan_umac_fill_ch_p_v7("),
    extract_fn(iwx_src, "#ifndef AIRPORT_WCL\nint ItlIwx::iwx_umac_scan(") if False else iwx_src[
        iwx_src.index("#ifndef AIRPORT_WCL\nint ItlIwx::iwx_umac_scan(") :
        iwx_src.index("\nint ItlIwx::\niwx_umac_scan_v12(")
    ],
    extract_fn(iwx_src, "int ItlIwx::\niwx_umac_scan_v17("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_phy_ctxt_cmd_uhb_v3_v4("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_phy_ctxt_cmd_v3_v4("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_phy_send_rlc("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_phy_ctxt_cmd("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_phy_ctxt_update("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_deauth("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_rs_init("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_send_statistics_cmd_clear("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_send_system_statistics_cmd_clear("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_clear_statistics("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_send_update_mcc_cmd("),
])

# Also pull the lazy-PHY initialization block from iwx_init_hw
init_hw_fn = extract_fn(iwx_src, "int ItlIwx::\niwx_init_hw(")
assert "const bool lazy_phy0 =" in init_hw_fn
assert "sc->sc_flags |= IWX_FLAG_PHY_ACTIVE;" in init_hw_fn

program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

#define __packed __attribute__((packed))
#define nitems(_a) (sizeof((_a)) / sizeof((_a)[0]))
#define htole16(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define le32toh(x) ((uint32_t)(x))
#define cpu_to_le16(x) ((uint16_t)(x))
#ifndef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#endif
#ifndef NBBY
#define NBBY 8
#endif
#define isset(a, i) (((const uint8_t *)(a))[(i) / NBBY] & (1 << ((i) % NBBY)))
#define setbit(a, i) (((uint8_t *)(a))[(i) / NBBY] |= (1 << ((i) % NBBY)))
#define clrbit(a, i) (((uint8_t *)(a))[(i) / NBBY] &= ~(1 << ((i) % NBBY)))
#define XYLog(...) do {} while (0)
#define DPRINTF(x) do {} while (0)
#define DEVNAME(sc) "iwx0"
#define M_WAITOK 0
#define M_NOWAIT 1
#define M_ZERO 2
#define malloc(sz, t, fl) ((void)sizeof(t), (fl) & M_ZERO ? calloc(1, (sz)) : ::malloc(sz))
static inline void *free_fn(void *p) { ::free(p); return nullptr; }
#define ETHER_ADDR_LEN 6
typedef uint8_t u8;

enum {
    IWX_LONG_GROUP = 1,
    IWX_SYSTEM_GROUP = 2,
    IWX_MAC_CONF_GROUP = 3,
    IWX_PHY_OPS_GROUP = 4,
    IWX_DATA_PATH_GROUP = 5,
    IWX_FW_CMD_VER_UNKNOWN = 99,

    IWX_STATISTICS_CMD = 0x9c,
    IWX_PHY_CONTEXT_CMD = 0x08,
    IWX_ADD_STA = 0x18,
    IWX_SCAN_CFG_CMD = 0x0c,
    IWX_SCAN_REQ_UMAC = 0x0d,
    IWX_MCC_UPDATE_CMD = 0xc8,
    IWX_SYSTEM_STATISTICS_CMD = 0x0f,
    IWX_RLC_CONFIG_CMD = 0x08,
    IWX_TLC_MNG_CONFIG_CMD = 0x0f,
    IWX_STATISTICS_FLG_CLEAR = 0x1,

    IWX_AUX_STA_ID = 1,
    IWX_STATION_ID = 0,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_CMD_FAILED_MSK = 1 << 7,
    IWX_MAX_CMD_PAYLOAD_SIZE = 4096,
    IWX_CMD_RESP_MAX = 4096,

    IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,

    IWX_PHY_BAND_5 = 0,
    IWX_PHY_BAND_24 = 1,
    IWX_PHY_BAND_6 = 2,
    IWX_PHY_RX_CHAIN_VALID_POS = 0,
    IWX_PHY_RX_CHAIN_CNT_POS = 10,
    IWX_PHY_RX_CHAIN_MIMO_CNT_POS = 12,
    IWX_NUM_PHY_CTX = 2,

    IWX_FLAG_MAC_ACTIVE = 0x08,
    IWX_FLAG_BINDING_ACTIVE = 0x10,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_PHY_ACTIVE = 0x1000,

    IWX_UCODE_TLV_API_FRAGMENTED_SCAN = 8,
    IWX_UCODE_TLV_API_WIFI_MCC_UPDATE = 9,
    IWX_UCODE_TLV_API_ADAPTIVE_DWELL = 32,
    IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2 = 42,
    IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG = 56,
    IWX_UCODE_TLV_API_ADWELL_HB_DEF_N_AP = 57,
    IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER = 58,
    IWX_NUM_UCODE_TLV_API = 128,

    IWX_UCODE_TLV_CAPA_DS_PARAM_SET_IE_SUPPORT = 9,
    IWX_UCODE_TLV_CAPA_WFA_TPC_REP_IE_SUPPORT = 10,
    IWX_UCODE_TLV_CAPA_BINDING_CDB_SUPPORT = 39,
    IWX_UCODE_TLV_CAPA_CDB_SUPPORT = 40,
    IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS = 48,
    IWX_UCODE_TLV_CAPA_LAR_MULTI_MCC = 50,
    IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT = 89,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 54,
    IWX_NUM_UCODE_TLV_CAPA = 128,

    IWX_SCAN_CFG_FLAG_ACTIVATE = 0,
    IWX_SCAN_TWO_LMACS = 2,
    IWX_SCAN_LB_LMAC_IDX = 0,
    IWX_SCAN_HB_LMAC_IDX = 1,
    IWX_SCAN_PRIORITY_EXT_6 = 6,
    IWX_SCAN_CHANNEL_FLAG_ENABLE_CHAN_ORDER = 1 << 0,
    IWX_MAX_SCHED_SCAN_PLANS = 2,
    IWX_PROBE_OPTION_MAX = 20,
    IWX_SCAN_REQ_UMAC_SIZE_V1 = 36,
    IWX_SCAN_REQ_UMAC_SIZE_V6 = 44,
    IWX_SCAN_REQ_UMAC_SIZE_V7 = 48,
    IWX_SCAN_REQ_UMAC_SIZE_V8 = 56,
    IWX_SCAN_MAX_NUM_CHANS_V3 = 67,
    IWX_SCAN_SHORT_SSID_MAX_SIZE = 8,
    IWX_SCAN_BSSID_MAX_SIZE = 16,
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
    IWL_SCAN_NUM_OF_FRAGS = 3,
    IWX_CHAN_CFG_FLAGS_BAND_POS = 30,

    IWX_UMAC_SCAN_GEN_FLAGS_PASS_ALL = 1 << 2,
    IWX_UMAC_SCAN_GEN_FLAGS_PASSIVE = 1 << 3,
    IWX_UMAC_SCAN_GEN_FLAGS_PRE_CONNECT = 1 << 4,
    IWX_UMAC_SCAN_GEN_FLAGS_ITER_COMPLETE = 1 << 5,
    IWX_UMAC_SCAN_GEN_FLAGS_FRAGMENTED = 1 << 7,
    IWX_UMAC_SCAN_GEN_FLAGS_RRM_ENABLED = 1 << 8,
    IWX_UMAC_SCAN_GEN_FLAGS_EXTENDED_DWELL = 1 << 10,
    IWX_UMAC_SCAN_GEN_FLAGS_LMAC2_FRAGMENTED = 1 << 11,
    IWX_UMAC_SCAN_GEN_FLAGS_ADAPTIVE_DWELL = 1 << 13,
    IWX_UMAC_SCAN_GEN_FLAGS2_ALLOW_CHNL_REORDER = 1 << 1,

    IWX_UMAC_SCAN_GEN_FLAGS_V2_PERIODIC = 1 << 0,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL = 1 << 1,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_NTFY_ITER_COMPLETE = 1 << 2,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC1 = 1 << 3,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_FRAGMENTED_LMAC2 = 1 << 4,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_MATCH = 1 << 5,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_ADAPTIVE_DWELL = 1 << 7,
    IWX_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE = 1 << 11,

    IWX_TLC_NSS_1 = 0,
    IWX_TLC_NSS_2 = 1,
    IWX_TLC_NSS_MAX = 2,
    IWX_TLC_MCS_PER_BW_80 = 0,
    IWX_TLC_MCS_PER_BW_160 = 1,
    IWX_TLC_MCS_PER_BW_320 = 2,
    IWX_TLC_MCS_PER_BW_NUM_V3 = 2,
    IWX_TLC_MCS_PER_BW_NUM_V4 = 3,
    IWX_TLC_MNG_MODE_NON_HT = 0,
    IWX_TLC_MNG_MODE_CCK = 1,
    IWX_TLC_MNG_MODE_HT = 2,
    IWX_TLC_MNG_MODE_VHT = 3,
    IWX_TLC_MNG_MODE_HE = 4,
    IWX_TLC_MNG_CH_WIDTH_20MHZ = 0,
    IWX_TLC_MNG_CH_WIDTH_40MHZ = 1,
    IWX_TLC_MNG_CH_WIDTH_80MHZ = 2,
    IWX_TLC_MNG_CH_WIDTH_160MHZ = 3,
    IWX_RATE_MCS_CHAN_WIDTH_20 = 0,
    IWX_TLC_MNG_CHAIN_A_MSK = 1 << 0,
    IWX_TLC_MNG_CHAIN_B_MSK = 1 << 1,
    IWX_TLC_MNG_CFG_FLAGS_STBC_MSK = 1 << 0,
    IWX_TLC_MNG_CFG_FLAGS_LDPC_MSK = 1 << 1,

    IWX_STATS_NTFY_TYPE_ID_OPER = 1 << 0,
    IWX_STATS_NTFY_TYPE_ID_OPER_PART1 = 1 << 1,
    IWX_STATS_CFG_FLG_ON_DEMAND_NTFY_MSK = 1 << 1,
    IWX_MCC_SOURCE_OLD_FW = 0,
    IWX_MCC_SOURCE_ME = 1,
    IWX_MCC_SOURCE_GET_CURRENT = 2,

    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_2GHZ = 0x01,
    IEEE80211_CHAN_5GHZ = 0x02,
    IEEE80211_CHAN_PASSIVE = 0x04,
    IEEE80211_ELEMID_SSID = 0,
    IEEE80211_NODE_HT = 0x01,
    IEEE80211_NODE_VHT = 0x02,
    IEEE80211_NODE_HE = 0x04,
    IEEE80211_NODE_QOS = 0x80,
    IEEE80211_HTCAP_RXSTBC_MASK = 0x3,
    IEEE80211_VHTCAP_RX_STBC_SS_MASK = 0x700,
    IEEE80211_HT_RATESET_SISO = 0,
    IEEE80211_HT_RATESET_MIMO2 = 1,
    IEEE80211_HT_RATESET_CBW40_SISO = 2,
    IEEE80211_HT_RATESET_CBW40_MIMO2 = 3,
    IEEE80211_VHT_RATESET_SISO = 0,
    IEEE80211_VHT_RATESET_MIMO2 = 1,
    IEEE80211_CHAN_WIDTH_20_NOHT = 0,
    IEEE80211_CHAN_WIDTH_40 = 1,
    IEEE80211_RATE_VAL = 0x7f,
    IEEE80211_MAX_LEN = 2346,
    IEEE80211_HTOP0_SCO_SCA = 1,
    IEEE80211_HTOP0_SCO_SCB = 3,
    IEEE80211_VHTOP0_CHAN_WIDTH_80 = 1,
    IEEE80211_VHTOP0_CHAN_WIDTH_160 = 2,
    IEEE80211_NODE_HT_SGI20 = 0x08,
    IEEE80211_NODE_HT_SGI40 = 0x10,
    IEEE80211_NODE_VHT_SGI80 = 0x20,
    IEEE80211_NODE_VHT_SGI160 = 0x40,
};

#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
#define IEEE80211_IS_CHAN_5GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_5GHZ) != 0)
#define iwx_cmd_id(sub, grp, ver) (((uint32_t)(grp) << 8) | ((uint32_t)(sub) & 0xff))
#define IWX_WIDE_ID(grp, sub) iwx_cmd_id(sub, grp, 0)
#define IWX_FW_CMD_ID_AND_COLOR(id, color) (((uint32_t)(id) & 0xffff) | (((uint32_t)(color) & 0xffff) << 16))
#define splassert(x) do {} while (0)
struct task { int dummy = 0; };
struct taskq { int dummy = 0; };
static struct taskq g_systq, *systq = &g_systq;

struct ieee80211_channel { uint16_t ic_freq; uint16_t ic_flags; };
struct ieee80211_rateset { int rs_nrates; uint8_t rs_rates[16]; };
struct ieee80211_node {
    uint32_t ni_flags;
    uint16_t ni_htcaps;
    uint32_t ni_vhtcaps;
    uint8_t ni_htop0;
    uint8_t ni_vht_chan0;
    uint8_t ni_chw;
    uint8_t ni_rx_nss;
    uint32_t ni_assoc_gen;
    uint8_t ni_bssid[6];
    uint8_t ni_essid[32];
    struct ieee80211_rateset ni_rates;
    struct ieee80211_channel *ni_chan;
};
struct iwx_node { struct ieee80211_node in_ni; uint8_t in_macaddr[6]; void *in_phyctxt; };
static uint8_t etheranyaddr[6] = {};
#define IEEE80211_ADDR_COPY(d, s) memcpy((d), (s), 6)

struct _ifnet { int if_snd = 0; };
static void ifq_flush(int *) {}
struct ieee80211com {
    struct _ifnet ic_if;
    struct ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1];
    struct ieee80211_node *ic_bss;
    int ic_des_esslen;
    uint8_t ic_des_essid[32];
    uint8_t ic_sup_mcs[4];
    int ic_wcl_scan_requested;
    int ic_wcl_scan_active;
    int ic_wcl_scan_restricted;
    uint32_t ic_wcl_scan_away_time_ms;
    int ic_wcl_scan_ssid_length;
    uint8_t ic_wcl_scan_ssid[32];
    uint8_t ic_wcl_scan_channels[32];
    int ic_wcl_join_requested;
    unsigned int ic_wcl_join_channel;
};

struct iwx_fw_channel_info_v1 {
    uint8_t band;
    uint8_t channel;
    uint8_t width;
    uint8_t ctrl_pos;
} __packed;

struct iwx_fw_channel_info {
    uint32_t channel;
    uint8_t band;
    uint8_t width;
    uint8_t ctrl_pos;
    uint8_t reserved;
} __packed;
static_assert(sizeof(struct iwx_fw_channel_info) == 8, "iwx_fw_channel_info must be 8 bytes");

struct iwx_phy_context_cmd_v1 {
    uint32_t id_and_color;
    uint32_t action;
    uint32_t apply_time;
    uint32_t tx_param_color;
    struct iwx_fw_channel_info_v1 ci;
    uint32_t txchain_info;
    uint32_t rxchain_info;
    uint32_t acquisition_data;
    uint32_t dsp_cfg_flags;
} __packed;

struct iwx_phy_context_cmd_uhb {
    uint32_t id_and_color;
    uint32_t action;
    uint32_t apply_time;
    uint32_t tx_param_color;
    struct iwx_fw_channel_info ci;
    uint32_t txchain_info;
    uint32_t rxchain_info;
    uint32_t acquisition_data;
    uint32_t dsp_cfg_flags;
} __packed;

struct iwx_phy_context_cmd {
    uint32_t id_and_color;
    uint32_t action;
    struct iwx_fw_channel_info ci;
    uint32_t lmac_id;
    uint32_t rxchain_info;
    uint32_t dsp_cfg_flags;
    uint32_t reserved;
} __packed;

struct iwx_phy_context_cmd_non_uhb {
    uint32_t id_and_color;
    uint32_t action;
    struct iwx_fw_channel_info_v1 ci;
    uint32_t lmac_id;
    uint32_t rxchain_info;
    uint32_t dsp_cfg_flags;
    uint32_t reserved;
} __packed;

struct iwx_rlc_properties { uint32_t rx_chain_info; uint32_t reserved; } __packed;
struct iwx_sad_properties { uint32_t a, b, mac_id, res; } __packed;
struct iwx_rlc_config_cmd {
    uint32_t phy_id;
    struct iwx_rlc_properties rlc;
    struct iwx_sad_properties sad;
    uint8_t flags;
    uint8_t reserved[3];
} __packed;

struct iwx_scan_config {
    uint8_t enable_cam_mode;
    uint8_t enable_promiscouos_mode;
    uint8_t bcast_sta_id;
    uint8_t reserved;
    uint32_t tx_chains;
    uint32_t rx_chains;
} __packed;

struct iwx_scan_umac_schedule { uint16_t interval; uint8_t iter_count; uint8_t reserved; } __packed;
struct iwx_scan_probe_req_v1 { uint8_t buf[64]; } __packed;
struct iwx_scan_probe_req { uint8_t buf[64]; } __packed;
struct iwx_ssid_ie { uint8_t id; uint8_t len; uint8_t ssid[32]; } __packed;
struct iwx_scan_channel_cfg_umac {
    uint32_t flags;
    union {
        struct { uint8_t channel_num; uint8_t iter_count; uint16_t iter_interval; } v1;
        struct { uint8_t channel_num; uint8_t band; uint8_t iter_count; uint8_t iter_interval; } v2;
    };
} __packed;
struct iwx_scan_channel_cfg_umac_v5 {
    uint32_t flags;
    uint8_t channel_num;
    uint8_t psd_20;
    uint8_t iter_count;
    uint8_t iter_interval;
} __packed;
struct iwx_scan_general_params_v10 {
    uint16_t flags;
    uint8_t reserved;
    uint8_t scan_start_mac_id;
    uint8_t active_dwell[2];
    uint8_t adwell_default_2g;
    uint8_t adwell_default_5g;
    uint8_t adwell_default_social_chn;
    uint8_t reserved1;
    uint16_t adwell_max_budget;
    uint32_t max_out_of_time[2];
    uint32_t suspend_time[2];
    uint32_t scan_priority;
    uint8_t passive_dwell[2];
    uint8_t num_of_fragments[2];
} __packed;
struct iwx_scan_general_params_v11 {
    uint16_t flags;
    uint8_t reserved;
    uint8_t scan_start_mac_or_link_id;
    uint8_t active_dwell[2];
    uint8_t adwell_default_2g;
    uint8_t adwell_default_5g;
    uint8_t adwell_default_social_chn;
    uint8_t flags2;
    uint16_t adwell_max_budget;
    uint32_t max_out_of_time[2];
    uint32_t suspend_time[2];
    uint32_t scan_priority;
    uint8_t passive_dwell[2];
    uint8_t num_of_fragments[2];
} __packed;
struct iwx_scan_channel_params_v6 {
    uint8_t flags;
    uint8_t count;
    uint8_t n_aps_override[2];
    struct iwx_scan_channel_cfg_umac channel_config[67];
} __packed;
struct iwx_scan_channel_params_v7 {
    uint8_t flags;
    uint8_t count;
    uint8_t n_aps_override[2];
    struct iwx_scan_channel_cfg_umac_v5 channel_config[67];
} __packed;
struct iwx_scan_periodic_parms_v1 { struct iwx_scan_umac_schedule schedule[2]; uint16_t delay; uint16_t reserved; } __packed;
struct iwx_scan_probe_params_v4 {
    struct iwx_scan_probe_req preq;
    uint8_t short_ssid_num;
    uint8_t bssid_num;
    uint16_t reserved;
    struct iwx_ssid_ie direct_scan[IWX_PROBE_OPTION_MAX];
    uint32_t short_ssid[IWX_SCAN_SHORT_SSID_MAX_SIZE];
    uint8_t bssid_array[IWX_SCAN_BSSID_MAX_SIZE][ETHER_ADDR_LEN];
} __packed;
struct iwx_scan_req_params_v12 { uint8_t pad[128]; } __packed;
struct iwx_scan_req_params_v14 {
    struct iwx_scan_general_params_v10 general_params;
    struct iwx_scan_channel_params_v6 channel_params;
    struct iwx_scan_periodic_parms_v1 periodic_params;
    struct iwx_scan_probe_params_v4 probe_params;
} __packed;
struct iwx_scan_req_params_v17 {
    struct iwx_scan_general_params_v11 general_params;
    struct iwx_scan_channel_params_v7 channel_params;
    struct iwx_scan_periodic_parms_v1 periodic_params;
    struct iwx_scan_probe_params_v4 probe_params;
} __packed;
struct iwx_scan_req_umac_v12 { uint32_t uid, ooc_priority; struct iwx_scan_req_params_v12 scan_params; } __packed;
struct iwx_scan_req_umac_v14 { uint32_t uid, ooc_priority; struct iwx_scan_req_params_v14 scan_params; } __packed;
struct iwx_scan_req_umac_v17 { uint32_t uid, ooc_priority; struct iwx_scan_req_params_v17 scan_params; } __packed;
struct iwx_scan_req_umac_tail_v1 { struct iwx_scan_umac_schedule schedule[2]; uint16_t delay, res; struct iwx_scan_probe_req_v1 preq; struct iwx_ssid_ie direct_scan[IWX_PROBE_OPTION_MAX]; } __packed;
struct iwx_scan_req_umac_tail_v2 { struct iwx_scan_umac_schedule schedule[2]; uint16_t delay, res; struct iwx_scan_probe_req preq; struct iwx_ssid_ie direct_scan[IWX_PROBE_OPTION_MAX]; } __packed;
struct iwx_scan_umac_chan_param { uint8_t flags, count; uint16_t reserved; } __packed;
struct iwx_scan_req_umac {
    uint32_t flags, uid, ooc_priority;
    uint16_t general_flags;
    union {
        struct { uint8_t active_dwell, passive_dwell, fragmented_dwell, extended_dwell; } v1;
        struct { uint8_t pad[16]; uint32_t max_out_time[2], suspend_time[2], scan_priority; struct iwx_scan_umac_chan_param channel; uint8_t data[1]; } v6;
        struct { uint8_t active_dwell, passive_dwell, fragmented_dwell; uint8_t adwell_default_n_aps, adwell_default_n_aps_social; uint16_t adwell_max_budget; uint32_t scan_priority, max_out_time[2], suspend_time[2]; struct iwx_scan_umac_chan_param channel; uint8_t data[1]; } v7;
        struct { uint8_t active_dwell[2], passive_dwell[2], num_of_fragments[2], general_flags2; struct iwx_scan_umac_chan_param channel; uint8_t data[1]; } v8;
        struct { uint8_t adwell_default_hb_n_aps; } v9;
    };
} __packed;

struct iwl_tlc_config_cmd_v3 {
    uint8_t sta_id;
    uint8_t reserved1[3];
    uint8_t max_ch_width;
    uint8_t mode;
    uint8_t chains;
    uint8_t amsdu;
    uint16_t flags;
    uint16_t non_ht_rates;
    uint16_t ht_rates[IWX_TLC_NSS_MAX][IWX_TLC_MCS_PER_BW_NUM_V3];
    uint16_t max_mpdu_len;
    uint8_t sgi_ch_width_supp;
    uint8_t reserved2;
    uint32_t max_tx_op;
} __packed;

struct iwx_tlc_config_cmd_v4 {
    uint8_t sta_id;
    uint8_t reserved1[3];
    uint8_t max_ch_width;
    uint8_t mode;
    uint8_t chains;
    uint8_t sgi_ch_width_supp;
    uint16_t flags;
    uint16_t non_ht_rates;
    uint16_t ht_rates[IWX_TLC_NSS_MAX][IWX_TLC_MCS_PER_BW_NUM_V4];
    uint16_t max_mpdu_len;
    uint16_t reserved2;
    uint32_t max_tx_op;
} __packed;

struct iwx_statistics_cmd { uint32_t flags; } __packed;
struct iwx_notif_statistics { uint32_t dummy; } __packed;
struct iwx_system_statistics_cmd {
    uint32_t cfg_mask;
    uint32_t config_time_sec;
    uint32_t type_id_mask;
} __packed;

struct iwx_mcc_update_cmd { uint16_t mcc; uint8_t source_id; uint8_t reserved; } __packed;
struct iwx_mcc_update_resp_v3 {
    uint32_t status;
    uint16_t mcc;
    uint8_t cap;
    uint8_t source_id;
    uint16_t time;
    uint16_t reserved;
    uint32_t n_channels;
    uint32_t channels[0];
} __packed;
struct iwx_mcc_update_resp {
    uint32_t status;
    uint16_t mcc;
    uint16_t cap;
    uint16_t time;
    uint16_t geo_info;
    uint8_t source_id;
    uint8_t reserved[3];
    uint32_t n_channels;
    uint32_t channels[0];
} __packed;

struct iwx_phy_ctxt { uint16_t id, color; uint32_t ref; struct ieee80211_channel *channel; uint8_t chw; };
struct iwx_rx_packet { struct { uint8_t code, group_id; uint16_t seq; } hdr; uint8_t data[256]; };
struct iwx_host_cmd { uint32_t id; uint16_t len[2]; const void *data[2]; uint32_t flags; uint16_t resp_pkt_len; struct iwx_rx_packet *resp_pkt; };

namespace AirportWCL {
struct Timing { uint32_t maxOutTU, suspendTU; bool fragmented; };
static Timing scanTiming(uint32_t awayMs, int bgscan, bool fragCap, uint32_t capOut, bool = false) {
    if (bgscan) return {120, 120, fragCap};
    if (awayMs) return {awayMs, awayMs, false};
    return {capOut, capOut, false};
}
#ifdef AIRPORT_WCL
static bool scanUsesProbes(int req, int active) { return req ? (active != 0) : false; }
static bool scanChannelSelected(const uint8_t *bm, bool restricted, unsigned ch) {
    return !restricted || (bm[ch / 8] & (1 << (ch % 8)));
}
static bool umacScanSelectsSsid(bool active) { return active; }
#endif
}
#ifndef AIRPORT_WCL
namespace ItlNativeScan {
struct Req { bool active; unsigned count; struct { uint8_t length; uint8_t bytes[32]; } ssids[4]; uint32_t mask; uint8_t ch[4]; };
static bool selected(const Req &r, unsigned c) { for (int i = 0; i < 4; ++i) if (r.ch[i] == c) return true; return r.ch[0] == 0; }
static uint32_t ssidMask(const Req &r) { return r.mask; }
}
#endif

static bool awdlRx = false;
static bool awdlCoexAdded = false;
static bool awdlCoexMultiActive = false;
static bool awdlBaTlc = false;
static int awdlBaTlcStation = 5;
static bool awdlAmsduTx = false;
static const int kAwdlAmsduTxMaxMpdu = 3895;
static struct ieee80211_channel *awdlCoexOwnChan = nullptr;
static bool awdlBaTx80Active = false;
static int awdlBaTxMinMcs = 4;
static bool awdlBackgroundScanActive = false;
static int awdlCountryDiscovery = 0;
static bool awdlWide80Refused = false;
static int awdlWide80State = 0;
static uint32_t awdlWide80Error = 0;
static bool awdlWide80Live = false;
static int awdlPhyBuildingId = -1;
static bool awdlWide80Applies(struct ieee80211com *, struct ieee80211_channel *) { return false; }

struct iwx_softc {
    struct ieee80211com sc_ic;
    uint32_t sc_flags = 0;
    int sc_generation = 1;
    int sc_capa_n_scan_channels = 67;
    uint8_t sc_ucode_api[howmany(IWX_NUM_UCODE_TLV_API, NBBY)] = {};
    uint8_t sc_enabled_capa[howmany(IWX_NUM_UCODE_TLV_CAPA, NBBY)] = {};
    struct iwx_phy_ctxt sc_phyctxt[IWX_NUM_PHY_CTX] = {};
    uint32_t sc_scan_uid = 0;
    uint32_t sc_scan_next_uid = 0;
    uint32_t sc_wcl_scan_uid = 0;
    int sc_system_stats_cleared = 0;
    uint32_t sc_assoc_gen = 1;
    struct task setkey_task{}, awdl_start_task{}, port_auth_task{};
    uint32_t sc_rx_ant_mask = 0x3;
    uint32_t sc_tx_ant_mask = 0x3;
};

struct SentCmd {
    uint32_t id;
    uint32_t flags;
    std::vector<uint8_t> payload;
};

struct ItlIwx {
    std::map<uint32_t, uint8_t> cmd_vers;
    std::map<uint32_t, uint8_t> notif_vers;
    std::vector<SentCmd> cmds;
    int send_err = 0;
    int legacy_cfg_calls = 0;
    int v12_calls = 0;
    int v14_calls = 0;
    int probe_req_err = 0;
    int he_rates_calls = 0;
    bool he_runtime = false;
    bool mimo_enabled = true;
    int itlScanMaxOutTU = 0;
    int awdlCoexBaRemoveAllPeers(struct iwx_softc *) { return 0; }
    int awdlSchedSpCancel(struct iwx_softc *) { return 0; }
    int awdlCoexListener(struct iwx_softc *, bool) { return 0; }
    bool iwx_scan_bt_coex_2g(struct iwx_softc *, int) { return false; }
    int iwx_run_stop(struct iwx_softc *) { return 0; }
    int iwx_flush_sta(struct iwx_softc *, struct iwx_node *) { return 0; }
    int iwx_rm_sta(struct iwx_softc *, struct iwx_node *) { return 0; }
    int iwx_binding_cmd(struct iwx_softc *, struct iwx_node *, uint32_t) { return 0; }
    int iwx_mac_ctxt_cmd(struct iwx_softc *, struct iwx_node *, uint32_t, int) { return 0; }
    void iwx_clear_sta_keys(struct iwx_softc *, struct iwx_node *) {}
    void iwx_del_task(struct iwx_softc *, struct taskq *, struct task *) {}
    void iwx_drain_setkey_q(struct iwx_softc *) {}
    void iwx_unprotect_session(struct iwx_softc *, struct iwx_node *) {}
    int iwx_cancel_session_protection(struct iwx_softc *, struct iwx_node *) { return 0; }
    void iwx_init_channel_map(struct iwx_softc *, const uint16_t *, uint32_t *ch, int n) { last_mcc_n = n; last_mcc_ch.assign(ch, ch + n); }
    int last_mcc_n = -1;
    std::vector<uint32_t> last_mcc_ch;
    int init_hw_phy_calls = 0;
    struct iwx_rx_packet *next_resp = nullptr;
    size_t next_resp_len = 0;
#ifndef AIRPORT_WCL
    struct { bool pending = false; uint32_t uid = 0; ItlNativeScan::Req request{}; bool busy() const { return false; } } nativeScan;
    bool nativeNormalScanInFlight = false;
    int iwx_umac_scan_owned(struct iwx_softc *, int, bool);
#endif

    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t g, uint8_t c) {
        auto it = cmd_vers.find(((uint32_t)g << 8) | c);
        return it == cmd_vers.end() ? IWX_FW_CMD_VER_UNKNOWN : it->second;
    }
    uint8_t iwx_lookup_notif_ver(struct iwx_softc *, uint8_t g, uint8_t c) {
        auto it = notif_vers.find(((uint32_t)g << 8) | c);
        return it == notif_vers.end() ? IWX_FW_CMD_VER_UNKNOWN : it->second;
    }
    uint32_t iwx_fw_valid_rx_ant(struct iwx_softc *sc) { return sc->sc_rx_ant_mask; }
    uint32_t iwx_fw_valid_tx_ant(struct iwx_softc *sc) { return sc->sc_tx_ant_mask; }
    int iwx_fw_num_ant(uint32_t m) { return __builtin_popcount(m); }
    int iwx_num_of_ant(uint32_t m) { return __builtin_popcount(m); }
    uint32_t iwx_lmac_id(struct iwx_softc *, struct ieee80211_channel *c) { return IEEE80211_IS_CHAN_5GHZ(c) ? 1 : 0; }
    uint8_t iwx_get_channel_width(struct ieee80211com *, struct ieee80211_channel *) { return 0; }
    uint8_t iwx_get_ctrl_pos(struct ieee80211com *, struct ieee80211_channel *) { return 0; }
    int iwx_mimo_enabled(struct iwx_softc *) { return mimo_enabled ? 1 : 0; }
    uint16_t iwx_rs_ht_rates(struct iwx_softc *, struct ieee80211_node *, int rs) { return rs == IEEE80211_HT_RATESET_MIMO2 ? 0x00ff : 0x00ff; }
    uint16_t iwx_rs_vht_rates(struct iwx_softc *, struct ieee80211_node *, int rs) { return rs == IEEE80211_VHT_RATESET_MIMO2 ? 0x03ff : 0x03ff; }
    uint8_t iwx_rs_fw_set_active_chains(uint32_t a) { return (uint8_t)a; }
    uint16_t iwx_rs_fw_get_config_flags(struct iwx_softc *) { return 0; }
    bool itlwmHeRuntime() { return he_runtime; }
    void iwx_rs_fw_he_set_enabled_rates(struct iwx_softc *, struct iwx_tlc_config_cmd_v4 *) { ++he_rates_calls; }
    void iwx_rs_fw_vht_set_enabled_rates(struct iwx_softc *, struct iwx_tlc_config_cmd_v4 *c) { c->max_mpdu_len = htole16(3895); }
    int iwx_rs_rval2idx(uint8_t r) { return r == 12 ? 4 : r == 24 ? 6 : 0; }
    uint8_t iwx_rs_fw_bw_from_sta_bw(uint8_t bw) { return bw; }
    int ieee80211_node_supports_ht_sgi20(struct ieee80211_node *n) { return (n->ni_flags & IEEE80211_NODE_HT_SGI20) != 0; }
    int ieee80211_node_supports_ht_sgi40(struct ieee80211_node *n) { return (n->ni_flags & IEEE80211_NODE_HT_SGI40) != 0; }
    int ieee80211_node_supports_vht_sgi80(struct ieee80211_node *n) { return (n->ni_flags & IEEE80211_NODE_VHT_SGI80) != 0; }
    int ieee80211_node_supports_vht_sgi160(struct ieee80211_node *n) { return (n->ni_flags & IEEE80211_NODE_VHT_SGI160) != 0; }
    int ieee80211_chan2ieee(struct ieee80211com *ic, struct ieee80211_channel *c) { return (int)(c - ic->ic_channels); }
    uint8_t ieee80211_mhz2ieee(uint16_t f, uint32_t) { return f >= 5000 ? (uint8_t)((f - 5000) / 5) : (uint8_t)((f - 2407) / 5); }
    size_t iwx_rx_packet_payload_len(struct iwx_rx_packet *) { return next_resp_len; }
    void iwx_free_resp(struct iwx_softc *, struct iwx_host_cmd *h) { h->resp_pkt = nullptr; }

    int iwx_send_cmd(struct iwx_softc *sc, struct iwx_host_cmd *hcmd) {
        SentCmd s;
        s.id = hcmd->id;
        s.flags = hcmd->flags;
        if (hcmd->data[0] && hcmd->len[0]) {
            const uint8_t *p = (const uint8_t *)hcmd->data[0];
            s.payload.assign(p, p + hcmd->len[0]);
        }
        cmds.push_back(s);
        if (send_err) return send_err;
        if (hcmd->flags & IWX_CMD_WANT_RESP)
            hcmd->resp_pkt = next_resp;
        if (hcmd->id == IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_CMD))
            sc->sc_system_stats_cleared = 1;
        return 0;
    }
    int iwx_send_cmd_pdu(struct iwx_softc *sc, uint32_t id, uint32_t flags, uint16_t len, const void *data) {
        struct iwx_host_cmd h = { .id = id, .len = { len, 0 }, .data = { data, nullptr }, .flags = flags };
        return iwx_send_cmd(sc, &h);
    }
    int iwx_wait_notification(struct iwx_softc *, int *val, int bits, uint32_t) {
        return (*val & bits) == bits ? 0 : ETIMEDOUT;
    }

    int iwx_config_legacy_umac_scan(struct iwx_softc *) { ++legacy_cfg_calls; return 0; }
    int iwx_umac_scan_v12(struct iwx_softc *, int) { ++v12_calls; return 0; }
    int iwx_umac_scan_v14(struct iwx_softc *, int) { ++v14_calls; return 0; }
    int iwx_fill_probe_req_v1(struct iwx_softc *, struct iwx_scan_probe_req_v1 *) { return probe_req_err; }
    int iwx_fill_probe_req(struct iwx_softc *, struct iwx_scan_probe_req *) { return probe_req_err; }
    uint8_t iwx_umac_scan_fill_channels(struct iwx_softc *sc, struct iwx_scan_channel_cfg_umac *ch, int ns, int bg) {
        return iwx_umac_scan_fill_channels_bounded(sc, ch, 67, ns, bg);
    }
    int iwx_phy_ctxt_cmd_uhb(struct iwx_softc *sc, struct iwx_phy_ctxt *c, uint8_t a, uint8_t b, uint32_t act, uint32_t t) {
        return iwx_phy_ctxt_cmd_uhb_v3_v4(sc, c, a, b, act, t);
    }

    // Extracted declarations
    uint8_t iwx_umac_scan_fill_channels_bounded(struct iwx_softc *, struct iwx_scan_channel_cfg_umac *, size_t, int, int);
    uint8_t iwx_umac_scan_fill_channels_v5(struct iwx_softc *, struct iwx_scan_channel_cfg_umac_v5 *, size_t, int, int);
    int iwx_config_umac_scan_reduced(struct iwx_softc *);
    int iwx_config_umac_scan(struct iwx_softc *);
    int iwx_umac_scan_size(struct iwx_softc *);
    struct iwx_scan_umac_chan_param *iwx_get_scan_req_umac_chan_param(struct iwx_softc *, struct iwx_scan_req_umac *);
    void *iwx_get_scan_req_umac_data(struct iwx_softc *, struct iwx_scan_req_umac *);
    uint16_t iwx_scan_umac_flags_v2(struct iwx_softc *, int);
    void iwx_scan_umac_dwell_v10(struct iwx_softc *, struct iwx_scan_general_params_v10 *, int);
    void iwx_scan_umac_dwell_v11(struct iwx_softc *, struct iwx_scan_general_params_v11 *, int);
    void iwx_scan_umac_fill_general_p_v10(struct iwx_softc *, struct iwx_scan_general_params_v10 *, uint16_t, int);
    void iwx_scan_umac_fill_general_p_v11(struct iwx_softc *, struct iwx_scan_general_params_v11 *, uint16_t, int);
    void iwx_scan_umac_fill_ch_p_v6(struct iwx_softc *, struct iwx_scan_channel_params_v6 *, uint32_t, int);
    void iwx_scan_umac_fill_ch_p_v7(struct iwx_softc *, struct iwx_scan_channel_params_v7 *, uint32_t, int);
    int iwx_umac_scan(struct iwx_softc *, int);
    int iwx_umac_scan_v17(struct iwx_softc *, int);
    int iwx_phy_ctxt_cmd_uhb_v3_v4(struct iwx_softc *, struct iwx_phy_ctxt *, uint8_t, uint8_t, uint32_t, uint32_t);
    int iwx_phy_ctxt_cmd_v3_v4(struct iwx_softc *, struct iwx_phy_ctxt *, uint8_t, uint8_t, uint32_t, uint32_t);
    int iwx_phy_send_rlc(struct iwx_softc *, struct iwx_phy_ctxt *, uint8_t, uint8_t);
    int iwx_phy_ctxt_cmd(struct iwx_softc *, struct iwx_phy_ctxt *, uint8_t, uint8_t, uint32_t, uint32_t);
    int iwx_phy_ctxt_update(struct iwx_softc *, struct iwx_phy_ctxt *, struct ieee80211_channel *, uint8_t, uint8_t, uint32_t);
    int iwx_deauth(struct iwx_softc *);
    int iwx_rs_init(struct iwx_softc *, struct iwx_node *, bool);
    int iwx_send_statistics_cmd_clear(struct iwx_softc *);
    int iwx_send_system_statistics_cmd_clear(struct iwx_softc *);
    int iwx_clear_statistics(struct iwx_softc *);
    int iwx_send_update_mcc_cmd(struct iwx_softc *, const char *);
    int test_init_phy_ctx(struct iwx_softc *sc) {
        struct ieee80211com *ic = &sc->sc_ic;
        int i, err = 0;
        const uint8_t phy_cmdver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_PHY_CONTEXT_CMD);
        const bool lazy_phy0 = (phy_cmdver != IWX_FW_CMD_VER_UNKNOWN && phy_cmdver >= 4 && !awdlRx);
        sc->sc_flags &= ~IWX_FLAG_PHY_ACTIVE;
        for (i = 0; i < IWX_NUM_PHY_CTX; i++) {
            sc->sc_phyctxt[i].id = i;
            sc->sc_phyctxt[i].channel = &ic->ic_channels[1];
            if (i == 0 && lazy_phy0) continue;
            err = iwx_phy_ctxt_cmd(sc, &sc->sc_phyctxt[i], 1, 1, IWX_FW_CTXT_ACTION_ADD, 0);
            if (err) return err;
            if (i == 0) sc->sc_flags |= IWX_FLAG_PHY_ACTIVE;
        }
        return 0;
    }
};
"""

program += "\n" + iwx_fns.replace("::free(", "free_fn(") + r"""

static void test_scan_cfg_and_versions() {
    ItlIwx drv;
    struct iwx_softc sc{};
    // Missing REDUCED_SCAN_CONFIG -> legacy scan cfg
    assert(drv.iwx_config_umac_scan(&sc) == 0);
    assert(drv.legacy_cfg_calls == 1);

    setbit(sc.sc_ucode_api, IWX_UCODE_TLV_API_REDUCED_SCAN_CONFIG);
    // Deliberately set ADD_STA=10 vs SCAN_CFG=5 to prove SCAN_CFG_CMD is queried
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_ADD_STA] = 10;
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_CFG_CMD] = 5;
    assert(drv.iwx_config_umac_scan(&sc) == 0);
    assert(drv.cmds.size() == 1);
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_scan_config));
    auto *cfg = (const struct iwx_scan_config *)drv.cmds[0].payload.data();
    assert(cfg->bcast_sta_id == 0);

    // SCAN_CFG=4, ADD_STA=12 -> bcast_sta_id = 0xff
    drv.cmds.clear();
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_CFG_CMD] = 4;
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_ADD_STA] = 12;
    assert(drv.iwx_config_umac_scan(&sc) == 0);
    cfg = (const struct iwx_scan_config *)drv.cmds[0].payload.data();
    assert(cfg->bcast_sta_id == 0xff);

    // SCAN_CFG=UNKNOWN, ADD_STA=10 -> IWX_AUX_STA_ID
    drv.cmds.clear();
    drv.cmd_vers.erase(((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_CFG_CMD);
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_ADD_STA] = 10;
    assert(drv.iwx_config_umac_scan(&sc) == 0);
    cfg = (const struct iwx_scan_config *)drv.cmds[0].payload.data();
    assert(cfg->bcast_sta_id == IWX_AUX_STA_ID);
}

static void test_umac_scan_dispatch_and_v17() {
    ItlIwx drv;
    struct iwx_softc sc{};
    for (int i = 1; i <= 75; ++i) {
        sc.sc_ic.ic_channels[i].ic_freq = i <= 11 ? 2407 + i * 5 : 5000 + i * 5;
        sc.sc_ic.ic_channels[i].ic_flags = i <= 11 ? IEEE80211_CHAN_2GHZ : IEEE80211_CHAN_5GHZ;
    }

    // Sizes and version routing (12, 14, 15, 17, UNKNOWN)
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_REQ_UMAC] = 12;
    assert(drv.iwx_umac_scan_size(&sc) == (int)sizeof(struct iwx_scan_req_umac_v12));
    assert(drv.iwx_umac_scan(&sc, 0) == 0 && drv.v12_calls == 1);

    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_REQ_UMAC] = 14;
    assert(drv.iwx_umac_scan_size(&sc) == (int)sizeof(struct iwx_scan_req_umac_v14));
    assert(drv.iwx_umac_scan(&sc, 0) == 0 && drv.v14_calls == 1);

    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_REQ_UMAC] = 15;
    assert(drv.iwx_umac_scan_size(&sc) == (int)sizeof(struct iwx_scan_req_umac_v14));
    assert(drv.iwx_umac_scan(&sc, 0) == 0 && drv.v14_calls == 2);

    // IWX_FW_CMD_VER_UNKNOWN must NOT route to v14 or v17!
    drv.cmd_vers.erase(((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_REQ_UMAC);
    setbit(sc.sc_ucode_api, IWX_UCODE_TLV_API_ADAPTIVE_DWELL_V2);
    assert(drv.iwx_umac_scan_size(&sc) > (int)sizeof(struct iwx_scan_req_umac_v12));

    // v17 dispatch, v5 channel band & 67-ch bound, WCL UID & timing
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_SCAN_REQ_UMAC] = 17;
    assert(drv.iwx_umac_scan_size(&sc) == (int)sizeof(struct iwx_scan_req_umac_v17));
#ifdef AIRPORT_WCL
    sc.sc_ic.ic_wcl_scan_requested = 1;
    sc.sc_ic.ic_wcl_scan_active = 1;
    sc.sc_ic.ic_wcl_scan_ssid_length = 4;
    {
        const uint8_t ssid_bytes[4] = {0x4e, 0x65, 0x74, 0x31};
        memcpy(sc.sc_ic.ic_wcl_scan_ssid, ssid_bytes, sizeof(ssid_bytes));
    }
    sc.sc_ic.ic_wcl_scan_away_time_ms = 55;
    assert(drv.iwx_umac_scan(&sc, 0) == 0);
    assert(sc.sc_scan_uid == 1 && sc.sc_wcl_scan_uid == 1);
    // Second scan while UID nonzero -> EBUSY
    assert(drv.iwx_umac_scan(&sc, 0) == EBUSY);
    assert(drv.cmds.size() == 1);
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_scan_req_umac_v17));
    auto *req17 = (const struct iwx_scan_req_umac_v17 *)drv.cmds[0].payload.data();
    assert(req17->uid == 1);
    assert(req17->scan_params.channel_params.count == 67);
    assert(req17->scan_params.channel_params.channel_config[0].psd_20 == (uint8_t)-128);
    // Channel 1 (2GHz) vs Channel 36 (5GHz) band encoding in upper bits of flags
    assert((req17->scan_params.channel_params.channel_config[0].flags >> IWX_CHAN_CFG_FLAGS_BAND_POS) == IWX_PHY_BAND_24);
    assert((req17->scan_params.channel_params.channel_config[0].flags & 1U) == 1U);
    assert((req17->scan_params.channel_params.channel_config[11].flags >> IWX_CHAN_CFG_FLAGS_BAND_POS) == IWX_PHY_BAND_5);
    assert(req17->scan_params.general_params.max_out_of_time[0] == 55);
    assert(req17->scan_params.general_params.adwell_max_budget == IWX_SCAN_ADWELL_MAX_BUDGET_DIRECTED_SCAN);
    // Probe error restores UID
    sc.sc_scan_uid = 0; sc.sc_wcl_scan_uid = 0;
    drv.probe_req_err = ENOBUFS;
    assert(drv.iwx_umac_scan(&sc, 0) == ENOBUFS);
    assert(sc.sc_scan_uid == 0 && sc.sc_wcl_scan_uid == 0);
    drv.probe_req_err = 0;
    // Send error restores UID
    drv.send_err = EIO;
    assert(drv.iwx_umac_scan(&sc, 0) == EIO);
    assert(sc.sc_scan_uid == 0 && sc.sc_wcl_scan_uid == 0);
#else
    drv.nativeScan.pending = true;
    drv.nativeScan.uid = 42;
    drv.nativeScan.request.active = true;
    drv.nativeScan.request.count = 1;
    drv.nativeScan.request.ssids[0].length = 3;
    {
        const uint8_t ssid_bytes[3] = {0x4e, 0x65, 0x74};
        memcpy(drv.nativeScan.request.ssids[0].bytes, ssid_bytes, sizeof(ssid_bytes));
    }
    drv.nativeScan.request.mask = 0x5;
    drv.nativeScan.request.ch[0] = 36;
    assert(drv.iwx_umac_scan(&sc, 0) == 0);
    auto *req17 = (const struct iwx_scan_req_umac_v17 *)drv.cmds[0].payload.data();
    assert(req17->uid == 42);
    assert(req17->scan_params.channel_params.count == 1);
    assert(req17->scan_params.channel_params.channel_config[0].psd_20 == (uint8_t)-128);
    assert((req17->scan_params.channel_params.channel_config[0].flags & 0xfffffU) == 0x5);
    assert((req17->scan_params.channel_params.channel_config[0].flags >> IWX_CHAN_CFG_FLAGS_BAND_POS) == IWX_PHY_BAND_5);
#endif
}

static void test_phy_rlc_and_lazy_awdl() {
    ItlIwx drv;
    struct iwx_softc sc{};
    for (int i = 1; i < 40; ++i) {
        sc.sc_ic.ic_channels[i].ic_freq = i <= 11 ? 2412 : 5180;
        sc.sc_ic.ic_channels[i].ic_flags = i <= 11 ? IEEE80211_CHAN_2GHZ : IEEE80211_CHAN_5GHZ;
    }

    // 1. PHY v4 + ULTRA_HB_CHANNELS + BINDING_CDB + RLC v2: rxchain_info=0 in PHY cmd, RLC sent once per ADD/MODIFY (including AWDL PHY1!)
    setbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS);
    setbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BINDING_CDB_SUPPORT);
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_PHY_CONTEXT_CMD] = 4;
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_RLC_CONFIG_CMD] = 2;

    awdlRx = false;
    assert(drv.test_init_phy_ctx(&sc) == 0);
    // PHY0 was skipped (lazy_phy0), only PHY1 (AWDL secondary) added + RLC sent for PHY1!
    assert(!(sc.sc_flags & IWX_FLAG_PHY_ACTIVE));
    assert(drv.cmds.size() == 2);
    assert(drv.cmds[0].id == IWX_PHY_CONTEXT_CMD);
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_phy_context_cmd));
    auto *phy1 = (const struct iwx_phy_context_cmd *)drv.cmds[0].payload.data();
    assert(phy1->rxchain_info == 0);
    assert(drv.cmds[1].id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_RLC_CONFIG_CMD));
    assert(drv.cmds[1].payload.size() == sizeof(struct iwx_rlc_config_cmd));
    auto *rlc1 = (const struct iwx_rlc_config_cmd *)drv.cmds[1].payload.data();
    assert(rlc1->phy_id == 1);

    // 2. First iwx_phy_ctxt_update on PHY0 sends ACTION_ADD + sets IWX_FLAG_PHY_ACTIVE + sends RLC
    drv.cmds.clear();
    assert(drv.iwx_phy_ctxt_update(&sc, &sc.sc_phyctxt[0], &sc.sc_ic.ic_channels[36], 1, 2, 0) == 0);
    assert(sc.sc_flags & IWX_FLAG_PHY_ACTIVE);
    assert(drv.cmds.size() == 2);
    auto *phy0_add = (const struct iwx_phy_context_cmd *)drv.cmds[0].payload.data();
    assert(phy0_add->action == IWX_FW_CTXT_ACTION_ADD && phy0_add->lmac_id == 1);

    // Second update sends ACTION_MODIFY
    drv.cmds.clear();
    assert(drv.iwx_phy_ctxt_update(&sc, &sc.sc_phyctxt[0], &sc.sc_ic.ic_channels[36], 1, 2, 0) == 0);
    assert(((const struct iwx_phy_context_cmd *)drv.cmds[0].payload.data())->action == IWX_FW_CTXT_ACTION_MODIFY);

    // 3. iwx_deauth on 5 GHz with BINDING_CDB + AWDL active (awdlCoexAdded or awdlCoexMultiActive or awdlRx) MUST NOT REMOVE or REMOVE+ADD PHY0!
    struct iwx_node in{};
    sc.sc_ic.ic_bss = &in.in_ni;
    in.in_phyctxt = &sc.sc_phyctxt[0];
    awdlCoexAdded = true;
    drv.cmds.clear();
    assert(drv.iwx_deauth(&sc) == 0);
    assert(sc.sc_flags & IWX_FLAG_PHY_ACTIVE);
    assert(sc.sc_phyctxt[0].channel == &sc.sc_ic.ic_channels[36]);
    assert(drv.cmds.empty());
    awdlCoexAdded = false;

    awdlCoexMultiActive = true;
    drv.cmds.clear();
    assert(drv.iwx_deauth(&sc) == 0);
    assert(sc.sc_flags & IWX_FLAG_PHY_ACTIVE);
    assert(sc.sc_phyctxt[0].channel == &sc.sc_ic.ic_channels[36]);
    assert(drv.cmds.empty());
    awdlCoexMultiActive = false;

    awdlRx = true;
    drv.cmds.clear();
    assert(drv.iwx_deauth(&sc) == 0);
    assert(sc.sc_flags & IWX_FLAG_PHY_ACTIVE);
    assert(sc.sc_phyctxt[0].channel == &sc.sc_ic.ic_channels[36]);
    assert(drv.cmds.empty());
    awdlRx = false;

    // 4. iwx_deauth without AWDL removes PHY0 cleanly and does NOT send RLC for REMOVE!
    drv.cmds.clear();
    assert(drv.iwx_deauth(&sc) == 0);
    assert(!(sc.sc_flags & IWX_FLAG_PHY_ACTIVE));
    assert(drv.cmds.size() == 1);
    assert(((const struct iwx_phy_context_cmd *)drv.cmds[0].payload.data())->action == IWX_FW_CTXT_ACTION_REMOVE);

    // 5. Non-UHB PHY v3 without RLC v2 -> 24B struct, rxchain_info nonzero, no RLC cmd, pre-added PHY0 on -68!
    drv.cmds.clear();
    clrbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_ULTRA_HB_CHANNELS);
    drv.cmd_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_PHY_CONTEXT_CMD] = 3;
    drv.cmd_vers.erase(((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_RLC_CONFIG_CMD);
    assert(drv.test_init_phy_ctx(&sc) == 0);
    assert(sc.sc_flags & IWX_FLAG_PHY_ACTIVE);
    assert(drv.cmds.size() == 2); // PHY0 + PHY1 ADD, zero RLC
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_phy_context_cmd_non_uhb));
    assert(((const struct iwx_phy_context_cmd_non_uhb *)drv.cmds[0].payload.data())->rxchain_info != 0);
    drv.cmds.clear();
    assert(drv.iwx_deauth(&sc) == 0);
    assert(sc.sc_flags & IWX_FLAG_PHY_ACTIVE); // never removed on -68!
}

static void test_rs_stats_mcc() {
    ItlIwx drv;
    struct iwx_softc sc{};
    struct iwx_node in{};
    in.in_ni.ni_flags = IEEE80211_NODE_HT | IEEE80211_NODE_VHT | IEEE80211_NODE_VHT_SGI80;
    in.in_ni.ni_chw = IWX_TLC_MNG_CH_WIDTH_80MHZ;
    in.in_ni.ni_rx_nss = 2;
    in.in_ni.ni_rates.rs_nrates = 4;
    uint8_t r[] = {2, 4, 12, 24};
    memcpy(in.in_ni.ni_rates.rs_rates, r, 4);

    // RS v4 + sync on update=true + HE path
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_TLC_MNG_CONFIG_CMD] = 4;
    assert(drv.iwx_rs_init(&sc, &in, false) == 0);
    assert(drv.cmds[0].flags == IWX_CMD_ASYNC);
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_tlc_config_cmd_v4));

    drv.cmds.clear();
    in.in_ni.ni_flags |= IEEE80211_NODE_HE;
    drv.he_runtime = true;
    assert(drv.iwx_rs_init(&sc, &in, true) == 0);
    assert(drv.he_rates_calls == 1);
    assert(drv.cmds[0].flags == 0); // synchronous in iwx_run!

    // RS v3 field ordering (sgi_ch_width_supp at offset right after max_mpdu_len)
    drv.cmds.clear();
    in.in_ni.ni_flags &= ~IEEE80211_NODE_HE;
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_TLC_MNG_CONFIG_CMD] = 3;
    assert(drv.iwx_rs_init(&sc, &in, false) == 0);
    assert(drv.cmds[0].payload.size() == sizeof(struct iwl_tlc_config_cmd_v3));
    auto *v3 = (const struct iwl_tlc_config_cmd_v3 *)drv.cmds[0].payload.data();
    assert(v3->max_mpdu_len == 3895);
    assert((v3->sgi_ch_width_supp & (1 << IWX_TLC_MNG_CH_WIDTH_80MHZ)) != 0);

    // RS unsupported v5 -> positive EINVAL
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_TLC_MNG_CONFIG_CMD] = 5;
    assert(drv.iwx_rs_init(&sc, &in, false) == EINVAL);

    // Stats v1 vs legacy
    drv.cmds.clear();
    assert(drv.iwx_clear_statistics(&sc) == 0);
    assert(drv.cmds[0].id == IWX_STATISTICS_CMD);

    drv.cmds.clear();
    drv.cmd_vers[((uint32_t)IWX_SYSTEM_GROUP << 8) | IWX_SYSTEM_STATISTICS_CMD] = 1;
    assert(drv.iwx_clear_statistics(&sc) == 0);
    assert(drv.cmds[0].id == IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_CMD));
    assert(drv.cmds[0].flags == IWX_CMD_ASYNC);

    // MCC v4 (CAPA 89) vs v3 vs notif_ver >= 8
    uint8_t buf[64]{};
    auto *pkt = (struct iwx_rx_packet *)buf;
    drv.next_resp = pkt;

    drv.notif_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_MCC_UPDATE_CMD] = 8;
    assert(drv.iwx_send_update_mcc_cmd(&sc, "US") == ENOTSUP);

    drv.notif_vers[((uint32_t)IWX_LONG_GROUP << 8) | IWX_MCC_UPDATE_CMD] = 6;
    setbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
    auto *resp4 = (struct iwx_mcc_update_resp *)pkt->data;
    resp4->n_channels = 2;
    resp4->channels[0] = 36; resp4->channels[1] = 149;
    drv.next_resp_len = sizeof(*resp4) + 2 * sizeof(uint32_t);
    assert(drv.iwx_send_update_mcc_cmd(&sc, "US") == 0);
    assert(drv.last_mcc_n == 2 && drv.last_mcc_ch[0] == 36 && drv.last_mcc_ch[1] == 149);

    clrbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
    auto *resp3 = (struct iwx_mcc_update_resp_v3 *)pkt->data;
    resp3->n_channels = 1;
    resp3->channels[0] = 1;
    drv.next_resp_len = sizeof(*resp3) + sizeof(uint32_t);
    assert(drv.iwx_send_update_mcc_cmd(&sc, "US") == 0);
    assert(drv.last_mcc_n == 1 && drv.last_mcc_ch[0] == 1);

    // Truncated MCC resp -> EIO
    drv.next_resp_len = sizeof(*resp3) - 1;
    assert(drv.iwx_send_update_mcc_cmd(&sc, "US") == EIO);
}

int main() {
    test_scan_cfg_and_versions();
    test_umac_scan_dispatch_and_v17();
    test_phy_rlc_and_lazy_awdl();
    test_rs_stats_mcc();
    printf("iwx_u2_scan_phy_rs: ok\n");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-u2-5bc-") as tmpdir:
    src = Path(tmpdir) / "test.cpp"
    src.write_text(program)
    for label, extra in [("wcl", ["-DAIRPORT_WCL=1"]), ("non-wcl", [])]:
        exe = Path(tmpdir) / label
        subprocess.run(
            ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
             "-fsanitize=address,undefined", *extra, str(src), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe)], check=True)
