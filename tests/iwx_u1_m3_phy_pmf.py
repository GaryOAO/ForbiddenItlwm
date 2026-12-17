#!/usr/bin/env python3
"""Verify Stage U1-M3 PHY context, dynamic channel width, rate setup, and PMF/IGTK behavior."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "void ItlIwx::\niwx_init_channel_map("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_mimo_enabled("),
    extract_fn(iwx_src, "static inline uint8_t iwx_fw_num_ant("),
    extract_fn(iwx_src, "static inline uint8_t iwx_num_of_ant("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_setup_ht_rates("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_setup_vht_rates("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_chan_ctxt_task("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_update_chw("),
    extract_fn(iwx_src, "static uint8_t\niwx_get_channel_width("),
    extract_fn(iwx_src, "static uint8_t\niwx_get_ctrl_pos("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_run_stop("),
    extract_fn(iwx_src, "static inline uint16_t\niwx_pending_key_bit("),
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_alloc_gtk_slot("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_sta_igtk("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_remove_matching_setkey_q("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_install_key_sync("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_key("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_delete_key("),
    extract_fn(iwx_src, "static\nint rs_fw_vht_highest_rx_mcs_index("),
    extract_fn(iwx_src, "static void\niwx_rs_fw_vht_set_enabled_rates("),
    extract_fn(iwx_src, "static uint8_t iwx_rs_fw_bw_from_sta_bw("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_rs_init("),
])

program = r"""
#define IEEE80211_STA_ONLY 1
#include <sys/queue.h>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using u_int = unsigned int;
using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using u_int32_t = uint32_t;
using u_int64_t = uint64_t;
using OSObject = void;
using IOReturn = int;
constexpr IOReturn kIOReturnSuccess = 0;

#define XYLog(...) ((void)0)
#define DPRINTFN(n, x) ((void)0)
#define DEVNAME(sc) "iwx0"
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#ifndef NBBY
#define NBBY 8
#endif
#define isset(a, i) (((a)[(i) / NBBY] & (1U << ((i) % NBBY))) != 0)
#define setbit(a, i) ((a)[(i) / NBBY] |= (1U << ((i) % NBBY)))
#define clrbit(a, i) ((a)[(i) / NBBY] &= ~(1U << ((i) % NBBY)))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define htole64(x) static_cast<uint64_t>(x)
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define le16_to_cpup(p) (*reinterpret_cast<const uint16_t *>(p))
#define le32_to_cpup(p) (*reinterpret_cast<const uint32_t *>(p))
#define explicit_bzero(p, n) memset((p), 0, (n))
#define container_of(ptr, type, member) reinterpret_cast<type *>(reinterpret_cast<char *>(ptr) - offsetof(type, member))
#define WARN_ON_ONCE(x) ((void)(x))
#define splassert(x) ((void)0)
#define IPL_NET 0
#define M_NOWAIT 1
#define M_ZERO 2
#define malloc(len, type, flags) calloc(1, (len))

struct FakeRegRoot { void setProperty(const char *, const char *) {} };
struct IORegistryEntry { static FakeRegRoot *getRegistryRoot() { static FakeRegRoot r; return &r; } };

static int splnet() { return 0; }
static void splx(int) {}

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};

enum ieee80211_cipher {
    IEEE80211_CIPHER_NONE = 0,
    IEEE80211_CIPHER_USEGROUP = 1,
    IEEE80211_CIPHER_WEP40 = 2,
    IEEE80211_CIPHER_TKIP = 4,
    IEEE80211_CIPHER_CCMP = 8,
    IEEE80211_CIPHER_BIP = 16,
};

enum {
    IEEE80211_WEP_NKID = 4,
    IEEE80211_GROUP_NKID = 6,
    IEEE80211_NUM_TID = 16,
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_M_STA = 1,
    IEEE80211_F_NOVHT = 1 << 0,
    IEEE80211_F_NOMIMO = 1 << 1,
    IEEE80211_F_VHTON = 1 << 2,
    IEEE80211_KEY_GROUP = 0x00000001,
    IEEE80211_KEY_TX = 0x00000002,
    IEEE80211_KEY_IGTK = 0x00000004,
    IEEE80211_NODE_HT = 1 << 0,
    IEEE80211_NODE_VHT = 1 << 1,
    IEEE80211_NODE_HE = 1 << 2,
    IEEE80211_NODE_MFP = 1 << 3,
    IEEE80211_NODE_TXMGMTPROT = 1 << 4,
    IEEE80211_NODE_RXMGMTPROT = 1 << 5,
    IEEE80211_RATE_VAL = 0x7f,
    IEEE80211_TX_MCS_SET_DEFINED = 0x01,
    IEEE80211_HTCAP_CBW20_40 = 0x0002,
    IEEE80211_HTCAP_TXSTBC = 0x0080,
    IEEE80211_HTCAP_RXSTBC_MASK = 0x0300,
    IEEE80211_HTCAP_RXSTBC_SHIFT = 8,
    IEEE80211_VHTCAP_MAX_AMPDU_1024K = 7,
    IEEE80211_VHTCAP_SHORT_GI_80 = 1 << 5,
    IEEE80211_VHTCAP_SHORT_GI_160 = 1 << 6,
    IEEE80211_VHTCAP_TXSTBC = 1 << 7,
    IEEE80211_VHTCAP_RXSTBC_1 = 1 << 8,
    IEEE80211_VHTCAP_SU_BEAMFORMEE_CAPABLE = 1 << 12,
    IEEE80211_VHTCAP_BEAMFORMEE_STS_SHIFT = 13,
    IEEE80211_VHTCAP_MU_BEAMFORMEE_CAPABLE = 1 << 20,
    IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT = 23,
    IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_160MHZ = 4,
    IEEE80211_VHTCAP_RXLDPC = 1 << 4,
    IEEE80211_VHTCAP_TX_ANTENNA_PATTERN = 1U << 28,
    IEEE80211_VHTCAP_RX_ANTENNA_PATTERN = 1U << 29,
    IEEE80211_VHT_MCS_SUPPORT_0_7 = 0,
    IEEE80211_VHT_MCS_SUPPORT_0_8 = 1,
    IEEE80211_VHT_MCS_SUPPORT_0_9 = 2,
    IEEE80211_VHT_MCS_NOT_SUPPORTED = 3,
    IEEE80211_VHT_EXT_NSS_BW_CAPABLE = 1 << 13,
    IEEE80211_CHAN_WIDTH_20_NOHT = 0,
    IEEE80211_CHAN_WIDTH_20 = 1,
    IEEE80211_CHAN_WIDTH_40 = 2,
    IEEE80211_CHAN_WIDTH_80 = 3,
    IEEE80211_CHAN_WIDTH_80P80 = 4,
    IEEE80211_CHAN_WIDTH_160 = 5,
    IEEE80211_CHAN_2GHZ = 0x0080,
    IEEE80211_CHAN_5GHZ = 0x0100,
    IEEE80211_CHAN_PASSIVE = 0x0200,
    IEEE80211_CHAN_CCK = 0x0020,
    IEEE80211_CHAN_OFDM = 0x0040,
    IEEE80211_CHAN_DYN = 0x0400,
    IEEE80211_CHAN_A = 0x0140,
    IEEE80211_CHAN_HT20 = 0x01000,
    IEEE80211_CHAN_HT40U = 0x02000,
    IEEE80211_CHAN_HT40D = 0x04000,
    IEEE80211_CHAN_VHT80 = 0x08000,
    IEEE80211_CHAN_VHT160 = 0x10000,
    IEEE80211_CHAN_DFS = 0x20000,
    IEEE80211_HT_RATESET_SISO = 0,
    IEEE80211_HT_RATESET_MIMO2 = 1,
    IEEE80211_HT_RATESET_CBW40_SISO = 2,
    IEEE80211_HT_RATESET_CBW40_MIMO2 = 3,
};

static const char *ieee80211_chan_width_name[] = {"20_NOHT", "20", "40", "80", "80P80", "160"};

enum {
    IWX_ANT_A = 1 << 0,
    IWX_ANT_B = 1 << 1,
    IWX_ANT_C = 1 << 2,
    IWX_ANT_AB = IWX_ANT_A | IWX_ANT_B,
    IWX_ANT_BC = IWX_ANT_B | IWX_ANT_C,
    IWX_NUM_2GHZ_CHANNELS = 14,
    IWX_LAST_2GHZ_HT_PLUS = 7,
    IWX_FIRST_2GHZ_HT_MINUS = 5,
    IWX_NVM_CHANNEL_VALID = 1 << 0,
    IWX_NVM_CHANNEL_ACTIVE = 1 << 3,
    IWX_NVM_CHANNEL_DFS = 1 << 7,
    IWX_NVM_CHANNEL_40MHZ = 1 << 9,
    IWX_NVM_CHANNEL_80MHZ = 1 << 10,
    IWX_NVM_CHANNEL_160MHZ = 1 << 11,
    IWX_NVM_CHANNEL_GO_CONCURRENT = 1 << 12,
    IWX_PHY_VHT_CHANNEL_MODE20 = 0,
    IWX_PHY_VHT_CHANNEL_MODE40 = 1,
    IWX_PHY_VHT_CHANNEL_MODE80 = 2,
    IWX_PHY_VHT_CHANNEL_MODE160 = 3,
    IWX_PHY_VHT_CTRL_POS_1_ABOVE = 0,
    IWX_PHY_VHT_CTRL_POS_2_ABOVE = 1,
    IWX_PHY_VHT_CTRL_POS_3_ABOVE = 2,
    IWX_PHY_VHT_CTRL_POS_4_ABOVE = 3,
    IWX_PHY_VHT_CTRL_POS_1_BELOW = 4,
    IWX_PHY_VHT_CTRL_POS_2_BELOW = 5,
    IWX_PHY_VHT_CTRL_POS_3_BELOW = 6,
    IWX_PHY_VHT_CTRL_POS_4_BELOW = 7,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA = 2,
    IWX_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT = 68,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_SF_INIT_OFF = 1,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_STATION_ID = 0,
    IWX_ADD_STA_KEY = 0x17,
    IWX_MGMT_MCAST_KEY = 0x1f,
    IWX_ADD_STA_STATUS_MASK = 0xff,
    IWX_ADD_STA_SUCCESS = 1,
    IWX_STA_KEY_MAX_DATA_KEY_NUM = 4,
    IWX_STA_KEY_FLG_NO_ENC = 0,
    IWX_STA_KEY_FLG_CCM = 2,
    IWX_STA_KEY_FLG_CMAC = 6,
    IWX_STA_KEY_FLG_WEP_KEY_MAP = 1 << 3,
    IWX_STA_KEY_FLG_KEYID_POS = 8,
    IWX_STA_KEY_FLG_KEYID_MSK = 3 << 8,
    IWX_STA_KEY_NOT_VALID = 1 << 11,
    IWX_STA_KEY_MULTICAST = 1 << 14,
    IWX_STA_KEY_MFP = 1 << 15,
    IWX_DATA_PATH_GROUP = 0x05,
    IWX_TLC_MNG_CONFIG_CMD = 0x0f,
    IWX_WIDE_ID_TLC = 0x050f,
    IWX_TLC_NSS_1 = 0,
    IWX_TLC_NSS_2 = 1,
    IWX_TLC_NSS_MAX = 2,
    IWX_TLC_MCS_PER_BW_80 = 0,
    IWX_TLC_MCS_PER_BW_160 = 1,
    IWX_TLC_MCS_PER_BW_NUM_V3 = 2,
    IWX_TLC_MCS_PER_BW_NUM_V4 = 3,
    IWX_TLC_MNG_MODE_NON_HT = 0,
    IWX_TLC_MNG_MODE_HT = 1,
    IWX_TLC_MNG_MODE_VHT = 2,
    IWX_TLC_MNG_MODE_HE = 3,
    IWX_TLC_MNG_CH_WIDTH_20MHZ = 0,
    IWX_TLC_MNG_CH_WIDTH_40MHZ = 1,
    IWX_TLC_MNG_CH_WIDTH_80MHZ = 2,
    IWX_TLC_MNG_CH_WIDTH_160MHZ = 3,
    IWX_TLC_MNG_CFG_FLAGS_STBC_MSK = 1 << 0,
    IWX_TLC_MNG_CFG_FLAGS_LDPC_MSK = 1 << 1,
    IWX_TLC_MNG_HT_RATE_MCS7 = 7,
    IWX_TLC_MNG_HT_RATE_MCS8 = 8,
    IWX_TLC_MNG_HT_RATE_MCS9 = 9,
    IWX_RATE_MCS_CHAN_WIDTH_20 = 0,
    IWX_MAX_BAID = 32,
    IWX_RX_REORDER_DATA_INVALID_BAID = 0x7f,
    IWX_FW_CMD_VER_UNKNOWN = 0xff,
};

static inline uint32_t iwx_cmd_id(uint8_t opcode, uint8_t groupid, uint8_t) {
    return (uint32_t(groupid) << 8) | opcode;
}

static uint16_t ieee80211_ieee2mhz(u_int chan, u_int flags) {
    if (flags & IEEE80211_CHAN_2GHZ) {
        if (chan == 14) return 2484;
        if (chan >= 1 && chan <= 13) return static_cast<uint16_t>(2407 + chan * 5);
        return 0;
    }
    if (chan >= 36 && chan <= 177) return static_cast<uint16_t>(5000 + chan * 5);
    return 0;
}
static u_int ieee80211_chan2ieee(struct ieee80211com *, const struct ieee80211_channel *c);

struct ieee80211_channel {
    uint16_t ic_freq = 0;
    uint32_t ic_flags = 0;
    uint16_t ic_center_freq1 = 0;
};
#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
static u_int ieee80211_chan2ieee(struct ieee80211com *, const struct ieee80211_channel *c) {
    if (!c) return 0;
    if (c->ic_freq >= 5000) return (c->ic_freq - 5000) / 5;
    if (c->ic_freq == 2484) return 14;
    if (c->ic_freq >= 2412) return (c->ic_freq - 2407) / 5;
    return 0;
}

struct task { bool pending = false; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static bool task_pending(const task *t) { return t->pending; }

struct ieee80211_key {
    u_int8_t k_id = 0;
    enum ieee80211_cipher k_cipher = IEEE80211_CIPHER_NONE;
    u_int k_flags = 0;
    u_int k_len = 0;
    u_int64_t k_rsc[IEEE80211_NUM_TID] = {};
    u_int64_t k_mgmt_rsc = 0;
    u_int64_t k_tsc = 0;
    u_int8_t k_key[32] = {};
    void *k_priv = nullptr;
};

struct ieee80211_rateset { uint8_t rs_nrates = 1; uint8_t rs_rates[16] = {12}; };
struct ieee80211_node {
    struct ieee80211_channel *ni_chan = nullptr;
    uint8_t ni_primary_chan = 0;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20;
    uint8_t ni_rx_nss = 2;
    uint32_t ni_flags = 0;
    uint16_t ni_htcaps = 0;
    uint32_t ni_vhtcaps = 0;
    struct { uint16_t rx_mcs_map = 0xfffa; } ni_vht_mcsinfo;
    struct ieee80211_rateset ni_rates;
    uint16_t ni_tx_key_pending_mask = 0;
    uint8_t ni_group_msg2_pending = 0;
    int ni_port_valid = 0;
};

static bool ieee80211_node_supports_ht_sgi20(struct ieee80211_node *) { return false; }
static bool ieee80211_node_supports_ht_sgi40(struct ieee80211_node *) { return false; }
static bool ieee80211_node_supports_vht_sgi80(struct ieee80211_node *) { return false; }
static bool ieee80211_node_supports_vht_sgi160(struct ieee80211_node *) { return false; }

struct ieee80211com {
    void *ic_softc = nullptr;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = 0;
    uint32_t ic_userflags = 0;
    int ic_igtk_kid = 4;
    uint16_t ic_htcaps = 0;
    uint8_t ic_tx_mcs_set = 0;
    uint8_t ic_sup_mcs[16] = {};
    uint32_t ic_vhtcaps = 0;
    uint16_t ic_vht_rx_mcs_map = 0;
    uint16_t ic_vht_tx_mcs_map = 0;
    uint16_t ic_vht_tx_highest = 0;
    uint16_t ic_vht_rx_highest = 0;
    uint16_t ic_vht_sup_mcs[8] = {};
    struct ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    struct ieee80211_node *ic_bss = nullptr;
};

struct iwx_phy_ctxt {
    uint16_t id = 0;
    uint16_t color = 0;
    uint32_t ref = 0;
    struct ieee80211_channel *channel = nullptr;
    uint8_t chw = 0;
};

struct iwx_node {
    struct ieee80211_node in_ni;
    struct iwx_phy_ctxt *in_phyctxt = nullptr;
};

struct iwx_nvm_data {
    bool sku_cap_band_52GHz_enable = true;
    bool sku_cap_11n_enable = true;
    bool sku_cap_11ac_enable = true;
    bool sku_cap_mimo_disable = false;
    bool vht160_supported = false;
};

struct iwx_setkey_item {
    TAILQ_ENTRY(iwx_setkey_item) next;
    struct ieee80211_node *ni;
    struct ieee80211_key k;
    int gen;
    uint32_t assoc_gen;
    uint8_t is_delete;
};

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
} __attribute__((packed));

struct iwx_tlc_config_cmd_v4 {
    uint8_t sta_id, max_ch_width, mode, chains, sgi_ch_width_supp, reserved;
    uint16_t flags, non_ht_rates;
    uint16_t ht_rates[IWX_TLC_NSS_MAX][IWX_TLC_MCS_PER_BW_NUM_V4];
    uint16_t max_mpdu_len;
    uint8_t reserved2[2];
} __attribute__((packed));

struct iwx_add_sta_key_common {
    uint8_t sta_id;
    uint8_t key_offset;
    uint16_t key_flags;
    uint8_t key[32];
    uint8_t rx_secur_seq_cnt[16];
} __attribute__((packed));

struct iwx_add_sta_key_cmd {
    struct iwx_add_sta_key_common common;
    uint64_t rx_mic_key;
    uint64_t tx_mic_key;
    uint64_t transmit_seq_cnt;
} __attribute__((packed));

struct iwx_mgmt_mcast_key_cmd_v1 {
    uint32_t ctrl_flags;
    uint8_t IGTK[16];
    uint8_t K1[16];
    uint8_t K2[16];
    uint32_t key_id;
    uint32_t sta_id;
    uint64_t receive_seq_cnt;
} __attribute__((packed));

struct iwx_mgmt_mcast_key_cmd {
    uint32_t ctrl_flags;
    uint8_t igtk[32];
    uint32_t key_id;
    uint32_t sta_id;
    uint64_t receive_seq_cnt;
} __attribute__((packed));

struct iwx_diag_stats {
    uint64_t key_submitted = 0, key_confirmed = 0, key_failed = 0, key_timeout = 0, rekey_count = 0;
};
struct iwx_rxba_data { uint8_t baid = IWX_RX_REORDER_DATA_INVALID_BAID; int tid = 0; };

struct iwx_softc {
    struct ieee80211com sc_ic;
    struct iwx_nvm_data sc_nvm;
    enum ieee80211_state ns_nstate = IEEE80211_S_RUN;
    struct task newstate_task;
    struct task chan_ctxt_task;
    struct task setkey_task;
    struct iwx_phy_ctxt sc_phyctxt[1];
    struct iwx_rxba_data sc_rxba_data[IWX_MAX_BAID];
    TAILQ_HEAD(, iwx_setkey_item) sc_setkey_q;
    uint32_t sc_fw_key_table = 0;
    int8_t sc_gtk_key_offsets[IEEE80211_WEP_NKID + 1] = {-1, -1, -1, -1, -1};
    int sc_in_rx_intr = 0;
    int sc_generation = 1;
    uint32_t sc_assoc_gen = 1;
    int sc_flags = 0;
    bool sc_uhb_supported = false;
    uint8_t sc_enabled_capa[16] = {};
    struct iwx_diag_stats sc_diag;
};

static const uint8_t iwx_nvm_channels_8000[4] = {1, 6, 36, 149};
static const uint8_t iwx_nvm_channels_uhb[4] = {1, 6, 36, 149};
static bool awdlSchedCh6 = false;
static int awdlPhyBuildingId = 0;
static constexpr int kAwdlSchedCh6PhyId = 1, kAwdlCoexPhyId = 2;
static int awdlCoexPhyWidth = -1;
static bool awdlCoexMulti = false;
static bool awdlWide80Applies(struct ieee80211com *, struct ieee80211_channel *) { return false; }
static bool awdlSimSta160 = false;
static bool awdlSimSta160Applies(struct ieee80211com *, struct ieee80211_channel *) { return false; }
static uint8_t awdlCoexIrConcurrent[32] = {};
static bool awdlBaTlc = false;
static uint8_t awdlBaTlcStation = 0;
static struct ieee80211_channel *awdlCoexOwnChan = nullptr;
static bool awdlBaTx80Active = false;
static unsigned awdlBaTxMinMcs = 4;
static bool awdlAmsduTx = false;
static constexpr uint16_t kAwdlAmsduTxMaxMpdu = 3895;

struct WorkLoop { bool inGate() { return true; } };
struct CommandGate {
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *), void *a = nullptr) {
        return fn(nullptr, a, nullptr, nullptr, nullptr);
    }
};

static int ieee80211_set_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) { return 0; }
static void ieee80211_delete_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) {}
static uint8_t iwx_get_channel_width(struct ieee80211com *, struct ieee80211_channel *);

static std::vector<std::string> g_order;
static std::vector<struct iwx_tlc_config_cmd_v4> g_tlc_cmds;
static std::vector<struct iwx_mgmt_mcast_key_cmd_v1> g_igtk_v1_cmds;
static std::vector<struct iwx_mgmt_mcast_key_cmd> g_igtk_v2_cmds;
static std::vector<uint32_t> g_igtk_cmd_flags;
static std::vector<std::pair<uint32_t, uint16_t>> g_cmds;
static int g_phy_update_calls = 0;
static bool g_added_chan_task = false;
static bool g_added_setkey_task = false;
static uint8_t g_fake_rx_ant = IWX_ANT_AB;
static uint8_t g_fake_tx_ant = IWX_ANT_AB;

class ItlIwx {
public:
    struct iwx_softc com;
    WorkLoop wl;
    CommandGate gate;
    ItlIwx() {
        TAILQ_INIT(&com.sc_setkey_q);
        com.sc_ic.ic_softc = &com;
    }
    WorkLoop *getMainWorkLoop() { return &wl; }
    CommandGate *getMainCommandGate() { return &gate; }
    void iwx_add_task(struct iwx_softc *sc, struct taskq *, struct task *t) {
        if (t == &sc->chan_ctxt_task) g_added_chan_task = true;
        if (t == &sc->setkey_task) g_added_setkey_task = true;
    }
    uint8_t iwx_fw_valid_rx_ant(struct iwx_softc *) { return g_fake_rx_ant; }
    uint8_t iwx_fw_valid_tx_ant(struct iwx_softc *) { return g_fake_tx_ant; }
    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t, uint8_t) { return 4; }
    int iwx_rs_rval2idx(uint8_t rval) { return rval == 12 ? 4 : -1; }
    void iwx_rs_fw_he_set_enabled_rates(struct iwx_softc *, struct iwx_tlc_config_cmd_v4 *) {}
    uint16_t iwx_rs_ht_rates(struct iwx_softc *, struct ieee80211_node *, int rs) {
        return (rs == IEEE80211_HT_RATESET_MIMO2 || rs == IEEE80211_HT_RATESET_CBW40_MIMO2) ? 0xffff : 0x00ff;
    }
    uint8_t iwx_rs_fw_set_active_chains(uint8_t ant) { return ant; }
    uint16_t iwx_rs_fw_get_config_flags(struct iwx_softc *) { return 0; }
    int iwx_flush_sta(struct iwx_softc *, struct iwx_node *) { return 0; }
    int iwx_sta_rx_agg(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int) { return 0; }
    int iwx_sf_config(struct iwx_softc *, int) { g_order.push_back("sf_off"); return 0; }
    int iwx_disable_beacon_filter(struct iwx_softc *) { g_order.push_back("bf_dis"); return 0; }
    int iwx_update_quotas(struct iwx_softc *, struct iwx_node *, int) { g_order.push_back("quotas"); return 0; }
    int iwx_mac_ctxt_cmd(struct iwx_softc *, struct iwx_node *, uint32_t, int) { g_order.push_back("mac"); return 0; }
    int iwx_phy_ctxt_update(struct iwx_softc *, struct iwx_phy_ctxt *ctxt, struct ieee80211_channel *ch, uint8_t, uint8_t, uint32_t) {
        ++g_phy_update_calls;
        g_order.push_back("phy_update");
        ctxt->chw = iwx_get_channel_width(&com.sc_ic, ch);
        return 0;
    }
    int iwx_send_cmd_pdu(struct iwx_softc *, uint32_t id, uint32_t flags, uint16_t len, const void *data) {
        g_cmds.push_back({id, len});
        if (id == iwx_cmd_id(IWX_TLC_MNG_CONFIG_CMD, IWX_DATA_PATH_GROUP, 0)) {
            g_order.push_back("tlc");
            struct iwx_tlc_config_cmd_v4 cmd;
            memcpy(&cmd, data, sizeof(cmd));
            g_tlc_cmds.push_back(cmd);
        } else if (id == IWX_MGMT_MCAST_KEY) {
            g_igtk_cmd_flags.push_back(flags);
            if (len == sizeof(struct iwx_mgmt_mcast_key_cmd_v1)) {
                struct iwx_mgmt_mcast_key_cmd_v1 v1;
                memcpy(&v1, data, sizeof(v1));
                g_igtk_v1_cmds.push_back(v1);
            } else if (len == sizeof(struct iwx_mgmt_mcast_key_cmd)) {
                struct iwx_mgmt_mcast_key_cmd v2;
                memcpy(&v2, data, sizeof(v2));
                g_igtk_v2_cmds.push_back(v2);
            }
        }
        return 0;
    }
    int iwx_send_cmd_pdu_status(struct iwx_softc *sc, uint32_t id, uint16_t len, const void *data, uint32_t *status) {
        if (status) *status = IWX_ADD_STA_SUCCESS;
        return iwx_send_cmd_pdu(sc, id, 0, len, data);
    }
    void awdlCoexScheduleStart(struct iwx_softc *) {}

    void iwx_init_channel_map(struct iwx_softc *, uint16_t *, uint32_t *, int);
    int iwx_mimo_enabled(struct iwx_softc *);
    void iwx_setup_ht_rates(struct iwx_softc *);
    void iwx_setup_vht_rates(struct iwx_softc *);
    static void iwx_chan_ctxt_task(void *);
    static void iwx_update_chw(struct ieee80211com *);
    int iwx_run_stop(struct iwx_softc *);
    uint8_t iwx_alloc_gtk_slot(struct iwx_softc *, uint8_t, int8_t *);
    int iwx_set_sta_igtk(struct iwx_softc *, int, struct ieee80211_node *, struct ieee80211_key *, int);
    void iwx_remove_matching_setkey_q(struct iwx_softc *, const struct iwx_setkey_item *);
    int iwx_install_key_sync(struct iwx_softc *, const struct iwx_setkey_item *);
    static int iwx_set_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *);
    static void iwx_delete_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *);
    int iwx_rs_init(struct iwx_softc *, struct iwx_node *, bool);
};

// IWX_FNS_HERE

int main() {
    // 1. iwx_run_stop must NOT call iwx_phy_ctxt_update (45b99ba9084).
    {
        ItlIwx drv;
        struct iwx_node bss = {};
        struct ieee80211_channel ch = {5180, IEEE80211_CHAN_5GHZ, 5180};
        bss.in_ni.ni_chan = &ch;
        bss.in_ni.ni_flags = IEEE80211_NODE_HT;
        drv.com.sc_ic.ic_bss = &bss.in_ni;
        g_order.clear();
        g_phy_update_calls = 0;
        assert(drv.iwx_run_stop(&drv.com) == 0);
        assert(g_phy_update_calls == 0);
        assert(!g_order.empty() && g_order.back() == "mac");
    }

    // 2. iwx_chan_ctxt_task ordering: widening = PHY before TLC, narrowing = TLC before PHY (65596250e06),
    //    and iwx_update_chw respects !task_pending(&newstate_task) (df7acab6f5b).
    {
        ItlIwx drv;
        struct iwx_node bss = {};
        struct ieee80211_channel ch = {5180, IEEE80211_CHAN_5GHZ, 5210};
        bss.in_ni.ni_chan = &ch;
        bss.in_ni.ni_flags = IEEE80211_NODE_HT | IEEE80211_NODE_VHT;
        bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
        bss.in_phyctxt = &drv.com.sc_phyctxt[0];
        bss.in_phyctxt->channel = &ch;
        bss.in_phyctxt->chw = IWX_PHY_VHT_CHANNEL_MODE20;
        drv.com.sc_ic.ic_bss = &bss.in_ni;
        drv.com.sc_ic.ic_state = IEEE80211_S_RUN;
        drv.com.sc_flags = IWX_FLAG_STA_ACTIVE;

        g_order.clear();
        g_added_chan_task = false;
        drv.com.newstate_task.pending = true;
        ItlIwx::iwx_update_chw(&drv.com.sc_ic);
        assert(!g_added_chan_task);
        drv.com.newstate_task.pending = false;
        ItlIwx::iwx_update_chw(&drv.com.sc_ic);
        assert(g_added_chan_task);

        g_order.clear();
        g_tlc_cmds.clear();
        g_cmds.clear();
        ItlIwx::iwx_chan_ctxt_task(&drv.com);
        // On widening 20 -> 80: PHY update precedes TLC rate config.
        assert(bss.in_phyctxt->chw == IWX_PHY_VHT_CHANNEL_MODE80);
        assert((g_order == std::vector<std::string>{"phy_update", "tlc"}));

        // On narrowing 80 -> 20: TLC rate config precedes PHY update (65596250e06).
        bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20;
        g_order.clear();
        g_tlc_cmds.clear();
        ItlIwx::iwx_chan_ctxt_task(&drv.com);
        assert(bss.in_phyctxt->chw == IWX_PHY_VHT_CHANNEL_MODE20);
        assert((g_order == std::vector<std::string>{"tlc", "phy_update"}));
    }

    // 3. iwx_get_ctrl_pos uses ni_primary_chan & supports 160 MHz offsets (1f98265a0b8).
    {
        ItlIwx drv;
        struct ieee80211_channel ch = {5180, IEEE80211_CHAN_5GHZ, 5250};
        struct ieee80211_node ni = {};
        ni.ni_chan = &ch;
        ni.ni_chw = IEEE80211_CHAN_WIDTH_160;
        ni.ni_primary_chan = 36; // 5180 - 5250 = -70 MHz -> 4_BELOW
        drv.com.sc_ic.ic_bss = &ni;
        drv.com.sc_ic.ic_state = IEEE80211_S_RUN;
        assert(iwx_get_ctrl_pos(&drv.com.sc_ic, &ch) == IWX_PHY_VHT_CTRL_POS_4_BELOW);

        ni.ni_primary_chan = 64; // 5320 - 5250 = +70 MHz -> 4_ABOVE (even if ni_chan->ic_freq stayed 5180)
        assert(iwx_get_ctrl_pos(&drv.com.sc_ic, &ch) == IWX_PHY_VHT_CTRL_POS_4_ABOVE);

        ni.ni_primary_chan = 52; // 5260 - 5250 = +10 MHz -> 1_ABOVE
        assert(iwx_get_ctrl_pos(&drv.com.sc_ic, &ch) == IWX_PHY_VHT_CTRL_POS_1_ABOVE);

        ni.ni_primary_chan = 0; // fallback to ni_chan->ic_freq (5180 - 5250 = -70)
        assert(iwx_get_ctrl_pos(&drv.com.sc_ic, &ch) == IWX_PHY_VHT_CTRL_POS_4_BELOW);
    }

    // 4. iwx_init_channel_map bounds safety + 40/80/160 flags (b6590ac202f).
    {
        ItlIwx drv;
        uint32_t prof[4] = {
            IWX_NVM_CHANNEL_VALID | IWX_NVM_CHANNEL_ACTIVE,
            IWX_NVM_CHANNEL_VALID,
            IWX_NVM_CHANNEL_VALID | IWX_NVM_CHANNEL_40MHZ | IWX_NVM_CHANNEL_80MHZ | IWX_NVM_CHANNEL_160MHZ,
            0,
        };
        drv.com.sc_ic.ic_channels[149].ic_flags = IEEE80211_CHAN_VHT80 | IEEE80211_CHAN_VHT160;
        drv.iwx_init_channel_map(&drv.com, nullptr, prof, 4);
        assert(drv.com.sc_ic.ic_channels[1].ic_freq == 2412);
        assert((drv.com.sc_ic.ic_channels[36].ic_flags & (IEEE80211_CHAN_VHT80 | IEEE80211_CHAN_VHT160)) ==
               (IEEE80211_CHAN_VHT80 | IEEE80211_CHAN_VHT160));
        assert(drv.com.sc_ic.ic_channels[149].ic_flags == 0);
        assert(drv.com.sc_nvm.vht160_supported);
    }

    // 5. iwx_setup_ht_rates / iwx_setup_vht_rates / iwx_rs_init MIMO & STBC guards (88e30ec8698, d0edea5c709).
    {
        ItlIwx drv;
        g_fake_rx_ant = IWX_ANT_AB;
        g_fake_tx_ant = IWX_ANT_AB;
        drv.com.sc_nvm.sku_cap_mimo_disable = false;
        drv.iwx_setup_ht_rates(&drv.com);
        assert((drv.com.sc_ic.ic_htcaps & IEEE80211_HTCAP_TXSTBC) != 0);
        assert(((drv.com.sc_ic.ic_htcaps & IEEE80211_HTCAP_RXSTBC_MASK) >> IEEE80211_HTCAP_RXSTBC_SHIFT) == 1);
        assert(drv.com.sc_ic.ic_sup_mcs[1] == 0xff);

        drv.com.sc_nvm.sku_cap_mimo_disable = true;
        drv.iwx_setup_ht_rates(&drv.com);
        assert((drv.com.sc_ic.ic_htcaps & IEEE80211_HTCAP_TXSTBC) == 0);
        assert(drv.com.sc_ic.ic_sup_mcs[1] == 0x00);

        drv.iwx_setup_vht_rates(&drv.com);
        assert((drv.com.sc_ic.ic_vhtcaps & IEEE80211_VHTCAP_RX_ANTENNA_PATTERN) != 0);
        assert((drv.com.sc_ic.ic_vhtcaps & IEEE80211_VHTCAP_TX_ANTENNA_PATTERN) != 0);
        assert((drv.com.sc_ic.ic_vhtcaps & IEEE80211_VHTCAP_TXSTBC) == 0);

        struct iwx_node bss = {};
        struct ieee80211_channel ch = {5180, IEEE80211_CHAN_5GHZ, 5180};
        bss.in_ni.ni_chan = &ch;
        bss.in_ni.ni_flags = IEEE80211_NODE_HT;
        bss.in_ni.ni_rx_nss = 2;
        drv.com.sc_ic.ic_bss = &bss.in_ni;
        g_tlc_cmds.clear();
        assert(drv.iwx_rs_init(&drv.com, &bss, false) == 0);
        assert(g_tlc_cmds.size() == 1);
        assert(g_tlc_cmds[0].ht_rates[IWX_TLC_NSS_2][IWX_TLC_MCS_PER_BW_80] == 0);
    }

    // 6. PMF / IGTK via sc_setkey_q + iwx_install_key_sync + iwx_set_sta_igtk v1/v2 + iwx_delete_key (1b86c9c3d6e).
    {
        ItlIwx drv;
        struct iwx_node bss = {};
        drv.com.sc_ic.ic_bss = &bss.in_ni;
        drv.com.sc_ic.ic_state = IEEE80211_S_RUN;
        drv.com.ns_nstate = IEEE80211_S_RUN;
        drv.com.sc_flags = IWX_FLAG_STA_ACTIVE;

        struct ieee80211_key ptk = {};
        ptk.k_cipher = IEEE80211_CIPHER_CCMP;
        ptk.k_len = 16;
        struct ieee80211_key igtk = {};
        igtk.k_cipher = IEEE80211_CIPHER_BIP;
        igtk.k_flags = IEEE80211_KEY_IGTK;
        igtk.k_id = 4;
        igtk.k_len = 16;
        igtk.k_mgmt_rsc = 0x112233445566ULL;
        memset(igtk.k_key, 0x5a, 16);

        // Synchronous PTK + queued IGTK under RX interrupt must not collide in sc_setkey_q.
        drv.com.sc_in_rx_intr = 0;
        assert(ItlIwx::iwx_set_key(&drv.com.sc_ic, &bss.in_ni, &ptk) == 0);
        assert(drv.com.sc_fw_key_table == 1U);

        drv.com.sc_in_rx_intr = 1;
        g_added_setkey_task = false;
        assert(ItlIwx::iwx_set_key(&drv.com.sc_ic, &bss.in_ni, &ptk) == EBUSY);
        assert(ItlIwx::iwx_set_key(&drv.com.sc_ic, &bss.in_ni, &igtk) == EBUSY);
        assert(g_added_setkey_task);

        // Drain queued items: verify BOTH PTK and IGTK stay distinct in sc_setkey_q,
        // and installing deferred IGTK via iwx_install_key_sync activates TXMGMTPROT|RXMGMTPROT & ic_igtk_kid.
        int count = 0;
        struct iwx_setkey_item *it, *tmp;
        TAILQ_FOREACH(it, &drv.com.sc_setkey_q, next) { ++count; }
        assert(count == 2);
        drv.com.sc_in_rx_intr = 0;
        g_igtk_v1_cmds.clear();
        g_igtk_cmd_flags.clear();
        bss.in_ni.ni_flags = 0;
        drv.com.sc_ic.ic_igtk_kid = 0;
        TAILQ_FOREACH_SAFE(it, &drv.com.sc_setkey_q, next, tmp) {
            TAILQ_REMOVE(&drv.com.sc_setkey_q, it, next);
            if (it->k.k_flags & IEEE80211_KEY_IGTK)
                assert(drv.iwx_install_key_sync(&drv.com, it) == 0);
            free(it);
        }
        assert((bss.in_ni.ni_flags & (IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT)) ==
               (IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT));
        assert(drv.com.sc_ic.ic_igtk_kid == 4);
        assert(g_igtk_v1_cmds.size() == 1);
        assert(g_igtk_v1_cmds[0].ctrl_flags == IWX_STA_KEY_FLG_CCM);
        assert(g_igtk_cmd_flags.size() == 1 && g_igtk_cmd_flags[0] == 0);

        // Install IGTK synchronously on v1 (no MULTI_QUEUE_RX_SUPPORT) then v2 (MULTI_QUEUE_RX_SUPPORT).
        g_igtk_v1_cmds.clear();
        g_igtk_v2_cmds.clear();
        g_igtk_cmd_flags.clear();
        assert(ItlIwx::iwx_set_key(&drv.com.sc_ic, &bss.in_ni, &igtk) == 0);
        assert(g_igtk_v1_cmds.size() == 1);
        assert(g_igtk_v1_cmds[0].key_id == 4);
        assert(g_igtk_v1_cmds[0].receive_seq_cnt == 0x112233445566ULL);
        assert(g_igtk_v1_cmds[0].ctrl_flags == IWX_STA_KEY_FLG_CCM);
        assert(g_igtk_cmd_flags.size() == 1 && g_igtk_cmd_flags[0] == 0);
        assert(drv.com.sc_fw_key_table == 1U); // PTK slot 0 untouched

        setbit(drv.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT);
        igtk.k_id = 5;
        g_igtk_cmd_flags.clear();
        assert(ItlIwx::iwx_set_key(&drv.com.sc_ic, &bss.in_ni, &igtk) == 0);
        assert(g_igtk_v2_cmds.size() == 1);
        assert(g_igtk_v2_cmds[0].key_id == 5);
        assert(g_igtk_v2_cmds[0].ctrl_flags == IWX_STA_KEY_FLG_CCM);
        assert(drv.com.sc_ic.ic_igtk_kid == 5);
        assert(g_igtk_cmd_flags.size() == 1 && g_igtk_cmd_flags[0] == 0);

        // iwx_delete_key removes IGTK async via IWX_MGMT_MCAST_KEY with IWX_STA_KEY_NOT_VALID and leaves PTK slot 0 intact!
        g_igtk_v2_cmds.clear();
        g_igtk_cmd_flags.clear();
        ItlIwx::iwx_delete_key(&drv.com.sc_ic, &bss.in_ni, &igtk);
        assert(g_igtk_v2_cmds.size() == 1);
        assert(g_igtk_v2_cmds[0].ctrl_flags == IWX_STA_KEY_NOT_VALID);
        assert(g_igtk_cmd_flags.size() == 1 && g_igtk_cmd_flags[0] == IWX_CMD_ASYNC);
        assert(drv.com.sc_fw_key_table == 1U);
    }

    printf("iwx_u1_m3_phy_pmf: ok\n");
    return 0;
}
""".replace("// IWX_FNS_HERE", iwx_fns)

with tempfile.TemporaryDirectory(prefix="iwx-u1-m3-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra",
        "-fsanitize=address,undefined", str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
