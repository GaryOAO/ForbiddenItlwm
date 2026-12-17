#!/usr/bin/env python3
"""Exercise U1-M2 production RX/TX/BA/DMA/per-queue watchdog helpers under ASan/UBSan."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def extract_fn(src: str, sig: str) -> str:
    start = src.index(sig)
    brace = src.index("{", start)
    depth = 1
    pos = brace + 1
    while depth:
        if src[pos] == "{":
            depth += 1
        elif src[pos] == "}":
            depth -= 1
        pos += 1
    return src[start:pos]


# The station watchdog's clock and stall record (codex P0-1/P0-2), as is.
tx_clock_block = iwx_src[iwx_src.index("constexpr int kItlTxTimeoutTicks = 15;"):
                         iwx_src.index("static inline void itlFwNoteRestart(unsigned site, bool txAggStall = false)")]
extracted = "\n\n".join([
    tx_clock_block,
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_bar_frame_release("),
    extract_fn(iwx_src, "struct iwx_rxba_data *ItlIwx::\niwx_find_rxba_data("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_rx_reorder("),
    extract_fn(iwx_src, "void\niwx_clear_tx_desc("),
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_fw_rateidx_ofdm("),
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_fw_rateidx_cck("),
    extract_fn(iwx_src, "const struct iwx_rate *ItlIwx::\niwx_tx_fill_cmd("),
    extract_fn(iwx_src, "static int iwx_tid_live_queue(const struct iwx_softc *sc, int tid)\n{"),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tx("),
    extract_fn(iwx_src, "static bool\niwx_txq_reclaim_ok("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_tx_cmd("),
    extract_fn(iwx_src, "static ItlAWDL::NativeBaOwner\nawdlNativeBaLiveOwner("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_tx_ba_notif("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_ampdu_txq_advance("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_disable_mgmt_queue("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_dump_driver_status("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_watchdog("),
])

# Also extract iwx_stop's timer clear snippet
stop_fn = extract_fn(iwx_src, "void ItlIwx::\niwx_stop(")
assert "memset(sc->sc_tx_timer, 0, sizeof(sc->sc_tx_timer));" in stop_fn

# Verify bc_align 128/64 is present in both iwx_alloc_tx_ring and iwx_tvqm_enable_txq
alloc_tx_fn = extract_fn(iwx_src, "int ItlIwx::\niwx_alloc_tx_ring(")
assert "sizeof(struct iwx_gen3_bc_tbl), 128" in alloc_tx_fn
assert "sizeof(struct iwx_agn_scd_bc_tbl), 64" in alloc_tx_fn

rx_pkt_fn = extract_fn(iwx_src, "void ItlIwx::\niwx_rx_pkt(")
mon_start = rx_pkt_fn.index("case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MONITOR_NOTIF):")
mon_end = rx_pkt_fn.index("/* undocumented notification from iwx-ty-a0-gf-a0-77 image */", mon_start)
mon_bt_cases = rx_pkt_fn[mon_start:mon_end]

rs_init_fn = extract_fn(iwx_src, "int ItlIwx::\niwx_rs_init(")
assert "(!awdlBaTlc && update) ? 0 : IWX_CMD_ASYNC" in rs_init_fn
run_fn = extract_fn(iwx_src, "int ItlIwx::\niwx_run(")
assert "iwx_cancel_session_protection(sc, in);" in run_fn

program = r"""
#define IWX_DEBUG 1
#define IWX_TEST_AWDL_NATIVE_BA 1
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/time.h>
#include <vector>

using u_int = unsigned int;
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define htole16(x) (uint16_t)(x)
#define le16toh(x) (uint16_t)(x)
#define le16_to_cpu(x) (uint16_t)(x)
#define htole32(x) (uint32_t)(x)
#define le32toh(x) (uint32_t)(x)
#define htole64(x) (uint64_t)(x)
#define le64toh(x) (uint64_t)(x)
#define _ALIGN(p, a) (((p) + ((a) - 1)) & ~((a) - 1))
#define isset(a, i) (((a)[(i)/8] & (1U << ((i)%8))) != 0)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))
#define DEVNAME(sc) "iwx0"
#define XYLog(...) do {} while (0)
#define DPRINTF(x) do {} while (0)
#define DPRINTFN(n, x) do {} while (0)
#define splassert(x) do {} while (0)
#define KASSERT(c, m) assert(c)

enum {
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 6,
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_ASSOC = 2,
    IEEE80211_S_RUN = 4,
    IEEE80211_FC0_TYPE_MASK = 0x0c,
    IEEE80211_FC0_TYPE_MGT = 0x00,
    IEEE80211_FC0_TYPE_CTL = 0x04,
    IEEE80211_FC0_TYPE_DATA = 0x08,
    IEEE80211_FC0_SUBTYPE_MASK = 0xf0,
    IEEE80211_FC0_SUBTYPE_BAR = 0x80,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_FC0_SUBTYPE_NODATA = 0x40,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    IEEE80211_EVT_STA_DEAUTH = 2,
    IEEE80211_FC1_PROTECTED = 0x40,
    IEEE80211_FC1_RETRY = 0x08,
    IEEE80211_F_WEPON = 0x01,
    IEEE80211_F_RSNON = 0x02,
    IEEE80211_CHAN_PASSIVE = 0x0200,
    IEEE80211_CHAN_DFS = 0x00080000,
    IEEE80211_CHAN_NOADHOC = 0x00200000,
    IEEE80211_C_TX_M4_ACK_WAIT = 0x01,
    IEEE80211_NODE_HT = 0x01,
    IEEE80211_NODE_TXRXPROT = 0x02,
    IEEE80211_NUM_TID = 16,
    IEEE80211_QOS_TID = 0x0f,
    IEEE80211_BA_AGREED = 2,
    IEEE80211_BA_MAX_WINSZ = 64,
    IEEE80211_CIPHER_NONE = 0,
    IEEE80211_CIPHER_CCMP = 2,
    IEEE80211_KEY_GROUP = 0x01,
    IEEE80211_KEY_IGTK = 0x04,
    IEEE80211_RXI_AMPDU_DONE = 0x04,
    IEEE80211_RATE_VAL = 0x7f,
    IFF_UP = 0x1,
    IFF_DEBUG = 0x4,
    IWX_MAX_QUEUES = 31,
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_MAX_TID_COUNT = 8,
    IWX_MIN_256_BA_QUEUE_SIZE_GEN3 = 256,
    IWX_MAX_BAID = 32,
    IWX_TFH_NUM_TBS = 25,
    IWX_FIRST_TB_SIZE = 128,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_MGMT_TID = 16,
    IWX_STATION_ID = 0,
    IWX_FW_CMD_VER_UNKNOWN = 255,
    IWX_LONG_GROUP = 1,
    IWX_DATA_PATH_GROUP = 5,
    IWX_BT_COEX_GROUP = 9,
    IWX_MONITOR_NOTIF = 0xf4,
    IWX_BT_PROFILE_NOTIFICATION = 0xce,
    IWX_BT_COEX_PROFILE_NOTIF = 0xff,
    IWX_SCD_QUEUE_CONFIG_CMD = 0x17,
    IWX_SCD_QUEUE_CFG = 0x1d,
    IWX_SCD_QUEUE_REMOVE = 1,
    IWX_TX_CMD = 0x1c,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_CMD_FAILED_MSK = 1 << 7,
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_HW_ERR = 0x200,
    IWX_FLAG_MAC_ACTIVE = 0x01,
    IWX_FLAG_STA_ACTIVE = 0x04,
    IWX_TX_FLAGS_HIGH_PRI = 1 << 2,
    IWX_TX_FLAGS_CMD_RATE = 1 << 6,
    IWX_TX_FLAGS_ENCRYPT_DIS = 1 << 12,
    IWX_TX_CMD_OFFLD_PAD = 1 << 13,
    IWX_TX_CMD_OFFLD_AMSDU = 1 << 14,
    IWX_TX_STATUS_MSK = 0xff,
    IWX_TX_STATUS_SUCCESS = 0x01,
    IWX_TX_STATUS_DIRECT_DONE = 0x02,
    IWX_TX_STATUS_POSTPONE_DELAY = 0x40,
    IWX_TX_STATUS_POSTPONE_CALC_TTAK = 0x44,
    IWX_TX_STATUS_FAIL_INTERNAL_CROSSED_RETRY = 0x81,
    IWX_BA_RESP_TX_AGG = 1 << 0,
    IWX_BA_RESP_TX_BAR = 1 << 1,
    IWX_RX_REORDER_DATA_INVALID_BAID = 0x7f,
    IWX_RX_MPDU_REORDER_NSSN_MASK = 0x00000fff,
    IWX_RX_MPDU_REORDER_SN_MASK = 0x00fff000,
    IWX_RX_MPDU_REORDER_SN_SHIFT = 12,
    IWX_RX_MPDU_REORDER_BAID_MASK = 0x3f000000,
    IWX_RX_MPDU_REORDER_BAID_SHIFT = 24,
    IWX_RX_MPDU_REORDER_BA_OLD_SN = 0x80000000U,
    IWX_RX_MPDU_MFLG2_AMSDU = 0x40,
    IWX_RX_MPDU_AMSDU_SUBFRAME_IDX_MASK = 0x7f,
    IWX_RX_MPDU_AMSDU_LAST_SUBFRAME = 0x80,
    IWX_RX_MPDU_RES_STATUS_DUPLICATE = (1 << 22),
    IWX_BAR_FRAME_RELEASE_TID_MASK = 0x0000000f,
    IWX_BAR_FRAME_RELEASE_STA_MASK = 0x000001f0,
    IWX_BAR_FRAME_RELEASE_STA_SHIFT = 4,
    IWX_BAR_FRAME_RELEASE_NSSN_MASK = 0x00000fff,
    IWX_BAR_FRAME_RELEASE_BAID_MASK = 0x3f000000,
    IWX_BAR_FRAME_RELEASE_BAID_SHIFT = 24,
    IWX_RATE_MCS_CCK_MSK = 0,
    IWX_RATE_MCS_LEGACY_OFDM_MSK = 1 << 8,
    IWX_RATE_MCS_HT_MSK = 2 << 8,
    IWX_RATE_MCS_VHT_MSK = 3 << 8,
    IWX_RATE_MCS_CHAN_WIDTH_80 = 2 << 11,
    IWX_RATE_MCS_NSS_MSK = 0x7 << 14,
    IWX_RATE_MCS_ANT_AB_MSK = 0x3 << 16,
    IWX_RATE_MCS_ANT_POS = 16,
    IWX_RATE_MCS_HT_MSK_V1 = 1 << 8,
    IWX_RATE_MCS_CCK_MSK_V1 = 1 << 9,
    IWX_RATE_HT_MCS_CODE_MSK = 0x7,
    IWX_RATE_LEGACY_RATE_MSK = 0x7,
    IWX_RATE_1M_INDEX = 0,
    IWX_RATE_6M_INDEX = 4,
    IWX_RATE_12M_INDEX = 6,
    IWX_RATE_24M_INDEX = 9,
    IWX_RATE_36M_INDEX = 11,
    IWX_RATE_54M_INDEX = 15,
    IWX_RATE_MCS_0_INDEX = 4,
    IWX_RATE_MCS_1_INDEX = 6,
    IWX_RATE_MCS_8_INDEX = 7,
    IWX_RATE_MCS_2_INDEX = 8,
    IWX_RATE_MCS_3_INDEX = 9,
    IWX_RATE_MCS_9_INDEX = 10,
    IWX_RATE_MCS_4_INDEX = 11,
    IWX_RATE_MCS_10_INDEX = 12,
    IWX_RATE_MCS_5_INDEX = 13,
    IWX_RATE_MCS_11_INDEX = 14,
    IWX_RATE_MCS_6_INDEX = 15,
    IWX_RATE_MCS_7_INDEX = 16,
    IWX_RATE_MCS_12_INDEX = 17,
    IWX_RATE_MCS_13_INDEX = 18,
    IWX_RATE_MCS_14_INDEX = 19,
    IWX_RATE_MCS_15_INDEX = 20,
    IWX_RIDX_OFDM = 4,
    IWX_RATE_1M_PLCP = 10,
    IWX_RATE_2M_PLCP = 20,
    IWX_RATE_5M_PLCP = 55,
    IWX_RATE_11M_PLCP = 110,
    IWX_RATE_6M_PLCP = 13,
    IWX_RATE_9M_PLCP = 15,
    IWX_RATE_12M_PLCP = 5,
    IWX_RATE_18M_PLCP = 7,
    IWX_RATE_24M_PLCP = 9,
    IWX_RATE_36M_PLCP = 11,
    IWX_RATE_48M_PLCP = 1,
    IWX_RATE_54M_PLCP = 3,
    IWX_RATE_INVM_PLCP = 0xff,
    IWX_RATE_HT_SISO_MCS_INV_PLCP = 0x1a,
    IWX_RBUF_SIZE = 4096,
    BUS_DMASYNC_POSTREAD = 0,
    IWX_HBUS_TARG_WRPTR = 0,
    MBUF_PKTHDR = 0x01,
};

#define IWX_TX_CMD_OFFLD_MH_SIZE(x) ((x) << 8)
#define IWX_TX_CMD_OFFLD_MH_MASK 0x1f
#define IWX_WIDE_ID(g, c) (((g) << 8) | (c))
#define IWX_AGG_SSN_TO_TXQ_IDX(x, n) ((x) & ((n) - 1))
#define IWX_RIDX_IS_CCK(i) ((i) < IWX_RIDX_OFDM)
#define IEEE80211_IS_MULTICAST(a) (((a)[0]) & 1)
#define SEQ_LT(a, b) ((int16_t)((uint16_t((a) - (b))) << 4) < 0)

constexpr uint8_t kAwdlBaStationId = 3;
constexpr uint8_t kAwdlBaTxTid = 0;
constexpr uint8_t kAwdlCh6TxStaId = 4;
constexpr unsigned kAwdlAmsduTxBuffer = 4096;

struct Packet {
    uint8_t buf[256] = {};
    uint32_t len = 0;
    uint32_t flags = MBUF_PKTHDR;
    bool freed = false;
    unsigned proofId = 0;
};
using mbuf_t = Packet *;
static int g_live_mbufs = 0;
static Packet *alloc_pkt(size_t len, uint8_t fc0 = 0x08, uint8_t fc1 = 0x00) {
    auto *p = new Packet();
    p->len = uint32_t(len);
    p->buf[0] = fc0;
    p->buf[1] = fc1;
    ++g_live_mbufs;
    return p;
}
static void mbuf_freem(mbuf_t m) {
    if (m) {
        assert(!m->freed);
        m->freed = true;
        --g_live_mbufs;
        delete m;
    }
}
static void *mbuf_data(mbuf_t m) { return m->buf; }
static size_t mbuf_len(mbuf_t m) { return m->len; }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->len; }
static mbuf_t mbuf_next(mbuf_t) { return nullptr; }
static uint32_t mbuf_flags(mbuf_t m) { return m->flags; }
static void mbuf_adj(mbuf_t m, int n) { m->len = (uint32_t)(m->len > (uint32_t)n ? m->len - (uint32_t)n : 0); }
#define mtod(m, t) ((t)(m)->buf)
using mbuf_tag_id_t = unsigned;
static int mbuf_tag_id_find(const char *, mbuf_tag_id_t *id) { *id = 1; return 0; }
static int mbuf_tag_find(mbuf_t, mbuf_tag_id_t, int, size_t *, void **) { return ENOENT; }

struct mbuf_list {
    std::vector<mbuf_t> items;
};
static bool ml_empty(const mbuf_list *ml) { return ml->items.empty(); }
static void ml_enqueue(mbuf_list *ml, mbuf_t m) { ml->items.push_back(m); }

static void getmicrouptime(struct timeval *tv) { tv->tv_sec = 1; tv->tv_usec = 0; }

struct ieee80211_frame {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
};
struct ieee80211_frame_min { uint8_t i_fc[2]; uint8_t i_dur[2]; uint8_t i_addr1[6]; uint8_t i_addr2[6]; };
struct ieee80211_key { int k_cipher = IEEE80211_CIPHER_NONE; uint32_t k_flags = 0; uint64_t k_tsc = 0; };
struct ieee80211_rateset { uint8_t rs_nrates = 4; uint8_t rs_rates[16] = {12, 24, 48, 108}; };
static const ieee80211_rateset ieee80211_std_rateset_11a = {8, {12, 18, 24, 36, 48, 72, 96, 108}};
static const ieee80211_rateset ieee80211_std_rateset_11b = {4, {2, 4, 11, 22}};
struct ieee80211_tx_ba { int ba_state = 0; };
struct ieee80211_channel { uint16_t ic_freq = 5180; uint32_t ic_flags = 0; };
struct ieee80211_node {
    uint32_t ni_flags = 0;
    uint32_t ni_port_valid = 1;
    uint32_t ni_m4_gen = 0;
    uint32_t ni_assoc_gen = 0;
    uint8_t ni_m4_acked = 0;
    uint8_t ni_m4_wait_ticks = 0;
    uint16_t ni_tx_key_pending_mask = 0;
    ieee80211_tx_ba ni_tx_ba[IEEE80211_NUM_TID] = {};
    ieee80211_rateset ni_rates;
    ieee80211_channel *ni_chan = nullptr;
    int ni_txrate = 0;
    int ni_txmcs = 0;
    int refcnt = 1;
};
struct iwx_node { ieee80211_node in_ni; };

struct NetStat { uint64_t outputErrors = 0; };
struct _ifnet {
    void *if_softc = nullptr;
    unsigned if_flags = IFF_UP | IFF_DEBUG;
    int if_timer = 0;
    NetStat stat;
    NetStat *netStat = &stat;
};
struct ieee80211_stats {
    uint64_t is_ht_rx_frame_above_ba_winend = 0;
    uint64_t is_ht_rx_ba_window_jump = 0;
    uint64_t is_ht_rx_frame_below_ba_winstart = 0;
    uint64_t is_ht_rx_ba_no_buf = 0;
};
struct ieee80211com {
    int ic_opmode = IEEE80211_M_STA;
    int ic_state = IEEE80211_S_RUN;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = 0;
    int ic_fixed_mcs = -1;
    int ic_fixed_rate = -1;
    uint8_t ic_chan_active[32] = {};
    ieee80211_node *ic_bss = nullptr;
    uint16_t ic_deauth_reason = 0;
    void (*ic_event_handler)(ieee80211com *, int, void *) = nullptr;
    _ifnet ic_if;
    ieee80211_stats ic_stats;
};
#define IC2IFP(ic) (&(ic)->ic_if)
static const char *ieee80211_state_name[] = {"INIT", "SCAN", "AUTH", "ASSOC", "RUN"};

struct task { int dummy = 0; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static int g_init_task_adds = 0;
static void task_add(taskq *, task *) { ++g_init_task_adds; }

static bool ieee80211_has_qos(const ieee80211_frame *wh) { return (wh->i_fc[0] & 0x80) != 0; }
static uint16_t ieee80211_get_qos(const ieee80211_frame *wh) {
    return ieee80211_has_qos(wh) ? *((const uint16_t *)((const uint8_t *)wh + sizeof(*wh))) : 0;
}
static u_int ieee80211_get_hdrlen(const ieee80211_frame *wh) { return ieee80211_has_qos(wh) ? 26 : 24; }
static unsigned ieee80211_chan2ieee(ieee80211com *, const ieee80211_channel *) { return 36; }
static uint8_t ieee80211_min_basic_rate(ieee80211com *) { return 12; }
static ieee80211_node *ieee80211_find_rxnode(ieee80211com *ic, const ieee80211_frame *) {
    ++ic->ic_bss->refcnt;
    return ic->ic_bss;
}
static void ieee80211_release_node(ieee80211com *, ieee80211_node *ni) {
    assert(ni->refcnt > 0);
    --ni->refcnt;
}
static ieee80211_key g_mock_txkey;
static ieee80211_key *ieee80211_get_txkey(ieee80211com *, const ieee80211_frame *, ieee80211_node *) {
    return &g_mock_txkey;
}
static mbuf_t ieee80211_encrypt(ieee80211com *, mbuf_t m, ieee80211_key *) { return m; }
static void ieee80211_watchdog(_ifnet *) {}
static int ieee80211_new_state(ieee80211com *, int, int) { return 0; }
#define IEEE80211_SEND_MGMT(ic, ni, s, r) do {} while (0)

struct iwx_rate { uint16_t rate; uint8_t plcp; uint8_t ht_plcp; };
static const iwx_rate iwx_rates[] = {
    {2, 10, 0x1a}, {4, 20, 0x1a}, {11, 55, 0x1a}, {22, 110, 0x1a},
    {12, 13, 0}, {18, 15, 0x1a}, {24, 5, 1}, {26, 5, 8},
    {36, 7, 2}, {48, 9, 3}, {52, 9, 9}, {72, 11, 4},
    {78, 11, 10}, {96, 1, 5}, {104, 1, 11}, {108, 3, 6},
    {128, 3, 7},
};
static const int iwx_mcs2ridx[] = {4, 6, 8, 9, 11, 13, 15, 16};

struct iwx_tfh_tb { uint64_t addr; uint16_t tb_len; };
struct iwx_tfh_tfd { uint16_t num_tbs; iwx_tfh_tb tbs[IWX_TFH_NUM_TBS]; };
struct iwx_cmd_header { uint8_t cmd; uint8_t group_id; uint8_t qid; uint8_t idx; };
struct iwx_tx_cmd_gen2 { uint16_t len; uint16_t offload_assist; uint32_t flags; uint32_t rate_n_flags; };
struct iwx_tx_cmd_gen3 { uint16_t len; uint16_t flags; uint32_t offload_assist; uint32_t rate_n_flags; };
struct iwx_device_cmd { iwx_cmd_header hdr; uint8_t data[256]; };
struct iwx_tx_data {
    int map = 0; uint64_t cmd_paddr = 0x1000; mbuf_t m = nullptr; iwx_node *in = nullptr;
    uint8_t type = 0; uint8_t is_eapol_m4 = 0; uint32_t m4_gen = 0; uint32_t assoc_gen = 0;
};
struct iwx_tx_ring {
    iwx_tfh_tfd *desc = nullptr;
    iwx_device_cmd *cmd = nullptr;
    iwx_tx_data data[IWX_MIN_256_BA_QUEUE_SIZE_GEN3];
    unsigned int ring_count = 0;
    unsigned int hi_mark = 200;
    int qid = IWX_INVALID_QUEUE;
    int queued = 0;
    int cur = 0;
    int tail = 0;
    int tid = 0;
};
struct QFullMask {
    void set(int) {}
    void clear(int) {}
};
struct iwx_rx_ring { int cur = 0; };
struct iwx_rx_data { int map = 0; };
struct iwx_rx_packet {
    iwx_cmd_header hdr;
    uint8_t data[256];
    size_t payload_len = 0;
};
static size_t iwx_rx_packet_payload_len(const iwx_rx_packet *p) { return p->payload_len; }

struct iwx_bar_frame_release { uint32_t sta_tid; uint32_t ba_info; };
struct iwx_reorder_buf_entry {
    mbuf_list frames; timeval reorder_time; uint32_t rx_pkt_status = 0;
    int chanidx = 0; int is_shortpre = 0; uint32_t rate_n_flags = 0; uint32_t device_timestamp = 0;
    struct { uint32_t rxi_flags = 0; } rxi;
};
struct iwx_reorder_buffer {
    uint16_t head_sn = 0; uint16_t num_stored = 0; uint16_t buf_size = 64;
    uint16_t last_amsdu = 0; uint8_t last_sub_index = 0;
    int removed = 0; int valid = 1;
    unsigned int consec_oldsn_drops = 0; uint32_t consec_oldsn_ampdu_gp2 = 0; unsigned int consec_oldsn_prev_drop = 0;
};
struct iwx_rxba_data {
    uint8_t sta_id = IWX_STATION_ID; uint8_t tid = 0; uint8_t baid = IWX_RX_REORDER_DATA_INVALID_BAID;
    uint16_t timeout = 0; timeval last_rx; iwx_reorder_buffer reorder_buf;
    iwx_reorder_buf_entry entries[IEEE80211_BA_MAX_WINSZ];
};
struct iwx_rx_mpdu_desc {
    uint32_t status = 0; uint32_t reorder_data = 0;
    uint8_t mac_flags2 = 0; uint8_t amsdu_info = 0;
};
struct ieee80211_rxinfo { uint32_t rxi_flags = 0; };

struct iwx_agg_tx_status { uint16_t status; uint16_t sequence; };
struct iwx_tx_resp {
    uint8_t frame_count; uint8_t bt_kill_count; uint8_t failure_rts; uint8_t failure_frame;
    uint32_t initial_rate; uint16_t wireless_media_time; uint8_t pa_status;
    uint8_t pa_integ_res_a[3]; uint8_t pa_integ_res_b[3]; uint8_t pa_integ_res_c[3];
    uint16_t measurement_req_id; uint8_t reduced_tpc; uint8_t reserved;
    uint32_t tfd_info; uint16_t seq_ctl; uint16_t byte_cnt; uint8_t tlc_info; uint8_t ra_tid;
    uint16_t frame_ctrl; uint16_t tx_queue; uint16_t reserved2;
    iwx_agg_tx_status status;
};
struct iwx_compressed_ba_tfd { uint16_t q_num, tfd_index; uint8_t scd_queue, tid, reserved[2]; } __attribute__((packed));
struct iwx_compressed_ba_notif {
    uint32_t flags; uint8_t sta_id, reduced_txp, tlc_rate_info, retry_cnt;
    uint32_t query_byte_cnt;
    uint16_t query_frame_cnt, txed, done, reserved;
    uint32_t wireless_time, tx_rate;
    uint16_t tfd_cnt, ra_tid_cnt;
    iwx_compressed_ba_tfd tfd[16];
} __attribute__((packed));
static_assert(sizeof(iwx_compressed_ba_tfd)==8 && offsetof(iwx_compressed_ba_notif,tfd)==32,"BA v5 wire fixture");
struct iwx_tx_queue_cfg_cmd { uint8_t sta_id; uint8_t tid; uint16_t flags; };
struct iwx_tx_queue_cfg_rsp { uint16_t queue_number; uint16_t flags; uint16_t write_pointer; uint16_t reserved; };
struct iwx_scd_queue_cfg_cmd {
    uint32_t operation;
    union { struct { uint32_t sta_mask; uint32_t tid; } remove; } u;
};
struct iwx_host_cmd { uint32_t id = 0; uint16_t len[1] = {}; const void *data[1] = {}; int flags = 0; size_t resp_pkt_len = 0; iwx_rx_packet *resp_pkt = nullptr; };

enum iwx_txq_owner_state { IWX_TXQ_FREE = 0, IWX_TXQ_ACTIVE, IWX_TXQ_STOP_PENDING, IWX_TXQ_FLUSHING,
                           IWX_TXQ_DISABLING, IWX_TXQ_RELEASED, IWX_TXQ_QUARANTINED };
struct iwx_phy_ctxt { ieee80211_channel *channel = nullptr; };
struct iwx_softc {
    ieee80211com sc_ic;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    int sc_flags = 0;
    int sc_generation = 1;
    int ns_nstate = IEEE80211_S_INIT;
    uint32_t sc_assoc_gen = 0;
    int first_data_qid = 1;
    int sc_fixed_ridx = 0;
    iwx_phy_ctxt sc_phyctxt[1];
    int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[17];
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};   // iwx_tid_live_queue (iwx_tx's TID queue choice)
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {};
    iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    iwx_rx_ring rxq;
    QFullMask qfullmsk;
    iwx_rxba_data sc_rxba_data[IWX_MAX_BAID];
    int sc_dmat = 0;
    struct {
        uint32_t ba_notif_ok = 0;
        uint32_t ba_notif_fail = 0;
        uint32_t tx_postponed = 0;
        uint32_t ext_cca_count = 0;
        uint64_t ext_cca_last_ms = 0;
        uint32_t bt_notif_count = 0;
        uint32_t bt_activity_grading = 0;
        uint32_t bt_ci_compliance = 0;
        uint8_t bt_primary_lut = 0;
        uint8_t bt_secondary_lut = 0;
        uint8_t bt_wifi_loss_low = 0;
        uint8_t bt_wifi_loss_hi = 0;
    } sc_diag;
    task init_task;
};

static bool dmaDetaching = false;
static uint32_t itlTxOffloadHeader(u_int hdrBytes) {
    return uint32_t(((hdrBytes / 2) << 8) | ((hdrBytes % 4) ? (1U << 13) : 0));
}
static bool itlTxCompletionValid(int tail, int queued, int idx, int ring_count) {
    int freed = (idx - tail + ring_count) % ring_count;
    return freed <= queued;
}
struct IOPhysicalSegment { uint64_t location = 0x2000; uint64_t length = 64; };
static int bus_dmamap_packet(int, mbuf_t, IOPhysicalSegment *segs, int, bool) {
    segs[0].location = 0x5000; segs[0].length = 64; return 1;
}
static void bus_dmamap_sync(int, int, int, int, int) {}
static void IWX_WRITE(iwx_softc *, uint32_t, uint32_t) {}
static unsigned g_restart_site, g_restart_calls;
static bool g_restart_agg;
static void itlFwNoteRestart(unsigned site, bool agg = false) { g_restart_site = site; g_restart_agg = agg; ++g_restart_calls; }
// The extension-channel verdict on a stopped queue (ItlCcaWidth.hpp, tests/cca_width.cpp): the seam only.
static bool g_cca_stall, g_cca_stall_station;
static unsigned g_cca_stall_calls;
static bool itlCcaWidthOnStall(iwx_softc *, uint64_t, bool stationQueue)
{ ++g_cca_stall_calls; g_cca_stall_station = stationQueue; return stationQueue && g_cca_stall; }

namespace ItlAWDL {
struct PeerSlot { bool txV3NoDoorbell = false; int txQueue = -1; uint8_t station = 0xff; bool added = false; int txState = 0; int epoch = 0; bool txAmsduAgreed = false; uint8_t accepted = 0; uint32_t delbaWaitGen = 0; int delbaWaitEpoch = 0; int delbaWaitTid = 0; uint32_t delbaAttemptId = 0; int delbaResult = 0; uint64_t txLastNotifUS = 0; uint64_t txLastAggUS = 0; struct { bool bulk = false; } txBulk; struct { bool paused = false; } pause; };
static bool sameAddress(const uint8_t *, const uint8_t *) { return false; }
static bool amsduWellFormed(const uint8_t *, size_t, unsigned) { return false; }
static bool isAddbaFrame(const uint8_t *, size_t) { return false; }
static bool isDelbaFrame(const uint8_t *, size_t) { return false; }
enum class ParseResult { Valid, Invalid };
struct ActionFrame {};
static ParseResult parseAction(const uint8_t *, size_t, ActionFrame *) { return ParseResult::Invalid; }
static int htMcsForStep(unsigned) { return -1; }
static int reclaimStatusSlot(int tail, int freed, int n, int pkt_idx) { return (freed == 1) ? tail : pkt_idx; }
static constexpr unsigned kMaxPeerSlots = 4;
static constexpr unsigned kAmsduMaxSubframes = 2;
static constexpr unsigned kLegacyRateTop = 3;
}
static bool awdlRx = false, awdlCoexData = false, awdlCoexTx = false, awdlCoexSending = false;
static bool awdlCoexSendingData = false, awdlCoexBaSendingAgg = false, awdlCoexAdded = false;
static bool awdlCoexTxStaAdded = false, awdlAmsduTx = false, awdlCh6TxSending = false, awdlCh6TxStaAdded = false;
static bool awdlCoexBaTraceEnabled = false, awdlCoexBaRefillEnabled = false, awdlCoexMovePending = false;
static bool awdlTx80 = false, awdlBaTx = false, awdlBurstSending = false, awdlWide80Live = false, awdlWide80Refused = false;
static bool awdlSchedSecondTuned = false, awdlSchedSkew = false, awdlCoexDataTx = false, awdlCoexInFlight = false;
static int awdlCoexQueue = -1, awdlCh6TxQueue = -1, awdlBaTxQueue = -1, awdlMonitorQueue = -1;
static int awdlCoexGeneration = -1, awdlCh6TxGen = -1, awdlBaGeneration = -1, awdlMonitorGeneration = -1;
static int awdlCoexPendingSlot = -1, awdlCoexLastSlot = -1, awdlCoexPendingGeneration = -1;
static int awdlCoexRateStep = 0, awdlCoexOwnWidth = 20, awdlFixedChannel = 0, awdlBaTxFixedMcs = -1;
static bool awdlBaTx80Active = false;
static unsigned awdlDataInFlight = 0, awdlCoexSendingMgmt = 0, awdlCoexSendingPeer = 0;
static uint8_t awdlCoexSendingMgmtToken = 0;
static uint32_t awdlCoexMgmtEnqueueId = 0, awdlCoexLastMgmtEnqueueId = 0, awdlCoexToken = 0;
static unsigned awdlBaBarReleases = 0, awdlRxBaReleaseStale = 0;
static unsigned awdlSchedSecondTxRefused = 0, awdlSchedSecondSyncSent = 0, awdlSchedSecondTxSent = 0;
static unsigned awdlCoexVhtFrames = 0, awdlCoexBaTxResponses = 0, awdlCoexBaTxResponseFrames = 0;
static unsigned awdlCoexBaTxAggResponses = 0, awdlCoexBaTxSinglesWithBacklog = 0;
static unsigned awdlCoexBaTxRespOK = 0, awdlCoexBaTxRespFailed = 0, awdlCoexBaTxRespLastFailStatus = 0;
static unsigned awdlBaTxNotifs = 0, awdlBaTxSentAir = 0, awdlBaTxAcked = 0, awdlBaTxSingles = 0;
static unsigned awdlPeerBaTxSentAir = 0, awdlPeerBaTxAcked = 0, awdlCoexBaTxNotifs = 0;
static unsigned awdlCoexBaTxSentAir = 0, awdlCoexBaTxAcked = 0, awdlCoexBaTxLastRate = 0, awdlCoexBaTxPeakReportedFrames = 0;
static unsigned awdlCoexBaTxVht80TwoStreamNotifs = 0;
static bool awdlVht80TwoStream(uint32_t) { return false; }
static void awdlUmiInFlightDone(bool) {}
static unsigned awdlReclaimRefused = 0;
static unsigned awdlTx80Requested = 0, awdlTx80ConsecutiveMisses = 0, awdlBaTxFixedFrames = 0;
static unsigned awdlCoexLastBoundary = 0, awdlCoexLastSsn = 0, awdlCoexStuckStreak = 0, awdlCoexBadCompletions = 0;
static unsigned awdlTxLastIndex = 0, awdlTxLastStatus = 0, awdlCoexStatusIdxHits = 0, awdlCoexStatusIdxMisses = 0;
static unsigned awdlCoexMultiReclaims = 0, awdlCoexLateCompletions = 0, awdlCoexSyncReclaimedUnknown = 0;
static unsigned awdlCoexReclaimUnknown = 0, awdlCoexDataOK = 0, awdlCoexDataFailed = 0, awdlCoexUcastOK = 0, awdlCoexUcastFailed = 0;
static unsigned awdlCoexRateWindowOK = 0, awdlCoexRateWindowFailed = 0, awdlCoexRateDowns = 0, awdlCoexRateUps = 0;
static unsigned awdlCoexGroupOK = 0, awdlCoexGroupFailed = 0, awdlCoexMgmtOK = 0, awdlCoexMgmtFailed = 0;
static unsigned awdlCoexBaAskOK = 0, awdlCoexBaAskFailed = 0, awdlCoexDelbaFailedTx = 0;
static unsigned awdlCoexBaEmptyWithReady = 0, awdlCoexBaEmptyNoReady = 0, awdlCoexBaRefillKicks = 0, awdlCoexBaRefillFrames = 0, awdlCoexBaRefillStillEmptyReady = 0;
static unsigned awdlPeerBaRefillKicks = 0, awdlPeerBaRefillFrames = 0, awdlPeerTxAggFrames = 0, awdlCoexBaTxFrames = 0;
static unsigned awdlAmsduTxLastLen = 0, awdlAmsduTxLastOffload = 0, awdlAmsduTxLastTb1 = 0, awdlAmsduTxLastSegs = 0, awdlAmsduTxLastSeg0 = 0, awdlAmsduTxLastSeg1 = 0, awdlAmsduTxLastQueue = 0;
#include <AWDLLlwRecovery.hpp>
static uint64_t awdlCoexLastCompletionUS = 0, awdlTxLastCompletionUS = 0, awdlTx80PeerUS = 0, awdlSyncBuildUS = 0, awdlAdv149PendingTplUS = 0, awdlCh6TxTplUS = 0;
static uint32_t awdlTx80PeerGeneration = 0;
static uint8_t awdlTx80Peer[6] = {};
static char awdlCoexFaultSnapshot[64] = {};
static bool awdlKickTransmit = false;
static uint8_t awdlCoexSlotKind[4] = {}, awdlCoexSlotPeer[4] = {}, awdlCoexSlotToken[4] = {};
static int awdlCoexSlotBaPeerEpoch[4] = {};
static uint32_t awdlCoexSlotEnqueueId[4] = {};
static uint32_t awdlSyncSubmitRing = 0, awdlSyncSubmitAgg = 0, awdlSyncTxLatN = 0, awdlSyncTxLatSumUS = 0, awdlSyncTxLatMaxUS = 0;
static uint32_t awdlSyncTxLat1 = 0, awdlSyncTxLat2 = 0, awdlSyncTxLat4 = 0, awdlSyncTxLat8 = 0, awdlSyncTxLatMore = 0;
static uint32_t awdlSyncLatEmptyN = 0, awdlSyncLatEmptySumUS = 0, awdlSyncLatEmptyMaxUS = 0;
static uint32_t awdlSyncLatBusyN = 0, awdlSyncLatBusySumUS = 0, awdlSyncLatBusyMaxUS = 0;
static uint32_t awdlSyncLatAggBusyN = 0, awdlSyncLatAggBusySumUS = 0;
static uint32_t awdlCoexTxOK = 0, awdlCoexTxFailed = 0, awdlCh6TxOK = 0, awdlCh6TxFailed = 0;
static struct { unsigned step = 0; } awdlDataRate;
static const unsigned kAwdlCoexRateMcs[5] = {0, 1, 2, 3, 4};
enum { kCoexSlotDelba = 1, kCoexSlotBaAnswer = 2, kCoexSlotBaAsk = 3, kCoexBaTxAgreed = 2 };
static ItlAWDL::PeerSlot awdlPeers[4], awdlPeer;
static uint8_t awdlPeerIndex(const ItlAWDL::PeerSlot &p) { return uint8_t(&p-awdlPeers); }
#include <AWDLNativeTxBaProof.hpp>
static int awdlCoexBaGen=-1;
static bool awdlNativeBaProofEnabled=false;
static ItlAWDL::NativeBaTrial awdlNativeBaProof;
static uint64_t awdlNativeBaProofLastReport=0;
static unsigned g_proofPublications=0;
static std::vector<unsigned> g_proofRelease;
static void awdlPublishNativeBaTrial() { ++g_proofPublications; }
static struct { int count = 0; void markNewestWideRate() {} } awdlBurst;
struct DummyTrace { void note(uint64_t, uint32_t, uint32_t, uint16_t, uint16_t, uint8_t, unsigned, unsigned, uint32_t) {} } awdlBaTrace, awdlCoexBaTrace;
static struct { uint64_t a; uint32_t b, c; int d, q; uint16_t e, f, g; } awdlCoexBaLastRefillSample;
static bool awdlSchedSecondTxAllowed(const uint8_t *, bool) { return true; }
static bool awdlMonitorRequestValidCoex(mbuf_t) { return true; }
static bool awdlMonitorRequestValid(mbuf_t) { return true; }
static struct { bool bulk = false; } awdlTx80Bulk;
static bool awdlBaResponseInFlight = false;
static bool awdlCoexQueueMatches(iwx_softc *sc, int qid) { return awdlCoexQueue >= 0 && awdlCoexGeneration == sc->sc_generation && qid == awdlCoexQueue; }
static bool awdlCoexOrphanMatches(iwx_softc *, int) { return false; }
static bool awdlCh6TxQueueMatches(iwx_softc *, int) { return false; }
static ItlAWDL::PeerSlot *awdlPeerForTxQueue(int qid) {
    if(qid < 0) return nullptr;
    for (auto &p:awdlPeers) if(p.added && p.txQueue==qid) return &p;
    return nullptr;
}
static ItlAWDL::PeerSlot *awdlPeerForTxQueueInGen(iwx_softc *sc, int qid) {
    if (qid < 0 || sc->sc_generation!=awdlCoexBaGen) return nullptr;
    for (auto &p:awdlPeers) if(p.added && p.txQueue==qid) return &p;
    return nullptr;
}
static ItlAWDL::PeerSlot *awdlBaPeerForStation(uint8_t) { return nullptr; }
static uint64_t awdlUptimeUS() { return 1000; }
static void awdlAdvNote(int, uint64_t, uint64_t) {}
static void awdlCoexBaEvent(char, unsigned, int, unsigned, unsigned, uint32_t) {}
static unsigned itlAWDLTransmitQueued(void *) { return 0; }
static unsigned awdlCoexBaTxQueuedCap() { return 16; }
static bool awdlPeerTxReady(const ItlAWDL::PeerSlot &, iwx_softc *) { return false; }
static unsigned awdlPeerTxCap(const ItlAWDL::PeerSlot &) { return 16; }
static void awdlCoexPublish() {}
static void awdlTxLog(const char *, ...) {}

static uint8_t g_tx_cmd_ver = 10;
static uint8_t g_scd_cfg_ver = IWX_FW_CMD_VER_UNKNOWN;
static std::vector<uint32_t> g_sent_cmd_ids;
static uint32_t g_last_released_nssn = 0;
static int g_release_calls = 0;

struct WorkLoop { bool inGate() { return true; } };
class ItlIwx {
public:
    WorkLoop wl;
    void *awdlMonitorPending = nullptr;
    bool awdlMonitorTxArmed = false;
    int nic_errors = 0;
    int getTxQueueSize() const { return 8; }
    WorkLoop *getMainWorkLoop() { return &wl; }
    void *getController() { return nullptr; }
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, int, int cmd) {
        if (cmd == IWX_TX_CMD) return g_tx_cmd_ver;
        if (cmd == IWX_SCD_QUEUE_CONFIG_CMD) return g_scd_cfg_ver;
        return IWX_FW_CMD_VER_UNKNOWN;
    }
    uint8_t iwx_fw_valid_tx_ant(iwx_softc *) { return 0x3; }
    uint32_t iwx_get_tx_ant(iwx_softc *, ieee80211_node *, const iwx_rate *, int, ieee80211_frame *) { return 1U << 16; }
    int iwx_rval2ridx(int r) { for (size_t i = 0; i < nitems(iwx_rates); ++i) if (iwx_rates[i].rate == r) return int(i); return 4; }
    uint8_t iwx_ridx2rate(ieee80211_rateset *, int idx) { return uint8_t(iwx_rates[idx].rate); }
    int iwx_rate2idx(int) { return 0; }
    void iwx_tx_update_byte_tbl(iwx_softc *, iwx_tx_ring *, int, uint16_t, uint16_t) {}
    void iwx_ampdu_txq_advance(iwx_softc *, iwx_tx_ring *, int);
    void iwx_txd_done(iwx_softc *, iwx_tx_data *d) {
        if(d->m && d->m->proofId) g_proofRelease.push_back(d->m->proofId);
        mbuf_freem(d->m);
        d->m=nullptr;
    }
    void iwx_clear_oactive(iwx_softc *, iwx_tx_ring *) {}
    void iwx_rx_tx_cmd_single(iwx_softc *, iwx_rx_packet *, iwx_tx_data *, bool, bool) {}
    void iwx_handle_m4_tx_done(iwx_softc *, iwx_tx_data *, int, bool) {}
    void awdlAfterCompletion(iwx_softc *) {}
    void awdlCoexDataPump(iwx_softc *, unsigned) {}
    int awdl_schedule_starts = 0;
    void awdlCoexScheduleStart(iwx_softc *) { ++awdl_schedule_starts; }
    void awdlAirtimeSample(iwx_softc *) {}
    void iwx_nic_error(iwx_softc *) { ++nic_errors; }
    void iwx_reset_tx_ring(iwx_softc *, iwx_tx_ring *r) { r->queued = r->cur = r->tail = r->tid = 0; }
    int g_send_cmd_ret = 0;
    bool g_send_cmd_null_resp = false;
    bool g_send_cmd_fail_resp = false;
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *h) {
        g_sent_cmd_ids.push_back(h->id);
        if (g_send_cmd_ret)
            return g_send_cmd_ret;
        if ((h->flags & IWX_CMD_WANT_RESP) && !g_send_cmd_null_resp) {
            auto *pkt = new iwx_rx_packet{};
            pkt->hdr.group_id = g_send_cmd_fail_resp ? IWX_CMD_FAILED_MSK : 0;
            h->resp_pkt = pkt;
        }
        return 0;
    }
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *h) {
        delete h->resp_pkt;
        h->resp_pkt = nullptr;
    }
    void iwx_release_frames(iwx_softc *, ieee80211_node *, iwx_rxba_data *, iwx_reorder_buffer *, uint16_t nssn, mbuf_list *) {
        ++g_release_calls;
        g_last_released_nssn = nssn;
    }
    int iwx_is_sn_less(uint16_t, uint16_t, uint16_t) { return 1; }
    int iwx_oldsn_workaround(iwx_softc *, ieee80211_node *, int, iwx_reorder_buffer *, uint32_t, uint32_t) { return 0; }
    void iwx_rx_bar_frame_release(iwx_softc *, iwx_rx_packet *, mbuf_list *);
    iwx_rxba_data *iwx_find_rxba_data(iwx_softc *, uint8_t);
    int iwx_rx_reorder(iwx_softc *, mbuf_t, int, iwx_rx_mpdu_desc *, int, int, uint32_t, ieee80211_rxinfo *, mbuf_list *);
    uint32_t iwx_fw_rateidx_ofdm(uint8_t);
    uint32_t iwx_fw_rateidx_cck(uint8_t);
    const iwx_rate *iwx_tx_fill_cmd(iwx_softc *, iwx_node *, ieee80211_frame *, uint32_t *, uint32_t *);
    int iwx_tx(iwx_softc *, mbuf_t, ieee80211_node *, int, int = -1);
    void iwx_rx_tx_cmd(iwx_softc *, iwx_rx_packet *, iwx_rx_data *);
    void iwx_rx_tx_ba_notif(iwx_softc *, iwx_rx_packet *, iwx_rx_data *);
    int iwx_disable_mgmt_queue(iwx_softc *);
    void iwx_dump_driver_status(iwx_softc *);
    static void iwx_watchdog(_ifnet *);
    iwx_softc com;
};
static void iwx_clear_tx_desc(iwx_softc *, iwx_tx_ring *, int);
// EXTRACTED

int main() {
    ItlIwx drv;
    iwx_softc *sc = &drv.com;
    sc->sc_ic.ic_if.if_softc = sc;
    iwx_node bss;
    sc->sc_ic.ic_bss = &bss.in_ni;

    // 1. iwx_clear_tx_desc resets num_tbs=1 and clears tbs[1..N-1] while keeping tbs[0].
    {
        iwx_tx_ring r{};
        iwx_tfh_tfd descs[4]{};
        r.desc = descs;
        descs[1].num_tbs = htole16(3);
        descs[1].tbs[0] = {0xaaaaULL, 128};
        descs[1].tbs[1] = {0xbbbbULL, 32};
        descs[1].tbs[2] = {0xccccULL, 64};
        iwx_clear_tx_desc(sc, &r, 1);
        assert(le16toh(descs[1].num_tbs) == 1);
        assert(descs[1].tbs[0].addr == 0xaaaaULL && descs[1].tbs[0].tb_len == 128);
        assert(descs[1].tbs[1].addr == 0 && descs[1].tbs[1].tb_len == 0);
        assert(descs[1].tbs[2].addr == 0 && descs[1].tbs[2].tb_len == 0);
    }

    // 2. iwx_tx sets per-queue sc_tx_timer[qid]=15, rejects IGTK with ENOTSUP, masks MH_SIZE.
    {
        iwx_tx_ring &q1 = sc->txq[1];
        iwx_tx_ring &q5 = sc->txq[5];
        iwx_tfh_tfd d1[8]{}, d5[8]{};
        iwx_device_cmd c1[8]{}, c5[8]{};
        q1.qid = 1; q1.ring_count = 8; q1.desc = d1; q1.cmd = c1;
        q5.qid = 5; q5.ring_count = 8; q5.desc = d5; q5.cmd = c5;
        sc->sc_tid_data[0].qid = 5;
        sc->sc_tvqm_q_state[5] = IWX_TXQ_ACTIVE;   // the station's TID 0 queue (iwx_tid_live_queue)
        sc->sc_tvqm_q_tid[5] = 0;
        sc->sc_tvqm_q_gen[5] = sc->sc_generation;
        sc->sc_tvqm_q_epoch[5] = 1;
        bss.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_AGREED;

        // IGTK rejection
        mbuf_t igtk_m = alloc_pkt(40, IEEE80211_FC0_TYPE_MGT, IEEE80211_FC1_PROTECTED);
        g_mock_txkey.k_flags = IEEE80211_KEY_IGTK;
        assert(drv.iwx_tx(sc, igtk_m, &bss.in_ni, 0) == ENOTSUP);
        assert(g_live_mbufs == 0);
        g_mock_txkey.k_flags = 0;

        // Normal QoS data goes to qid=5 and sets sc_tx_timer[5]=15 without touching qid=1
        mbuf_t qos_m = alloc_pkt(64, IEEE80211_FC0_TYPE_DATA | 0x80, 0x00);
        assert(drv.iwx_tx(sc, qos_m, &bss.in_ni, 0) == 0);
        assert(sc->sc_tx_timer[5] == 15 && sc->sc_tx_timer[1] == 0);
        assert(sc->sc_ic.ic_if.if_timer == 1);
        iwx_tx_cmd_gen3 *tx3 = reinterpret_cast<iwx_tx_cmd_gen3 *>(c5[0].data);
        assert(((le32toh(tx3->offload_assist) >> 8) & IWX_TX_CMD_OFFLD_MH_MASK) == 13);
        assert((le16toh(tx3->flags) & IWX_TX_FLAGS_HIGH_PRI) == 0);

        // Pre-port_valid non-QoS STA DATA (e.g., EAPOL) gets IWX_TX_FLAGS_HIGH_PRI
        sc->sc_ic.ic_flags |= IEEE80211_F_RSNON;
        bss.in_ni.ni_port_valid = 0;
        mbuf_t eapol_m = alloc_pkt(64, IEEE80211_FC0_TYPE_DATA, 0x00);
        assert(drv.iwx_tx(sc, eapol_m, &bss.in_ni, 0) == 0);
        iwx_tx_cmd_gen3 *tx_hi = reinterpret_cast<iwx_tx_cmd_gen3 *>(c1[0].data);
        assert((le16toh(tx_hi->flags) & IWX_TX_FLAGS_HIGH_PRI) != 0);

        // Once ni_port_valid is set, non-QoS STA DATA does not get HIGH_PRI
        bss.in_ni.ni_port_valid = 1;
        mbuf_t data_m = alloc_pkt(64, IEEE80211_FC0_TYPE_DATA, 0x00);
        assert(drv.iwx_tx(sc, data_m, &bss.in_ni, 0) == 0);
        iwx_tx_cmd_gen3 *tx_norm = reinterpret_cast<iwx_tx_cmd_gen3 *>(c1[1].data);
        assert((le16toh(tx_norm->flags) & IWX_TX_FLAGS_HIGH_PRI) == 0);
        mbuf_freem(q1.data[0].m);
        q1.data[0].m = nullptr;
        mbuf_freem(q1.data[1].m);
        q1.data[1].m = nullptr;
        q1.queued = 0;
        q1.cur = 0;
        sc->sc_tx_timer[1] = 0;

        // Sanity: reject frame_count > 1 on cmd/mgmt queue without clearing timer
        sc->sc_tx_timer[1] = 9;
        iwx_rx_packet bad_pkt{};
        iwx_rx_data rx_d{};
        bad_pkt.payload_len = sizeof(iwx_tx_resp) + sizeof(iwx_agg_tx_status) + sizeof(uint32_t);
        auto *resp = reinterpret_cast<iwx_tx_resp *>(bad_pkt.data);
        resp->tx_queue = 1;
        resp->frame_count = 2;
        drv.iwx_rx_tx_cmd(sc, &bad_pkt, &rx_d);
        assert(sc->sc_tx_timer[1] == 9);

        // BA notif clears ONLY qid=5's timer, keeping qid=1's timer running!
        iwx_rx_packet ba_pkt{};
        ba_pkt.payload_len = sizeof(iwx_compressed_ba_notif);
        auto *ba = reinterpret_cast<iwx_compressed_ba_notif *>(ba_pkt.data);
        ba->sta_id = IWX_STATION_ID;
        ba->tfd_cnt = htole16(1);
        ba->flags = htole32(IWX_BA_RESP_TX_AGG);
        ba->tfd[0].q_num = htole16(5);
        ba->tfd[0].tfd_index = htole16(1);
        drv.iwx_rx_tx_ba_notif(sc, &ba_pkt, &rx_d);
        assert(sc->sc_tx_timer[5] == 0 && sc->sc_tx_timer[1] == 9);
        assert(g_live_mbufs == 0);

        // Watchdog decrements per-queue timer independently; triggers on 0
        sc->sc_tx_timer[5] = 2;
        sc->sc_tx_timer[1] = 1;
        g_init_task_adds = 0;
        drv.nic_errors = 0;
        const int q1Queued = sc->txq[1].queued;
        sc->txq[1].queued = 1;                                  // a frame is waiting: a clock on an empty queue is no stall
        ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
        sc->txq[1].queued = q1Queued;
        assert(sc->sc_tx_timer[1] == 0);
        assert(drv.nic_errors == 1 && g_init_task_adds == 1);
        assert(sc->sc_ic.ic_if.netStat->outputErrors == 1);
        // ... the default queue's stall: a fault, not send aggregation's (codex P0-2).
        assert(g_restart_calls == 1 && g_restart_site == 4 && !g_restart_agg);
        assert(itlTxStalls == 1 && itlTxLastStall.qid == 1 && itlTxLastStall.kind == kItlTxStallMgmt &&
               itlTxLastStall.tid == -1);

        // The clock (codex P0-1): started when the queue goes from empty to holding frames, not moved by new frames,
        // moved on by a completion that frees slots, stopped when the queue drains.
        auto baNotif = [&](int qid, int index) {
            iwx_rx_packet p{};
            p.payload_len = sizeof(iwx_compressed_ba_notif);
            auto *n = reinterpret_cast<iwx_compressed_ba_notif *>(p.data);
            n->sta_id = IWX_STATION_ID;
            n->tfd_cnt = htole16(1);
            n->flags = htole32(IWX_BA_RESP_TX_AGG);
            n->tfd[0].q_num = htole16(uint16_t(qid));
            n->tfd[0].tfd_index = htole16(uint16_t(index));
            drv.iwx_rx_tx_ba_notif(sc, &p, &rx_d);
        };
        auto sendQos = [&] {
            mbuf_t m = alloc_pkt(64, IEEE80211_FC0_TYPE_DATA | 0x80, 0x00);
            assert(drv.iwx_tx(sc, m, &bss.in_ni, 0) == 0);
        };
        sc->sc_tx_timer[5] = 0;
        assert(q5.queued == 0 && q5.tail == 1);
        sendQos();                                              // slot 1: the queue starts holding frames
        assert(sc->sc_tx_timer[5] == kItlTxTimeoutTicks && itlTxPendingSinceUS[5] != 0);
        ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);                // one second without progress
        assert(sc->sc_tx_timer[5] == kItlTxTimeoutTicks - 1);
        sendQos();                                              // slot 2: more frames don't move the clock
        sendQos();                                              // slot 3
        assert(q5.queued == 3 && sc->sc_tx_timer[5] == kItlTxTimeoutTicks - 1);
        const uint32_t freedBefore = itlTxFreed[5], baBefore = itlTxBaNotifs[5];
        baNotif(5, 2);                                          // slot 1 completed: progress
        assert(q5.queued == 2 && sc->sc_tx_timer[5] == kItlTxTimeoutTicks);
        assert(itlTxFreed[5] == freedBefore + 1 && itlTxBaNotifs[5] == baBefore + 1 && itlTxLastProgressUS[5] != 0);
        sc->sc_tx_timer[5] = 3;
        baNotif(5, 2);                                          // the same boundary again: nothing freed, no progress
        assert(q5.queued == 2 && sc->sc_tx_timer[5] == 3 && itlTxFreed[5] == freedBefore + 1);
        baNotif(5, 4);                                          // the rest: drained, the clock stops
        assert(q5.queued == 0 && sc->sc_tx_timer[5] == 0 && itlTxPendingSinceUS[5] == 0);
        assert(itlTxFreed[5] == freedBefore + 3 && g_live_mbufs == 0);

        // A TID queue that holds frames and makes no progress for the whole timeout, frames still coming: caught,
        // as send aggregation's own stall (ItlFwDegrade.hpp turns it off).
        sendQos();
        for (int t = 0; t < kItlTxTimeoutTicks - 1; ++t) {
            if (t % 3 == 0)
                sendQos();                                      // 5 more over the timeout (the ring holds 8)
            ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
            assert(g_restart_calls == 1);
        }
        assert(sc->sc_tx_timer[5] == 1);
        ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
        assert(g_restart_calls == 2 && g_restart_site == 4 && g_restart_agg);
        assert(itlTxStalls == 2 && itlTxLastStall.qid == 5 && itlTxLastStall.kind == kItlTxStallAgg &&
               itlTxLastStall.tid == 0 && itlTxLastStall.queued == 6);
        baNotif(5, (q5.tail + q5.queued) % q5.ring_count);     // complete them all (the ring wraps)
        assert(q5.queued == 0 && sc->sc_tx_timer[5] == 0 && g_live_mbufs == 0);
        // ... a queue no TID maps to any more: another queue's stall, not send aggregation's.
        sendQos();
        sc->sc_tid_data[0].qid = IWX_INVALID_QUEUE;
        sc->sc_tx_timer[5] = 1;
        ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
        assert(g_restart_calls == 3 && !g_restart_agg && itlTxLastStall.kind == kItlTxStallOther);
        assert(g_cca_stall_calls == 3 && !g_cca_stall_station);     // asked at each stall; a foreign queue is not the station's
        sc->sc_tid_data[0].qid = 5;
        baNotif(5, (q5.tail + q5.queued) % q5.ring_count);
        assert(q5.queued == 0 && g_live_mbufs == 0);
        // ... the extension channel's doing (the BSS was capped a width down): site 16, no send aggregation fault.
        sendQos();
        sc->sc_tx_timer[5] = 1;
        g_cca_stall = true;
        ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
        g_cca_stall = false;
        assert(g_cca_stall_calls == 4 && g_cca_stall_station);
        assert(g_restart_calls == 4 && g_restart_site == 16 && !g_restart_agg);
        assert(itlTxStalls == 4 && itlTxLastStall.kind == kItlTxStallAgg);      // still recorded as a stall
        baNotif(5, (q5.tail + q5.queued) % q5.ring_count);
        assert(q5.queued == 0 && g_live_mbufs == 0);
        // ... a clock that runs out on a queue holding nothing (an AirDrop queue after its last frame: the 12-15
        // 21:07 boot's restart on queue 2 with 0 queued): no stall, no restart, counted; other queues still tick.
        const uint32_t idleBefore = itlTxIdleExpiries;
        sc->sc_tx_timer[5] = 1;
        sc->sc_tx_timer[1] = 7;
        ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
        assert(g_restart_calls == 4 && itlTxStalls == 4 && g_cca_stall_calls == 4);
        assert(itlTxIdleExpiries == idleBefore + 1 && itlTxIdleExpiryQueue == 5);
        assert(sc->sc_tx_timer[5] == 0 && sc->sc_tx_timer[1] == 6 && sc->sc_ic.ic_if.if_timer == 1);
        sc->sc_tx_timer[1] = 0;

        // AirDrop queue (awdlCoexQueue) completions: partial reclaim refreshes the clock, draining stops it,
        // and station progress counters are left untouched (12-15 21:07 boot queue 2 false-stall fix).
        {
            awdlCoexQueue = 5;
            awdlCoexGeneration = sc->sc_generation;
            q5.cur = q5.tail = 0;
            q5.queued = 2;
            q5.data[0].m = alloc_pkt(40, IEEE80211_FC0_TYPE_DATA, 0);
            q5.data[1].m = alloc_pkt(40, IEEE80211_FC0_TYPE_DATA, 0);
            sc->sc_tx_timer[5] = 3;
            const uint32_t respBefore = itlTxResponses[5], freedBefore2 = itlTxFreed[5], baBefore2 = itlTxBaNotifs[5];
            // Single-frame TX response reclaims slot 0 (1 frame left): timer refreshes to kItlTxTimeoutTicks.
            iwx_rx_packet txp{};
            txp.payload_len = sizeof(iwx_tx_resp) + sizeof(uint32_t);
            auto *tr = reinterpret_cast<iwx_tx_resp *>(txp.data);
            tr->frame_count = 1;
            tr->tx_queue = 5;
            tr->status.status = htole16(IWX_TX_STATUS_SUCCESS);
            uint32_t ssn1 = htole32(1);
            memcpy(&tr->status + 1, &ssn1, sizeof(ssn1));
            drv.iwx_rx_tx_cmd(sc, &txp, &rx_d);
            assert(q5.queued == 1 && sc->sc_tx_timer[5] == kItlTxTimeoutTicks);
            assert(itlTxResponses[5] == respBefore && itlTxFreed[5] == freedBefore2);
            // Second TX response drains the AirDrop queue: timer stops at 0.
            uint32_t ssn2 = htole32(2);
            memcpy(&tr->status + 1, &ssn2, sizeof(ssn2));
            drv.iwx_rx_tx_cmd(sc, &txp, &rx_d);
            assert(q5.queued == 0 && sc->sc_tx_timer[5] == 0 && g_live_mbufs == 0);
            assert(itlTxResponses[5] == respBefore && itlTxFreed[5] == freedBefore2);
            // Compressed BA completion on an AirDrop queue also refreshes on progress and stops on drain.
            q5.cur = q5.tail = 0;
            q5.queued = 2;
            q5.data[0].m = alloc_pkt(40, IEEE80211_FC0_TYPE_DATA, 0);
            q5.data[1].m = alloc_pkt(40, IEEE80211_FC0_TYPE_DATA, 0);
            sc->sc_tx_timer[5] = 4;
            baNotif(5, 1);
            assert(q5.queued == 1 && sc->sc_tx_timer[5] == kItlTxTimeoutTicks && itlTxBaNotifs[5] == baBefore2);
            baNotif(5, 2);
            assert(q5.queued == 0 && sc->sc_tx_timer[5] == 0 && g_live_mbufs == 0 && itlTxBaNotifs[5] == baBefore2);
            awdlCoexQueue = -1;
            awdlCoexGeneration = -1;
        }

        // Watchdog fallback listener start: stale awdlCoexAdded from an old generation still triggers re-add.
        {
            sc->sc_ic.ic_opmode = IEEE80211_M_STA;
            sc->sc_ic.ic_state = IEEE80211_S_RUN;
            bss.in_ni.ni_port_valid = 1;
            sc->sc_generation = 3;
            awdlCoexAdded = true;
            awdlCoexGeneration = 2;
            drv.awdl_schedule_starts = 0;
            ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
            assert(drv.awdl_schedule_starts == 1);
            // Live in current generation does not re-schedule.
            awdlCoexGeneration = 3;
            ItlIwx::iwx_watchdog(&sc->sc_ic.ic_if);
            assert(drv.awdl_schedule_starts == 1);
            awdlCoexAdded = false;
            awdlCoexGeneration = -1;
        }
    }

    // 3. iwx_fw_rateidx_ofdm / cck and data rate_n_flags zeroing.
    {
        assert(drv.iwx_fw_rateidx_ofdm(12) == 0);
        assert(drv.iwx_fw_rateidx_ofdm(108) == 7);
        assert(drv.iwx_fw_rateidx_cck(2) == 0);
        assert(drv.iwx_fw_rateidx_cck(22) == 3);
        ieee80211_frame wh{};
        wh.i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        wh.i_addr1[0] = 0x22;
        uint32_t tx_flags = 0, rnf = 0xdeadbeefU;
        drv.iwx_tx_fill_cmd(sc, &bss, &wh, &tx_flags, &rnf);
        assert(rnf == 0);
        wh.i_fc[0] = IEEE80211_FC0_TYPE_MGT;
        drv.iwx_tx_fill_cmd(sc, &bss, &wh, &tx_flags, &rnf);
        assert((tx_flags & IWX_TX_FLAGS_CMD_RATE) != 0);
        assert((rnf & IWX_RATE_MCS_LEGACY_OFDM_MSK) != 0);
    }

    // 4. iwx_find_rxba_data & iwx_rx_bar_frame_release sta_id / removed guards.
    {
        for (auto &e : sc->sc_rxba_data) e.baid = IWX_RX_REORDER_DATA_INVALID_BAID;
        // BAID 2 belongs to AWDL peer sta_id=3; BAID 4 belongs to removed STA; BAID 5 belongs to live IWX_STATION_ID
        sc->sc_rxba_data[2].baid = 2; sc->sc_rxba_data[2].sta_id = kAwdlBaStationId; sc->sc_rxba_data[2].tid = 0; sc->sc_rxba_data[2].reorder_buf.buf_size = 64; sc->sc_rxba_data[2].reorder_buf.removed = 0;
        sc->sc_rxba_data[4].baid = 4; sc->sc_rxba_data[4].sta_id = IWX_STATION_ID; sc->sc_rxba_data[4].tid = 0; sc->sc_rxba_data[4].reorder_buf.buf_size = 64; sc->sc_rxba_data[4].reorder_buf.removed = 1;
        sc->sc_rxba_data[5].baid = 5; sc->sc_rxba_data[5].sta_id = IWX_STATION_ID; sc->sc_rxba_data[5].tid = 0; sc->sc_rxba_data[5].reorder_buf.buf_size = 64; sc->sc_rxba_data[5].reorder_buf.removed = 0;
        assert(drv.iwx_find_rxba_data(sc, 0) == &sc->sc_rxba_data[5]);

        mbuf_list ml;
        iwx_rx_packet bar{};
        bar.payload_len = sizeof(iwx_bar_frame_release);
        auto *rel = reinterpret_cast<iwx_bar_frame_release *>(bar.data);
        // Mismatched sta_id must be rejected
        rel->sta_tid = htole32((1 << IWX_BAR_FRAME_RELEASE_STA_SHIFT) | 0);
        rel->ba_info = htole32((5 << IWX_BAR_FRAME_RELEASE_BAID_SHIFT) | 42);
        g_release_calls = 0;
        drv.iwx_rx_bar_frame_release(sc, &bar, &ml);
        assert(g_release_calls == 0);
        // Matching IWX_STATION_ID releases nssn=42
        rel->sta_tid = htole32((IWX_STATION_ID << IWX_BAR_FRAME_RELEASE_STA_SHIFT) | 0);
        drv.iwx_rx_bar_frame_release(sc, &bar, &ml);
        assert(g_release_calls == 1 && g_last_released_nssn == 42);
    }

    // 5. iwx_rx_reorder drops DUPLICATE and BA_OLD_SN cleanly.
    {
        iwx_rx_mpdu_desc desc{};
        desc.reorder_data = htole32(5 << IWX_RX_MPDU_REORDER_BAID_SHIFT);
        desc.status = htole32(IWX_RX_MPDU_RES_STATUS_DUPLICATE);
        ieee80211_rxinfo rxi{};
        mbuf_list ml;
        mbuf_t dup_m = alloc_pkt(64, IEEE80211_FC0_TYPE_DATA | 0x80, 0x00);
        assert(drv.iwx_rx_reorder(sc, dup_m, 36, &desc, 0, 0, 100, &rxi, &ml) == 1);
        assert(g_live_mbufs == 0 && bss.in_ni.refcnt == 1);

        desc.status = 0;
        desc.reorder_data = htole32((5 << IWX_RX_MPDU_REORDER_BAID_SHIFT) | IWX_RX_MPDU_REORDER_BA_OLD_SN);
        mbuf_t old_m = alloc_pkt(64, IEEE80211_FC0_TYPE_DATA | 0x80, 0x00);
        uint64_t before = sc->sc_ic.ic_stats.is_ht_rx_frame_below_ba_winstart;
        assert(drv.iwx_rx_reorder(sc, old_m, 36, &desc, 0, 0, 100, &rxi, &ml) == 1);
        assert(sc->sc_ic.ic_stats.is_ht_rx_frame_below_ba_winstart == before + 1);
        assert(g_live_mbufs == 0 && bss.in_ni.refcnt == 1);
    }

    // 6. iwx_disable_mgmt_queue uses legacy SCD_QUEUE_CFG on API 68 and v3 only on cmd_ver==3,
    //    and checks resp_pkt / IWX_CMD_FAILED_MSK before resetting the ring.
    {
        g_sent_cmd_ids.clear();
        g_scd_cfg_ver = IWX_FW_CMD_VER_UNKNOWN;
        assert(drv.iwx_disable_mgmt_queue(sc) == 0);
        assert(g_sent_cmd_ids.size() == 1 && g_sent_cmd_ids[0] == IWX_SCD_QUEUE_CFG);
        g_scd_cfg_ver = 3;
        assert(drv.iwx_disable_mgmt_queue(sc) == 0);
        assert(g_sent_cmd_ids.size() == 2 && g_sent_cmd_ids[1] == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD));

        sc->first_data_qid = 2;
        sc->txq[2].queued = 5;
        drv.g_send_cmd_null_resp = true;
        assert(drv.iwx_disable_mgmt_queue(sc) == EIO);
        assert(sc->txq[2].queued == 5);
        drv.g_send_cmd_null_resp = false;

        drv.g_send_cmd_fail_resp = true;
        assert(drv.iwx_disable_mgmt_queue(sc) == EIO);
        assert(sc->txq[2].queued == 5);
        drv.g_send_cmd_fail_resp = false;

        assert(drv.iwx_disable_mgmt_queue(sc) == 0);
        assert(sc->txq[2].queued == 0);
    }

    // 7. iwx_rx_pkt handles IWX_MONITOR_NOTIF (0x5f4) and BT profile notifications.
    {
#define IWX_NOTIF_FITS(pkt, T) (iwx_rx_packet_payload_len(pkt) >= sizeof(T))
#define SYNC_RESP_STRUCT(_var_, _pkt_, t) do { _var_ = (t)((_pkt_)->data); } while (0)
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif
        static constexpr uint32_t IWX_DP_MON_NOTIF_TYPE_EXT_CCA = 0;
        auto awdlUptimeUS = []() -> uint64_t { return 12345000ULL; };
        // The width step-down's entry point (ItlCcaWidth.hpp, tests/cca_width.cpp): each EXT_CCA notification
        // reaches it once, with the time it was counted at.
        static unsigned ccaWidthNotifs;
        static uint64_t ccaWidthLastUS;
        ccaWidthNotifs = 0;
        ccaWidthLastUS = 0;
        auto itlCcaWidthOnNotif = [](iwx_softc *, uint64_t now) { ++ccaWidthNotifs; ccaWidthLastUS = now; };
        struct iwx_datapath_monitor_notif {
            uint32_t type;
            uint8_t link_id;
            uint8_t reserved[3];
        };
        struct iwx_bt_coex_prof_old_notif {
            uint32_t mbox_msg[4];
            uint32_t msg_idx;
            uint32_t bt_ci_compliance;
            uint32_t primary_ch_lut;
            uint32_t secondary_ch_lut;
            uint32_t bt_activity_grading;
            uint8_t ttc_status;
            uint8_t rrc_status;
            uint8_t wifi_loss_low_rssi;
            uint8_t wifi_loss_mid_high_rssi;
        } __attribute__((packed));
        struct iwx_bt_coex_profile_notif {
            uint8_t wifi_loss_low_rssi[3][2];
            uint8_t wifi_loss_mid_high_rssi[3][2];
        } __attribute__((packed));
        auto check_rx_code = [&](uint32_t code, size_t payload_len, const void *payload_data = nullptr) -> int {
            iwx_rx_packet p{};
            p.payload_len = payload_len;
            if (payload_data && payload_len <= sizeof(p.data))
                memcpy(p.data, payload_data, payload_len);
            iwx_rx_packet *pkt = &p;
            int handled = 1;
            switch (code) {
            // MONITOR_BT_CASES
            default:
                handled = 0;
                break;
            }
            return handled;
        };
        sc->sc_diag = {};
        iwx_datapath_monitor_notif mon{};
        mon.type = IWX_DP_MON_NOTIF_TYPE_EXT_CCA;
        assert(check_rx_code(0x5f4, sizeof(mon), &mon) == 1);
        assert(sc->sc_diag.ext_cca_count == 1 && sc->sc_diag.ext_cca_last_ms == 12345);
        assert(ccaWidthNotifs == 1 && ccaWidthLastUS == 12345000ULL);
        assert(check_rx_code(0x5f4, 2) == 1); // short notif breaks cleanly as handled
        assert(sc->sc_diag.ext_cca_count == 1 && ccaWidthNotifs == 1);
        mon.type = 1;   // another monitor type: counted nowhere, the step-down not asked
        assert(check_rx_code(0x5f4, sizeof(mon), &mon) == 1);
        assert(sc->sc_diag.ext_cca_count == 1 && ccaWidthNotifs == 1);
        iwx_bt_coex_prof_old_notif bt_old{};
        bt_old.bt_ci_compliance = 3;
        bt_old.primary_ch_lut = 1;
        bt_old.secondary_ch_lut = 2;
        bt_old.bt_activity_grading = 4;
        bt_old.wifi_loss_low_rssi = 15;
        bt_old.wifi_loss_mid_high_rssi = 25;
        assert(check_rx_code(0xce, sizeof(bt_old), &bt_old) == 1);
        assert(sc->sc_diag.bt_notif_count == 1 && sc->sc_diag.bt_activity_grading == 4 &&
               sc->sc_diag.bt_ci_compliance == 3 && sc->sc_diag.bt_primary_lut == 1 &&
               sc->sc_diag.bt_secondary_lut == 2 && sc->sc_diag.bt_wifi_loss_low == 15 &&
               sc->sc_diag.bt_wifi_loss_hi == 25);
        assert(check_rx_code(0xce, 0) == 1);
        assert(sc->sc_diag.bt_notif_count == 2);
        iwx_bt_coex_profile_notif bt_new{};
        bt_new.wifi_loss_low_rssi[1][0] = 10;
        bt_new.wifi_loss_low_rssi[1][1] = 30;
        bt_new.wifi_loss_mid_high_rssi[1][0] = 40;
        bt_new.wifi_loss_mid_high_rssi[1][1] = 20;
        assert(check_rx_code(IWX_WIDE_ID(0x9, 0xff), sizeof(bt_new), &bt_new) == 1);
        assert(sc->sc_diag.bt_notif_count == 3 && sc->sc_diag.bt_wifi_loss_low == 30 &&
               sc->sc_diag.bt_wifi_loss_hi == 40);
        assert(check_rx_code(IWX_WIDE_ID(0x9, 0xff), 0) == 1);
        assert(check_rx_code(0xdead, 0) == 0);
#undef SYNC_RESP_STRUCT
#undef IWX_NOTIF_FITS
    }


    // ABI v5-shaped synthetic notifications through the production parser and ring release routine.
    // There is intentionally no claim these bytes are a capture or identify an iPad.
    {
        using ItlAWDL::NativeBaOwner;
        const int W=8, S=9;
        sc->sc_generation=37;
        sc->sc_ic.ic_state=IEEE80211_S_RUN;
        awdlCoexBaGen=sc->sc_generation;
        awdlCoexToken=99;
        awdlCoexAdded=true;
        auto &peer=awdlPeers[1];
        peer.added=true; peer.epoch=43; peer.station=7; peer.txQueue=W; peer.txState=kCoexBaTxAgreed;
        iwx_tfh_tfd dw[256]{}, ds[256]{};
        auto &w=sc->txq[W];
        auto &sta=sc->txq[S];
        auto resetRing=[](iwx_tx_ring &r, iwx_tfh_tfd *d, int q, int start){
            assert(!r.queued);
            r.desc=d; r.ring_count=256; r.qid=q; r.tail=(start&255); r.cur=start;
        };
        auto add=[&](iwx_tx_ring &r, unsigned id){
            auto *p=alloc_pkt(64);
            p->proofId=id;
            const unsigned index=unsigned(r.cur++)&255;
            assert(!r.data[index].m);
            r.data[index].m=p;
            ++r.queued;
        };
        auto notify=[&](int queue, uint16_t boundary, unsigned station, unsigned tid, unsigned txed, unsigned done,
                        unsigned count=1, bool shortPayload=false){
            iwx_rx_packet pkt{};
            constexpr size_t n=offsetof(iwx_compressed_ba_notif,tfd);
            pkt.payload_len=n+(shortPayload?0:count*sizeof(iwx_compressed_ba_tfd));
            auto *z=reinterpret_cast<iwx_compressed_ba_notif *>(pkt.data);
            z->sta_id=uint8_t(station); z->flags=htole32(IWX_BA_RESP_TX_AGG);
            z->tfd_cnt=htole16(count); z->txed=htole16(txed); z->done=htole16(done);
            z->tfd[0].q_num=htole16(queue); z->tfd[0].tfd_index=htole16(boundary); z->tfd[0].tid=uint8_t(tid);
            if(count==2){ z->tfd[1].q_num=S; z->tfd[1].tfd_index=htole16(sta.cur); z->tfd[1].tid=0; }
            iwx_rx_data d{};
            drv.iwx_rx_tx_ba_notif(sc,&pkt,&d);
        };
        resetRing(w,dw,W,254);
        resetRing(sta,ds,S,10);
        const NativeBaOwner id{37,99,43,W,7,0,1};
        assert(awdlNativeBaProof.allocated(37,S));
        assert(awdlNativeBaProof.allocated(37,W));
        assert(awdlNativeBaProof.arm(id,true,true));
        awdlNativeBaProofEnabled=true;
        add(w,101);add(w,102);add(w,103);add(sta,201);add(sta,202);
        notify(W,257,7,0,3,3,1,true); // payload ends before the one declared TFD
        assert(w.queued==3 && sta.queued==2 && g_proofRelease.empty());
        notify(32,257,7,0,3,3);      // entirely invalid qid
        notify(W,260,7,0,3,3);      // impossible forward boundary
        assert(w.queued==3 && sta.queued==2 && g_proofRelease.empty());
        notify(W,254,7,0,3,3);      // emits a non-proof observation, same fixture clock as the next event
        assert(g_proofPublications==1 && awdlNativeBaProof.evidence().noAdvance==1);
        notify(W,257,7,0,3,3);      // two distinct slots at wrap + one more
        assert((g_proofRelease==std::vector<unsigned>{101,102,103}));
        assert(w.tail==1 && w.queued==0 && sta.queued==2);
        assert(awdlNativeBaProof.evidence().proven==1 && awdlNativeBaProof.evidence().acked==3 && g_proofPublications==2);
        notify(W,257,7,0,3,3);      // duplicate/no progress: no second completion
        assert(g_proofRelease.size()==3 && awdlNativeBaProof.evidence().noAdvance==2);
        notify(S,12,IWX_STATION_ID,0,2,2);   // ordinary positive control leaves AWDL evidence alone
        assert(g_proofRelease.size()==5 && sta.queued==0 && awdlNativeBaProof.evidence().proven==1);
        add(w,104);add(w,105);notify(W,259,8,0,2,2); // same qid, wrong wire station
        add(w,106);add(w,107);notify(W,261,7,6,2,2); // same qid, wrong wire TID
        assert(awdlNativeBaProof.evidence().wrong==2 && awdlNativeBaProof.evidence().proven==1);
        add(w,108);add(w,109);add(sta,203);add(sta,204);
        notify(W,263,7,0,4,4,2);   // whole-notice totals cannot be assigned to one peer TID
        assert(awdlNativeBaProof.evidence().multi==1 && awdlNativeBaProof.evidence().acked==3);
        add(w,110);notify(W,264,7,0,1,1); // single-frame reports do not prove an aggregate
        assert(awdlNativeBaProof.evidence().notAggregate==1);
        ++peer.epoch;
        add(w,111);add(w,112);notify(W,266,7,0,2,2); // host owner changed, old evidence not reusable
        assert(awdlNativeBaProof.evidence().stale==1 && awdlNativeBaProof.evidence().proven==1);
        --peer.epoch;
        assert(awdlNativeBaProof.retirePeer(37,99,43,1));
        assert(!awdlNativeBaProof.watching(W) && !awdlNativeBaProof.allocated(37,W));
        assert(!awdlNativeBaProof.arm(id,false,true));
        const size_t old=g_proofRelease.size();
        notify(W,266,7,0,2,2);
        assert(g_proofRelease.size()==old && awdlNativeBaProof.evidence().proven==1);
        assert(g_proofPublications>0 && g_live_mbufs==0);
        // Production reclaim remains unchanged. Rejected proof isn't a claim
        // that the legacy completion path vetoes that synthetic notification.
        awdlNativeBaProofEnabled=false;
        assert(awdlNativeBaProof.allocated(38,W)); // physical firmware reset opens a new proof epoch
        assert(!awdlNativeBaProof.arm(id,true,true)); // not the old generation
        // Drive the actual TX function: an API77 fresh-queue witness survives an
        // unsuccessful attempt, but no successful post can leave it set.
        iwx_device_cmd cmdW[256]{};
        resetRing(w,dw,W,0);
        w.cmd=cmdW;
        peer.txV3NoDoorbell=true;
        awdlCoexData=true; awdlCoexBaSendingAgg=false;
        awdlCoexGeneration=sc->sc_generation;
        assert(drv.iwx_tx(sc,alloc_pkt(64,0x88,0),&bss.in_ni,0,W)==EACCES);
        assert(peer.txV3NoDoorbell && w.queued==0);
        awdlCoexBaSendingAgg=true;
        assert(drv.iwx_tx(sc,alloc_pkt(64,0x88,0),&bss.in_ni,0,W)==0);
        assert(!peer.txV3NoDoorbell && w.queued==1);
        notify(W,1,7,0,1,1);
        assert(!peer.txV3NoDoorbell && w.queued==0 && g_live_mbufs==0);
        awdlCoexBaSendingAgg=awdlCoexData=false;
        awdlPeers[1]={}; awdlCoexAdded=false;
        puts("BA proof: verified actual parser/reclaim on v5 synthetic payload, wrap/FIFO, native peer and station controls, stale/malformed/retired rejected as evidence");
    }
    puts("U1-M2 TX/RX/BA/DMA/per-queue watchdog: passed (ASan/UBSan)");
    return 0;
}
""".replace("// EXTRACTED", extracted).replace("// MONITOR_BT_CASES", mon_bt_cases)

with tempfile.TemporaryDirectory(prefix="iwx-u1-m2-") as tmpdir:
    cpp = Path(tmpdir) / "test.cpp"
    exe = Path(tmpdir) / "test"
    cpp.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-I", str(root / "include"),
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        str(cpp), "-o", str(exe)
    ], check=True)
    subprocess.run([str(exe)], check=True)
