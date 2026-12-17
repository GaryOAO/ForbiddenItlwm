#!/usr/bin/env python3
"""Exercise production key recovery, gated setkey_task, bounded FW key slots, and 802.1X EBUSY handling.

Extracts real production functions from itlwm/hal_iwx/ItlIwx.cpp,
ForbiddenItlwm/AirportItlwmSkywalkInterface.cpp, and itl80211/openbsd/net80211/ieee80211_crypto.c
and runs them under ASan/UBSan.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
skywalk_src = (root / "ForbiddenItlwm/AirportItlwmSkywalkInterface.cpp").read_text()
crypto_src = (root / "itl80211/openbsd/net80211/ieee80211_crypto.c").read_text()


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
    extract_fn(iwx_src, "static inline uint16_t\niwx_pending_key_bit("),
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_alloc_gtk_slot("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_drain_setkey_q("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_remove_matching_setkey_q("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_clear_sta_keys("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_sta_igtk(") if "int ItlIwx::\niwx_set_sta_igtk(" in iwx_src else "int ItlIwx::iwx_set_sta_igtk(struct iwx_softc *, int, struct ieee80211_node *, struct ieee80211_key *, int) { return 0; }",
    extract_fn(iwx_src, "int ItlIwx::\niwx_install_key_sync("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_setkey_task("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_key("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_delete_key("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_rm_sta_cmd("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_rm_sta("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_deauth("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate_task("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_newstate("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_stop("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_notif_intr("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_activate("),
])

skywalk_fns = "\n\n".join([
    extract_fn(skywalk_src, "void AirportItlwmSkywalkInterface::setPTK("),
    extract_fn(skywalk_src, "void AirportItlwmSkywalkInterface::setGTK("),
])

crypto_fns = extract_fn(crypto_src, "void\nieee80211_crypto_clear_groupkeys(")

program = r"""
#define IWX_TEST_BA_EXTENDED 1
#define IWX_TEST_M4_PORT_SYNC 1
#define IWX_TEST_WCL_SCAN_UID 1
#include <sys/queue.h>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

using u_int = unsigned int;
using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using u_int32_t = uint32_t;
using u_int64_t = uint64_t;
using u_char = unsigned char;
using OSObject = void;
using IOReturn = int;
using mbuf_t = void *;

constexpr IOReturn kIOReturnSuccess = 0;

static std::vector<std::string> g_logs;
static void test_xylog(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_logs.emplace_back(buf);
}

#define XYLog(...) test_xylog(__VA_ARGS__)
#define DPRINTF(x) ((void)0)
#define DPRINTFN(n, x) ((void)0)
#define DEVNAME(sc) "iwx0"
#define KASSERT(cond, msg) assert(cond)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#ifndef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#endif
#ifndef NBBY
#define NBBY 8
#endif
#define isset(a, i) (((a)[(i) / NBBY] & (1U << ((i) % NBBY))) != 0)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define htole64(x) static_cast<uint64_t>(x)
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define LE_READ_6(p) ( \
    (uint64_t((p)[0]) << 0) | (uint64_t((p)[1]) << 8) | \
    (uint64_t((p)[2]) << 16) | (uint64_t((p)[3]) << 24) | \
    (uint64_t((p)[4]) << 32) | (uint64_t((p)[5]) << 40))
#define explicit_bzero(p, n) memset((p), 0, (n))
#define container_of(ptr, type, member) reinterpret_cast<type *>(reinterpret_cast<char *>(ptr) - offsetof(type, member))
#define splassert(x) ((void)0)
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)
#define IC2IFP(ic) (&(ic)->ic_if)

#define M_NOWAIT 1
#define M_ZERO 2
static void *kern_malloc(size_t len, int, int) { return calloc(1, len); }
#define malloc(len, type, flags) kern_malloc((len), (type), (flags))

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
    IEEE80211_CHAN_WIDTH_20_NOHT = 20,
    IEEE80211_M_STA = 1,
    IEEE80211_M_IBSS = 0,
    IEEE80211_M_MONITOR = 8,
    IEEE80211_KEY_GROUP = 0x00000001,
    IEEE80211_KEY_TX = 0x00000002,
    IEEE80211_KEY_IGTK = 0x00000004,
    IEEE80211_NODE_HT = 1 << 0,
    IEEE80211_NODE_QOS = 1 << 1,
    IEEE80211_NODE_HT_SGI20 = 1 << 2,
    IEEE80211_NODE_HT_SGI40 = 1 << 3,
    IEEE80211_NODE_VHT = 1 << 4,
    IEEE80211_NODE_VHT_SGI80 = 1 << 5,
    IEEE80211_NODE_VHT_SGI160 = 1 << 6,
    IEEE80211_NODE_HE = 1 << 7,
    IEEE80211_NODE_MFP = 1 << 8,
    IEEE80211_NODE_RSN_NEW_PTK = 1 << 9,
    IEEE80211_NODE_RXPROT = 1 << 10,
    IEEE80211_NODE_TXRXPROT = 1 << 11,
    IEEE80211_NODE_TXMGMTPROT = 1 << 12,
    IEEE80211_NODE_RXMGMTPROT = 1 << 13,
    IEEE80211_C_TX_M4_ACK_WAIT = 0x00400000,
    IEEE80211_PROTO_RSN = 1 << 0,
    IEEE80211_PROTO_WPA = 1 << 1,
    IEEE80211_F_BGSCAN = 1 << 0,
    IEEE80211_F_ASCAN = 1 << 1,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_BA_AGREED = 2,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    RNSA_SUPP_PTKDONE = 3,
    LINK_STATE_DOWN = 0,
    LINK_STATE_UP = 1,
    IFF_UP = 0x1,
    IFF_RUNNING = 0x40,
    DVACT_QUIESCE = 1,
    DVACT_RESUME = 2,
    DVACT_WAKEUP = 3,
    IWX_FLAG_SCANNING = 0x04,
    IWX_FLAG_MAC_ACTIVE = 0x08,
    IWX_FLAG_BINDING_ACTIVE = 0x10,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_TE_ACTIVE = 0x40,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_BGSCAN = 0x200,
    IWX_FLAG_TXFLUSH = 0x400,
    IWX_FLAG_PHY_ACTIVE = 0x1000,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_QID_MGMT = 2,
    IWX_LONG_GROUP = 0x1,
    IWX_DATA_PATH_GROUP = 0x5,
    IWX_PHY_CONTEXT_CMD = 0x08,
    IWX_SCD_QUEUE_CONFIG_CMD = 0x17,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_FW_CMD_VER_UNKNOWN = 99,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_MAX_BAID = 32,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_STATION_ID = 0,
    IWX_MONITOR_STA_ID = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_SF_UNINIT = 2,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 1,
    IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA = 2,
    IWX_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT = 68,
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_RX_MQ_RING_COUNT = 512,
    IWX_RFH_Q0_FRBDCB_WIDX_TRG = 0x100,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_ADD_STA_KEY = 0x17,
    IWX_REMOVE_STA = 0x19,
    IWX_MGMT_MCAST_KEY = 0x1f,
    IWX_ADD_STA_STATUS_MASK = 0xFF,
    IWX_ADD_STA_SUCCESS = 0x1,
    IWX_ADD_STA_MODIFY_NON_EXISTING_STA = 0x8,
    IWX_STA_KEY_MAX_DATA_KEY_NUM = 4,
    IWX_STA_KEY_FLG_NO_ENC = (0 << 0),
    IWX_STA_KEY_FLG_CCM = (2 << 0),
    IWX_STA_KEY_FLG_CMAC = (6 << 0),
    IWX_STA_KEY_FLG_WEP_KEY_MAP = (1 << 3),
    IWX_STA_KEY_FLG_KEYID_POS = 8,
    IWX_STA_KEY_FLG_KEYID_MSK = (3 << 8),
    IWX_STA_KEY_NOT_VALID = (1 << 11),
    IWX_STA_KEY_MULTICAST = (1 << 14),
    IWX_STA_KEY_MFP = (1 << 15),
    IWX_EVT_DRIVER_STOPPED = 5,
    IEEE80211_EVT_DRIVER_STOPPED = 5,
    IEEE80211_EVT_PORT_AUTHORIZED = 10,
};

enum iwx_txq_owner_state {
    IWX_TXQ_FREE = 0,
    IWX_TXQ_ACTIVE,
    IWX_TXQ_STOP_PENDING,
    IWX_TXQ_FLUSHING,
    IWX_TXQ_DISABLING,
    IWX_TXQ_RELEASED,
    IWX_TXQ_QUARANTINED,
};

static uint8_t etheranyaddr[6] = {};
struct task { const char *name = "t"; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static std::vector<task *> g_added_tasks;
static std::vector<task *> g_deleted_tasks;
static void task_set(task *, void (*)(void *), void *, const char *) {}
static bool task_add(taskq *, task *t) { g_added_tasks.push_back(t); return true; }
static bool task_del(taskq *, task *t) { g_deleted_tasks.push_back(t); return true; }

struct mbuf_list { int dummy = 0; };
#define MBUF_LIST_INITIALIZER() { 0 }

struct ieee80211_key {
    u_int8_t k_id;
    enum ieee80211_cipher k_cipher;
    u_int k_flags;
    u_int k_len;
    u_int64_t k_rsc[IEEE80211_NUM_TID];
    u_int64_t k_mgmt_rsc;
    u_int64_t k_tsc;
    u_int8_t k_key[32];
    void *k_priv;
};

struct ieee80211_channel { uint16_t ic_freq = 0; };
struct ieee80211_tx_ba { int ba_state = 0; };

struct ieee80211_node {
    uint8_t ni_macaddr[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t ni_bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT;
    uint32_t ni_flags = 0;
    uint32_t ni_rsn_supp_state = 0;
    u_int ni_rsnprotos = 0;
    enum ieee80211_cipher ni_rsncipher = IEEE80211_CIPHER_CCMP;
    enum ieee80211_cipher ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
    struct ieee80211_key ni_pairwise_key = {};
    u_int8_t ni_key_count = 0;
    int ni_port_valid = 0;
    int ni_assoc_fail = 0;
    uint32_t ni_assoc_gen = 0;
    uint32_t ni_m4_gen = 0;
    uint8_t ni_m4_acked = 0;
    uint8_t ni_m4_wait_ticks = 0;
    uint8_t ni_group_msg2_pending = 0;
    uint16_t ni_tx_key_pending_mask = 0;
    struct ieee80211_tx_ba ni_tx_ba[IEEE80211_NUM_TID] = {};
};

struct iwx_node {
    struct ieee80211_node in_ni;
    void *in_phyctxt = nullptr;
    uint8_t in_macaddr[6] = {};
};

struct _ifnet {
    void *if_softc = nullptr;
    const char *if_xname = "iwx0";
    unsigned if_flags = IFF_UP | IFF_RUNNING;
    int if_timer = 0;
    int if_snd = 0;
    void (*if_start)(struct _ifnet *) = nullptr;
};
static bool ifq_empty(int *q) { return *q == 0; }
static bool mq_empty(int *q) { return *q == 0; }

struct ieee80211com {
    struct _ifnet ic_if;
    int ic_mgtq = 0;
    void *ic_softc = nullptr;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = 0;
    int ic_opmode = IEEE80211_M_STA;
    enum ieee80211_cipher ic_rsngroupcipher = IEEE80211_CIPHER_NONE;
    int ic_igtk_kid = 4;
    struct ieee80211_key ic_nw_keys[IEEE80211_GROUP_NKID] = {};
    struct ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    struct ieee80211_node *ic_bss = nullptr;
    int (*ic_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
    int (*ic_set_key)(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) = nullptr;
    void (*ic_delete_key)(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) = nullptr;
    void (*ic_event_handler)(struct ieee80211com *, int, void *) = nullptr;
#ifdef AIRPORT_WCL
    bool ic_wcl_join_requested = false;
    u_int ic_wcl_join_channel = 0;
    u_int ic_wcl_scan_preempt = 0;
    bool ic_wcl_scan_requested = false;
    bool ic_wcl_scan_active = false;
    uint8_t ic_wcl_scan_ssid_length = 0;
#endif
};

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

struct iwx_rm_sta_cmd {
    uint8_t sta_id;
    uint8_t reserved[3];
} __attribute__((packed));

struct iwx_setkey_item {
    TAILQ_ENTRY(iwx_setkey_item) next;
    struct ieee80211_node *ni;
    struct ieee80211_key k;
    int gen;
    uint32_t assoc_gen;
    uint8_t is_delete;
};

struct iwx_diag_stats {
    uint64_t tx_completed_ok = 0;
    uint64_t tx_completed_fail = 0;
    uint64_t tx_postponed = 0;
    uint64_t tx_unknown_status = 0;
    uint64_t ba_notif_ok = 0;
    uint64_t ba_notif_fail = 0;
    uint32_t key_submitted = 0;
    uint32_t key_confirmed = 0;
    uint32_t key_failed = 0;
    uint32_t key_timeout = 0;
    uint32_t m4_acked_count = 0;
    uint32_t rekey_count = 0;
    uint16_t sta_tid_ba_mask = 0;
    uint32_t txq_quarantine = 0;
};

struct iwx_rx_data { int dummy = 0; };
struct iwx_rb_status { uint16_t closed_rb_num; };
struct iwx_rx_ring {
    void *stat = nullptr;
    int cur = 0;
    struct iwx_rx_data data[IWX_RX_MQ_RING_COUNT] = {};
};
struct iwx_tx_ring { int qid = IWX_INVALID_QUEUE; int ring_count = 0; int queued = 0; int cur = 0; int tail = 0; uint8_t tid = 0; };
struct iwx_rxba_data { uint8_t baid = 0xff; int tid = 0; };
struct iwx_phy_ctxt { int dummy = 0; };

struct iwx_softc {
    struct ieee80211com sc_ic;
    int (*sc_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
    struct task init_task = {"init"};
    struct task newstate_task = {"newstate"};
    enum ieee80211_state ns_nstate = IEEE80211_S_INIT;
    int ns_arg = -1;
    struct task ba_task = {"ba"};
    struct task mac_ctxt_task = {"mac_ctxt"};
    struct task chan_ctxt_task = {"chan_ctxt"};
    struct task setkey_task = {"setkey"};
    struct task awdl_start_task = {"awdl_start"};
    struct task port_auth_task = {"port_auth"};
    uint32_t port_auth_gen = 0, port_auth_assoc_gen = 0, port_auth_m4_gen = 0;
    int sc_sf_state = IWX_SF_UNINIT;
    TAILQ_HEAD(, iwx_setkey_item) sc_setkey_q;
    uint16_t sc_tid_disable_tx = 0xffff;
    uint16_t sc_tid_disable_tx_desired = 0xffff;
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {}; uint64_t sc_tvqm_alloc_seq = 0; uint32_t sc_sta_epoch = 0; int sc_awdl_rx_baid_gen = -1; uint8_t sc_awdl_rx_baid[16][8] = {};
    uint32_t sc_assoc_gen = 0;
    uint32_t sc_fw_key_table = 0;
    int8_t sc_gtk_key_offsets[IEEE80211_WEP_NKID + 1] = {-1, -1, -1, -1, -1};
    int sc_in_rx_intr = 0;
    struct iwx_diag_stats sc_diag;
    struct iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    struct iwx_rx_ring rxq;
    struct {
        uint16_t start_tidmask = 0;
        uint16_t stop_tidmask = 0;
        uint16_t stop_qid[IWX_MAX_TID_COUNT] = {}; uint64_t stop_epoch[IWX_MAX_TID_COUNT] = {};
        uint8_t lock_retries = 0;
        int lock_retry_to = 0;
    } ba_rx, ba_tx;
    static void timeout_del(int *) {}
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[17];
    struct iwx_rxba_data sc_rxba_data[IWX_MAX_BAID];
    struct iwx_phy_ctxt sc_phyctxt[1];
    struct taskq *sc_nswq = nullptr;
    struct { int refs = 1; } task_refs;
    struct { int uc_intr = 0; } sc_uc;
    int sc_init_complete = 0;
    int sc_system_stats_cleared = 0;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    uint8_t sc_enabled_capa[16] = {};
    int sc_flags = 0;
    int sc_generation = 1;
    int sc_rx_ba_sessions = 0;
    int first_data_qid = 1;
    int sc_tx_timer[16] = {};
#ifdef AIRPORT_WCL
    uint32_t sc_scan_uid = 0;
    uint32_t sc_wcl_scan_uid = 0;
    uint32_t sc_scan_next_uid = 0;
    uint32_t sc_scan_abort_uid = 0;
    uint8_t sc_scan_aborting = 0;
#endif
};
// ItlIwx.cpp's quarantine count and age (published with the station's queues).
static uint64_t itlTxqQuarantineSinceUS;
static void itlTxqQuarantined(struct iwx_softc *sc)
{
    sc->sc_diag.txq_quarantine++;
    if (!itlTxqQuarantineSinceUS)
        itlTxqQuarantineSinceUS = 1;
}

static int g_ieee80211_delete_key_calls = 0;
static int ieee80211_set_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) { return 0; }
static void ieee80211_delete_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *k) {
    ++g_ieee80211_delete_key_calls;
    if (k && k->k_priv) {
        std::free(k->k_priv);
        k->k_priv = nullptr;
    }
    if (k)
        explicit_bzero(k, sizeof(*k));
}
static int ieee80211_cipher_keylen(enum ieee80211_cipher c) {
    if (c == IEEE80211_CIPHER_CCMP) return 16;
    if (c == IEEE80211_CIPHER_TKIP) return 32;
    return 0;
}

static int g_link_state = LINK_STATE_DOWN;
static int g_link_up_calls = 0;
static int g_link_down_calls = 0;
static void ieee80211_set_link_state(struct ieee80211com *, int s) {
    g_link_state = s;
    if (s == LINK_STATE_UP) ++g_link_up_calls;
    else ++g_link_down_calls;
}

static int g_mgmt_deauth_calls = 0;
#define IEEE80211_SEND_MGMT(ic, ni, sub, reason) do { if ((sub) == IEEE80211_FC0_SUBTYPE_DEAUTH) ++g_mgmt_deauth_calls; } while (0)

struct NewstateCall { enum ieee80211_state state; int arg; };
static std::vector<NewstateCall> g_newstate_calls;
static int ieee80211_new_state(struct ieee80211com *ic, enum ieee80211_state nstate, int arg) {
    g_newstate_calls.push_back({nstate, arg});
    if (ic->ic_newstate)
        return ic->ic_newstate(ic, nstate, arg);
    return 0;
}

static int g_awdl_start_calls = 0;
static void timeout_del(int *) {}
static int g_delete_key_calls = 0;
static void tracked_delete_key(struct ieee80211com *ic, struct ieee80211_node *ni, struct ieee80211_key *k);

static void ieee80211_stop_ampdu_tx(struct ieee80211com *, struct ieee80211_node *, int) {}
static void ieee80211_ba_del(struct ieee80211_node *) {}
static int ieee80211_send_group_msg2(struct ieee80211com *, struct ieee80211_node *, const struct ieee80211_key *) { return 0; }
static void ieee80211_delba_request(struct ieee80211com *, struct ieee80211_node *, int, int, int) {}
static void ifq_clr_oactive(int *) {}
static void ifq_flush(int *) {}
static void itlFwNoteRestart(int) {}
static void IWX_WRITE(struct iwx_softc *, uint32_t, uint32_t) {}
static void awdlCoexPublish() {}
static void awdlPeerHoldFree(unsigned) {}
static void awdlUmiInFlightDone(bool) {}

static bool awdlRx = false;
static uint32_t awdlCoexStationTransitionNext = 0;
static uint32_t awdlCoexStationTransitionOwner = 0;
static int awdlCoexStationTransitionGen = -1;
static int awdlCoexStationReadyGen = -1;
static bool awdlCoexAdded = false;
static int awdlCoexGeneration = -1;
static bool awdlCoexMultiActive = false;
static int awdlCoexAddingGen = -1;
static bool awdlCoexTxStaAdded = false;
static int awdlCoexRemovingGen = -1;
static int awdlCoexTxSettingUpGen = -1;
static int awdlCoexBrokenGeneration = -1;
static bool awdlCoexProbe = false;
static bool awdlCoexWant = false;
static int awdlCh6TxQueue = -1;
static bool awdlCh6TxStaAdded = false;
static bool awdlCh6TxSending = false;
static uint64_t awdlCh6TxTplUS = 0;
static int awdlCoexQueue = -1;
static bool awdlCoexInFlight = false;
static int awdlCoexPendingSlot = -1;
static int awdlCoexOrphanQueue = -1;
static int awdlCoexOrphanGen = -1;
static int awdlBaTxQueue = -1;
static uint32_t awdlBaTids;   // the monitor peer's receive sessions (awdlRxBaDropAll)
static bool awdlSchedCh6Added = false;
static bool awdlSchedHandleAdded = false;
static bool awdlSchedSpActive = false;
static bool awdlSchedSpAwaitStart = false;
static bool awdlBaStationAdded = false;
static int awdlBaGeneration = 0;
static int awdlBaResponseLength = 0;
static bool awdlBaPeerAccepted = false;
static bool awdlBaFilterOff = false;
namespace ItlAWDL {
constexpr unsigned kMaxPeerSlots = 8;
struct BaFilterState {};
}
static ItlAWDL::BaFilterState awdlBaFilter;
static int awdlBaTxState = 0;
static constexpr int kBaTxOff = 0;
static constexpr int kCoexBaTxOff = 0;
static int awdlBaTxQueue_unused = 0;
static uint64_t awdlBaTxLastAskUS = 0;
static int awdlBaTxAsks = 0;
static uint64_t awdlBaTxRestUntilUS = 0;
static uint32_t awdlBaTxToken = 0;
static constexpr uint8_t kAwdlBaStationId = 3;
static struct { int txQueue; bool added; int txState; } awdlPeers[8] = {};

struct WorkLoop {
    bool in_gate = true;
    bool inGate() { return in_gate; }
};
struct CommandGate {
    WorkLoop *wl = nullptr;
    int run_action_calls = 0;
    std::function<void()> pre_action_hook;
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       void *arg0 = nullptr, void *arg1 = nullptr,
                       void *arg2 = nullptr, void *arg3 = nullptr) {
        ++run_action_calls;
        bool prev = wl->in_gate;
        wl->in_gate = true;
        if (pre_action_hook) {
            auto h = pre_action_hook;
            pre_action_hook = nullptr;
            h();
        }
        IOReturn r = fn(nullptr, arg0, arg1, arg2, arg3);
        wl->in_gate = prev;
        return r;
    }
    void commandWakeup(void *) {}
};

static std::function<void(struct iwx_softc *, struct mbuf_list *)> g_if_input_hook;
static void if_input(struct _ifnet *ifp, struct mbuf_list *ml) {
    if (g_if_input_hook) {
        auto *sc = static_cast<struct iwx_softc *>(ifp->if_softc);
        g_if_input_hook(sc, ml);
    }
}

struct RecordedKeyCmd {
    struct iwx_add_sta_key_cmd cmd;
    bool is_delete;
    bool in_gate;
};
static std::vector<RecordedKeyCmd> g_key_cmds;
static std::vector<uint32_t> g_async_cmds;
static int g_rm_sta_calls = 0;
static int g_stop_device_calls = 0;
static int g_next_cmd_err = 0;
static uint32_t g_next_cmd_status = IWX_ADD_STA_SUCCESS;
static std::function<void(struct iwx_softc *)> g_mid_cmd_hook;

class ItlIwx {
public:
    struct iwx_softc com;
    WorkLoop wl;
    CommandGate gate;
#ifndef AIRPORT_WCL
    struct {
        bool draining = false;
        bool busy() const { return false; }
        void reset(int) {}
    } nativeScan;
    bool nativeNormalScanInFlight = false;
    bool nativeScanSubmitting = false;
    bool nativeDeferredState = false;
    enum ieee80211_state nativeNextState = IEEE80211_S_INIT;
    int nativeNextArg = -1;
    int pollNativeScan(bool) { return 0; }
#endif
    ItlIwx() {
        gate.wl = &wl;
        TAILQ_INIT(&com.sc_setkey_q);
        com.sc_ic.ic_softc = &com;
        com.sc_ic.ic_if.if_softc = &com;
    }

    WorkLoop *getMainWorkLoop() { return &wl; }
    CommandGate *getMainCommandGate() { return &gate; }

    static uint8_t iwx_pending_key_bit_unused();
    uint8_t iwx_alloc_gtk_slot(struct iwx_softc *, uint8_t, int8_t *);
    void iwx_drain_setkey_q(struct iwx_softc *);
    void iwx_remove_matching_setkey_q(struct iwx_softc *, const struct iwx_setkey_item *);
    void iwx_clear_sta_keys(struct iwx_softc *, struct iwx_node *);
    int iwx_set_sta_igtk(struct iwx_softc *, int, struct ieee80211_node *, struct ieee80211_key *, int);
    int iwx_install_key_sync(struct iwx_softc *, const struct iwx_setkey_item *);
    static void iwx_setkey_task(void *);
    static int iwx_set_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *);
    static void iwx_delete_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *);
    int iwx_rm_sta_cmd(struct iwx_softc *, struct iwx_node *);
    int iwx_rm_sta(struct iwx_softc *, struct iwx_node *);
    int iwx_deauth(struct iwx_softc *);
    int iwx_set_pslevel(struct iwx_softc *, int, int, int) { return 0; }
    int iwx_effective_pslevel(struct iwx_softc *) { return 0; }
    static bool awdlCoexDemandAllowed(const struct iwx_softc *) { return true; }
    void awdlCoexScheduleStart(struct iwx_softc *) { ++g_awdl_start_calls; }
    void iwx_try_promote_port_on_run(struct iwx_softc *) {}
    static void iwx_newstate_task(void *);
    static int iwx_newstate(struct ieee80211com *, enum ieee80211_state, int);
    void iwx_stop(struct _ifnet *);
    void iwx_notif_intr(struct iwx_softc *);
    int iwx_activate(struct iwx_softc *, int);

    void iwx_add_task(struct iwx_softc *sc, struct taskq *tq, struct task *t) {
        if (!(sc->sc_flags & IWX_FLAG_SHUTDOWN))
            task_add(tq, t);
    }
    void iwx_del_task(struct iwx_softc *, struct taskq *tq, struct task *t) {
        task_del(tq, t);
    }
    void iwx_rx_pkt(struct iwx_softc *, struct iwx_rx_data *, struct mbuf_list *) {}

    int iwx_send_cmd_pdu(struct iwx_softc *, uint32_t id, uint32_t flags, uint16_t len, const void *data) {
        g_async_cmds.push_back(id);
        if (id == IWX_ADD_STA_KEY && len == sizeof(iwx_add_sta_key_cmd)) {
            RecordedKeyCmd rec{};
            memcpy(&rec.cmd, data, sizeof(rec.cmd));
            rec.is_delete = (le16toh(rec.cmd.common.key_flags) & IWX_STA_KEY_NOT_VALID) != 0;
            rec.in_gate = wl.inGate();
            g_key_cmds.push_back(rec);
        } else if (id == IWX_REMOVE_STA) {
            ++g_rm_sta_calls;
        }
        return 0;
    }

    int iwx_send_cmd_pdu_status(struct iwx_softc *sc, uint32_t id, uint16_t len, const void *data, uint32_t *status) {
        assert(wl.inGate());
        if (id == IWX_ADD_STA_KEY && len == sizeof(iwx_add_sta_key_cmd)) {
            RecordedKeyCmd rec{};
            memcpy(&rec.cmd, data, sizeof(rec.cmd));
            rec.is_delete = (le16toh(rec.cmd.common.key_flags) & IWX_STA_KEY_NOT_VALID) != 0;
            rec.in_gate = wl.inGate();
            g_key_cmds.push_back(rec);
        }
        if (g_mid_cmd_hook) {
            auto hook = g_mid_cmd_hook;
            g_mid_cmd_hook = nullptr;
            hook(sc);
        }
        *status = g_next_cmd_status;
        return g_next_cmd_err;
    }

    void iwx_leave_bss(struct iwx_softc *) {}
    void iwx_stop_device(struct iwx_softc *) { ++g_stop_device_calls; }
    void iwx_reset_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) { r->queued = r->cur = r->tail = 0; }
    void iwx_clear_oactive(struct iwx_softc *, struct iwx_tx_ring *) {}
    void iwx_free_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) { r->qid = IWX_INVALID_QUEUE; r->ring_count = 0; }
    void iwx_clear_reorder_buffer(struct iwx_softc *, struct iwx_rxba_data *) {}
    int iwx_flush_sta(struct iwx_softc *, struct iwx_node *) { return 0; }
    void iwx_unprotect_session(struct iwx_softc *, struct iwx_node *) {}
    int iwx_cancel_session_protection(struct iwx_softc *, struct iwx_node *) { return 0; }
    int iwx_binding_cmd(struct iwx_softc *, struct iwx_node *, uint32_t) { return 0; }
    int iwx_mac_ctxt_cmd(struct iwx_softc *, struct iwx_node *, uint32_t, int) { return 0; }
    int iwx_phy_ctxt_update(struct iwx_softc *, struct iwx_phy_ctxt *, struct ieee80211_channel *, uint8_t, uint8_t, uint32_t) { return 0; }
    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t, uint8_t) { return 3; }
    int iwx_disable_mgmt_queue(struct iwx_softc *) { return 0; }
    int iwx_disable_txq(struct iwx_softc *, int, int, uint8_t) { return 0; }
    int awdlRxBaDropAll(struct iwx_softc *, uint8_t, uint8_t) { return 0; }
    int iwx_phy_ctxt_cmd(struct iwx_softc *, struct iwx_phy_ctxt *, uint8_t, uint8_t, uint32_t, uint32_t) { return 0; }
    int awdlSchedSpCancel(struct iwx_softc *) { return 0; }
    int awdlCoexListener(struct iwx_softc *, bool) { return 0; }
    int iwx_run_stop(struct iwx_softc *) { return 0; }
    int iwx_scan_abort(struct iwx_softc *) { return 0; }
    int iwx_scan(struct iwx_softc *) { return 0; }
    int iwx_auth(struct iwx_softc *) { return 0; }
    int iwx_rs_init(struct iwx_softc *, struct iwx_node *, bool) { return 0; }
    int iwx_run(struct iwx_softc *) { return 0; }
    int iwx_resume(struct iwx_softc *) { return 0; }
    int iwx_set_hw_ready(struct iwx_softc *) { return 0; }
};

class HalService {
    struct ieee80211com *ic_;
public:
    explicit HalService(struct ieee80211com *ic) : ic_(ic) {}
    struct ieee80211com *get80211Controller() { return ic_; }
};

class AirportItlwmSkywalkInterface {
    HalService *fHalService;
public:
    explicit AirportItlwmSkywalkInterface(HalService *h) : fHalService(h) {}
    void setPTK(const u_int8_t *key, size_t key_len);
    void setGTK(const u_int8_t *gtk, size_t key_len, u_int8_t kid, u_int8_t *rsc);
    void startDhcpGraceWindow() {}
#ifdef AIRPORT_WCL
    void notifyWCLPortAuthorized(bool) {}
#endif
};

""" + crypto_fns + "\n\n" + iwx_fns + "\n\n" + skywalk_fns + r"""

static void tracked_delete_key(struct ieee80211com *ic, struct ieee80211_node *ni, struct ieee80211_key *k) {
    ++g_delete_key_calls;
    ItlIwx::iwx_delete_key(ic, ni, k);
}

static int mock_sc_newstate(struct ieee80211com *ic, enum ieee80211_state nstate, int) {
    ic->ic_state = nstate;
    if (nstate == IEEE80211_S_INIT || nstate == IEEE80211_S_SCAN) {
        ieee80211_set_link_state(ic, LINK_STATE_DOWN);
        ieee80211_crypto_clear_groupkeys(ic);
    }
    return 0;
}

static void reset_driver(ItlIwx &drv, iwx_node &bss) {
    g_logs.clear();
    g_added_tasks.clear();
    g_deleted_tasks.clear();
    g_key_cmds.clear();
    g_async_cmds.clear();
    g_newstate_calls.clear();
    g_if_input_hook = nullptr;
    g_mid_cmd_hook = nullptr;
    g_rm_sta_calls = 0;
    g_awdl_start_calls = 0;
    g_stop_device_calls = 0;
    g_delete_key_calls = 0;
    g_link_state = LINK_STATE_DOWN;
    g_link_up_calls = 0;
    g_link_down_calls = 0;
    g_mgmt_deauth_calls = 0;
    g_next_cmd_err = 0;
    g_next_cmd_status = IWX_ADD_STA_SUCCESS;

    drv.iwx_drain_setkey_q(&drv.com);
    drv.com = iwx_softc{};
    TAILQ_INIT(&drv.com.sc_setkey_q);
    for (int i = 0; i < int(nitems(drv.com.sc_gtk_key_offsets)); ++i)
        drv.com.sc_gtk_key_offsets[i] = -1;
    bss = iwx_node{};
    bss.in_ni.ni_rsncipher = IEEE80211_CIPHER_CCMP;
    bss.in_ni.ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;

    auto *ic = &drv.com.sc_ic;
    ic->ic_softc = &drv.com;
    ic->ic_if.if_softc = &drv.com;
    ic->ic_bss = &bss.in_ni;
    ic->ic_state = IEEE80211_S_RUN;
    ic->ic_opmode = IEEE80211_M_STA;
    ic->ic_set_key = ItlIwx::iwx_set_key;
    ic->ic_delete_key = tracked_delete_key;
    ic->ic_newstate = ItlIwx::iwx_newstate;
    drv.com.sc_newstate = mock_sc_newstate;
    drv.com.ns_nstate = IEEE80211_S_RUN;
    drv.com.sc_flags = IWX_FLAG_STA_ACTIVE | IWX_FLAG_MAC_ACTIVE | IWX_FLAG_BINDING_ACTIVE;
    drv.com.sc_generation = 1;
    drv.com.sc_assoc_gen = 1;
    bss.in_ni.ni_assoc_gen = 1;
    drv.wl.in_gate = true;
    drv.gate.run_action_calls = 0;
}

static ieee80211_key make_ccmp_key(uint8_t id, bool group, uint8_t seed, uint64_t rsc = 0x112233445566ULL, uint64_t tsc = 0x010203040506ULL) {
    ieee80211_key k{};
    k.k_id = id;
    k.k_cipher = IEEE80211_CIPHER_CCMP;
    k.k_flags = group ? IEEE80211_KEY_GROUP : 0;
    k.k_len = 16;
    k.k_rsc[0] = rsc;
    k.k_tsc = tsc;
    for (int i = 0; i < 16; ++i)
        k.k_key[i] = uint8_t(seed + i);
    return k;
}

int main() {
    ItlIwx drv;
    iwx_node bss;
    auto *sc = &drv.com;
    auto *ic = &sc->sc_ic;

    // -----------------------------------------------------------------------
    // Test 1: sc_in_rx_intr via iwx_notif_intr -> EBUSY + dedupe + gated setkey_task
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        // Reject when STA inactive / HW_ERR / SHUTDOWN / wrong state.
        sc->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        auto ptk = make_ccmp_key(0, false, 0x10);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == ENXIO);
        assert(sc->sc_diag.key_failed == 1);
        sc->sc_flags |= IWX_FLAG_STA_ACTIVE;

        sc->sc_flags |= IWX_FLAG_HW_ERR;
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == ENXIO);
        assert(sc->sc_diag.key_failed == 2);
        sc->sc_flags &= ~IWX_FLAG_HW_ERR;

        sc->ns_nstate = IEEE80211_S_SCAN;
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == ENXIO);
        assert(sc->sc_diag.key_failed == 3);
        sc->ns_nstate = IEEE80211_S_RUN;

        // Simulate iwx_notif_intr delivering RX packets + calling if_input.
        uint16_t rb_stat = 1;
        sc->rxq.stat = &rb_stat;
        sc->rxq.cur = 0;
        g_if_input_hook = [&](struct iwx_softc *s, struct mbuf_list *) {
            assert(s->sc_in_rx_intr == 1);
            auto k_ptk1 = make_ccmp_key(0, false, 0x11, 0xabcdef012345ULL, 0x77);
            auto k_ptk2 = make_ccmp_key(0, false, 0x22, 0x123456789abcULL, 0x88);
            auto k_gtk = make_ccmp_key(1, true, 0x33, 0x060504030201ULL, 0x99);
            assert(ItlIwx::iwx_set_key(&s->sc_ic, &bss.in_ni, &k_ptk1) == EBUSY);
            // Update/dedupe same PTK in queue.
            assert(ItlIwx::iwx_set_key(&s->sc_ic, &bss.in_ni, &k_ptk2) == EBUSY);
            assert(ItlIwx::iwx_set_key(&s->sc_ic, &bss.in_ni, &k_gtk) == EBUSY);
            // Both PTK (bit 4) and GTK kid 1 (bit 1) pending.
            assert((bss.in_ni.ni_tx_key_pending_mask & ((1U << 4) | (1U << 1))) == ((1U << 4) | (1U << 1)));
        };
        drv.iwx_notif_intr(sc);
        assert(sc->sc_in_rx_intr == 0);
        assert(sc->sc_diag.key_submitted == 3);
        assert(!g_added_tasks.empty());

        // Count queued items: dedupe kept PTK + GTK = 2 items.
        int qcount = 0;
        struct iwx_setkey_item *it;
        TAILQ_FOREACH(it, &sc->sc_setkey_q, next) { ++qcount; }
        assert(qcount == 2);

        // Execute setkey_task from OUTSIDE workloop gate -> must trampoline via runAction!
        drv.wl.in_gate = false;
        bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT | IEEE80211_NODE_MFP;
        ItlIwx::iwx_setkey_task(sc);
        assert(drv.gate.run_action_calls == 1);
        assert(drv.wl.in_gate == false);
        drv.wl.in_gate = true;

        assert(TAILQ_EMPTY(&sc->sc_setkey_q));
        assert(sc->sc_diag.key_confirmed == 2);
        assert(g_key_cmds.size() == 2);
        assert(g_key_cmds[0].in_gate && g_key_cmds[1].in_gate);
        // Verify deduped PTK (0x22..) was installed in slot 0 with LE RSC/TSC and MFP flag.
        assert(g_key_cmds[0].cmd.common.key_offset == 0);
        assert(g_key_cmds[0].cmd.common.key[0] == 0x22);
        assert(le16toh(g_key_cmds[0].cmd.common.key_flags) & IWX_STA_KEY_MFP);
        uint64_t rsc_got = 0;
        memcpy(&rsc_got, g_key_cmds[0].cmd.common.rx_secur_seq_cnt, sizeof(rsc_got));
        assert(rsc_got == htole64(0x123456789abcULL));
        assert(g_key_cmds[0].cmd.transmit_seq_cnt == htole64(0x88ULL));
        // GTK kid 1 installed in slot 1, port opened!
        assert(g_key_cmds[1].cmd.common.key_offset == 1);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(bss.in_ni.ni_port_valid == 1);
        assert(g_link_state == LINK_STATE_UP);
    }

    // -----------------------------------------------------------------------
    // Test 2: Generation / assoc_gen / DVACT_QUIESCE / RUN->SCAN cancellation mid-sleep
    // -----------------------------------------------------------------------
    // 2a: sc_generation changes mid-sleep
    reset_driver(drv, bss);
    {
        sc->sc_in_rx_intr = 1;
        auto ptk = make_ccmp_key(0, false, 0x41);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == EBUSY);
        sc->sc_in_rx_intr = 0;
        g_mid_cmd_hook = [&](struct iwx_softc *s) {
            s->sc_generation++;
            s->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        };
        ItlIwx::iwx_setkey_task(sc);
        assert(sc->sc_diag.key_confirmed == 0);
        assert(sc->sc_diag.key_failed == 0);
        assert(sc->sc_fw_key_table == 0);
        assert(bss.in_ni.ni_port_valid == 0);
    }
    // 2b: RUN -> SCAN (iwx_newstate) increments sc_assoc_gen mid-sleep
    reset_driver(drv, bss);
    {
        sc->sc_in_rx_intr = 1;
        auto ptk = make_ccmp_key(0, false, 0x42);
        auto gtk = make_ccmp_key(0, true, 0x43);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == EBUSY);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk) == EBUSY);
        sc->sc_in_rx_intr = 0;
        uint32_t old_assoc_gen = sc->sc_assoc_gen;
        g_mid_cmd_hook = [&](struct iwx_softc *s) {
            ItlIwx::iwx_newstate(&s->sc_ic, IEEE80211_S_SCAN, -1);
        };
        ItlIwx::iwx_setkey_task(sc);
        assert(sc->sc_assoc_gen > old_assoc_gen);
        assert(sc->sc_diag.key_confirmed == 0);
        assert(sc->sc_diag.key_failed == 0);
        assert(sc->sc_fw_key_table == 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(TAILQ_EMPTY(&sc->sc_setkey_q));
    }
    // 2c: DVACT_QUIESCE cancels setkey_task & drains queue
    reset_driver(drv, bss);
    {
        sc->sc_in_rx_intr = 1;
        auto ptk = make_ccmp_key(0, false, 0x44);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == EBUSY);
        sc->sc_in_rx_intr = 0;
        int gen_before = sc->sc_generation;
        uint32_t assoc_before = sc->sc_assoc_gen;
        drv.iwx_activate(sc, DVACT_QUIESCE);
        assert(sc->sc_generation > gen_before);
        assert(sc->sc_assoc_gen > assoc_before);
        assert(TAILQ_EMPTY(&sc->sc_setkey_q));
        assert(g_stop_device_calls == 1);
    }
    // 2d: SCAN -> AUTH and AUTH -> ASSOC bump sc_assoc_gen + ni_assoc_gen
    reset_driver(drv, bss);
    {
        ic->ic_state = IEEE80211_S_SCAN;
        sc->ns_nstate = IEEE80211_S_SCAN;
        uint32_t g0 = sc->sc_assoc_gen;
        ItlIwx::iwx_newstate(ic, IEEE80211_S_AUTH, 0);
        assert(sc->sc_assoc_gen == g0 + 1);
        assert(bss.in_ni.ni_assoc_gen == sc->sc_assoc_gen);
        ic->ic_state = IEEE80211_S_AUTH;
        ItlIwx::iwx_newstate(ic, IEEE80211_S_ASSOC, 0);
        assert(sc->sc_assoc_gen == g0 + 2);
        assert(bss.in_ni.ni_assoc_gen == sc->sc_assoc_gen);
    }
    // 2e: Duplicate PTK arrives while first PTK is mid-sleep -> pending bit stays set until second completes
    reset_driver(drv, bss);
    {
        sc->sc_in_rx_intr = 1;
        auto ptk1 = make_ccmp_key(0, false, 0x51);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk1) == EBUSY);
        sc->sc_in_rx_intr = 0;
        bool checked_pending = false;
        g_mid_cmd_hook = [&](struct iwx_softc *s) {
            s->sc_in_rx_intr = 1;
            auto ptk2 = make_ccmp_key(0, false, 0x52);
            assert(ItlIwx::iwx_set_key(&s->sc_ic, &bss.in_ni, &ptk2) == EBUSY);
            s->sc_in_rx_intr = 0;
            checked_pending = true;
        };
        bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT;
        ItlIwx::iwx_setkey_task(sc);
        assert(checked_pending);
        assert(sc->sc_diag.key_confirmed == 2);
        assert(g_key_cmds.size() == 2);
        assert(g_key_cmds[1].cmd.common.key[0] == 0x52);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
    }

    // -----------------------------------------------------------------------
    // Test 3: iwx_deauth (iwx_rm_sta) & iwx_stop clear keys without calling ic_delete_key,
    //         and re-association with identical GTK re-uploads GTK cleanly
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        auto ptk = make_ccmp_key(0, false, 0x61);
        auto gtk = make_ccmp_key(1, true, 0x62);
        bss.in_ni.ni_pairwise_key = ptk;
        ic->ic_nw_keys[1] = gtk;
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == 0);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk) == 0);
        assert(sc->sc_fw_key_table == 0x3);
        assert(sc->sc_gtk_key_offsets[1] == 1);
        g_key_cmds.clear();

        // RUN -> SCAN via iwx_newstate_task -> iwx_deauth -> iwx_rm_sta -> sc_newstate(SCAN) -> clear_groupkeys
        sc->ns_nstate = IEEE80211_S_SCAN;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_rm_sta_calls == 1);
        assert(g_delete_key_calls == 0);
        assert(g_key_cmds.empty());
        assert(sc->sc_fw_key_table == 0);
        assert(sc->sc_gtk_key_offsets[1] == -1);
        assert(ic->ic_nw_keys[1].k_cipher == IEEE80211_CIPHER_NONE);
        assert(bss.in_ni.ni_pairwise_key.k_cipher == IEEE80211_CIPHER_NONE);

        // Re-associate with IDENTICAL GTK via setGTK -> must re-upload!
        sc->sc_flags |= IWX_FLAG_STA_ACTIVE;
        ic->ic_state = IEEE80211_S_RUN;
        sc->ns_nstate = IEEE80211_S_RUN;
        HalService hal(ic);
        AirportItlwmSkywalkInterface iface(&hal);
        uint8_t rsc[6] = {1, 2, 3, 4, 5, 6};
        iface.setPTK(ptk.k_key, ptk.k_len);
        iface.setGTK(gtk.k_key, gtk.k_len, 1, rsc);
        assert(g_key_cmds.size() == 2);
        assert(sc->sc_fw_key_table == 0x3);
        assert(sc->sc_gtk_key_offsets[1] == 1);

        // Now test iwx_stop path: must clear all keys and NOT call ic_delete_key after stop_device.
        g_key_cmds.clear();
        g_delete_key_calls = 0;
        drv.iwx_stop(&ic->ic_if);
        assert(g_stop_device_calls == 1);
        assert(g_delete_key_calls == 0);
        assert(g_key_cmds.empty());
        assert(sc->sc_fw_key_table == 0);
        for (int i = 0; i < 5; ++i)
            assert(sc->sc_gtk_key_offsets[i] == -1);
        assert(ic->ic_nw_keys[1].k_cipher == IEEE80211_CIPHER_NONE);
        assert(bss.in_ni.ni_pairwise_key.k_cipher == IEEE80211_CIPHER_NONE);
    }

    // -----------------------------------------------------------------------
    // Test 4: GTK kid == 0 uses FW slot 1..3 (never 0) & GTK rekey keeps old slot until new succeeds
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        auto ptk = make_ccmp_key(0, false, 0x70);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == 0);
        assert(g_key_cmds.back().cmd.common.key_offset == 0);

        auto gtk0 = make_ccmp_key(0, true, 0x71);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk0) == 0);
        assert(g_key_cmds.back().cmd.common.key_offset == 1);
        assert(sc->sc_gtk_key_offsets[0] == 1);
        assert(sc->sc_fw_key_table == 0x3); // slots 0 and 1

        auto gtk1 = make_ccmp_key(1, true, 0x72);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk1) == 0);
        assert(g_key_cmds.back().cmd.common.key_offset == 2);
        assert(sc->sc_gtk_key_offsets[1] == 2);
        assert(sc->sc_fw_key_table == 0x7); // slots 0, 1, 2

        // Rekey GTK kid 0, but FW fails the new install -> old slot 1 MUST stay alive!
        g_key_cmds.clear();
        g_next_cmd_err = 0;
        g_next_cmd_status = IWX_ADD_STA_MODIFY_NON_EXISTING_STA;
        auto gtk0_fail = make_ccmp_key(0, true, 0x73);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk0_fail) == EIO);
        assert(g_key_cmds.size() == 1);
        assert(g_key_cmds[0].cmd.common.key_offset == 3); // tried new slot 3
        assert(sc->sc_gtk_key_offsets[0] == 1); // old slot 1 still preserved!
        assert(sc->sc_fw_key_table == 0x7); // old slot 1 still active!

        // Rekey GTK kid 0 with success -> installs into slot 3 FIRST, then deletes old slot 1!
        g_key_cmds.clear();
        g_next_cmd_status = IWX_ADD_STA_SUCCESS;
        auto gtk0_new = make_ccmp_key(0, true, 0x74);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk0_new) == 0);
        assert(g_key_cmds.size() == 2);
        assert(!g_key_cmds[0].is_delete && g_key_cmds[0].cmd.common.key_offset == 3);
        assert(g_key_cmds[1].is_delete && g_key_cmds[1].cmd.common.key_offset == 1);
        assert(sc->sc_gtk_key_offsets[0] == 3);
        assert(sc->sc_fw_key_table == ((1U << 0) | (1U << 2) | (1U << 3)));
        assert(sc->sc_diag.rekey_count == 1);

        // Delete GTK kid 0 while STA active -> deletes stored offset 3.
        g_key_cmds.clear();
        ItlIwx::iwx_delete_key(ic, &bss.in_ni, &gtk0_new);
        assert(g_key_cmds.size() == 1);
        assert(g_key_cmds[0].is_delete && g_key_cmds[0].cmd.common.key_offset == 3);
        assert(sc->sc_gtk_key_offsets[0] == -1);
        assert(sc->sc_fw_key_table == ((1U << 0) | (1U << 2)));
    }

    // -----------------------------------------------------------------------
    // Test 5: ADD_STA_KEY rejection / timeout fast-fail recovery
    // -----------------------------------------------------------------------
    // 5a: Status rejection
    reset_driver(drv, bss);
    {
        sc->sc_in_rx_intr = 1;
        auto ptk = make_ccmp_key(0, false, 0x81);
        auto gtk = make_ccmp_key(1, true, 0x82);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == EBUSY);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &gtk) == EBUSY);
        sc->sc_in_rx_intr = 0;
        g_next_cmd_status = IWX_ADD_STA_MODIFY_NON_EXISTING_STA;
        ItlIwx::iwx_setkey_task(sc);
        assert(sc->sc_diag.key_failed == 1);
        assert(sc->sc_diag.key_timeout == 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(TAILQ_EMPTY(&sc->sc_setkey_q));
        assert(g_mgmt_deauth_calls == 1);
        assert(g_newstate_calls.size() == 1);
        assert(g_newstate_calls[0].state == IEEE80211_S_SCAN);
        assert(g_newstate_calls[0].arg == IEEE80211_REASON_AUTH_LEAVE);
    }
    // 5b: Timeout (ETIMEDOUT and EWOULDBLOCK)
    for (int timeout_err : {ETIMEDOUT, EWOULDBLOCK}) {
        reset_driver(drv, bss);
        sc->sc_in_rx_intr = 1;
        auto ptk = make_ccmp_key(0, false, 0x83);
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == EBUSY);
        sc->sc_in_rx_intr = 0;
        g_next_cmd_err = timeout_err;
        ItlIwx::iwx_setkey_task(sc);
        assert(sc->sc_diag.key_timeout == 1);
        assert(sc->sc_diag.key_failed == 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(g_mgmt_deauth_calls == 1);
        assert(g_newstate_calls.size() == 1 && g_newstate_calls[0].state == IEEE80211_S_SCAN);
    }

    // -----------------------------------------------------------------------
    // Test 6: 802.1X setPTK / setGTK EBUSY handling without false failure logs
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        ic->ic_caps |= IEEE80211_C_TX_M4_ACK_WAIT; // Even with M4 wait enabled (802.1X has ni_m4_gen == 0)
        HalService hal(ic);
        AirportItlwmSkywalkInterface iface(&hal);
        uint8_t ptk_bytes[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        uint8_t gtk_bytes[16] = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
        uint8_t rsc[6] = {1,0,0,0,0,0};

        // Both setPTK and setGTK hit sc_in_rx_intr == 1 -> EBUSY.
        sc->sc_in_rx_intr = 1;
        iface.setPTK(ptk_bytes, sizeof(ptk_bytes));
        assert((bss.in_ni.ni_tx_key_pending_mask & (1U << 4)) != 0);
        assert(!(bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT));
        assert(bss.in_ni.ni_flags & IEEE80211_NODE_RXPROT);
        assert(bss.in_ni.ni_port_valid == 0);

        // If setkey_task finishes PTK before setGTK is even called, port MUST stay closed!
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(!(bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT));
        assert(g_link_up_calls == 0);

        // Now setGTK returns EBUSY -> still deferred until setkey_task completes GTK!
        sc->sc_in_rx_intr = 1;
        iface.setGTK(gtk_bytes, sizeof(gtk_bytes), 2, rsc);
        assert((bss.in_ni.ni_tx_key_pending_mask & (1U << 2)) != 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(!(bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT));
        assert(g_link_up_calls == 0);
        sc->sc_in_rx_intr = 0;

        // Verify no false "failed" logs were emitted.
        for (const auto &line : g_logs) {
            assert(line.find("failed") == std::string::npos);
        }

        // Complete setkey_task for GTK -> promotes TXRXPROT, ni_port_valid = 1, LINK_STATE_UP!
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert((bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT) != 0);
        assert(bss.in_ni.ni_port_valid == 1);
        assert(g_link_state == LINK_STATE_UP);
        assert(g_link_up_calls == 1);
        assert(ic->ic_rsngroupcipher == IEEE80211_CIPHER_CCMP);
    }
    // 6b: setPTK EBUSY + setGTK synchronous 0 -> setGTK defers port promotion until setkey_task finishes PTK!
    reset_driver(drv, bss);
    {
        HalService hal(ic);
        AirportItlwmSkywalkInterface iface(&hal);
        uint8_t ptk_bytes[16] = {9,9,9,9,9,9,9,9,9,9,9,9,9,9,9,9};
        uint8_t gtk_bytes[16] = {8,8,8,8,8,8,8,8,8,8,8,8,8,8,8,8};
        uint8_t rsc[6] = {2,0,0,0,0,0};

        sc->sc_in_rx_intr = 1;
        iface.setPTK(ptk_bytes, sizeof(ptk_bytes));
        sc->sc_in_rx_intr = 0;
        // setGTK runs synchronously (0), but PTK bit is still pending -> defers port open!
        iface.setGTK(gtk_bytes, sizeof(gtk_bytes), 1, rsc);
        assert(bss.in_ni.ni_tx_key_pending_mask == (1U << 4));
        assert(bss.in_ni.ni_port_valid == 0);
        assert(!(bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT));
        assert(g_link_up_calls == 0);

        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(bss.in_ni.ni_port_valid == 1);
        assert((bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT) != 0);
        assert(g_link_state == LINK_STATE_UP);
    }

    // -----------------------------------------------------------------------
    // Test 7: Kill Mutant 3 & Mutant 4 (assoc_gen checks in install_key_sync & setkey_task)
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        // Mutant 3: matching sc_generation, mismatched assoc_gen -> iwx_install_key_sync returns ESTALE
        struct iwx_setkey_item stale{};
        stale.ni = &bss.in_ni;
        stale.k = make_ccmp_key(0, false, 0x71);
        stale.gen = sc->sc_generation;
        stale.assoc_gen = sc->sc_assoc_gen - 1;
        assert(drv.iwx_install_key_sync(sc, &stale) == ESTALE);
        assert(g_key_cmds.empty());

        // Kill Mutant A3-no-assocgen-q: keep stale queued item (assoc_gen = 1, k_id = 1)
        // STILL IN sc_setkey_q while iwx_install_key_sync installs matching k_id = 1 on assoc_gen = 2!
        sc->sc_assoc_gen = 1;
        bss.in_ni.ni_assoc_gen = 1;
        auto *stale_q = static_cast<struct iwx_setkey_item *>(std::calloc(1, sizeof(struct iwx_setkey_item)));
        stale_q->ni = &bss.in_ni;
        stale_q->k = make_ccmp_key(1, true, 0x72);
        stale_q->gen = sc->sc_generation;
        stale_q->assoc_gen = 1;
        TAILQ_INSERT_TAIL(&sc->sc_setkey_q, stale_q, next);

        sc->sc_assoc_gen = 2;
        bss.in_ni.ni_assoc_gen = 2;
        struct iwx_setkey_item cur_item{};
        cur_item.ni = &bss.in_ni;
        cur_item.k = make_ccmp_key(1, true, 0x73);
        cur_item.gen = sc->sc_generation;
        cur_item.assoc_gen = 2;
        bss.in_ni.ni_tx_key_pending_mask = iwx_pending_key_bit(&cur_item.k);
        assert(drv.iwx_install_key_sync(sc, &cur_item) == 0);
        // Must clear pending bit even though assoc_gen=1 item for k_id=1 is still in sc_setkey_q!
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(g_key_cmds.size() == 1 && g_key_cmds[0].cmd.common.key[0] == 0x73);
        drv.iwx_drain_setkey_q(sc);
    }

    // -----------------------------------------------------------------------
    // Test 8: P1-4 off-gate iwx_set_key captures (snap_gen, snap_assoc_gen) & validates in gate
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        auto ptk = make_ccmp_key(0, false, 0x81);
        drv.wl.in_gate = false;
        drv.gate.pre_action_hook = [&]() { sc->sc_generation++; };
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == ENXIO);
        assert(g_key_cmds.empty());
        assert(sc->sc_diag.key_failed == 1 && sc->sc_diag.key_submitted == 0);

        // Off-gate during sc_in_rx_intr when sc_generation bumps before runAction:
        // must fail with ENXIO (never queue into sc_setkey_q or return EBUSY)!
        reset_driver(drv, bss);
        sc->sc_in_rx_intr = 1;
        drv.wl.in_gate = false;
        drv.gate.pre_action_hook = [&]() { sc->sc_generation++; };
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == ENXIO);
        assert(TAILQ_EMPTY(&sc->sc_setkey_q));
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(sc->sc_diag.key_failed == 1 && sc->sc_diag.key_submitted == 0);

        reset_driver(drv, bss);
        drv.wl.in_gate = false;
        drv.gate.pre_action_hook = [&]() { sc->sc_assoc_gen++; };
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == ENXIO);
        assert(g_key_cmds.empty());
        assert(sc->sc_diag.key_failed == 1 && sc->sc_diag.key_submitted == 0);

        // Valid off-gate snapshot succeeds inside gate
        reset_driver(drv, bss);
        drv.wl.in_gate = false;
        assert(ItlIwx::iwx_set_key(ic, &bss.in_ni, &ptk) == 0);
        assert(g_key_cmds.size() == 1 && g_key_cmds[0].in_gate);
        drv.wl.in_gate = true;
    }

    // -----------------------------------------------------------------------
    // Test 8b: Challenger edge case - PTK-RX implicit confirm inside iwx_notif_intr
    //          schedules awdlCoexScheduleStart(sc) immediately when port becomes valid
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        uint16_t rb_stat = 1;
        sc->rxq.stat = &rb_stat;
        sc->rxq.cur = 0;
        ic->ic_state = IEEE80211_S_RUN;
        bss.in_ni.ni_port_valid = 0;
        awdlCoexAdded = false;
        g_awdl_start_calls = 0;
        g_if_input_hook = [&](struct iwx_softc *, struct mbuf_list *) {
            bss.in_ni.ni_port_valid = 1;
        };
        drv.iwx_notif_intr(sc);
        assert(g_awdl_start_calls == 1);

        // Subsequent RX interrupts after port was already valid do not re-trigger
        rb_stat = 2;
        g_if_input_hook = nullptr;
        drv.iwx_notif_intr(sc);
        assert(g_awdl_start_calls == 1);

        // Stale awdlCoexAdded from an earlier firmware generation must NOT suppress listener re-add.
        sc->sc_generation = 2;
        awdlCoexAdded = true;
        awdlCoexGeneration = 1;
        bss.in_ni.ni_port_valid = 0;
        rb_stat = 3;
        g_if_input_hook = [&](struct iwx_softc *, struct mbuf_list *) {
            bss.in_ni.ni_port_valid = 1;
        };
        drv.iwx_notif_intr(sc);
        assert(g_awdl_start_calls == 2);

        // Live awdlCoexAdded in the current generation does not re-trigger.
        awdlCoexGeneration = sc->sc_generation;
        bss.in_ni.ni_port_valid = 0;
        rb_stat = 4;
        drv.iwx_notif_intr(sc);
        assert(g_awdl_start_calls == 2);
        g_if_input_hook = nullptr;
    }

    // -----------------------------------------------------------------------
    // Test 9: P2-8 iwx_clear_sta_keys frees k_priv (CCMP & BIP) & P2-9 clears group_msg2_pending
    // -----------------------------------------------------------------------
    reset_driver(drv, bss);
    {
        g_ieee80211_delete_key_calls = 0;
        g_delete_key_calls = 0;
        ic->ic_nw_keys[0] = make_ccmp_key(0, true, 0x91);
        ic->ic_nw_keys[0].k_priv = std::calloc(1, 32);
        ic->ic_nw_keys[2] = make_ccmp_key(2, true, 0x92);
        ic->ic_nw_keys[2].k_cipher = IEEE80211_CIPHER_BIP;
        ic->ic_nw_keys[2].k_priv = std::calloc(1, 32);
        bss.in_ni.ni_pairwise_key = make_ccmp_key(0, false, 0x93);
        bss.in_ni.ni_pairwise_key.k_priv = std::calloc(1, 32);

        bss.in_ni.ni_group_msg2_pending = 2;
        auto gtk0 = make_ccmp_key(0, true, 0x91);
        ItlIwx::iwx_delete_key(ic, &bss.in_ni, &gtk0);
        assert(bss.in_ni.ni_group_msg2_pending == 0);

        drv.iwx_clear_sta_keys(sc, &bss);
        assert(g_ieee80211_delete_key_calls == 3);
        assert(g_delete_key_calls == 0);
        assert(ic->ic_nw_keys[0].k_priv == nullptr);
        assert(ic->ic_nw_keys[2].k_priv == nullptr);
        assert(bss.in_ni.ni_pairwise_key.k_priv == nullptr);
    }

    printf("Key recovery, gated setkey_task, bounded FW key slots, 802.1X EBUSY, P1-4, P2-8/9, and mutant kills: passed (ASan/UBSan)\n");
    return 0;
}
"""

if "sc_tx_timer[" not in iwx_src:
    program = program.replace("int sc_tx_timer[16] = {};", "int sc_tx_timer = 0;")

with tempfile.TemporaryDirectory(prefix="iwx-key-recovery-") as directory:
    for wcl in (True, False):
        cpp = Path(directory) / "test.cpp"
        exe = Path(directory) / ("wcl" if wcl else "non-wcl")
        cpp.write_text(program)
        cmd = [
            "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra",
            "-Wno-unused-parameter", "-Wno-unused-function",
            "-fsanitize=address,undefined",
        ]
        if wcl:
            cmd.append("-DAIRPORT_WCL=1")
        subprocess.run(cmd + [str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
