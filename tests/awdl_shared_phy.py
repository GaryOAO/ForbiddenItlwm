#!/usr/bin/env python3
"""Exercise Phase A5 same-channel shared PHY 0 + Binding 0, RF equivalence, dynamic transitions,
async post-ni_port_valid activation, and fault quiescence under ASan/UBSan.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "tests"))
from peer_slot_names import SLOT, rename  # noqa: E402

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


# Check pin invariants & source invariants
assert "IWX_TSF_ID_C" in extract_fn(iwx_src, "int ItlIwx::\nawdlSchedHandleMac(")
assert "IWX_TSF_ID_D" in extract_fn(iwx_src, "bool ItlIwx::\nawdlSchedCh6Ensure(")
assert "IWX_TSF_ID_B" in extract_fn(iwx_src, "int ItlIwx::\nawdlCoexMacSend(")

extracted = "\n\n".join([
    extract_fn(iwx_src, "static struct iwx_phy_ctxt *awdlCoexListenerPhy("),
    extract_fn(iwx_src, "static uint8_t\nawdlCoexTargetCtrlPos("),
    extract_fn(iwx_src, "static bool\nawdlCoexCanSharePhy("),
    extract_fn(iwx_src, "static void awdlCoexStationBinding("),
    extract_fn(iwx_src, "static void awdlCoexOwnBinding("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_sf_config("),
    extract_fn(iwx_src, "int ItlIwx::\nawdlSchedHandleMac("),
    extract_fn(iwx_src, "bool ItlIwx::\nawdlSchedHandleEnsure("),
    extract_fn(iwx_src, "bool ItlIwx::\nawdlSchedCh6Ensure("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexRetarget("),
    extract_fn(iwx_src, "int ItlIwx::\nawdlCoexListener("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexScheduleStart("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexCycleTask("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexStartTask("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexTxTask("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexDataPump("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexTxSend("),
    extract_fn(iwx_src, "static void\niwx_handle_m4_tx_done("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_queue_port_auth(") if "void ItlIwx::\niwx_queue_port_auth(" in iwx_src else "void ItlIwx::iwx_queue_port_auth(iwx_softc *, uint32_t, uint32_t) {}",
    extract_fn(iwx_src, "void ItlIwx::\niwx_port_auth_task(") if "void ItlIwx::\niwx_port_auth_task(" in iwx_src else "void ItlIwx::iwx_port_auth_task(void *) {}",
    extract_fn(iwx_src, "void ItlIwx::\niwx_try_promote_port_on_run("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate_task("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_newstate("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_stop("),
])

harness = r'''
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>
#include <AWDLPeerHandoff.hpp>
#include <AWDLCacheStations.hpp>
#include <AWDLSessionFollow.hpp>
#include <AWDLChannels.hpp>
#include <AWDLAirtime.hpp>
#include <AWDLSlotDiag.hpp>
#include <AWDLFrameDump.hpp>
#include <AWDLBaTxRules.hpp>
#include <AWDLListenerWidth.hpp>
#include <AWDLTxPass.hpp>
#include <AWDLChannelMix.hpp>
#include <AWDLRegulatory.hpp>
#include <AWDLProbePolicy.hpp>
#include <AWDLObservation.hpp>
#include <AWDLBlockAck.hpp>
#include <ItlNativeScan.hpp>
#include <sys/queue.h>

struct OSData {
    static OSData *withBytes(const void *, unsigned) { return new OSData(); }
    void release() { delete this; }
};
struct IORegistryEntry {
    static IORegistryEntry *getRegistryRoot() {
        static IORegistryEntry root;
        return &root;
    }
    bool setProperty(const char *, const void *) { return true; }
    bool setProperty(const char *, bool) { return true; }
    bool setProperty(const char *, uint32_t, unsigned) { return true; }
};

// PEER_SLOT

#define XYLog(...) ((void)0)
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
#define setbit(a, i) ((a)[(i) / NBBY] |= (1U << ((i) % NBBY)))
#define clrbit(a, i) ((a)[(i) / NBBY] &= ~(1U << ((i) % NBBY)))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define splassert(x) ((void)0)
#define IC2IFP(ic) (&(ic)->ic_if)
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)
#define explicit_bzero(p, n) memset((p), 0, (n))
#define htole16(x) uint16_t(x)
#define htole32(x) uint32_t(x)
#define le32toh(x) uint32_t(x)
#define container_of(p, type, member) \
    (_Pragma("clang diagnostic push") _Pragma("clang diagnostic ignored \"-Winvalid-offsetof\"") \
     reinterpret_cast<type *>(reinterpret_cast<char *>(p) - offsetof(type, member)) \
     _Pragma("clang diagnostic pop"))

using IOReturn = int;
using OSObject = void;
using AbsoluteTime = uint64_t;
using u_int = unsigned int;
using u_char = unsigned char;
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnNotReady = -5;

#define MBUF_DONTWAIT 1
struct MockMbuf { uint8_t data[256] = {}; size_t len = 64; MockMbuf *next = nullptr; };
using mbuf_t = MockMbuf *;
static void mbuf_freem(mbuf_t m) { delete m; }
static size_t mbuf_len(mbuf_t m) { return m ? m->len : 0; }
static void *mbuf_data(mbuf_t m) { return m ? m->data : nullptr; }
static mbuf_t mbuf_next(mbuf_t m) { return m ? m->next : nullptr; }
static int mbuf_dup(mbuf_t m, int, mbuf_t *out) { *out = new MockMbuf(*m); return 0; }
static int mbuf_getpacket(int, mbuf_t *out) { *out = new MockMbuf(); return 0; }
static size_t mbuf_maxlen(mbuf_t) { return 256; }
static void mbuf_setlen(mbuf_t m, size_t l) { if (m) m->len = l; }
static void mbuf_pkthdr_setlen(mbuf_t, size_t) {}

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};

enum {
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_2GHZ = 0x0080,
    IEEE80211_CHAN_5GHZ = 0x0100,
    IEEE80211_CHAN_PASSIVE = 0x0200,
    IEEE80211_CHAN_DFS = 0x080000,
    IEEE80211_CHAN_NOADHOC = 0x200000,
    IEEE80211_CHAN_VHT80 = 0x10000,
    IEEE80211_CHAN_WIDTH_20_NOHT = 20,
    IEEE80211_CHAN_WIDTH_20 = 21,
    IEEE80211_CHAN_WIDTH_40 = 40,
    IEEE80211_CHAN_WIDTH_80 = 80,
    IEEE80211_CHAN_WIDTH_80P80 = 81,
    IEEE80211_CHAN_WIDTH_160 = 160,
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 8,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_F_ASCAN = 1 << 1,
    IEEE80211_F_BGSCAN = 1 << 0,
    IEEE80211_NODE_HT = 1 << 2,
    IEEE80211_NODE_TXRXPROT = 1 << 11,
    IEEE80211_PROTO_WPA = 1 << 1,
    IEEE80211_WEP_NKID = 4,
    IEEE80211_GROUP_NKID = 6,
    EDCA_AC_BE = 0,
    EDCA_AC_VO = 3,
    LINK_STATE_UP = 1,
    IEEE80211_EVT_PORT_AUTHORIZED = 10,
    IEEE80211_C_TX_M4_ACK_WAIT = 0x00400000,
    IFF_UP = 0x1,
    IFF_RUNNING = 0x40,
};

enum ieee80211_cipher {
    IEEE80211_CIPHER_NONE = 0,
    IEEE80211_CIPHER_USEGROUP = 1,
    IEEE80211_CIPHER_CCMP = 8,
};

#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
#define IEEE80211_IS_CHAN_5GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_5GHZ) != 0)
#define IEEE80211_CHAN_ANYC reinterpret_cast<ieee80211_channel *>(-1)

enum {
    IWX_PHY_VHT_CHANNEL_MODE20 = 0,
    IWX_PHY_VHT_CHANNEL_MODE40 = 1,
    IWX_PHY_VHT_CHANNEL_MODE80 = 2,
    IWX_PHY_VHT_CHANNEL_MODE160 = 3,
    IWX_PHY_VHT_CTRL_POS_1_BELOW = 0,
    IWX_PHY_VHT_CTRL_POS_2_BELOW = 1,
    IWX_PHY_VHT_CTRL_POS_3_BELOW = 2,
    IWX_PHY_VHT_CTRL_POS_4_BELOW = 3,
    IWX_PHY_VHT_CTRL_POS_1_ABOVE = 4,
    IWX_PHY_VHT_CTRL_POS_2_ABOVE = 5,
    IWX_PHY_VHT_CTRL_POS_3_ABOVE = 6,
    IWX_PHY_VHT_CTRL_POS_4_ABOVE = 7,
    IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_FW_CTXT_INVALID = 0xffffffffU,
    IWX_MAX_MACS_IN_BINDING = 4,
    IWX_LMAC_24G_INDEX = 0,
    IWX_LMAC_5G_INDEX = 1,
    IWX_FW_MAC_TYPE_LISTENER = 4,
    IWX_FW_MAC_TYPE_P2P_DEVICE = 6,
    IWX_TSF_ID_A = 0,
    IWX_TSF_ID_B = 1,
    IWX_TSF_ID_C = 2,
    IWX_TSF_ID_D = 3,
    IWX_UCODE_TLV_CAPA_CDB_SUPPORT = 40,
    IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA = 44,
    IWX_UCODE_TLV_API_SMART_FIFO_OFFLOAD = 68,
    IWX_NUM_UCODE_TLV_API = 128,
    IWX_NUM_UCODE_TLV_CAPA = 128,
    IWX_BINDING_CONTEXT_CMD = 0x2b,
    IWX_MAC_CONTEXT_CMD = 0x28,
    IWX_REPLY_SF_CFG_CMD = 0xd1,
    IWX_PHY_CONTEXT_CMD = 0x08,
    IWX_MAC_CONF_GROUP = 1,
    IWX_FW_CMD_VER_UNKNOWN = 99,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_SF_FULL_ON = 1,
    IWX_SF_UNINIT = 2,
    IWX_SF_INIT_OFF = 3,
    IWX_MAC_FILTER_IN_PROMISC = 1,
    IWX_MAC_FILTER_IN_CONTROL_AND_MGMT = 2,
    IWX_MAC_FILTER_ACCEPT_GRP = 4,
    IWX_FLAG_SCANNING = 0x04,
    IWX_FLAG_MAC_ACTIVE = 0x08,
    IWX_FLAG_BINDING_ACTIVE = 0x10,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_TE_ACTIVE = 0x40,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_BGSCAN = 0x200,
    IWX_FLAG_TXFLUSH = 0x400,
    IWX_FLAG_RFKILL = 0x800,
    IWX_FLAG_PHY_ACTIVE = 0x1000,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_QID_MGMT = 2,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 1,
    IWX_TX_STATUS_SUCCESS = 0x01,
    IWX_TX_STATUS_FAIL_INTERNAL_CROSSED_RETRY = 0x81,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_MAX_BAID = 32,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_TXQ_FREE = 0,
    IWX_MCC_SOURCE_GET_CURRENT = 0,
    kIwxLowLatencyCmd = 0x03,
    THREAD_UNINT = 0,
    THREAD_AWAKENED = 0,
    kSecondScale = 1,
    kAwdlCoexPhyId = 1,
    kAwdlCoexMacId = 1,
    kAwdlSchedHandleMacId = 2,
    kAwdlSchedCh6MacId = 3,
    kAwdlSchedCh6PhyId = 2,
    kAwdlSchedCh6Channel = 6,
    kCoexBaTxOff = 0,
    kCoexBaTxAgreed = 2,
    kAwdlCoexTxSetupTries = 3,
    kAwdlCoexTxPeriodMS = 113,
    kAwdlCoexTxStuckUS = 1000000,
    kAwdlAwSyncMinGapUS = 8000,
    kAwdlAwSyncWindowUS = 2000,
    kAwdlMcastWindowUS = 2000,
    kAwdlMcastMaxHoldUS = 1100000,
    kAwdlSyncFirstMaxHoldUS = 20000,
    kAwdlGateAwWindowUS = 2000,
    kAwdlGateAwakeUS = 100000,
};

#define IWX_FW_CMD_ID_AND_COLOR(id, color) ((id) | ((color) << 8))

struct task { const char *name = "t"; void (*fn)(void *) = nullptr; void *arg = nullptr; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static std::vector<task *> g_scheduled_tasks;
static std::vector<task *> g_deleted_tasks;
static void task_set(task *t, void (*fn)(void *), void *arg, const char *n) { t->fn = fn; t->arg = arg; t->name = n; }
static void task_add(taskq *, task *t) { g_scheduled_tasks.push_back(t); }
static void task_del(taskq *, task *t) { g_deleted_tasks.push_back(t); }
struct CTimeout {};
static void timeout_del(CTimeout **) {}
static void timeout_add_msec(CTimeout **, int) {}
static void timeout_add_sec(CTimeout **, int) {}
static void clock_interval_to_deadline(int, int, uint64_t *d) { *d = 1; }
static int splnet() { return 0; }
static void splx(int) {}

struct ieee80211_channel {
    uint16_t ic_freq = 0;
    uint16_t ic_center_freq1 = 0;
    uint32_t ic_flags = 0;
};
struct ieee80211_key { enum ieee80211_cipher k_cipher = IEEE80211_CIPHER_NONE; };
struct ieee80211_node {
    uint8_t ni_macaddr[6] = {};
    uint8_t ni_bssid[6] = {};
    ieee80211_channel *ni_chan = nullptr;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT;
    uint8_t ni_primary_chan = 0;
    uint32_t ni_flags = 0;
    u_int ni_rsnprotos = 0;
    enum ieee80211_cipher ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
    int ni_port_valid = 0;
    int ni_assoc_fail = 0;
    uint32_t ni_assoc_gen = 0;
    uint32_t ni_m4_gen = 0;
    uint8_t ni_m4_acked = 0;
    uint8_t ni_m4_wait_ticks = 0;
    uint8_t ni_group_msg2_pending = 0;
    uint16_t ni_tx_key_pending_mask = 0;
    int refcnt = 1;
};
struct iwx_phy_ctxt { uint16_t id = 0; uint16_t color = 0; uint32_t ref = 0; ieee80211_channel *channel = nullptr; };
struct iwx_node {
    ieee80211_node in_ni;
    iwx_phy_ctxt *in_phyctxt = nullptr;
    uint16_t in_id = 0;
    uint16_t in_color = 0;
    uint8_t in_macaddr[6] = {};
};
struct _ifnet { void *if_softc = nullptr; unsigned if_flags = IFF_UP | IFF_RUNNING; int if_timer = 0; int if_snd = 0; void (*if_start)(struct _ifnet *) = nullptr; };
static bool ifq_empty(int *q) { return *q == 0; }
static bool mq_empty(int *q) { return *q == 0; }
struct ieee80211com {
    _ifnet ic_if;
    int ic_mgtq = 0;
    void *ic_softc = nullptr;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    int ic_opmode = IEEE80211_M_STA;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = 0;
    enum ieee80211_cipher ic_rsngroupcipher = IEEE80211_CIPHER_NONE;
    uint8_t ic_myaddr[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    ieee80211_key ic_nw_keys[IEEE80211_GROUP_NKID] = {};
    ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    u_char ic_chan_active[howmany(IEEE80211_CHAN_MAX, NBBY)] = {};
    u_char ic_beacon_hint[howmany(IEEE80211_CHAN_MAX, NBBY)] = {};
    ieee80211_node *ic_bss = nullptr;
    int (*ic_newstate)(ieee80211com *, ieee80211_state, int) = nullptr;
    void (*ic_event_handler)(ieee80211com *, int, void *) = nullptr;
};
static unsigned ieee80211_chan2ieee(ieee80211com *ic, const ieee80211_channel *c) {
    return static_cast<unsigned>(c - ic->ic_channels);
}
static ieee80211_node *ieee80211_ref_node(ieee80211_node *ni) { ++ni->refcnt; return ni; }
static void ieee80211_release_node(ieee80211com *, ieee80211_node *ni) { --ni->refcnt; }
static void ieee80211_set_link_state(ieee80211com *, int) {}
static void ieee80211_stop_ampdu_tx(ieee80211com *, ieee80211_node *, int) {}
static void ieee80211_ba_del(ieee80211_node *) {}
static const char *ether_sprintf(const uint8_t *) { return "aa:bb:cc:dd:ee:ff"; }
static uint8_t etheranyaddr[6] = {};
static uint8_t etherbroadcastaddr[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static void ifq_clr_oactive(int *) {}
static void ifq_flush(int *) {}

struct iwx_tx_data { uint8_t is_eapol_m4 = 0; uint32_t m4_gen = 0; uint32_t assoc_gen = 0; };
struct iwx_tx_ring { int qid = IWX_INVALID_QUEUE; int ring_count = 0; int queued = 0; int tail = 0; };
struct iwx_rxba_data { uint8_t baid = 0xff; int tid = 0; };
struct iwx_diag_stats { uint32_t m4_acked_count = 0; };

struct iwx_softc {
    ieee80211com sc_ic;
    int (*sc_newstate)(ieee80211com *, ieee80211_state, int) = nullptr;
    task init_task, newstate_task, ba_task, mac_ctxt_task, chan_ctxt_task, setkey_task, awdl_start_task, port_auth_task;
    uint32_t port_auth_gen = 0, port_auth_assoc_gen = 0, port_auth_m4_gen = 0;
    ieee80211_state ns_nstate = IEEE80211_S_INIT;
    int ns_arg = 0;
    struct { uint32_t start_tidmask = 0, stop_tidmask = 0; uint16_t stop_qid[IWX_MAX_TID_COUNT] = {}; uint64_t stop_epoch[IWX_MAX_TID_COUNT] = {}; } ba_rx, ba_tx;
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[IWX_MAX_TID_COUNT + 1];
    uint16_t sc_tid_disable_tx = 0xffff, sc_tid_disable_tx_desired = 0xffff;
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {}; uint64_t sc_tvqm_alloc_seq = 0; uint32_t sc_sta_epoch = 0; int sc_awdl_rx_baid_gen = -1; uint8_t sc_awdl_rx_baid[16][8] = {};
    uint32_t sc_assoc_gen = 0, sc_fw_key_table = 0;
    int8_t sc_gtk_key_offsets[IEEE80211_WEP_NKID + 1] = {-1, -1, -1, -1, -1};
    iwx_diag_stats sc_diag;
    iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    int first_data_qid = 1;
    int sc_sf_state = IWX_SF_UNINIT;
    uint8_t sc_ucode_api[howmany(IWX_NUM_UCODE_TLV_API, NBBY)] = {};
    uint8_t sc_enabled_capa[howmany(IWX_NUM_UCODE_TLV_CAPA, NBBY)] = {};
    int sc_flags = 0, sc_generation = 1;
    taskq *sc_nswq = nullptr;
    struct { int refs = 1; } task_refs;
    struct { int uc_intr = 0; } sc_uc;
    int sc_init_complete = 0;
    int sc_system_stats_cleared = 0;
    int sc_rx_ba_sessions = 0;
    iwx_rxba_data sc_rxba_data[IWX_MAX_BAID];
    int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};
    iwx_phy_ctxt sc_phyctxt[3];
    bool sc_bt_coex_active = false;
    uint32_t sc_bt_coex_profile_mask = 0;
};
static uint64_t itlTxqQuarantineSinceUS;   // ItlIwx.cpp: the oldest held queue's quarantine time

struct iwx_binding_cmd { uint32_t id_and_color, action, phy, macs[IWX_MAX_MACS_IN_BINDING], lmac_id; };
struct iwx_mac_ctx_cmd { uint32_t id_and_color, action, mac_type, tsf_id; uint8_t node_addr[6], bssid_addr[6]; uint32_t cck_rates, ofdm_rates, filter_flags; };
struct iwx_mac_low_latency_cmd { uint32_t mac_id; uint8_t low_latency_rx, low_latency_tx; };
struct iwx_sf_cfg_cmd { uint32_t state; };

// Globals expected by extracted ItlIwx methods
static bool awdlCoexMulti = true, awdlCoexMultiActive = false, awdlCoexPhyShared = false;
enum class PhyShareMode { None, ExactMatch, RtgShare };
static PhyShareMode awdlCoexPhyShareMode = PhyShareMode::None;
static inline void awdlCoexSetShareMode(PhyShareMode mode) {
    awdlCoexPhyShareMode = mode;
    awdlCoexPhyShared = (mode != PhyShareMode::None);
}
enum class RtgStep { Normal, Share, Unshare, Hold };
static struct { bool want = false; void reset() { want = false; } } awdlCoexRtgHold;
static ieee80211_channel *awdlCoexRtgReturnChan = nullptr;
static uint8_t awdlCoexRtgReturnWidth = 0;
static uint32_t awdlCoexRtgUnshares = 0;
static int awdlCoexRtgWidth(ieee80211com *, unsigned) { return 0; }
static RtgStep awdlCoexRtgDecide(iwx_softc *, uint64_t, bool *safety) {
    if (safety) *safety = false;
    return RtgStep::Normal;
}
static const char *awdlCoexMultiState = "off";
static uint32_t awdlCoexPhyResult = 0, awdlCoexMultiBindResult = 0;
static int awdlPhyBuildingId = -1;
static int awdlCoexPhyWidth = -1;
static ieee80211_channel *awdlCoexOwnChan = nullptr;
static int awdlCoexOwnWidth = -1, awdlCoexWide80FailedGen = -1, awdlCoexCountryGen = -1;
static uint32_t awdlCoexMoves = 0, awdlCoexMoveFailures = 0, awdlCoexCountryNotices = 0, awdlCoexCountryAnswers = 0;
static uint32_t awdlCoexCountryPolls = 0, awdlCoexCountryPollFinds = 0, awdlCoexCountryPollLast = 0;
static uint64_t awdlCoexCountryPollUS = 0, awdlCoexCountryRetryUS = 0;
static uint16_t awdlCoexCountryNotice = 0;
static uint8_t awdlCoexCountrySource = 0;
static bool awdlCoexCountryPending = false, awdlCoexCountryLearned = false;
static uint32_t awdlCoexCountryAnswerSeconds = 0;
static uint32_t awdlCoexBeaconHints = 0;
static uint8_t awdlCoexPeer5G = 0;
static uint64_t awdlCoexPeer5GUS = 0;
static uint64_t awdlCoexLastMoveUS = 0;
static constexpr uint64_t kAwdlCoexPeer5GLifeUS = 600000000ULL;
static constexpr uint64_t kAwdlCoexMoveSettleUS = 60000000ULL, kAwdlCoexMoveQuietUS = 30000000ULL;
static int awdlCoexSettleWant = 0, awdlCoexSettleGen = -1;
static uint8_t awdlCoexSettleWidth = 0;
static uint64_t awdlCoexSettleSinceUS = 0;
static uint32_t awdlCoexMovesSettleDropped = 0;
static bool awdlCoexNoSearch6 = true, awdlCoexSearch6Active = false;
static uint64_t awdlCoexAddedAtUS = 0;
static int awdlCoexSearch6Gen = -1;
static uint32_t awdlCoexSearch6Dwells = 0;
static constexpr uint64_t kAwdlCoexSearch6StartUS = 30000000ULL, kAwdlCoexSearch6CycleUS = 60000000ULL, kAwdlCoexSearch6DwellUS = 15000000ULL;
static bool awdlSchedSp = false, awdlSchedSpOff = false, awdlSchedSpActive = false, awdlSchedSpAwaitStart = false;
static bool awdlSchedHandle = false, awdlSchedHandleOff = false, awdlSchedHandleAdded = false;
static int awdlSchedHandleGen = -1;
static uint32_t awdlSchedHandleAdds = 0, awdlSchedHandleRemoves = 0, awdlSchedHandleErr = 0;
#include <AWDLSchedRestart.hpp>
static ItlAWDL::SchedCmdOff awdlSchedCmdOff;   // the generation a scheduler command was refused in
static bool awdlSchedCh6 = false, awdlSchedCh6Off = false, awdlSchedCh6Added = false, awdlSchedCh6Tx = false, awdlCh6TxOff = false, awdlCh6TxStaAdded = false;
static int awdlSchedCh6Gen = -1, awdlCh6TxGen = -1;
static uint32_t awdlSchedCh6Err = 0, awdlSchedCh6Adds = 0;
static int awdlCh6TxQueue = -1;
static bool awdlCh6TxSending = false;
static uint64_t awdlCh6TxTplUS = 0;
static int awdlBaTxQueue = -1;
static bool awdlSchedMacChan = false, awdlSchedPaused = false, awdlSched160 = false, awdlSched80 = false, awdlSimSta160 = false, awdlSimUnusable = false;
static unsigned awdlSimMacChan = 0;
static bool awdlSchedSub = false;
static ItlAWDL::PlanSubstitution awdlSchedSubst;
static bool awdlSchedSecond = false, awdlSchedSecondSwitching = false, awdlSchedSecondDraining = false;
static ieee80211_channel *awdlSchedSecondTuned = nullptr;
static uint64_t awdlSchedResumeAtUS = 0, awdlSchedPlannedEndUS = 0, awdlSchedSpPlannedEndUS = 0;
static int awdlSchedStartedGen = -1;
static bool awdlCoexProbe = true, awdlCoexAdded = false, awdlCoexWant = true, awdlCoexTx = true, awdlCoexData = true;
static bool awdlCoexTxStaAdded = false, awdlCoexInFlight = false, awdlCoexSending = false, awdlCoexAddrKnown = true, awdlCoexAddrApplied = false;
static bool awdlCoexTxHalted = false, awdlCoexMovePending = false, awdlStopping = false, awdlCoexRemoveRequested = false;
static bool awdlCoexPromiscLive = false, awdlCoexPromiscUncertain = false, awdlCoexBaFilterOff = false, awdlCoexLostToRestart = false;
static bool awdlCoexLowLatency = false, awdlCoexOverlap80 = false, awdlCoexSameBand = false, awdlCoexStation44 = false;
static bool awdlCoexNoSharedBa = false, awdlAwSync = false, awdlCoexAwSyncAssume = false, awdlUmi = false, awdlSyncFirst = false;
static bool awdlSchedHandover = false, awdlSlotDiag = false, awdlFrameDump = false, awdlRxLoss = false, awdlRx = false, awdlCoexBaPeerPauseEnabled = false;
static bool awdlCoexScheduleCalibrated = false;
static bool awdlCoexGate = false, awdlCoexBaTraceEnabled = false, awdlSchedSyncTx = false, awdlSchedSharedChannel = false;
static bool awdlCoexRtGate = false, itlAWDLLlwActive = false, awdlUmiInFlight = false;
static uint8_t awdlUmiInFlightPeer[6] = {};
static uint32_t awdlCoexRtGateBypass = 0, awdlCoexRtGateVo = 0;
static bool awdlCoexLlwTrafficActive(uint64_t) { return false; }
static void awdlTimelineTick() {}
static void itlAWDLUmiTxResult(void *, const uint8_t *, bool) {}
static void awdlUmiInFlightDone(bool) {}
static int awdlCoexQueue = -1, awdlCoexOrphanQueue = -1, awdlCoexOrphanGen = -1, awdlCoexPendingSlot = -1;
static int awdlCoexGeneration = -1, awdlCoexAddingGen = -1, awdlCoexRemovingGen = -1, awdlCoexTxSettingUpGen = -1;
static int awdlCoexBrokenGeneration = -1, awdlCoexPhyUncertainGen = -1, awdlCoexStationTransitionGen = -1, awdlCoexStationReadyGen = -1;
static int awdlCoexDrainRebuildsGen = -1, awdlCoexBaGen = -1;
static uint32_t awdlCoexToken = 0, awdlCoexAddingNext = 0, awdlCoexAddingOwner = 0, awdlCoexStationTransitionNext = 0, awdlCoexStationTransitionOwner = 0;
static uint32_t awdlCoexAdds = 0, awdlCoexAddsAfterRestart = 0, awdlCoexAddsAfterRemove = 0, awdlCoexRemoves = 0;
static uint32_t awdlCoexMacResult = 0, awdlCoexBindResult = 0, awdlCoexBindStatus = 0, awdlCoexLowLatencyResult = 0, awdlCoexTeardownErrors = 0;
static uint32_t awdlCoexChannel = 0, awdlFixedChannel = 6, awdlCoexTxSetupTried = 0, awdlCoexTxStuck = 0, awdlCoexStuckStreak = 0;
static uint32_t awdlCoexWedgedRebuilds = 0, awdlCoexTxPauses = 0, awdlCoexMoveDrainTimeouts = 0, awdlCoexDrainRebuilds = 0, awdlCoexDrainRebuildsThisGen = 0;
static uint32_t awdlCoexWidenings = 0, awdlCoexAwSyncFrames = 0, awdlCoexIdleSyncFrames = 0, awdlSchedSyncTxInSession = 0;
static uint32_t awdlUmiInAw = 0, awdlUmiUntimed = 0, awdlUmiLate = 0, awdlSyncFirstHolds = 0, awdlSyncFirstHeldTicks = 0, awdlSyncFirstTimeouts = 0;
static uint32_t awdlSchedHandoverWakes = 0, awdlCoexLastSsn = 0, awdlCoexBaTxNotifs = 0, awdlCoexBaTxAcked = 0, awdlCoexBaRefillFrames = 0;
static uint32_t awdlCoexBaEmptyWithReady = 0, awdlCoexBaEmptyNoReady = 0, awdlCoexBaRefillKicks = 0, awdlCoexBaRefillEnabled = 0;
static uint32_t awdlCoexTxBuilt = 0, awdlCoexTxNotReady = 0, awdlCoexTxBuildRejected = 0, awdlCoexLastBuildResult = 0;
static uint32_t awdlCoexAddrFailures = 0, awdlCoexAddrChanges = 0, awdlCoexTxSubmitErrors = 0, awdlCoexTxSubmitted = 0;
static uint32_t awdlMiFirst149 = 0, awdlMiBlocked149 = 0, awdlMiOut149 = 0, awdlMiNowSent149 = 0;
static uint32_t awdlDiagWifiChannel = 0, awdlDiagWifiWidth = 0;
static int awdlCoexLastSlot = -1;
#include <AWDLLlwRecovery.hpp>
#include <AWDLLLWPumpMeter.hpp>
static ItlAWDL::LlwPauseWitness awdlLlwPauseWitness;
static ItlAWDL::LLWPumpMeter awdlLlwPumpMeter;
static bool itlAWDLCopyLlwWaitCounts(void *, ItlAWDL::PumpWaitCounts &) { return false; }
static uint64_t awdlCoexInFlightUS = 0, awdlCoexLastCompletionUS = 0, awdlCoexTxPauseUntilUS = 0, awdlCoexLastDataUS = 0, awdlCoexLastSyncUS = 0;
static uint64_t awdlCoexMovePendingUS = 0, awdlCoexLastWidenUS = 0, awdlSyncFirstHoldSinceUS = 0, awdlSyncFirstHoldMaxUS = 0;
static uint64_t awdlCoexGateSinceUS = 0, awdlCoexBaTimelineLastUS = 0, awdlCoexBaTimelinePublishedUS = 0, awdlCoexLastRoutinePublishUS = 0;
static uint64_t awdlSlotNextPublishUS = 0, awdlFrameDumpNextPublishUS = 0, awdlRxLastSampleUS = 0;
static uint64_t awdlSyncBuildUS = 0, awdlAdv149PendingTplUS = 0, awdlMiFirst149SessionUS = 0, awdlMiDueServedUS = 0;
static volatile uint32_t itlAWDLUmiPending = 0, itlAWDLUmiGo = 0, itlAWDLForceMI = 0, itlAWDLLastBuildMI = 0;
static volatile uint64_t itlAWDLUmiAtUS = 0, itlAWDLTemplateChangeUS = 0;
static bool awdlSchedMiFirst = false, awdlSchedSkew = false, awdlSchedOverlapReadyVal = false;
static uint8_t awdlCoexAddr[6] = {2, 1, 2, 3, 4, 6}, awdlCoexAddrInFirmware[6] = {}, awdlOwnAddress[6] = {};
static uint8_t awdlCoexPeerSeq[16] = {};
static uint8_t awdlCoexRateStep = 0;
static uint32_t awdlCoexRateWindowOK = 0, awdlCoexRateWindowFailed = 0;
static CTimeout *awdlCoexTxTimer = nullptr;
static CTimeout *awdlCoexTimer = nullptr;
static int awdlCoexCycleSecs = 10;
static uint32_t awdlCoexCycleFlips = 0;
static uint32_t awdlCoexCountryAnswered = 0, awdlCoexCountrySourceAnswered = 0;
static bool itlBtCoexOff = false;
static char awdlCoexFaultSnapshot[160] = {};
static ItlAWDL::PeerSchedule awdlCoexPeerSchedule;
static ItlAWDL::PeerHandoff awdlCoexPeerHandoff;
static ItlAWDL::CacheStations awdlCacheStations;
static ItlAWDL::BaFilterState awdlCoexBaFilter;
static struct { bool applied = false, restorePending = false; void noteApplied(bool on, uint64_t) { applied = on; } } awdlCoexSameChannelProbe;
static struct AwdlCoexWidthNote {
    uint8_t want = 0, wantWidth = 0, overlap = 0, blockUsable = 0;
    bool vht80 = false, schedReady = false, sched80 = false, failed80 = false;
    const char *wait = "none"; uint64_t waitSinceUS = 0;
} awdlCoexWidthNote;
static struct {
    uint64_t uptimeUS = 0; uint32_t generation = 0, token = 0, peerEpoch = 0;
    int queue = -1; uint16_t host = 0, reclaimed = 0, refilled = 0;
    uint32_t listener = 0; uint8_t peer = 0;
} awdlCoexBaLastRefillSample;
struct CoexBaTimelineEntry {
    uint64_t a, b; uint32_t c, d, e, f, g, h, i, j; uint16_t k, l, m, n, o; uint8_t p, q; uint32_t r;
};
static struct CoexBaTimeline { static constexpr unsigned capacity = 4; unsigned count = 0; CoexBaTimelineEntry entries[capacity]; } awdlCoexBaTimeline;
static uint32_t awdlCoexAwdlData = 0, awdlCoexDataRxDelivered = 0, awdlCoexDataRxOffChannel = 0, awdlCoexDataRxUnknownPeer = 0;
static uint32_t awdlCoexDataRxMalformed = 0, awdlCoexDataRxNotCopied = 0, itlAWDLRxDelivered = 0, itlAWDLRxNotOurs = 0;
static uint32_t itlAWDLRxAllocFail = 0, itlAWDLRxPrepFail = 0, itlAWDLRxCopyFail = 0, itlAWDLRxQueueFail = 0;
static uint32_t itlAWDLRxParseBad = 0, itlAWDLRxSelf = 0, itlAWDLRxDisabled = 0, itlAWDLRxMetaOther = 0, itlAWDLRxMetaLast = 0;
static uint32_t awdlRxLast[11] = {};
struct AwdlRxSecond { uint32_t upS, heard, handed, refused, ok, notOurs, fails; };
static AwdlRxSecond awdlRxSeconds[30];
static uint32_t awdlRxSecondsNext = 0;
static int awdlSyncSubmitRing = -1, awdlSyncSubmitAgg = -1;
static uint32_t awdlSyncRingAheadSum = 0, awdlSyncRingAheadMax = 0;
static bool itlFwCrashRec = false;

static constexpr uint8_t kAwdlBaTxTid = 0;
static ItlAWDL::TxPassList awdlSchedSecondPass;
static bool awdlSchedSecondTx = false, awdlCoexAwHold = false, awdlCoexOrder = false, awdlCoexSendingData = false;
static bool awdlCoexBaSendingAgg = false, awdlMcastAw = false, awdlMcastRepeat = false;
static uint32_t awdlSchedSecondTxSent = 0, awdlSchedSecondTxRefused = 0, awdlSchedSecondTxNearEnd = 0, awdlSchedSecondPassPeak = 0, awdlSchedSecondTxIdle = 0;
static uint32_t awdlSyncFirstPumpSkips = 0, awdlCoexDataPumps = 0, awdlCoexGateHolds = 0, awdlCoexGateAwayTicks = 0, awdlCoexGateDozeTicks = 0, awdlCoexGateForced = 0;
static uint32_t awdlCoexHolds = 0, awdlCoexHoldTicks = 0, awdlCoexHoldForced = 0;
static uint32_t awdlMcastHeld = 0, awdlMcastRepeats = 0, awdlMcastInAw = 0, awdlMcastLate = 0, awdlMcastUntimed = 0, awdlMcastHoldFull = 0, awdlMcastAsBefore = 0;
static uint32_t awdlMiNowMcastHeld = 0, awdlCoexDataTxErrors = 0, awdlCoexDataTx = 0, awdlCoexBaTxPausedFullDeferrals = 0, awdlCoexOrderStalled = 0;
static uint32_t awdlPeerTxParkedFull = 0, awdlTxCandFrames = 0, awdlCoexTxDestFrames = 0, awdlPeerTxHeld = 0, awdlPeerTxHoldDrops = 0, awdlPeerTxAggRetries = 0;
static uint32_t awdlPeerTxOrderWaits = 0, awdlCoexBaTxFrames = 0, awdlCoexBaEarlyAggFrames = 0, awdlCoexOrderViaAgg = 0, awdlCoexBaTxPeakQueued = 0;
static uint32_t awdlCoexBaTxSubmitErrors = 0, awdlCoexOrderSingleBehindAgg = 0;
static uint8_t awdlCoexGateKind = 0, awdlCoexSchedPeer[6] = {}, awdlTxCand[6] = {}, awdlCoexTxDest[6] = {};
static uint64_t awdlCoexGateLimitUS = 0, awdlCoexSchedPeerRxUS = 0, awdlCoexHoldSinceUS = 0, awdlCoexHoldLimitUS = 0;
static uint32_t awdlCoexOrderHeld = 0, awdlSchedSpMacId = 0;
static uint64_t awdlSchedSpStartUS = 0;
static ItlAWDL::BaTxBulkState awdlTxCandBulk;
static struct { bool empty() { return true; } bool full() { return false; } bool push(mbuf_t) { return false; } } awdlPeerHold[ItlAWDL::kMaxPeerSlots];
static mbuf_t awdlMcastHold[8] = {};
static uint64_t awdlMcastHoldUS[8] = {};
static uint8_t awdlMcastHoldRepeat[8] = {};
static bool awdlPeerScheduleCurrent(const ItlAWDL::PeerSlot &) { return false; }
static uint32_t awdlCoexBaTxQueuedCap() { return 64; }
static bool itlSvcTimingOn() { return false; }
static bool itlAWDLBuildTransmit(void *, mbuf_t *, const uint8_t *, bool, const ItlAWDL::TxPassList *, const ItlAWDL::TxPassList *) { return false; }
static void awdlCoexPeerData(const uint8_t *, uint64_t, bool) {}
static bool awdlFirstPeerSlot() { return false; }
static bool awdlPeerTxReady(const ItlAWDL::PeerSlot &, iwx_softc *) { return false; }
static unsigned awdlPeerIndex(const ItlAWDL::PeerSlot &p) { return unsigned(&p - awdlPeers); }
static uint32_t awdlPeerTxCap(const ItlAWDL::PeerSlot &) { return 64; }
static bool awdlPeerGateClosed(const ItlAWDL::PeerSlot &, uint64_t) { return false; }
static bool awdlPeerAggInFlight(const ItlAWDL::PeerSlot &, iwx_softc *, uint64_t) { return false; }

static uint64_t g_now_us = 1000000;
static uint64_t awdlUptimeUS() { return g_now_us; }
static uint32_t mccUptimeSeconds() { return static_cast<uint32_t>(g_now_us / 1000000ULL); }
static unsigned awdlChwMHz(uint8_t chw) { return chw; }
static inline unsigned awdlCoex80BlockFirst(unsigned ch) {
    if (ch >= 149 && ch <= 161 && (ch - 149) % 4 == 0) return 149;
    if (ch >= 36 && ch <= 48 && ch % 4 == 0) return 36;
    return 0;
}
static inline bool awdlCoexNoIr(const ieee80211com *, unsigned) { return false; }
static bool awdlCoexChannelUsable(ieee80211com *ic, unsigned ch) {
    const auto &c = ic->ic_channels[ch];
    return c.ic_freq && isset(ic->ic_chan_active, ch) && !(c.ic_flags & (IEEE80211_CHAN_DFS | IEEE80211_CHAN_NOADHOC));
}
static bool awdlSchedOverlapReady(int gen) { return awdlSchedOverlapReadyVal && awdlSchedStartedGen == gen; }
static bool awdlSchedSecondOwnsPhy() { return false; }
static void awdlPeerHoldFree(unsigned) {}
static void awdlCoexPublish() {}
static void awdlSchedSpPublish() {}
static void itlFwDiagPublish() {}
static void awdlSlotDiagPublish() {}
static void awdlFrameDumpPublish() {}
static void awdlSchedResumeCheck(int) {}
static void itlFwNoteRestart(unsigned) {}
static int iwx_cmd_id(int cmd, int grp, int) { return (grp << 8) | cmd; }
static bool awdlCoexScheduleCurrent() { return false; }
static bool awdlSchedSyncTxGated() { return false; }
static bool awdlMcastAwPosition(uint64_t, uint32_t *, bool *) { return false; }
static bool awdlMiDue(uint64_t) { return false; }
static bool awdlMiSlotAllowed(uint64_t) { return false; }
static bool awdlSchedFollowTxWindow(uint64_t) { return true; }
static void awdlSyncFrameStamp(mbuf_t, uint64_t) {}
static unsigned itlAWDLTransmitQueued(void *) { return 0; }
static unsigned itlAWDLTransmitHeldShort(void *) { return 0; }
static bool itlAWDLServiceTransmit(void *) { return false; }
static int itlAWDLBuildSyncProbe(void *, mbuf_t *pkt, uint64_t) {
    *pkt = new MockMbuf();
    return 0;
}
static void awdlAppendFmt(char *, size_t, size_t &, const char *, ...) {}

// Stub channel width/ctrl_pos helpers matching ItlIwx.cpp
static int g_test_pick_own = 149;
static uint8_t g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE80;
static bool awdlSimSta160Applies(ieee80211com *, ieee80211_channel *) { return false; }
static bool awdlWide80Applies(ieee80211com *, ieee80211_channel *) { return false; }
static uint8_t iwx_get_channel_width(ieee80211com *ic, ieee80211_channel *c) {
    if (awdlCoexPhyWidth >= 0 && awdlCoexMulti && awdlPhyBuildingId == kAwdlCoexPhyId)
        return uint8_t(awdlCoexPhyWidth);
    if (ic->ic_bss == nullptr || ic->ic_state < IEEE80211_S_ASSOC)
        return IWX_PHY_VHT_CHANNEL_MODE20;
    switch (ic->ic_bss->ni_chw) {
        case IEEE80211_CHAN_WIDTH_20_NOHT:
        case IEEE80211_CHAN_WIDTH_20: return IWX_PHY_VHT_CHANNEL_MODE20;
        case IEEE80211_CHAN_WIDTH_40: return IWX_PHY_VHT_CHANNEL_MODE40;
        case IEEE80211_CHAN_WIDTH_80: return IWX_PHY_VHT_CHANNEL_MODE80;
        case IEEE80211_CHAN_WIDTH_160: return IWX_PHY_VHT_CHANNEL_MODE160;
        default: return IWX_PHY_VHT_CHANNEL_MODE20;
    }
}
static uint8_t iwx_get_ctrl_pos(ieee80211com *ic, ieee80211_channel *c) {
    if (awdlCoexPhyWidth == IWX_PHY_VHT_CHANNEL_MODE80 && awdlCoexMulti && awdlPhyBuildingId == kAwdlCoexPhyId) {
        switch (ieee80211_chan2ieee(ic, c)) {
            case 149: case 36: return IWX_PHY_VHT_CTRL_POS_2_BELOW;
            case 153: case 40: return IWX_PHY_VHT_CTRL_POS_1_BELOW;
            case 157: case 44: return IWX_PHY_VHT_CTRL_POS_1_ABOVE;
            case 161: case 48: return IWX_PHY_VHT_CTRL_POS_2_ABOVE;
            default: break;
        }
    }
    if (ic->ic_bss == nullptr || ic->ic_state < IEEE80211_S_ASSOC ||
        iwx_get_channel_width(ic, c) == IWX_PHY_VHT_CHANNEL_MODE20)
        return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    signed int offset = int(ic->ic_bss->ni_chan->ic_freq) - int(ic->ic_bss->ni_chan->ic_center_freq1);
    switch (offset) {
        case -70: return IWX_PHY_VHT_CTRL_POS_4_BELOW;
        case -50: return IWX_PHY_VHT_CTRL_POS_3_BELOW;
        case -30: return IWX_PHY_VHT_CTRL_POS_2_BELOW;
        case -10: return IWX_PHY_VHT_CTRL_POS_1_BELOW;
        case  10: return IWX_PHY_VHT_CTRL_POS_1_ABOVE;
        case  30: return IWX_PHY_VHT_CTRL_POS_2_ABOVE;
        case  50: return IWX_PHY_VHT_CTRL_POS_3_ABOVE;
        case  70: return IWX_PHY_VHT_CTRL_POS_4_ABOVE;
        default: return IWX_PHY_VHT_CTRL_POS_1_BELOW;
    }
}
static int awdlCoexPickOwn(iwx_softc *, uint8_t *w) { *w = g_test_pick_width; return g_test_pick_own; }
static bool awdlCoexWidthFor(iwx_softc *, unsigned, bool, uint8_t *w, uint8_t *) { *w = g_test_pick_width; return true; }
static bool awdlCoexPeerVisits(const uint8_t[16], unsigned) { return false; }
static ieee80211_channel *g_last_txsend_chan = nullptr;
static ieee80211_channel *g_last_datapump_chan = nullptr;
static bool awdlCoexChannelEligible(ieee80211com *, ieee80211_channel *ch, const char *tag, int) {
    if (tag && strcmp(tag, "data") == 0) g_last_datapump_chan = ch;
    if (tag && strcmp(tag, "before-send") == 0) g_last_txsend_chan = ch;
    return ch != nullptr && ch->ic_freq != 0;
}
static void awdlCoexFillSf(iwx_sf_cfg_cmd *) {}

// Recorded firmware commands for assertions
struct CmdRecord {
    std::string kind;
    uint32_t flags = 0;
    iwx_binding_cmd bind{};
    iwx_mac_ctx_cmd mac{};
    iwx_sf_cfg_cmd sf{};
    int phy_id = -1;
    unsigned phy_chan = 0;
    int phy_width = -1;
};
static std::vector<CmdRecord> g_cmds;
static std::vector<std::string> g_call_order;
static uint32_t g_fail_bind_status = 0;
static int g_fail_bind_at_call = -1;
static int g_fail_sf_err = 0;
static int g_fail_phy_err = 0;
static int g_bind_calls = 0;
static int g_tx_send_calls = 0;
static bool g_in_notif_intr = false;
static bool g_sync_listener_called_in_intr = false;

struct WorkLoop { bool in_gate = true; bool inGate() { return in_gate; } };
struct CommandGate {
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *), void *arg0 = nullptr, void *arg1 = nullptr) {
        return fn(nullptr, arg0, arg1, nullptr, nullptr);
    }
    int commandSleep(void *, AbsoluteTime, int) { return THREAD_AWAKENED; }
    void commandWakeup(void *) {}
};

class ItlIwx {
public:
    iwx_softc com;
    struct { bool draining = false; bool busy() { return false; } void reset(int) {} } nativeScan;
    bool nativeDeferredState = false;
    bool nativeNormalScanInFlight = false, nativeScanSubmitting = false;
    ieee80211_state nativeNextState = IEEE80211_S_INIT;
    int nativeNextArg = 0;
    bool pollNativeScan(bool) { return false; }
    WorkLoop wl;
    CommandGate gate;
    WorkLoop *getMainWorkLoop() { return &wl; }
    CommandGate *getMainCommandGate() { return &gate; }
    void *getController() { return this; }
    void iwx_add_task(iwx_softc *, taskq *q, task *t) { task_add(q, t); }
    void iwx_del_task(iwx_softc *, taskq *q, task *t) { task_del(q, t); }
    void iwx_drain_setkey_q(iwx_softc *) {}
    void iwx_clear_sta_keys(iwx_softc *, iwx_node *) {}
    void iwx_leave_bss(iwx_softc *) {}
    void iwx_stop_device(iwx_softc *) {}
    void iwx_reset_tx_ring(iwx_softc *, iwx_tx_ring *) {}
    void iwx_clear_oactive(iwx_softc *, iwx_tx_ring *) {}
    void iwx_free_tx_ring(iwx_softc *, iwx_tx_ring *) {}
    void iwx_clear_reorder_buffer(iwx_softc *, iwx_rxba_data *) {}
    int iwx_run_stop(iwx_softc *) { return 0; }
    int iwx_deauth(iwx_softc *) { return 0; }
    int iwx_scan(iwx_softc *) { return 0; }
    int iwx_auth(iwx_softc *) { return 0; }
    int iwx_rs_init(iwx_softc *, iwx_node *, bool) { return 0; }
    int iwx_run(iwx_softc *) { return 0; }
    int iwx_cancel_session_protection(iwx_softc *, iwx_node *) { return 0; }
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, int, int) { return 1; }
    int awdlCoexBaRemoveAllPeers(iwx_softc *) { return 0; }
    int awdlCoexTxSetup(iwx_softc *) { return 0; }
    int awdlCoexTxTeardown(iwx_softc *) {
        g_call_order.push_back("tx-teardown");
        awdlCoexTxStaAdded = false;
        awdlCoexTxHalted = false;
        awdlCoexQueue = -1;
        return 0;
    }
    int awdlCh6TxSetup(iwx_softc *) { return 0; }
    void awdlCoexBaHandle(iwx_softc *) {}
    void awdlCoexBaPauseStep(iwx_softc *) {}
    void awdlCoexPeerPauseStep(iwx_softc *, ItlAWDL::PeerSlot &) {}
    void awdlCoexPeerHoldDrain(iwx_softc *, unsigned &) {}
    int awdlCoexAmsduTry(iwx_softc *, ItlAWDL::PeerSlot &, mbuf_t) { return 0; }
    bool awdlCoexPeerSendAgg(iwx_softc *, ItlAWDL::PeerSlot &, mbuf_t) { return false; }
    void awdlSchedSecondMgmtStep(iwx_softc *) {}
    void awdlAirtimeSample(iwx_softc *) {}
    void awdlCh6TxSend(iwx_softc *, uint64_t) {}
    void awdlSchedCh6Remove(iwx_softc *) { awdlSchedCh6Added = false; g_call_order.push_back("ch6-remove"); }
    void awdlSchedSpTick(iwx_softc *) {}
    int awdlSchedSpCancel(iwx_softc *) { g_call_order.push_back("sp-cancel"); return 0; }
    void awdlCoexCountryAnswer(iwx_softc *) {}
    int iwx_mcc_request(iwx_softc *, uint16_t, uint8_t, ItlAWDL::MccSample *, bool) { return 0; }
    void iwx_fill_sf_command(iwx_softc *, iwx_sf_cfg_cmd *, ieee80211_node *) {}
    int iwx_tx(iwx_softc *, mbuf_t m, ieee80211_node *ni, int, int = -1) {
        mbuf_freem(m);
        if (ni) --ni->refcnt;
        return 0;
    }

    int awdlCoexMacSend(iwx_softc *sc, uint32_t action) {
        if (g_in_notif_intr) g_sync_listener_called_in_intr = true;
        CmdRecord rec;
        rec.kind = "mac-coex";
        rec.mac.id_and_color = IWX_FW_CMD_ID_AND_COLOR(kAwdlCoexMacId, 0);
        rec.mac.action = action;
        rec.mac.mac_type = IWX_FW_MAC_TYPE_LISTENER;
        rec.mac.tsf_id = IWX_TSF_ID_B;
        auto *in = reinterpret_cast<iwx_node *>(sc->sc_ic.ic_bss);
        auto *stationChan = in && in->in_phyctxt ? in->in_phyctxt->channel : nullptr;
        bool promisc = awdlCoexOwnChan && stationChan &&
            ieee80211_chan2ieee(&sc->sc_ic, awdlCoexOwnChan) != ieee80211_chan2ieee(&sc->sc_ic, stationChan);
        rec.mac.filter_flags = promisc ? (IWX_MAC_FILTER_IN_PROMISC | IWX_MAC_FILTER_IN_CONTROL_AND_MGMT | IWX_MAC_FILTER_ACCEPT_GRP)
                                       : IWX_MAC_FILTER_ACCEPT_GRP;
        g_cmds.push_back(rec);
        g_call_order.push_back("mac-coex");
        return 0;
    }
    int iwx_phy_ctxt_cmd(iwx_softc *sc, iwx_phy_ctxt *ctxt, uint8_t, uint8_t, uint32_t, uint32_t) {
        if (g_in_notif_intr) g_sync_listener_called_in_intr = true;
        CmdRecord rec;
        rec.kind = "phy";
        rec.phy_id = ctxt->id;
        rec.phy_chan = ctxt->channel ? ieee80211_chan2ieee(&sc->sc_ic, ctxt->channel) : 0;
        rec.phy_width = awdlCoexPhyWidth;
        g_cmds.push_back(rec);
        g_call_order.push_back("phy-" + std::to_string(ctxt->id));
        return g_fail_phy_err;
    }
    int iwx_send_cmd_pdu(iwx_softc *, uint32_t id, uint32_t flags, uint16_t, const void *data) {
        if (g_in_notif_intr) g_sync_listener_called_in_intr = true;
        CmdRecord rec;
        rec.flags = flags;
        if (id == IWX_REPLY_SF_CFG_CMD) {
            rec.kind = "sf";
            rec.sf = *static_cast<const iwx_sf_cfg_cmd *>(data);
            g_cmds.push_back(rec);
            g_call_order.push_back("sf-" + std::to_string(rec.sf.state) + (flags == 0 ? "-sync" : "-async"));
            return g_fail_sf_err;
        } else if (id == IWX_MAC_CONTEXT_CMD) {
            rec.kind = "mac";
            rec.mac = *static_cast<const iwx_mac_ctx_cmd *>(data);
            g_cmds.push_back(rec);
            g_call_order.push_back("mac-" + std::to_string(rec.mac.id_and_color & 0xff));
        } else {
            rec.kind = "other";
            g_cmds.push_back(rec);
        }
        return 0;
    }
    int iwx_send_cmd_pdu_status(iwx_softc *, uint32_t id, uint16_t, const void *data, uint32_t *status) {
        if (g_in_notif_intr) g_sync_listener_called_in_intr = true;
        *status = 0;
        if (id == IWX_BINDING_CONTEXT_CMD) {
            ++g_bind_calls;
            CmdRecord rec;
            rec.kind = "bind";
            rec.bind = *static_cast<const iwx_binding_cmd *>(data);
            g_cmds.push_back(rec);
            g_call_order.push_back("bind-" + std::to_string(rec.bind.id_and_color & 0xff) + "-" +
                                    std::to_string(rec.bind.action));
            if (g_fail_bind_at_call == g_bind_calls) {
                *status = g_fail_bind_status;
            }
        }
        return 0;
    }

    int iwx_sf_config(iwx_softc *, int);
    int awdlSchedHandleMac(iwx_softc *, uint32_t);
    bool awdlSchedHandleEnsure(iwx_softc *);
    bool awdlSchedCh6Ensure(iwx_softc *);
    void awdlCoexRetarget(iwx_softc *);
    bool awdlCoexRtgTransition(iwx_softc *, bool, bool, int, uint8_t, uint32_t) { return false; }
    int awdlCoexListener(iwx_softc *, bool);
    void awdlCoexScheduleStart(iwx_softc *);
    static bool awdlCoexDemandAllowed(const iwx_softc *) { return true; }
    int iwx_set_pslevel(iwx_softc *, int, int, int) { return 0; }
    int iwx_effective_pslevel(iwx_softc *) { return 0; }
    static void iwx_port_auth_task(void *);
    void iwx_queue_port_auth(iwx_softc *, uint32_t, uint32_t);
    void iwx_try_promote_port_on_run(iwx_softc *);
    static void awdlCoexCycleTask(void *);
    static void awdlCoexStartTask(void *);
    static void awdlCoexTxTask(void *);
    void awdlCoexDataPump(iwx_softc *, unsigned = ~0U);
    void awdlCoexTxSend(iwx_softc *);
    static void iwx_newstate_task(void *);
    static int iwx_newstate(ieee80211com *, ieee80211_state, int);
    void iwx_stop(_ifnet *);
};

// EXTRACTED_DRIVER_CODE

static void setup_channels(ieee80211com &ic) {
    for (unsigned ch = 1; ch <= 14; ++ch) {
        ic.ic_channels[ch].ic_freq = 2407 + ch * 5;
        ic.ic_channels[ch].ic_center_freq1 = ic.ic_channels[ch].ic_freq;
        ic.ic_channels[ch].ic_flags = IEEE80211_CHAN_2GHZ;
        setbit(ic.ic_chan_active, ch);
    }
    for (unsigned ch : {36u, 40u, 44u, 48u, 149u, 153u, 157u, 161u}) {
        ic.ic_channels[ch].ic_freq = 5000 + ch * 5;
        ic.ic_channels[ch].ic_center_freq1 = (ch >= 149) ? 5775 : 5210;
        ic.ic_channels[ch].ic_flags = IEEE80211_CHAN_5GHZ | IEEE80211_CHAN_VHT80;
        setbit(ic.ic_chan_active, ch);
    }
}

static void reset_env(ItlIwx &drv, iwx_node &bss) {
    drv = ItlIwx{};
    auto &sc = drv.com;
    sc.sc_ic.ic_if.if_softc = &sc;
    sc.sc_ic.ic_softc = &sc;
    sc.sc_ic.ic_state = IEEE80211_S_RUN;
    sc.ns_nstate = IEEE80211_S_RUN;
    sc.sc_generation = 1;
    sc.sc_assoc_gen = 1;
    sc.sc_ic.ic_caps = IEEE80211_C_TX_M4_ACK_WAIT;
    sc.sc_phyctxt[0].id = 0;
    sc.sc_phyctxt[1].id = 1;
    sc.sc_phyctxt[2].id = 2;
    setbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA);
    setbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT);
    setup_channels(sc.sc_ic);
    bss = iwx_node{};
    bss.in_id = 0;
    bss.in_color = 0;
    bss.in_phyctxt = &sc.sc_phyctxt[0];
    sc.sc_ic.ic_bss = &bss.in_ni;
    sc.sc_newstate = [](ieee80211com *ic, ieee80211_state st, int) -> int { ic->ic_state = st; return 0; };
    task_set(&sc.awdl_start_task, ItlIwx::awdlCoexStartTask, &sc, "awdl_start_task");
    task_set(&sc.port_auth_task, ItlIwx::iwx_port_auth_task, &sc, "iwx_port_auth_task");

    awdlCoexMulti = true;
    awdlCoexMultiActive = false;
    awdlCoexPhyShared = false;
    awdlCoexMultiState = "off";
    awdlCoexOwnChan = nullptr;
    awdlCoexOwnWidth = -1;
    awdlCoexChannel = 0;
    awdlCoexAdded = false;
    awdlCoexAddingGen = -1;
    awdlCoexRemovingGen = -1;
    awdlCoexBrokenGeneration = -1;
    awdlCoexPhyUncertainGen = -1;
    awdlCoexGeneration = -1;
    awdlCoexStationReadyGen = 1;
    awdlCoexStationTransitionGen = -1;
    awdlCoexProbe = true;
    awdlCoexWant = true;
    awdlCoexTx = true;
    awdlCoexData = true;
    awdlCoexTxStaAdded = false;
    awdlCoexTxHalted = false;
    awdlCoexInFlight = false;
    awdlCoexQueue = -1;
    awdlCoexMovePending = false;
    awdlCoexLastMoveUS = 0;
    awdlCoexLastDataUS = 0;
    awdlCoexLastSyncUS = 0;
    awdlCoexCycleFlips = 0;
    awdlCoexIdleSyncFrames = 0;
    awdlCoexAwSyncFrames = 0;
    awdlSchedSp = false;
    awdlSchedSpOff = false;
    awdlSchedHandle = false;
    awdlSchedHandleOff = false;
    awdlSchedHandleAdded = false;
    awdlSchedHandleGen = -1;
    awdlSchedCh6 = false;
    awdlSchedCh6Off = false;
    awdlSchedCh6Added = false;
    awdlSchedCh6Gen = -1;
    awdlStopping = false;
    g_cmds.clear();
    g_call_order.clear();
    g_scheduled_tasks.clear();
    g_fail_bind_at_call = -1;
    g_fail_bind_status = 0;
    g_fail_sf_err = 0;
    g_fail_phy_err = 0;
    g_bind_calls = 0;
    g_tx_send_calls = 0;
    g_now_us = 100000000ULL;
    g_test_pick_own = 149;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE80;
}

int main() {
    ItlIwx drv;
    iwx_node bss;

    // -------------------------------------------------------------------------
    // Case 1: Exact RF equivalence (149@80 STA + 149@80 AWDL -> Shared PHY 0 + Binding 0)
    // -------------------------------------------------------------------------
    reset_env(drv, bss);
    auto &sc = drv.com;
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE80));
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexAdded);
    assert(awdlCoexMultiActive);
    assert(awdlCoexPhyShared);
    assert(strcmp(awdlCoexMultiState, "shared-station") == 0);
    assert(awdlCoexListenerPhy(&sc, &bss) == &sc.sc_phyctxt[0]);
    assert(awdlCoexChannel == 149 && awdlCoexOwnWidth == 80);
    // PHY 1 must NOT be modified
    for (const auto &c : g_cmds)
        assert(!(c.kind == "phy" && c.phy_id == kAwdlCoexPhyId));
    // Synchronous SF_INIT_OFF sent BEFORE Binding 0 modify
    assert(g_call_order.size() >= 3);
    size_t sf_idx = 999, bind_idx = 999;
    for (size_t i = 0; i < g_cmds.size(); ++i) {
        if (g_cmds[i].kind == "sf" && g_cmds[i].sf.state == IWX_SF_INIT_OFF) {
            assert(g_cmds[i].flags == 0); // synchronous, NOT IWX_CMD_ASYNC
            sf_idx = i;
        }
        if (g_cmds[i].kind == "bind") {
            assert(g_cmds[i].bind.action == IWX_FW_CTXT_ACTION_MODIFY);
            assert((g_cmds[i].bind.id_and_color & 0xff) == 0);
            assert((g_cmds[i].bind.macs[0] & 0xff) == 0);
            assert((g_cmds[i].bind.macs[1] & 0xff) == kAwdlCoexMacId);
            assert(g_cmds[i].bind.lmac_id == IWX_LMAC_5G_INDEX);
            bind_idx = i;
        }
        if (g_cmds[i].kind == "mac-coex") {
            assert(g_cmds[i].mac.tsf_id == IWX_TSF_ID_B);
            assert((g_cmds[i].mac.filter_flags & IWX_MAC_FILTER_IN_PROMISC) == 0);
        }
    }
    assert(sf_idx < bind_idx);

    // Distinct TSF IDs across MAC 1 (B), MAC 2 (C), MAC 3 (D) + HandleEnsure on shared PHY 0
    g_cmds.clear();
    awdlSchedHandle = true;
    assert(drv.awdlSchedHandleEnsure(&sc));
    assert(awdlSchedHandleAdded);
    bool saw_handle_mac = false, saw_shared_bind = false;
    for (const auto &c : g_cmds) {
        if (c.kind == "mac" && (c.mac.id_and_color & 0xff) == kAwdlSchedHandleMacId) {
            assert(c.mac.tsf_id == IWX_TSF_ID_C);
            saw_handle_mac = true;
        }
        if (c.kind == "bind") {
            assert((c.bind.id_and_color & 0xff) == 0);
            assert((c.bind.macs[0] & 0xff) == 0);
            assert((c.bind.macs[1] & 0xff) == kAwdlCoexMacId);
            assert((c.bind.macs[2] & 0xff) == kAwdlSchedHandleMacId);
            saw_shared_bind = true;
        }
    }
    assert(saw_handle_mac && saw_shared_bind);

    // Channel 6 handle uses IWX_TSF_ID_D when station is on 5GHz
    g_cmds.clear();
    awdlSchedCh6 = true;
    assert(drv.awdlSchedCh6Ensure(&sc));
    bool saw_ch6_mac = false;
    for (const auto &c : g_cmds) {
        if (c.kind == "mac" && (c.mac.id_and_color & 0xff) == kAwdlSchedCh6MacId) {
            assert(c.mac.tsf_id == IWX_TSF_ID_D);
            saw_ch6_mac = true;
        }
    }
    assert(saw_ch6_mac);

    // DataPump & TxSend use awdlCoexListenerPhy(sc, in)->channel (PHY 0)
    awdlCoexTxStaAdded = true;
    sc.txq[1].ring_count = 16;
    awdlCoexQueue = 1;
    sc.sc_phyctxt[1].channel = nullptr; // prove PHY 1 is NOT dereferenced when shared!
    g_last_datapump_chan = nullptr;
    g_last_txsend_chan = nullptr;
    drv.awdlCoexDataPump(&sc);
    drv.awdlCoexTxSend(&sc);
    assert(awdlCoexTxSubmitted == 1);
    assert(g_last_datapump_chan == &sc.sc_ic.ic_channels[149]);
    assert(g_last_txsend_chan == &sc.sc_ic.ic_channels[149]);

    // Clean teardown while staying associated restores SF_FULL_ON and cancels SPs first
    g_cmds.clear();
    g_call_order.clear();
    assert(drv.awdlCoexListener(&sc, false) == 0);
    assert(!awdlCoexAdded && !awdlCoexMultiActive && !awdlCoexPhyShared);
    size_t sp_pos = 999, unbind_pos = 999, mac_rm_pos = 999, sf_full_pos = 999;
    for (size_t i = 0; i < g_call_order.size(); ++i) {
        if (g_call_order[i] == "sp-cancel" && sp_pos == 999) sp_pos = i;
        if (g_call_order[i] == "bind-0-2" && unbind_pos == 999) unbind_pos = i;
        if (g_call_order[i] == "mac-coex" && mac_rm_pos == 999) mac_rm_pos = i;
        if (g_call_order[i] == "sf-1-async") sf_full_pos = i;
    }
    assert(sp_pos < unbind_pos && unbind_pos < mac_rm_pos && mac_rm_pos < sf_full_pos);

    // Teardown during disconnect (awdlCoexStationTransitionGen == gen) does NOT restore SF_FULL_ON
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    g_cmds.clear();
    awdlCoexStationTransitionGen = sc.sc_generation;
    assert(drv.awdlCoexListener(&sc, false) == 0);
    for (const auto &c : g_cmds)
        assert(!(c.kind == "sf" && c.sf.state == IWX_SF_FULL_ON));

    // Non-CDB device uses IWX_LMAC_24G_INDEX even on 5 GHz, and SMART_FIFO_OFFLOAD skips SF cmd
    reset_env(drv, bss);
    clrbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_CDB_SUPPORT);
    setbit(sc.sc_ucode_api, IWX_UCODE_TLV_API_SMART_FIFO_OFFLOAD);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexPhyShared);
    for (const auto &c : g_cmds) {
        assert(c.kind != "sf");
        if (c.kind == "bind")
            assert(c.bind.lmac_id == IWX_LMAC_24G_INDEX);
    }

    // -------------------------------------------------------------------------
    // Case 2: Width / Center / Band mismatches -> Separate PHY 1
    // -------------------------------------------------------------------------
    reset_env(drv, bss);
    // 2a: 149@80 vs 149@160
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_160;
    bss.in_ni.ni_chan->ic_center_freq1 = 5775 + 40; // 160 center
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE80));
    // Reverse: 149@80 STA vs 149@160 AWDL
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    bss.in_ni.ni_chan->ic_center_freq1 = 5775;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE160));
    // 2b: 149@80 STA vs 149@20 AWDL refuses, while 149@40 STA (HT40+/HT40-) vs 149@20 AWDL shares primary 20 MHz
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE20));
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_40;
    bss.in_ni.ni_chan->ic_center_freq1 = 5755; // HT40+ (5745 - 5755 = -10)
    assert(awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE20));
    bss.in_ni.ni_chan->ic_center_freq1 = 5735; // HT40- (5745 - 5735 = +10)
    assert(awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE20));
    // Malformed 40 MHz center (0 or 80 MHz center 5775) or mismatched ni_primary_chan must refuse
    bss.in_ni.ni_chan->ic_center_freq1 = 0;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE20));
    bss.in_ni.ni_chan->ic_center_freq1 = 5775;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE20));
    bss.in_ni.ni_chan->ic_center_freq1 = 5755;
    bss.in_ni.ni_primary_chan = 153;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE20));
    bss.in_ni.ni_primary_chan = 0;
    // Reverse: 149@20 STA vs 149@40 AWDL refuses
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE40));
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_40;
    bss.in_ni.ni_chan->ic_center_freq1 = 5755;
    // 2c: HT40+ vs HT40-
    ieee80211_channel awdl40minus = sc.sc_ic.ic_channels[149];
    awdl40minus.ic_center_freq1 = 5735; // 5745 - 5735 = +10 (HT40-) vs STA 5745 - 5755 = -10 (HT40+)
    assert(!awdlCoexCanSharePhy(&sc, &bss, &awdl40minus, IWX_PHY_VHT_CHANNEL_MODE40));
    // 2d: 80+80 never shares
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80P80;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE80));
    // 2e: 6 GHz ch 149 (6695 MHz) never matches 5 GHz ch 149 (5745 MHz)
    ieee80211_channel sta6g = sc.sc_ic.ic_channels[149];
    sta6g.ic_freq = 6695;
    sta6g.ic_center_freq1 = 6725;
    bss.in_ni.ni_chan = &sta6g;
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = &sta6g;
    assert(!awdlCoexCanSharePhy(&sc, &bss, &sc.sc_ic.ic_channels[149], IWX_PHY_VHT_CHANNEL_MODE80));
    // 2f: 149@80 STA vs 6@20 AWDL -> Separate PHY 1
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 6;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexAdded && awdlCoexMultiActive && !awdlCoexPhyShared);
    assert(awdlCoexListenerPhy(&sc, &bss) == &sc.sc_phyctxt[1]);
    assert(strcmp(awdlCoexMultiState, "own-channel") == 0);

    // 2g: 2.4 GHz ch 6@20 STA + 6@20 AWDL -> Shared PHY 0, awdlSchedCh6Ensure skips PHY 2
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[6];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 6;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexPhyShared && awdlCoexMultiActive && awdlCoexChannel == 6);
    awdlSchedHandle = true;
    assert(drv.awdlSchedHandleEnsure(&sc));
    awdlSchedCh6 = true;
    g_cmds.clear();
    assert(!drv.awdlSchedCh6Ensure(&sc));
    assert(g_cmds.empty());

    // 2h: 5 GHz 149@40 STA + 149@20 AWDL -> Shared PHY 0 (ExactMatch, width 20), avoiding same-primary dual-binding TX starvation
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_40;
    bss.in_ni.ni_chan->ic_center_freq1 = 5755;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 149;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexAdded && awdlCoexMultiActive && awdlCoexPhyShared);
    assert(awdlCoexPhyShareMode == PhyShareMode::ExactMatch);
    assert(awdlCoexChannel == 149 && awdlCoexOwnWidth == 20);
    assert(awdlCoexListenerPhy(&sc, &bss) == &sc.sc_phyctxt[0]);
    assert(strcmp(awdlCoexMultiState, "shared-station") == 0);

    // -------------------------------------------------------------------------
    // Case 2b: the handle's binding refused: off for this firmware generation, and marked for the next (SchedCmdOff).
    // 2026-12-15: it was off for the boot, and with it the scheduler and (then) all of AWDL's sending.
    // -------------------------------------------------------------------------
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 6;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    awdlSchedHandle = true;
    awdlSchedHandleOff = false;
    awdlSchedCmdOff = ItlAWDL::SchedCmdOff();
    g_fail_bind_at_call = g_bind_calls + 1;
    g_fail_bind_status = 1;
    assert(!drv.awdlSchedHandleEnsure(&sc));
    assert(awdlSchedHandleOff && !awdlSchedHandleAdded && awdlSchedHandleErr == (0x40000000U | 1));
    assert(awdlSchedCmdOff.pending() && awdlSchedCmdOff.gen == sc.sc_generation && awdlSchedCmdOff.count == 1);
    g_fail_bind_at_call = -1;
    g_fail_bind_status = 0;
    g_cmds.clear();
    assert(!drv.awdlSchedHandleEnsure(&sc) && g_cmds.empty());         // nothing more in this generation
    assert(!awdlSchedCmdOff.over(sc.sc_generation) && awdlSchedCmdOff.over(sc.sc_generation + 1));
    awdlSchedHandleOff = false;
    awdlSchedHandle = false;

    // -------------------------------------------------------------------------
    // Case 3: Dynamic Separate <-> Shared transitions in awdlCoexRetarget
    // -------------------------------------------------------------------------
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 6;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(!awdlCoexPhyShared && awdlCoexMultiActive);
    awdlSchedHandle = true;
    assert(drv.awdlSchedHandleEnsure(&sc));
    awdlCoexTxStaAdded = true;
    sc.txq[1].ring_count = 16;
    sc.txq[1].queued = 0;
    awdlCoexQueue = 1;

    // Separate (ch 6) -> Shared (ch 149@80) after 10 s cooldown
    g_now_us += 11000000ULL;
    g_test_pick_own = 149;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE80;
    g_cmds.clear();
    g_call_order.clear();
    drv.awdlCoexRetarget(&sc);
    assert(awdlCoexPhyShared && awdlCoexMultiActive);
    assert(awdlCoexChannel == 149 && awdlCoexOwnWidth == 80);
    assert(awdlCoexListenerPhy(&sc, &bss) == &sc.sc_phyctxt[0]);
    assert(strcmp(awdlCoexMultiState, "shared-station") == 0);
    // Verify order: sp-cancel -> sf-3-sync -> tx-teardown -> bind-1-2 (unbind MAC 2) -> bind-1-3 (remove PHY 1) ->
    // mac-coex (REMOVE) -> mac-coex (ADD) -> bind-0-2 (add MAC 1) -> bind-0-2 (add MAC 2)
    size_t p_sp = 999, p_sf = 999, p_txtd = 999, p_mod1 = 999, p_rm1 = 999, p_mac_rm = 999, p_mac_add = 999,
           p_mod0_first = 999, p_mod0_last = 999;
    for (size_t i = 0; i < g_call_order.size(); ++i) {
        if (g_call_order[i] == "sp-cancel") p_sp = i;
        if (g_call_order[i] == "sf-3-sync") p_sf = i;
        if (g_call_order[i] == "tx-teardown") p_txtd = i;
        if (g_call_order[i] == "bind-1-2") p_mod1 = i;
        if (g_call_order[i] == "bind-1-3") p_rm1 = i;
        if (g_call_order[i] == "mac-coex") {
            if (p_mac_rm == 999) p_mac_rm = i;
            else p_mac_add = i;
        }
        if (g_call_order[i] == "bind-0-2") {
            if (p_mod0_first == 999) p_mod0_first = i;
            p_mod0_last = i;
        }
    }
    assert(p_sp < p_sf && p_sf < p_txtd && p_txtd < p_mod1 && p_mod1 < p_rm1 &&
           p_rm1 < p_mac_rm && p_mac_rm < p_mac_add && p_mac_add < p_mod0_first && p_mod0_first < p_mod0_last);
    assert(!awdlCoexTxStaAdded && !awdlCoexTxHalted && awdlCoexTxSetupTried == 0);
    std::vector<uint32_t> share_mac_actions;
    for (const auto &c : g_cmds)
        if (c.kind == "mac-coex") share_mac_actions.push_back(c.mac.action);
    assert(share_mac_actions.size() == 2 &&
           share_mac_actions[0] == IWX_FW_CTXT_ACTION_REMOVE &&
           share_mac_actions[1] == IWX_FW_CTXT_ACTION_ADD);
    // Check Binding 0 receives MAC 1 first, then MAC 2 in a second MODIFY (never 2 MACs at once)
    std::vector<iwx_binding_cmd> b0_adds;
    for (const auto &c : g_cmds) {
        if (c.kind == "bind" && (c.bind.id_and_color & 0xff) == 0)
            b0_adds.push_back(c.bind);
    }
    assert(b0_adds.size() == 2);
    assert((b0_adds[0].macs[1] & 0xff) == kAwdlCoexMacId && b0_adds[0].macs[2] == IWX_FW_CTXT_INVALID);
    assert((b0_adds[1].macs[1] & 0xff) == kAwdlCoexMacId && (b0_adds[1].macs[2] & 0xff) == kAwdlSchedHandleMacId);

    // Shared (149@80) -> Separate (STA switches to 149@160 while AWDL stays 149@80 -> safety unshare!)
    // Simulate awdlCoexTxTask having rebuilt STA 4 + queue after the prior transition.
    awdlCoexTxStaAdded = true;
    awdlCoexQueue = 1;
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_160;
    bss.in_ni.ni_chan->ic_center_freq1 = 5775 + 40;
    g_cmds.clear();
    g_call_order.clear();
    g_now_us += 1000; // only 1 ms later -> verifies safety unshare skips 10s cooldown!
    drv.awdlCoexRetarget(&sc);
    assert(!awdlCoexPhyShared && awdlCoexMultiActive);
    assert(awdlCoexListenerPhy(&sc, &bss) == &sc.sc_phyctxt[1]);
    assert(strcmp(awdlCoexMultiState, "own-channel") == 0);
    size_t u_sp = 999, u_txtd = 999, u_mod0_first = 999, u_mod0_last = 999,
           u_mac_rm = 999, u_phy1 = 999, u_mac_add = 999, u_add1 = 999, u_mod1 = 999;
    for (size_t i = 0; i < g_call_order.size(); ++i) {
        if (g_call_order[i] == "sp-cancel") u_sp = i;
        if (g_call_order[i] == "tx-teardown") u_txtd = i;
        if (g_call_order[i] == "bind-0-2") {
            if (u_mod0_first == 999) u_mod0_first = i;
            u_mod0_last = i;
        }
        if (g_call_order[i] == "mac-coex") {
            if (u_mac_rm == 999) u_mac_rm = i;
            else u_mac_add = i;
        }
        if (g_call_order[i] == "phy-1") u_phy1 = i;
        if (g_call_order[i] == "bind-1-1") u_add1 = i;
        if (g_call_order[i] == "bind-1-2") u_mod1 = i;
    }
    assert(u_sp < u_txtd && u_txtd < u_mod0_first && u_mod0_first < u_mod0_last &&
           u_mod0_last < u_mac_rm && u_mac_rm < u_phy1 && u_phy1 < u_mac_add &&
           u_mac_add < u_add1 && u_add1 < u_mod1);
    assert(!awdlCoexTxStaAdded && !awdlCoexTxHalted && awdlCoexTxSetupTried == 0);
    std::vector<uint32_t> unshare_mac_actions;
    for (const auto &c : g_cmds)
        if (c.kind == "mac-coex") unshare_mac_actions.push_back(c.mac.action);
    assert(unshare_mac_actions.size() == 2 &&
           unshare_mac_actions[0] == IWX_FW_CTXT_ACTION_REMOVE &&
           unshare_mac_actions[1] == IWX_FW_CTXT_ACTION_ADD);
    // Check Binding 0 removes MAC 2 first, then MAC 1 (never 0x6 mask!)
    std::vector<iwx_binding_cmd> b0_rms;
    for (const auto &c : g_cmds) {
        if (c.kind == "bind" && (c.bind.id_and_color & 0xff) == 0)
            b0_rms.push_back(c.bind);
    }
    assert(b0_rms.size() == 2);
    assert((b0_rms[0].macs[1] & 0xff) == kAwdlCoexMacId && b0_rms[0].macs[2] == IWX_FW_CTXT_INVALID);
    assert(b0_rms[1].macs[1] == IWX_FW_CTXT_INVALID && b0_rms[1].macs[2] == IWX_FW_CTXT_INVALID);

    // Refusal rollback on Separate -> Shared: Binding 0 refused restores Binding 1,
    // sets awdlCoexLastMoveUS cooldown, restores SF_FULL_ON, and lifts temporary TX halt!
    // With handle bound: call 1 = bind-1-2 (unbind MAC 2), call 2 = bind-1-3 (remove PHY 1),
    // call 3 = bind-0-2 (add MAC 1) -> refuse call 3, then also test refusing call 4 (add MAC 2).
    awdlCoexTxStaAdded = true;
    awdlCoexQueue = 1;
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    bss.in_ni.ni_chan->ic_center_freq1 = 5775;
    g_now_us += kAwdlCoexMoveSettleUS + 1000000ULL;
    drv.awdlCoexRetarget(&sc); // arms settle timer
    g_now_us += kAwdlCoexMoveSettleUS + 1000000ULL;
    g_cmds.clear();
    g_call_order.clear();
    g_bind_calls = 0;
    g_fail_bind_at_call = 3; // 1: bind-1-2, 2: bind-1-3, 3: bind-0-2 (MAC 1) -> fail
    g_fail_bind_status = 1;
    drv.awdlCoexRetarget(&sc);
    assert(!awdlCoexPhyShared && awdlCoexBrokenGeneration != sc.sc_generation);
    assert(awdlCoexLastMoveUS == g_now_us);
    assert(strcmp(awdlCoexMultiState, "share-bind-refused") == 0);
    assert(sc.sc_sf_state == IWX_SF_FULL_ON);
    assert(!awdlCoexTxHalted && awdlCoexTxSetupTried == 0);
    assert(std::find(g_call_order.begin(), g_call_order.end(), "bind-1-1") != g_call_order.end()); // restored Binding 1!
    g_fail_bind_at_call = -1;
    g_fail_bind_status = 0;

    // Also test refusal at call 4 (MAC 2 refused on Binding 0 -> unbinds MAC 1 and restores Binding 1)
    awdlCoexTxStaAdded = true;
    awdlCoexQueue = 1;
    g_now_us += 11000000ULL;
    drv.awdlCoexRetarget(&sc); // arms settle timer
    g_now_us += kAwdlCoexMoveSettleUS + 1000000ULL;
    g_cmds.clear();
    g_call_order.clear();
    g_bind_calls = 0;
    g_fail_bind_at_call = 4; // 4: bind-0-2 (MAC 2) -> fail
    g_fail_bind_status = 1;
    drv.awdlCoexRetarget(&sc);
    assert(!awdlCoexPhyShared && awdlCoexBrokenGeneration != sc.sc_generation);
    assert(strcmp(awdlCoexMultiState, "share-bind-refused") == 0);
    assert(sc.sc_sf_state == IWX_SF_FULL_ON);
    assert(!awdlCoexTxHalted && awdlCoexTxSetupTried == 0);
    assert(std::find(g_call_order.begin(), g_call_order.end(), "bind-1-1") != g_call_order.end());
    g_fail_bind_at_call = -1;
    g_fail_bind_status = 0;

    // Separate -> Shared on ch 6 removes ch 6 MAC/PHY first
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 44;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    awdlSchedCh6Added = true;
    awdlCoexTxStaAdded = true;
    sc.txq[1].ring_count = 16;
    sc.txq[1].queued = 0;
    awdlCoexQueue = 1;
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[6];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_20;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 6;
    g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    g_now_us += 11000000ULL;
    g_call_order.clear();
    drv.awdlCoexRetarget(&sc);
    assert(awdlCoexPhyShared && !awdlSchedCh6Added);
    assert(std::find(g_call_order.begin(), g_call_order.end(), "ch6-remove") != g_call_order.end());

    // -------------------------------------------------------------------------
    // Case 4: Delayed WPA2/WPA3 ni_port_valid -> async awdl_start_task (never sync in intr)
    //         Plus Open/WEP/PMKSA immediate activation & cancellation on stop/RUN->SCAN
    // -------------------------------------------------------------------------
    // 4a: Open network (no RSNON) -> starts at S_RUN immediately
    reset_env(drv, bss);
    sc.sc_ic.ic_state = IEEE80211_S_ASSOC;
    sc.ns_nstate = IEEE80211_S_RUN;
    sc.sc_ic.ic_flags = 0;
    bss.in_ni.ni_port_valid = 0;
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    ItlIwx::iwx_newstate_task(&sc);
    assert(awdlCoexAdded && awdlCoexPhyShared);

    // 4b: PMKSA / 802.11r (RSNON with ni_port_valid == 1 already) -> starts at S_RUN immediately
    reset_env(drv, bss);
    sc.sc_ic.ic_state = IEEE80211_S_ASSOC;
    sc.ns_nstate = IEEE80211_S_RUN;
    sc.sc_ic.ic_flags = IEEE80211_F_RSNON;
    bss.in_ni.ni_port_valid = 1;
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    ItlIwx::iwx_newstate_task(&sc);
    assert(awdlCoexAdded && awdlCoexPhyShared);

    // 4c: Delayed WPA2/WPA3 (RSNON, ni_port_valid == 0 at S_RUN -> M4 ACK schedules awdl_start_task)
    reset_env(drv, bss);
    sc.sc_ic.ic_state = IEEE80211_S_ASSOC;
    sc.ns_nstate = IEEE80211_S_RUN;
    sc.sc_ic.ic_flags = IEEE80211_F_RSNON;
    bss.in_ni.ni_port_valid = 0;
    bss.in_ni.ni_flags = IEEE80211_NODE_TXRXPROT;
    bss.in_ni.ni_assoc_gen = 1;
    bss.in_ni.ni_m4_gen = 1;
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    ItlIwx::iwx_newstate_task(&sc);
    assert(!awdlCoexAdded); // deferred!
    assert(g_scheduled_tasks.empty());

    // Kill Mutant A5-start-task-no-port-defer: calling awdlCoexStartTask directly while RSNON
    // and ni_port_valid == 0 MUST defer without calling awdlCoexListener!
    const uint32_t addsBefore = awdlCoexAdds;
    g_cmds.clear();
    ItlIwx::awdlCoexStartTask(&sc);
    assert(!awdlCoexAdded && awdlCoexAdds == addsBefore && g_cmds.empty());

    // Simulate M4 ACK inside iwx_notif_intr: must NOT call awdlCoexListener synchronously!
    iwx_tx_data m4txd{};
    m4txd.is_eapol_m4 = 1;
    m4txd.m4_gen = 1;
    m4txd.assoc_gen = 1;
    g_in_notif_intr = true;
    iwx_handle_m4_tx_done(&sc, &m4txd, IWX_TX_STATUS_SUCCESS, false);
    g_in_notif_intr = false;
    assert(!g_sync_listener_called_in_intr);
    assert(bss.in_ni.ni_m4_acked == 1 && !bss.in_ni.ni_port_valid);
    assert(!awdlCoexAdded); // still NOT added synchronously inside intr
    assert(g_scheduled_tasks.size() == 1 && g_scheduled_tasks[0] == &sc.port_auth_task);
    g_scheduled_tasks.clear();
    // Run the deferred port-auth task asynchronously under the gate
    ItlIwx::iwx_port_auth_task(&sc);
    assert(bss.in_ni.ni_port_valid == 1);
    assert(!awdlCoexAdded); // still NOT added synchronously inside intr
    assert(g_scheduled_tasks.size() == 1 && g_scheduled_tasks[0] == &sc.awdl_start_task);
    // Run scheduled task asynchronously in command gate
    ItlIwx::awdlCoexStartTask(&sc);
    assert(awdlCoexAdded && awdlCoexPhyShared);

    // 4d: iwx_newstate RUN -> SCAN and iwx_stop both cancel awdl_start_task
    g_deleted_tasks.clear();
    sc.sc_ic.ic_state = IEEE80211_S_RUN;
    ItlIwx::iwx_newstate(&sc.sc_ic, IEEE80211_S_SCAN, -1);
    assert(std::find(g_deleted_tasks.begin(), g_deleted_tasks.end(), &sc.awdl_start_task) != g_deleted_tasks.end());
    g_deleted_tasks.clear();
    drv.iwx_stop(&sc.sc_ic.ic_if);
    assert(std::find(g_deleted_tasks.begin(), g_deleted_tasks.end(), &sc.awdl_start_task) != g_deleted_tasks.end());

    // -------------------------------------------------------------------------
    // Case 5: awdlSchedSp && awdlSchedSpOff fault quiescence vs !awdlSchedSp
    // -------------------------------------------------------------------------
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    awdlCoexTxStaAdded = true;
    awdlCoexQueue = 1;
    sc.txq[1].ring_count = 16;

    // 5a: awdlSchedSp && awdlSchedSpOff after a command refused in this generation -> quiesces (0 idle sync frames)
    awdlSchedSp = true;
    awdlSchedSpOff = true;
    awdlSchedCmdOff = ItlAWDL::SchedCmdOff();
    awdlSchedCmdOff.refused(sc.sc_generation);
    awdlCoexIdleSyncFrames = 0;
    awdlCoexLastSyncUS = 0;
    ItlIwx::awdlCoexTxTask(&sc);
    assert(awdlCoexIdleSyncFrames == 0);

    // 5a': the same scheduler off in a clean generation (paused or stopped after faults, or the refusal was in an
    // earlier generation): AirDrop sends on the firmware's own timing, as the fallback says. 2026-12-15: it didn't,
    // and one refused command meant no AirDrop until the next boot.
    awdlSchedCmdOff = ItlAWDL::SchedCmdOff();
    awdlCoexIdleSyncFrames = 0;
    awdlCoexLastSyncUS = 0;
    ItlIwx::awdlCoexTxTask(&sc);
    assert(awdlCoexIdleSyncFrames == 1);
    awdlSchedCmdOff.refused(sc.sc_generation - 1);
    awdlCoexIdleSyncFrames = 0;
    awdlCoexLastSyncUS = 0;
    awdlCoexInFlight = false;
    ItlIwx::awdlCoexTxTask(&sc);
    assert(awdlCoexIdleSyncFrames == 1);
    awdlSchedCmdOff = ItlAWDL::SchedCmdOff();
    awdlCoexInFlight = false;

    // 5b: !awdlSchedSp (even with awdlSchedSpOff == true) -> does NOT falsely trigger fault quiescence
    awdlSchedSp = false;
    awdlSchedSpOff = true;
    awdlCoexIdleSyncFrames = 0;
    awdlCoexLastSyncUS = 0;
    ItlIwx::awdlCoexTxTask(&sc);
    assert(awdlCoexIdleSyncFrames == 1);

    // 5c: awdlCoexBrokenGeneration == sc.sc_generation -> quiesces
    awdlSchedSp = false;
    awdlSchedSpOff = false;
    awdlCoexBrokenGeneration = sc.sc_generation;
    awdlCoexIdleSyncFrames = 0;
    awdlCoexLastSyncUS = 0;
    ItlIwx::awdlCoexTxTask(&sc);
    assert(awdlCoexIdleSyncFrames == 0);

    // -------------------------------------------------------------------------
    // Case 6 (N4): awdlCoexCycleTask portReady check, Shared->Separate failure
    //            keeping awdlCoexPhyShared, refused cooldown, and SF restore
    // -------------------------------------------------------------------------
    // 6a: awdlCoexCycleTask must NEVER turn AWDL ON before portReady!
    reset_env(drv, bss);
    sc.sc_ic.ic_flags = IEEE80211_F_RSNON;
    bss.in_ni.ni_port_valid = 0;
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    awdlCoexWant = false;
    awdlCoexCycleFlips = 0;
    ItlIwx::awdlCoexCycleTask(&sc);
    assert(!awdlCoexWant && !awdlCoexAdded && awdlCoexCycleFlips == 0);

    // When port becomes valid, cycle task can turn AWDL ON, and can turn OFF even if !portReady
    bss.in_ni.ni_port_valid = 1;
    ItlIwx::awdlCoexCycleTask(&sc);
    assert(awdlCoexWant && awdlCoexAdded && awdlCoexCycleFlips == 1);
    bss.in_ni.ni_port_valid = 0;
    ItlIwx::awdlCoexCycleTask(&sc);
    assert(!awdlCoexWant && !awdlCoexAdded && awdlCoexCycleFlips == 2);

    // 6b: Shared -> Separate Binding 1 ADD refusal keeps awdlCoexPhyShared = true, restores Binding 0,
    //     and sets awdlCoexLastMoveUS cooldown
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexPhyShared);
    awdlSchedHandle = true;
    assert(drv.awdlSchedHandleEnsure(&sc));
    awdlCoexTxStaAdded = true;
    sc.txq[1].ring_count = 16;
    awdlCoexQueue = 1;

    // Force safety unshare (STA switches to 160 MHz), Binding 1 ADD (call 3, after 2-step Binding 0 unbind) refused cleanly
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_160;
    bss.in_ni.ni_chan->ic_center_freq1 = 5775 + 40;
    g_now_us += 5000000ULL;
    g_cmds.clear();
    g_call_order.clear();
    g_bind_calls = 0;
    g_fail_bind_at_call = 3; // 1: bind-0-2 (rm MAC 2), 2: bind-0-2 (rm MAC 1), 3: bind-1-1 (add MAC 1) -> refused
    g_fail_bind_status = 1;
    drv.awdlCoexRetarget(&sc);
    assert(awdlCoexPhyShared == true);
    assert(awdlCoexBrokenGeneration != sc.sc_generation);
    assert(awdlCoexLastMoveUS == g_now_us);
    assert(strcmp(awdlCoexMultiState, "unshare-bind-refused") == 0);
    assert(!g_call_order.empty() && g_call_order.back() == "bind-0-2");
    assert((g_cmds.back().bind.macs[1] & 0xff) == kAwdlCoexMacId);
    assert((g_cmds.back().bind.macs[2] & 0xff) == kAwdlSchedHandleMacId);

    // Also test Binding 1 MODIFY (call 4, add MAC 2) refused -> removes Binding 1 and restores Binding 0 step-by-step
    g_now_us += 5000000ULL;
    g_cmds.clear();
    g_call_order.clear();
    g_bind_calls = 0;
    g_fail_bind_at_call = 4; // 4: bind-1-2 (add MAC 2) -> refused
    g_fail_bind_status = 1;
    drv.awdlCoexRetarget(&sc);
    assert(awdlCoexPhyShared == true);
    assert(awdlCoexBrokenGeneration != sc.sc_generation);
    assert(strcmp(awdlCoexMultiState, "unshare-bind-refused") == 0);
    assert(!g_call_order.empty() && g_call_order.back() == "bind-0-2");
    assert((g_cmds.back().bind.macs[1] & 0xff) == kAwdlCoexMacId);
    assert((g_cmds.back().bind.macs[2] & 0xff) == kAwdlSchedHandleMacId);

    // 6c: Shared -> Separate PHY 1 MODIFY failure keeps awdlCoexPhyShared = true
    g_fail_bind_at_call = -1;
    g_fail_bind_status = 0;
    g_fail_phy_err = EIO;
    drv.awdlCoexRetarget(&sc);
    assert(awdlCoexPhyShared == true);
    assert(awdlCoexPhyUncertainGen == sc.sc_generation);
    assert(awdlCoexBrokenGeneration == sc.sc_generation);
    g_fail_phy_err = 0;

    // 6d: unshare-refused, share-sf-failed, and share-unbind-refused all set awdlCoexLastMoveUS
    //     and share-unbind-refused restores SF_FULL_ON
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    awdlCoexTxStaAdded = true; sc.txq[1].ring_count = 16; awdlCoexQueue = 1;
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_160;
    bss.in_ni.ni_chan->ic_center_freq1 = 5775 + 40;
    g_now_us += 5000000ULL;
    g_bind_calls = 0; g_fail_bind_at_call = 1; g_fail_bind_status = 1;
    drv.awdlCoexRetarget(&sc);
    assert(strcmp(awdlCoexMultiState, "unshare-refused") == 0);
    assert(awdlCoexLastMoveUS == g_now_us);
    g_fail_bind_at_call = -1; g_fail_bind_status = 0;

    // Separate -> Shared: share-sf-failed and share-unbind-refused
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    g_test_pick_own = 6; g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE20;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    awdlCoexTxStaAdded = true; sc.txq[1].ring_count = 16; awdlCoexQueue = 1;
    g_now_us += 11000000ULL;
    g_test_pick_own = 149; g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE80;
    g_fail_sf_err = EIO;
    drv.awdlCoexRetarget(&sc);
    assert(strcmp(awdlCoexMultiState, "share-sf-failed") == 0);
    assert(awdlCoexLastMoveUS == g_now_us);
    g_fail_sf_err = 0;

    g_now_us += 11000000ULL;
    g_bind_calls = 0; g_fail_bind_at_call = 1; g_fail_bind_status = 1;
    drv.awdlCoexRetarget(&sc);
    assert(strcmp(awdlCoexMultiState, "share-unbind-refused") == 0);
    assert(awdlCoexLastMoveUS == g_now_us);
    assert(sc.sc_sf_state == IWX_SF_FULL_ON);
    g_fail_bind_at_call = -1; g_fail_bind_status = 0;

    // 6e: awdlCoexListener(true) SF restore on refused add (both shared and fallback-same)
    for (int pickOwn : {149, 0}) {
        reset_env(drv, bss);
        bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
        bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
        sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
        sc.sc_sf_state = IWX_SF_FULL_ON;
        g_test_pick_own = pickOwn;
        g_test_pick_width = IWX_PHY_VHT_CHANNEL_MODE80;
        g_bind_calls = 0; g_fail_bind_at_call = 1; g_fail_bind_status = 1;
        assert(drv.awdlCoexListener(&sc, true) == EIO);
        assert(!awdlCoexAdded);
        assert(sc.sc_sf_state == IWX_SF_FULL_ON);
        g_fail_bind_at_call = -1; g_fail_bind_status = 0;
    }
    // fallback-same succeed followed by remove restores SF_FULL_ON
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    sc.sc_sf_state = IWX_SF_FULL_ON;
    g_test_pick_own = 0;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexAdded && sc.sc_sf_state == IWX_SF_INIT_OFF);
    assert(drv.awdlCoexListener(&sc, false) == 0);
    assert(!awdlCoexAdded && sc.sc_sf_state == IWX_SF_FULL_ON);

    // 6f: awdlCoexListener(false) with awdlSchedHandleAdded (MAC 2) unbinds MAC 2 then MAC 1
    // (one MAC per BINDING_CONTEXT_CMD MODIFY) on both shared Binding 0 and separate Binding 1,
    // and new firmware generation clears awdlCoexTxHalted so awdlCoexTxTask can rebuild TX.
    for (bool sharedCase : {true, false}) {
        reset_env(drv, bss);
        bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
        bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
        sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
        g_test_pick_own = sharedCase ? 149 : 6;
        g_test_pick_width = sharedCase ? IWX_PHY_VHT_CHANNEL_MODE80 : IWX_PHY_VHT_CHANNEL_MODE20;
        assert(drv.awdlCoexListener(&sc, true) == 0);
        assert(awdlCoexPhyShared == sharedCase);
        awdlSchedHandle = true;
        assert(drv.awdlSchedHandleEnsure(&sc));
        g_cmds.clear();
        assert(drv.awdlCoexListener(&sc, false) == 0);
        std::vector<iwx_binding_cmd> bs;
        for (const auto &c : g_cmds)
            if (c.kind == "bind") bs.push_back(c.bind);
        assert(bs.size() == 2);
        if (sharedCase) {
            assert((bs[0].id_and_color & 0xff) == 0 && bs[0].action == IWX_FW_CTXT_ACTION_MODIFY &&
                   (bs[0].macs[1] & 0xff) == kAwdlCoexMacId && bs[0].macs[2] == IWX_FW_CTXT_INVALID);
            assert((bs[1].id_and_color & 0xff) == 0 && bs[1].action == IWX_FW_CTXT_ACTION_MODIFY &&
                   bs[1].macs[1] == IWX_FW_CTXT_INVALID && bs[1].macs[2] == IWX_FW_CTXT_INVALID);
        } else {
            assert((bs[0].id_and_color & 0xff) == 1 && bs[0].action == IWX_FW_CTXT_ACTION_MODIFY &&
                   (bs[0].macs[0] & 0xff) == kAwdlCoexMacId && bs[0].macs[1] == IWX_FW_CTXT_INVALID);
            assert((bs[1].id_and_color & 0xff) == 1 && bs[1].action == IWX_FW_CTXT_ACTION_REMOVE);
        }
    }
    // Generation reset clears stale awdlCoexTxHalted from a prior generation
    reset_env(drv, bss);
    bss.in_ni.ni_chan = &sc.sc_ic.ic_channels[149];
    bss.in_ni.ni_chw = IEEE80211_CHAN_WIDTH_80;
    sc.sc_phyctxt[0].channel = bss.in_ni.ni_chan;
    awdlCoexTxHalted = true;
    awdlCoexGeneration = sc.sc_generation - 1;
    assert(drv.awdlCoexListener(&sc, true) == 0);
    assert(awdlCoexAdded && !awdlCoexTxHalted);

    printf("PASS awdl_shared_phy: RF matching, shared PHY0/Binding0, TSF A..D, Separate<->Shared transitions, async ni_port_valid, fault quiescence, N4 fixes, and mutant kills\n");
    return 0;
}
'''

# Wrap awdlCoexListener check for notif_intr safety
program = rename(
    harness.replace(
        "int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};",
        "int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};" if "sc_tx_timer[" in iwx_src else "int sc_tx_timer = 0;",
    )
    .replace("// PEER_SLOT", SLOT)
    .replace("// EXTRACTED_DRIVER_CODE", extracted)
)
with tempfile.TemporaryDirectory(prefix="forbidden-shared-phy-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14",
        "-DITL_AWDL_NATIVE=1",
        "-I" + str(root / "include"),
        "-fsanitize=address,undefined",
        str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
