#!/usr/bin/env python3
"""Exercise production WCL scan preemption, targeted join scan, abort sleep race, and recovery.

Extracts real production functions from ForbiddenItlwm/WCL/WCL.cpp and itlwm/hal_iwx/ItlIwx.cpp
and runs them under ASan/UBSan in both AIRPORT_WCL and non-WCL builds.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
wcl_src = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()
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


wcl_fns = "\n\n".join([
    extract_fn(wcl_src, "IOReturn AirportItlwmSkywalkInterface::startWCLScan("),
    extract_fn(wcl_src, "void AirportItlwmSkywalkInterface::finishWCLScan("),
    extract_fn(wcl_src, "IOReturn AirportItlwmSkywalkInterface::startWCLJoin("),
    extract_fn(wcl_src, "void AirportItlwmSkywalkInterface::finishWCLJoin("),
    extract_fn(wcl_src, "IOReturn AirportItlwmSkywalkInterface::leaveWCLNetwork("),
    extract_fn(wcl_src, "IOReturn AirportItlwmSkywalkInterface::abortWCLJoin("),
    extract_fn(wcl_src, "void AirportItlwmSkywalkInterface::resetWCLAssociation("),
])

scan_done_start = wcl_src.index("case IEEE80211_EVT_SCAN_DONE:")
scan_done_end = wcl_src.index("case IEEE80211_EVT_STA_ASSOC_DONE:", scan_done_start)
scan_done_case = wcl_src[scan_done_start:scan_done_end]

scan_complete_start = iwx_src.index("case IWX_SCAN_COMPLETE_UMAC:")
scan_complete_end = iwx_src.index("case IWX_MCC_CHUB_UPDATE_CMD:", scan_complete_start)
scan_notif_cases = iwx_src[scan_complete_start:scan_complete_end]

iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_umac_scan_fill_channels("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_umac_scan_abort("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_scan_abort("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate_task("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_endscan("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_stop("),
])

program = r"""
#define IWX_TEST_WCL_SCAN_UID 1
#include <WCL.hpp>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

using u_int = unsigned int;
using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using u_int32_t = uint32_t;
using u_char = unsigned char;
using OSObject = void;
using IOReturn = int;
using ifnet_t = struct _ifnet *;

constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnError = -1;
constexpr IOReturn kIOReturnBusy = -2;
constexpr IOReturn kIOReturnUnsupported = -3;
constexpr IOReturn kIOReturnBadArgument = -4;
constexpr IOReturn kIOReturnNotReady = -5;
constexpr IOReturn kIOReturnNoMemory = -6;
constexpr IOReturn kIOReturnAborted = -7;
constexpr IOReturn kIOReturnTimeout = -8;
constexpr IOReturn kIOReturnOffline = -9;

#define XYLog(...) ((void)0)
#define DEVNAME(sc) "iwx0"
#define KASSERT(cond, msg) assert(cond)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#ifndef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#endif
#ifndef NBBY
#define NBBY 8
#endif
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)
#define setbit(a, i) ((a)[(i) / NBBY] |= (1U << ((i) % NBBY)))
#define clrbit(a, i) ((a)[(i) / NBBY] &= ~(1U << ((i) % NBBY)))
#define isset(a, i) (((a)[(i) / NBBY] & (1U << ((i) % NBBY))) != 0)
#define isclr(a, i) (!isset((a), (i)))
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define explicit_bzero(p, n) memset((p), 0, (n))
#define bzero(p, n) memset((p), 0, (n))
#define container_of(ptr, type, member) reinterpret_cast<type *>(reinterpret_cast<char *>(ptr) - offsetof(type, member))
#define splassert(x) ((void)0)

static int splnet() { return 0; }
static void splx(int) {}

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};

enum {
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_2GHZ = 0x0001,
    IEEE80211_CHAN_5GHZ = 0x0002,
    IEEE80211_CHAN_PASSIVE = 0x0004,
    IEEE80211_CHAN_DFS = 0x0008,
    IEEE80211_CHAN_WIDTH_20_NOHT = 20,
    IEEE80211_F_ASCAN = 1 << 0,
    IEEE80211_F_BGSCAN = 1 << 1,
    IEEE80211_F_AUTO_JOIN = 1 << 2,
    IEEE80211_F_PSK = 1 << 3,
    IEEE80211_F_DESBSSID = 1 << 4,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_C_SCAN_PREEMPT = 0x00800000,
    IEEE80211_WPA_PROTO_WPA1 = 1 << 0,
    IEEE80211_WPA_PROTO_WPA2 = 1 << 1,
    IEEE80211_WPA_AKM_PSK = 1 << 0,
    IEEE80211_WPA_AKM_8021X = 1 << 1,
    IEEE80211_WPA_AKM_SHA256_PSK = 1 << 2,
    IEEE80211_WPA_AKM_SHA256_8021X = 1 << 3,
    IEEE80211_WPA_AKM_SAE = 1 << 4,
    IEEE80211_WPA_CIPHER_TKIP = 1 << 0,
    IEEE80211_WPA_CIPHER_CCMP = 1 << 1,
    IEEE80211_AKM_8021X = 1,
    IEEE80211_AKM_SHA256_8021X = 2,
    IEEE80211_PMK_LEN = 32,
    IEEE80211_ELEMID_RSN = 48,
    IEEE80211_NWKEY_WEP = 1,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    IEEE80211_EVT_SCAN_DONE = 4,
    IEEE80211_EVT_DRIVER_STOPPED = 5,
    APPLE80211_AUTHTYPE_WPA = 1u << 0,
    APPLE80211_AUTHTYPE_WPA_PSK = 1u << 1,
    APPLE80211_AUTHTYPE_WPA2 = 1u << 2,
    APPLE80211_AUTHTYPE_WPA2_PSK = 1u << 3,
    APPLE80211_AUTHTYPE_SHA256_PSK = 1u << 10,
    APPLE80211_AUTHTYPE_SHA256_8021X = 1u << 11,
    IFF_UP = 0x1,
    IFF_RUNNING = 0x40,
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
    IWX_SCAN_ABORT_UMAC = 0x0f,
    IWX_SCAN_COMPLETE_UMAC = 0x10,
    IWX_SCAN_ITERATION_COMPLETE_UMAC = 0x11,
    IWX_SCAN_OFFLOAD_COMPLETED = 1,
    IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER = 1,
    IWX_PHY_BAND_24 = 0,
    IWX_PHY_BAND_5 = 1,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_MAX_BAID = 32,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_SF_UNINIT = 2,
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

#define IWX_WIDE_ID(g, c) (((g) << 8) | (c))
#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
#define IEEE80211_SEND_MGMT(ic, ni, sub, reason) ((void)0)
#define IC2IFP(ic) (&(ic)->ic_if)

static uint8_t etheranyaddr[6] = {};
struct task { const char *name = "t"; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static int g_init_task_calls = 0;
static void task_del(taskq *, task *) {}
static void task_add(taskq *, task *t) {
    if (t && t->name && strcmp(t->name, "init") == 0)
        ++g_init_task_calls;
}

struct ieee80211_channel {
    uint16_t ic_freq = 0;
    uint32_t ic_flags = 0;
};
struct ieee80211_node {
    uint8_t ni_bssid[6] = {};
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT;
    uint32_t ni_assoc_gen = 0;
    int ni_port_valid = 1;
};
struct iwx_node {
    struct ieee80211_node in_ni;
    void *in_phyctxt = nullptr;
    uint8_t in_macaddr[6] = {};
};
struct _ifnet {
    void *if_softc = nullptr;
    unsigned if_flags = IFF_UP | IFF_RUNNING;
    int if_timer = 0;
    int if_snd = 0;
    void (*if_start)(struct _ifnet *) = nullptr;
};
static bool ifq_empty(int *q) { return *q == 0; }
static bool mq_empty(int *q) { return *q == 0; }
struct ieee80211_wpaparams {
    int i_enabled;
    int i_protos;
    int i_akms;
    int i_ciphers;
    int i_groupcipher;
};
struct ieee80211_nwkey {
    int i_wepon;
    int i_defkid;
    struct { int i_keylen; uint8_t *i_keydat; } i_key[4];
};
struct ieee80211com {
    struct _ifnet ic_if;
    int ic_mgtq = 0;
    void *ic_softc = nullptr;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = 0;
    bool ic_wpa3 = false;
    bool ic_sae_pt_valid = false;
    uint8_t ic_sae_pt[32] = {};
    uint8_t ic_psk[32] = {};
    uint8_t ic_des_esslen = 0;
    uint8_t ic_des_essid[32] = {};
    uint8_t ic_des_bssid[6] = {};
    uint16_t ic_deauth_reason = 0;
    struct ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    u_char ic_chan_active[howmany(IEEE80211_CHAN_MAX, NBBY)] = {};
    struct ieee80211_node *ic_bss = nullptr;
    int (*ic_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
    void (*ic_event_handler)(struct ieee80211com *, int, void *) = nullptr;
#ifdef AIRPORT_WCL
    bool ic_wcl_mac_reconfig = false;
    bool ic_wcl_enterprise = false;
    bool ic_wcl_join_requested = false;
    bool ic_wcl_scan_requested = false;
    bool ic_wcl_scan_active = false;
    uint8_t ic_wcl_scan_ssid_length = 0;
    uint8_t ic_wcl_scan_ssid[32] = {};
    bool ic_wcl_scan_restricted = false;
    uint8_t ic_wcl_scan_channels[32] = {};
    uint32_t ic_wcl_scan_away_time_ms = 0;
    u_int ic_wcl_scan_preempt = 0;
    u_int ic_wcl_join_channel = 0;
#endif
};

static unsigned ieee80211_chan2ieee(struct ieee80211com *ic, const struct ieee80211_channel *c) {
    return static_cast<unsigned>(c - ic->ic_channels);
}
static unsigned ieee80211_mhz2ieee(unsigned freq, unsigned) {
    if (freq == 2484) return 14;
    if (freq < 2484) return (freq - 2407) / 5;
    return (freq - 5000) / 5;
}
static int ieee80211_new_state(struct ieee80211com *ic, enum ieee80211_state nstate, int arg) {
    return ic->ic_newstate(ic, nstate, arg);
}

struct iwx_scan_channel_cfg_umac {
    uint32_t flags;
    union {
        struct { uint8_t channel_num; uint8_t iter_count; uint16_t iter_interval; } v1;
        struct { uint8_t channel_num; uint8_t band; uint8_t iter_count; uint16_t iter_interval; } v2;
    };
};
struct iwx_umac_scan_abort { uint32_t uid; uint32_t flags; };
struct iwx_umac_scan_complete { uint32_t uid; uint32_t status; };
struct iwx_umac_scan_iter_complete_notif { uint32_t uid; };
struct iwx_rx_packet { uint8_t data[64]; size_t payload_len = 0; };
#define SYNC_RESP_STRUCT(var, pkt, type) ((var) = reinterpret_cast<type>((pkt)->data))
#define IWX_NOTIF_FITS(pkt, type) ((pkt)->payload_len >= sizeof(type))
struct iwx_tx_ring { int qid = IWX_INVALID_QUEUE; int ring_count = 0; int queued = 0; int cur = 0; int tail = 0; };
struct iwx_rxba_data { uint8_t baid = 0xff; int tid = 0; };

static uint32_t awdlCoexStationTransitionNext = 0;
static uint32_t awdlCoexStationTransitionOwner = 0;
static int awdlCoexStationTransitionGen = -1;
static int awdlCoexStationReadyGen = -1;
static bool awdlCoexAdded = false;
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
static bool awdlSchedCh6Added = false;
static bool awdlSchedHandleAdded = false;
static bool awdlSchedSpActive = false;
static bool awdlSchedSpAwaitStart = false;
static bool awdlBackgroundScanActive = false;
static bool awdlCountryDiscovery = false;
static bool awdlCountryScanDone = false;
static struct { int txQueue; bool added; int txState; } awdlPeers[8] = {};
static constexpr int kCoexBaTxOff = 0;
static void awdlCoexPublish() {}
static void awdlPeerHoldFree(unsigned) {}
static void itlFwNoteRestart(int) {}
static void ifq_clr_oactive(int *) {}
static void ifq_flush(int *) {}
namespace ItlAWDL {
constexpr unsigned kMaxPeerSlots = 8;
struct ScanDiag { static constexpr unsigned kRing = 4, kLine = 64; };
}

struct iwx_softc {
    struct ieee80211com sc_ic;
    int (*sc_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
    struct task init_task;
    struct task newstate_task;
    enum ieee80211_state ns_nstate = IEEE80211_S_INIT;
    int ns_arg = -1;
    struct task ba_task;
    struct task mac_ctxt_task;
    struct task chan_ctxt_task;
    struct task setkey_task;
    struct task awdl_start_task;
    struct task port_auth_task;
    uint32_t port_auth_gen = 0, port_auth_assoc_gen = 0, port_auth_m4_gen = 0;
    int sc_sf_state = IWX_SF_UNINIT;
    uint32_t sc_assoc_gen = 0;
    struct taskq *sc_nswq = nullptr;
    struct { int refs = 1; } task_refs;
    struct { int uc_intr = 0; } sc_uc;
    int sc_init_complete = 0;
    int sc_system_stats_cleared = 0;
    int sc_flags = 0;
    int sc_generation = 1;
    int sc_capa_n_scan_channels = 64;
    uint8_t sc_ucode_api[8] = {};
    int sc_rx_ba_sessions = 0;
    struct { uint16_t start_tidmask = 0; uint16_t stop_tidmask = 0; uint16_t stop_qid[IWX_MAX_TID_COUNT] = {}; uint64_t stop_epoch[IWX_MAX_TID_COUNT] = {}; } ba_rx, ba_tx;
    uint16_t sc_tid_disable_tx = 0xffff;
    uint16_t sc_tid_disable_tx_desired = 0xffff;
    uint32_t sc_fw_key_table = 0;
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[17];
    struct iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    int first_data_qid = 1;
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {}; uint64_t sc_tvqm_alloc_seq = 0; uint32_t sc_sta_epoch = 0; int sc_awdl_rx_baid_gen = -1; uint8_t sc_awdl_rx_baid[16][8] = {};
    int8_t sc_gtk_key_offsets[5] = {-1, -1, -1, -1, -1};
    struct iwx_rxba_data sc_rxba_data[IWX_MAX_BAID];
    int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};
#ifdef AIRPORT_WCL
    uint32_t sc_scan_uid = 0;
    uint32_t sc_wcl_scan_uid = 0;
    uint32_t sc_scan_next_uid = 0;
    uint32_t sc_scan_abort_uid = 0;
    uint8_t sc_scan_aborting = 0;
#endif
};
static uint64_t itlTxqQuarantineSinceUS;   // ItlIwx.cpp: the oldest held queue's quarantine time

struct WorkLoop { bool inGate() { return true; } };
struct CommandGate {
    template <typename F>
    IOReturn runAction(F, ...) { return kIOReturnSuccess; }
    void commandWakeup(void *) {}
};

#ifndef AIRPORT_WCL
struct ItlNativeScan {
    struct Request { int dummy = 0; };
    static bool selected(const Request &, unsigned) { return true; }
    static uint32_t ssidMask(const Request &) { return 0; }
};
struct NativeScanMock {
    bool pending = false;
    bool draining = false;
    bool submitted = false;
    bool busy() const { return pending; }
    bool owns(uint32_t) const { return false; }
    void finish(int) { pending = false; }
    ItlNativeScan::Request request;
    void reset(int) { pending = false; }
};
#endif

static int g_endscan_calls = 0;
static int g_next_scan_calls = 0;
static int g_scan_abort_cmd_calls = 0;
static int g_scan_calls = 0;
static int g_driver_newstate_calls = 0;
static int g_newstate_fail = 0;
static bool g_inject_endscan_in_abort = false;
static bool g_cancel_during_abort = false;
static int g_abort_cmd_ret = 0;
static int g_scan_ret = 0;
static uint32_t g_last_abort_uid = 0;
static void awdlUmiInFlightDone(bool) {}
static std::vector<uint8_t> g_last_filled_channels;
static std::vector<std::pair<enum ieee80211_state, int>> g_sc_newstate_calls;

class ItlIwx {
public:
    struct iwx_softc com;
    WorkLoop wl;
    CommandGate gate;
#ifndef AIRPORT_WCL
    NativeScanMock nativeScan;
    bool nativeNormalScanInFlight = false;
    bool nativeScanSubmitting = false;
    bool nativeDeferredState = false;
    enum ieee80211_state nativeNextState = IEEE80211_S_INIT;
    int nativeNextArg = -1;
    IOReturn pollNativeScan(bool) { return kIOReturnSuccess; }
#endif
    WorkLoop *getMainWorkLoop() { return &wl; }
    CommandGate *getMainCommandGate() { return &gate; }

    int iwx_send_cmd_pdu(struct iwx_softc *sc, uint32_t id, uint32_t, uint16_t, const void *data) {
        if (id == IWX_WIDE_ID(IWX_LONG_GROUP, IWX_SCAN_ABORT_UMAC)) {
            ++g_scan_abort_cmd_calls;
            g_last_abort_uid = le32toh(static_cast<const struct iwx_umac_scan_abort *>(data)->uid);
            if (g_inject_endscan_in_abort) {
                g_inject_endscan_in_abort = false;
                iwx_endscan(sc);
            }
#ifdef AIRPORT_WCL
            if (g_cancel_during_abort) {
                g_cancel_during_abort = false;
                sc->sc_ic.ic_wcl_join_requested = false;
                sc->sc_ic.ic_wcl_scan_requested = false;
            }
#endif
            return g_abort_cmd_ret;
        }
        return 0;
    }
    int iwx_scan(struct iwx_softc *sc) {
        ++g_scan_calls;
        if (g_scan_ret != 0)
            return g_scan_ret;
#ifdef AIRPORT_WCL
        uint32_t scan_uid = ++sc->sc_scan_next_uid;
        if (scan_uid == 0)
            scan_uid = ++sc->sc_scan_next_uid;
        sc->sc_scan_uid = scan_uid;
#endif
        struct iwx_scan_channel_cfg_umac buf[64] = {};
        uint8_t n = iwx_umac_scan_fill_channels(sc, buf, 0, 0);
        g_last_filled_channels.clear();
        for (uint8_t i = 0; i < n; ++i)
            g_last_filled_channels.push_back(buf[i].v2.channel_num);
        sc->sc_flags |= IWX_FLAG_SCANNING;
        sc->sc_ic.ic_state = IEEE80211_S_SCAN;
        return 0;
    }
    int awdlSchedSpCancel(struct iwx_softc *) { return 0; }
    int awdlCoexListener(struct iwx_softc *, bool) { return 0; }
    static bool awdlCoexDemandAllowed(const struct iwx_softc *) { return true; }
    void awdlCoexScheduleStart(struct iwx_softc *) {}
    int iwx_run_stop(struct iwx_softc *) { return 0; }
    int iwx_deauth(struct iwx_softc *) { return 0; }
    int iwx_auth(struct iwx_softc *) { return 0; }
    int iwx_rs_init(struct iwx_softc *, struct iwx_node *, bool) { return 0; }
    int iwx_run(struct iwx_softc *) { return 0; }
    void iwx_leave_bss(struct iwx_softc *) {}
    void iwx_add_task(struct iwx_softc *, struct taskq *, struct task *) {}
    void iwx_del_task(struct iwx_softc *, struct taskq *, struct task *) {}
    void iwx_drain_setkey_q(struct iwx_softc *) {}
    void iwx_clear_sta_keys(struct iwx_softc *, struct iwx_node *) {}
    void iwx_stop_device(struct iwx_softc *) {}
    void iwx_reset_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) { r->queued = r->cur = r->tail = 0; }
    void iwx_clear_oactive(struct iwx_softc *, struct iwx_tx_ring *) {}
    void iwx_free_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) { r->qid = IWX_INVALID_QUEUE; r->ring_count = 0; }
    void iwx_clear_reorder_buffer(struct iwx_softc *, struct iwx_rxba_data *) {}

    void deliverScanNotif(struct iwx_softc *sc, int code, uint32_t uid) {
        iwx_rx_packet raw{}, *pkt = &raw;
        if (code == IWX_SCAN_COMPLETE_UMAC) {
            pkt->payload_len = sizeof(iwx_umac_scan_complete);
            auto *n = reinterpret_cast<iwx_umac_scan_complete *>(pkt->data);
            n->uid = htole32(uid);
            n->status = IWX_SCAN_OFFLOAD_COMPLETED;
        } else {
            pkt->payload_len = sizeof(iwx_umac_scan_iter_complete_notif);
            auto *n = reinterpret_cast<iwx_umac_scan_iter_complete_notif *>(pkt->data);
            n->uid = htole32(uid);
        }
        switch (code) {
            // SCAN_NOTIF_CASES
        }
    }

    uint8_t iwx_umac_scan_fill_channels(struct iwx_softc *, struct iwx_scan_channel_cfg_umac *, int, int);
    int iwx_umac_scan_abort(struct iwx_softc *);
    int iwx_scan_abort(struct iwx_softc *);
    static void iwx_newstate_task(void *);
    void iwx_endscan(struct iwx_softc *);
    void iwx_stop(struct _ifnet *);
};

static ItlIwx *g_driver = nullptr;
static void ieee80211_end_scan(struct _ifnet *ifp);

// IWX_FNS

static int mock_driver_ic_newstate(struct ieee80211com *ic, enum ieee80211_state nstate, int arg) {
    if (g_newstate_fail)
        return g_newstate_fail;
    ++g_driver_newstate_calls;
    auto *sc = static_cast<struct iwx_softc *>(ic->ic_softc);
    sc->ns_nstate = nstate;
    sc->ns_arg = arg;
    return 0;
}
static int mock_net80211_newstate(struct ieee80211com *ic, enum ieee80211_state nstate, int arg) {
    g_sc_newstate_calls.push_back({nstate, arg});
    ic->ic_state = nstate;
    return 0;
}

#ifdef AIRPORT_WCL
static void ieee80211_disable_rsn(struct ieee80211com *ic) { ic->ic_flags &= ~IEEE80211_F_PSK; }
static void ieee80211_disable_wep(struct ieee80211com *) {}
static void ieee80211_begin_cache_bgscan(struct _ifnet *) {}
static int ieee80211_ioctl_setwpaparms(struct ieee80211com *, struct ieee80211_wpaparams *) { return 0; }
static int ieee80211_ioctl_setnwkeys(struct ieee80211com *, struct ieee80211_nwkey *) { return 0; }
static int ieee80211_sae_password_to_pt(uint8_t *, const uint8_t *, uint32_t, const uint8_t *, uint32_t) { return 0; }
static void *ieee80211_pmksa_add(struct ieee80211com *, int, const uint8_t *, const uint8_t *, int) { return reinterpret_cast<void *>(1); }
static int pbkdf2_sha1(const char *, const uint8_t *, uint32_t, int, uint8_t *out, size_t len) { memset(out, 0xaa, len); return 0; }
static void itlWCLTrace(char, uint32_t, uint32_t, uint32_t) {}
static uint32_t itlAwdlSchedMask() { return 0; }
static uint32_t wclUptimeMs() { return 1; }
static bool itlScanDiagOn = false;
static struct {
    void begin(uint32_t, uint32_t, const uint8_t *, uint32_t, const uint8_t *, bool, uint32_t) {}
    void finish(int32_t, uint32_t) {}
    void text(char *out, size_t) { out[0] = 0; }
} itlScanDiag;
static struct {
    uint32_t requests, accepted, badArg, notReady, busyPending, busyJoin, busyBgscan, busyAuth, noChannel,
        bgscanFailed, stateError, doneEvents, doneSkipped, completedOk, completedTimeout, beaconsWhilePending,
        reposted;
} wclScanStats;
static void wclScanPublish(void *, const char *) {}
static uint32_t wclScanPreempts = 0;
static int PE_parse_boot_argn(const char *, void *, int) { return 0; }

class IOService {
public:
    void setProperty(const char *, uint32_t, int) {}
    void setProperty(const char *, const char *) {}
};
struct TimerMock {
    int timeoutMS = -1;
    bool active = false;
    void setTimeoutMS(int ms) { timeoutMS = ms; active = true; }
    void cancelTimeout() { active = false; }
};
struct HalServiceMock {
    struct ieee80211com *ic = nullptr;
    struct ieee80211com *get80211Controller() { return ic; }
};

struct apple80211ScanRequest {
    uint8_t bytes[0x1550];
};
struct apple80211AssocCandidates {
    uint8_t bytes[0x2cc];
};

class AirportItlwmSkywalkInterface {
public:
    HalServiceMock *fHalService = nullptr;
    IOService *instance = nullptr;
    TimerMock *scanSource = nullptr;
    TimerMock *joinTimer = nullptr;
    bool scanPending = false;
    bool scanCompleted = false;
    bool scanSkipCompletion = false;
    bool wclScanAbortPending = false;
    bool joinPending = false;
    bool joinDeferred = false;
    AirportWCL::JoinRequest deferredJoin = {};
    bool portAuthorized = false;
    bool wclPortAuthorizedNotified = false;
    bool assocNotified = false;
    bool firstBeaconNotified = false;
    bool wclFirstBeaconHeld = false;
    bool wclBssValid = false;
    bool wclStopping = false;
    bool earlyBssidPending = false;
    bool disassocIsVoluntary = false;
    uint32_t wclAssociatedBeacons = 0;
    uint32_t current_authtype_lower = 0;
    uint32_t current_authtype_upper = 0;
    uint8_t joinBSSID[6] = {};
    uint8_t wclBssInfo[128] = {};
    uint8_t wclBeaconInfo[128] = {};
    struct { void *data; size_t size; } wclScanResults[4] = {};
    unsigned wclScanResultCount = 0;
    std::vector<std::pair<uint32_t, int32_t>> posted;

    void wclPost(uint32_t id, const void *data, size_t len, bool) {
        int32_t status = 0;
        if (data && len >= 4)
            memcpy(&status, data, 4);
        posted.push_back({id, status});
    }
    void updateWCLLinkQuality(bool) {}
    void clearWCLScanResults() {}
    void clearWCLPMKSA() {}
    bool inDhcpGraceWindow() { return false; }
    void startDhcpGraceWindow() {}
    void clearDhcpGraceWindow() {}

    IOReturn startWCLScan(apple80211ScanRequest *);
    void finishWCLScan(IOReturn);
    IOReturn startWCLJoin(AirportWCL::JoinRequest &);
    void finishWCLJoin(uint16_t, uint16_t, IOReturn);
    IOReturn leaveWCLNetwork();
    IOReturn abortWCLJoin();
    void resetWCLAssociation();
    void handleScanDoneEvent() {
        switch (IEEE80211_EVT_SCAN_DONE) {
        // WCL_SCAN_DONE_CASE
        }
    }
};

// WCL_FNS

static AirportItlwmSkywalkInterface *g_wcl = nullptr;
static void on_wcl_event(struct ieee80211com *, int code, void *) {
    if (code == IEEE80211_EVT_SCAN_DONE && g_wcl)
        g_wcl->handleScanDoneEvent();
}
#endif

static void ieee80211_end_scan(struct _ifnet *ifp) {
    ++g_endscan_calls;
    auto *ic = reinterpret_cast<struct ieee80211com *>(ifp);
    if (ic->ic_event_handler)
        ic->ic_event_handler(ic, IEEE80211_EVT_SCAN_DONE, nullptr);
    if (ic->ic_state == IEEE80211_S_SCAN) {
        ++g_next_scan_calls;
        ic->ic_newstate(ic, IEEE80211_S_SCAN, -1);
    }
}

static void populate_channels(struct ieee80211com *ic) {
    memset(ic->ic_channels, 0, sizeof(ic->ic_channels));
    memset(ic->ic_chan_active, 0, sizeof(ic->ic_chan_active));
    for (unsigned ch = 1; ch <= 11; ++ch) {
        ic->ic_channels[ch].ic_freq = uint16_t(2407 + 5 * ch);
        ic->ic_channels[ch].ic_flags = IEEE80211_CHAN_2GHZ;
        setbit(ic->ic_chan_active, ch);
    }
    for (unsigned ch : {36u, 40u, 44u, 48u, 149u, 153u, 157u, 161u, 165u}) {
        ic->ic_channels[ch].ic_freq = uint16_t(5000 + 5 * ch);
        ic->ic_channels[ch].ic_flags = IEEE80211_CHAN_5GHZ;
        setbit(ic->ic_chan_active, ch);
    }
}

static void init_driver(ItlIwx &drv, iwx_node &bss) {
    drv = ItlIwx{};
    bss = iwx_node{};
    auto *sc = &drv.com;
    auto *ic = &sc->sc_ic;
    sc->sc_ucode_api[0] = (1 << IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER);
    sc->sc_generation = 1;
    sc->init_task.name = "init";
    sc->sc_newstate = mock_net80211_newstate;
    for (int i = 0; i < IWX_MAX_TVQM_QUEUES; ++i)
        sc->sc_tvqm_q_tid[i] = -1;
    ic->ic_softc = sc;
    ic->ic_if.if_softc = sc;
    ic->ic_if.if_flags = IFF_UP | IFF_RUNNING;
    ic->ic_bss = &bss.in_ni;
    ic->ic_caps = IEEE80211_C_SCAN_PREEMPT;
    ic->ic_newstate = mock_driver_ic_newstate;
    populate_channels(ic);
    g_driver = &drv;
    g_endscan_calls = 0;
    g_next_scan_calls = 0;
    g_scan_abort_cmd_calls = 0;
    g_scan_calls = 0;
    g_driver_newstate_calls = 0;
    g_init_task_calls = 0;
    g_newstate_fail = 0;
    g_inject_endscan_in_abort = false;
    g_cancel_during_abort = false;
    g_abort_cmd_ret = 0;
    g_scan_ret = 0;
    g_last_abort_uid = 0;
    g_last_filled_channels.clear();
    g_sc_newstate_calls.clear();
}

#ifdef AIRPORT_WCL
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static apple80211ScanRequest make_scan_req(const char *ssid, const std::vector<uint32_t> &chans, uint32_t type = 1) {
    apple80211ScanRequest req{};
    put32(req.bytes + 0x40, type);
    uint32_t slen = ssid ? static_cast<uint32_t>(strlen(ssid)) : 0;
    put32(req.bytes + 0x1c, slen);
    if (slen) memcpy(req.bytes + 0x20, ssid, slen);
    put32(req.bytes + 0x54, static_cast<uint32_t>(chans.size()));
    for (size_t i = 0; i < chans.size(); ++i) {
        uint8_t *entry = req.bytes + 0x58 + i * 12;
        put32(entry + 0, 1);
        put32(entry + 4, chans[i]);
        put32(entry + 8, chans[i] <= 14 ? 0x8 : 0x10);
    }
    return req;
}

static AirportWCL::JoinRequest make_join_req(const char *ssid, uint16_t channelSpec) {
    AirportWCL::JoinRequest j{};
    j.lowerAuth = 1;
    j.upperAuth = 0; // Open network
    j.ssidLength = static_cast<uint32_t>(strlen(ssid));
    memcpy(j.ssid, ssid, j.ssidLength);
    uint8_t bssid[6] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
    memcpy(j.bssid, bssid, 6);
    j.channelSpec = channelSpec;
    return j;
}
#endif

int main() {
    // 0. AirportWCL::channelFromSpec decoding checks.
    assert(AirportWCL::channelFromSpec(0) == 0);
    assert(AirportWCL::channelFromSpec(0x1006) == 6);
    assert(AirportWCL::channelFromSpec(0xd095) == 149);
    assert(AirportWCL::channelFromSpec(0xe09b) == 149); // 80 MHz center 155, sb 0
    assert(AirportWCL::channelFromSpec(0xe29b) == 157); // 80 MHz center 155, sb 2
    assert(AirportWCL::channelFromSpec(0xe832) == 36);  // 160 MHz center 50, sb 0
    assert(AirportWCL::channelFromSpec(0x4001) == 0);   // 6 GHz ignored
    assert(AirportWCL::channelFromSpec(0x1024) == 0);   // 2G band with 5G chan rejected
    assert(AirportWCL::channelFromSpec(0xd006) == 0);   // 5G band with 2G chan rejected
    assert(AirportWCL::channelFromSpec(0xd795) == 0);   // 20 MHz with non-zero sideband rejected
    assert(AirportWCL::channelFromSpec(0x1106) == 0);   // 20 MHz with non-zero sideband rejected

#ifdef AIRPORT_WCL
    // 1. startWCLJoin during active S_SCAN preempts 20-channel scan and runs single-channel pass 1.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        auto join = make_join_req("Home5G", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(wcl.joinPending && joinTimer.active);
        assert(ic->ic_wcl_join_requested && !ic->ic_wcl_scan_requested);
        assert(ic->ic_wcl_join_channel == 149);
        assert(ic->ic_wcl_scan_preempt == 1);
        assert(sc->ns_nstate == IEEE80211_S_SCAN);

        // Execute newstate_task -> must abort old scan and fill only channel 149 for pass 1.
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(g_scan_calls == 1);
        assert(ic->ic_wcl_scan_preempt == 0);
        assert(g_last_filled_channels.size() == 1 && g_last_filled_channels[0] == 149);

        // 2. Pass-1 iwx_endscan clears ic_wcl_join_channel so pass 2 falls back to all active channels.
        drv.iwx_endscan(sc);
        assert(g_endscan_calls == 1);
        assert(ic->ic_wcl_join_channel == 0);
        assert(g_next_scan_calls == 1);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 2);
        assert(g_last_filled_channels.size() == 20);

        // Also verify inactive target channel falls back to all active channels.
        ic->ic_wcl_join_channel = 140; // not populated in ic_channels
        struct iwx_scan_channel_cfg_umac buf[64] = {};
        uint8_t n = drv.iwx_umac_scan_fill_channels(sc, buf, 0, 0);
        assert(n == 20);
        g_wcl = nullptr;
    }

    // 1b. Stale iwx_endscan arriving before newstate_task runs must not clear ic_wcl_join_channel.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        auto join = make_join_req("Home5G", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(ic->ic_wcl_scan_preempt == 1 && ic->ic_wcl_join_channel == 149);

        // Old scan finishes before newstate_task runs.
        drv.iwx_endscan(sc);
        assert(g_endscan_calls == 0);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));
        assert(ic->ic_wcl_join_channel == 149);

        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 0);
        assert(g_scan_calls == 1);
        assert(ic->ic_wcl_scan_preempt == 0);
        assert(g_last_filled_channels.size() == 1 && g_last_filled_channels[0] == 149);
        g_wcl = nullptr;
    }

    // 1c. startWCLJoin while scanPending == true preempts WCL scan cleanly without -3905/Busy.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        auto scan1 = make_scan_req("OldScan", {});
        assert(wcl.startWCLScan(&scan1) == kIOReturnSuccess);
        assert(wcl.scanPending);

        auto join = make_join_req("TargetNet", 0x1006);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(!wcl.scanPending);
        assert(!wcl.posted.empty() && wcl.posted.back().first == AirportWCL::ScanDone &&
               wcl.posted.back().second == kIOReturnAborted);
        assert(ic->ic_wcl_join_channel == 6 && ic->ic_wcl_scan_preempt == 1);
        g_wcl = nullptr;
    }

    // 3. Double startWCLScan + iwx_scan_abort sleep race: aborted scan never swallows new scan's SCAN_DONE.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        // First scan while already in S_SCAN (halPreempts): scanSkipCompletion stays false.
        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        auto scan1 = make_scan_req("NetA", {6});
        assert(wcl.startWCLScan(&scan1) == kIOReturnSuccess);
        assert(wcl.scanPending && !wcl.scanSkipCompletion);

        // Second scan preempts the first scan while in S_SCAN.
        auto scan2 = make_scan_req("NetB", {149});
        assert(wcl.startWCLScan(&scan2) == kIOReturnSuccess);
        assert(wcl.scanPending);
        assert(!wcl.scanSkipCompletion);
        assert(ic->ic_wcl_scan_preempt == 1);
        assert(!wcl.posted.empty() && wcl.posted.back().first == AirportWCL::ScanDone &&
               wcl.posted.back().second == kIOReturnAborted);

        // Simulate firmware delivering old scan's completion DURING iwx_umac_scan_abort sleep!
        g_inject_endscan_in_abort = true;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(g_endscan_calls == 0); // Dropped because flags were cleared before sleeping!
        assert(!wcl.scanCompleted);
        assert(wcl.scanPending);
        assert(g_scan_calls == 1);
        assert(g_last_filled_channels.size() == 1 && g_last_filled_channels[0] == 149);

        // Now scan #2 finishes normally: SCAN_DONE must complete scan #2 (not skipped!).
        drv.iwx_endscan(sc);
        assert(g_endscan_calls == 1);
        assert(wcl.scanCompleted);
        g_wcl = nullptr;
    }

    // 4. abortWCLJoin / leaveWCLNetwork / resetWCLAssociation / iwx_stop cleanup even in S_SCAN.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        auto join = make_join_req("CancelNet", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(ic->ic_wcl_join_channel == 149 && ic->ic_wcl_scan_preempt == 1);

        // abortWCLJoin while still in S_SCAN: clears flags, cancels timer, aborts spinning scan without looping.
        assert(wcl.abortWCLJoin() == kIOReturnSuccess);
        assert(!wcl.joinPending && !joinTimer.active);
        assert(!ic->ic_wcl_join_requested && ic->ic_wcl_join_channel == 0 && ic->ic_wcl_scan_preempt == 0);
        assert(sc->ns_nstate == IEEE80211_S_SCAN && sc->ns_arg == 0);
        assert(!wcl.posted.empty() && wcl.posted.back().first == AirportWCL::JoinAbortComplete);

        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));
        assert(g_scan_calls == 0); // Must NOT restart a spinning scan loop!

        // Failed ic_newstate in startWCLJoin clears ic_wcl_scan_preempt and ic_wcl_join_channel.
        g_newstate_fail = EBUSY;
        auto joinFail = make_join_req("FailNet", 0xd024);
        assert(wcl.startWCLJoin(joinFail) == kIOReturnError);
        assert(!wcl.joinPending && !joinTimer.active);
        assert(!ic->ic_wcl_join_requested && ic->ic_wcl_join_channel == 0 && ic->ic_wcl_scan_preempt == 0);
        g_newstate_fail = 0;

        // resetWCLAssociation clears ic_wcl_join_channel and ic_wcl_scan_preempt.
        ic->ic_wcl_join_requested = true;
        ic->ic_wcl_join_channel = 36;
        ic->ic_wcl_scan_preempt = 1;
        wcl.resetWCLAssociation();
        assert(!ic->ic_wcl_join_requested && ic->ic_wcl_join_channel == 0 && ic->ic_wcl_scan_preempt == 0);

        // iwx_stop clears ic_wcl_join_channel, ic_wcl_scan_preempt, ic_wcl_join_requested, and scan flags.
        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        ic->ic_wcl_join_requested = true;
        ic->ic_wcl_join_channel = 149;
        ic->ic_wcl_scan_preempt = 1;
        ic->ic_wcl_scan_requested = true;
        drv.iwx_stop(&ic->ic_if);
        assert(!ic->ic_wcl_join_requested && ic->ic_wcl_join_channel == 0 && ic->ic_wcl_scan_preempt == 0);
        assert(!ic->ic_wcl_scan_requested);
        assert(!(sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN)));
        assert(sc->sc_scan_uid == 0 && sc->sc_scan_abort_uid == 0 && sc->sc_scan_aborting == 0);
        g_wcl = nullptr;
    }

    // 5. Abort timeout (g_abort_cmd_ret = ETIMEDOUT): must NOT submit replacement scan or clear IWX_FLAG_SCANNING.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        assert(drv.iwx_scan(sc) == 0);
        const uint32_t scanA_uid = sc->sc_scan_uid;
        assert(scanA_uid != 0);
        g_scan_calls = 0;

        auto join = make_join_req("Home5G", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(ic->ic_wcl_scan_preempt == 1);

        g_abort_cmd_ret = ETIMEDOUT;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(g_last_abort_uid == scanA_uid);
        assert(g_scan_calls == 0);
        assert(g_init_task_calls == 1);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);
        assert(sc->sc_scan_uid == scanA_uid);
        assert(ic->ic_wcl_scan_preempt == 0);
        g_wcl = nullptr;
    }

    // 6. Cancel during abort (ic_wcl_join_requested cleared while abort sleeps): must NOT submit replacement scan.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        assert(drv.iwx_scan(sc) == 0);
        g_scan_calls = 0;
        auto join = make_join_req("Home5G", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(ic->ic_wcl_scan_preempt == 1);

        g_cancel_during_abort = true;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(g_scan_calls == 0);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));
        g_wcl = nullptr;
    }

    // 7. Late SCAN_ITERATION_COMPLETE_UMAC / SCAN_COMPLETE_UMAC with Scan A's uid after Scan B started
    //    must NOT complete Scan B or clear Scan B's flags/uid/join channel!
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        assert(drv.iwx_scan(sc) == 0);
        const uint32_t scanA_uid = sc->sc_scan_uid;
        g_scan_calls = 0;

        auto join = make_join_req("Home5G", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1);
        const uint32_t scanB_uid = sc->sc_scan_uid;
        assert(scanB_uid != 0 && scanB_uid != scanA_uid);
        assert(sc->sc_scan_abort_uid == scanA_uid);
        assert(ic->ic_wcl_join_channel == 149);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);

        // Late Scan A iteration complete and terminal complete arrive AFTER Scan B started:
        drv.deliverScanNotif(sc, IWX_SCAN_ITERATION_COMPLETE_UMAC, scanA_uid);
        assert(g_endscan_calls == 0);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);
        assert(sc->sc_scan_uid == scanB_uid);
        assert(ic->ic_wcl_join_channel == 149);

        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, scanA_uid);
        assert(g_endscan_calls == 0);
        assert(sc->sc_scan_abort_uid == 0);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);
        assert(sc->sc_scan_uid == scanB_uid);
        assert(ic->ic_wcl_join_channel == 149);

        // Even another stray notification with scanA_uid after sc_scan_abort_uid cleared is ignored:
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, scanA_uid);
        assert(g_endscan_calls == 0);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);
        assert(sc->sc_scan_uid == scanB_uid);
        assert(ic->ic_wcl_join_channel == 149);

        // Now Scan B's own completion arrives -> completes Scan B cleanly!
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, scanB_uid);
        assert(g_endscan_calls == 1);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));
        assert(sc->sc_scan_uid == 0);
        assert(ic->ic_wcl_join_channel == 0);
        g_wcl = nullptr;
    }

    // 8. [P1-2] leaveWCLNetwork -> idle S_SCAN -> startWCLScan(!preempt) must invoke ic_newstate(S_SCAN, -1).
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        assert(wcl.leaveWCLNetwork() == kIOReturnSuccess);
        assert(sc->ns_nstate == IEEE80211_S_SCAN && sc->ns_arg == 0);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));
        assert(ic->ic_state == IEEE80211_S_SCAN);

        g_driver_newstate_calls = 0;
        g_scan_calls = 0;
        auto scanReq = make_scan_req(nullptr, {});
        assert(wcl.startWCLScan(&scanReq) == kIOReturnSuccess);
        assert(wcl.scanPending);
        assert(g_driver_newstate_calls == 1);
        assert(sc->ns_nstate == IEEE80211_S_SCAN && sc->ns_arg == -1);
        assert(ic->ic_wcl_scan_preempt == 0);

        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);

        drv.iwx_endscan(sc);
        assert(wcl.scanCompleted);
        wcl.finishWCLScan(kIOReturnSuccess);
        assert(!wcl.scanPending);

        // When firmware IS actively scanning and !preempt, ic_newstate(S_SCAN, -1) returns cleanly without aborting.
        sc->sc_flags |= IWX_FLAG_SCANNING;
        g_driver_newstate_calls = 0;
        g_scan_abort_cmd_calls = 0;
        g_scan_calls = 0;
        assert(wcl.startWCLScan(&scanReq) == kIOReturnSuccess);
        assert(g_driver_newstate_calls == 1);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 0);
        assert(g_scan_calls == 0);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);
        g_wcl = nullptr;
    }

    // 9. [P2-1] Cross-NIC scanSkipCompletion and ic_wcl_scan_preempt gated on IEEE80211_C_SCAN_PREEMPT.
    {
        // 9a. hal_iwm / hal_iwn (IEEE80211_C_SCAN_PREEMPT unset):
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_caps &= ~IEEE80211_C_SCAN_PREEMPT;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        auto scan1 = make_scan_req("Net1", {6});
        assert(wcl.startWCLScan(&scan1) == kIOReturnSuccess);
        assert(wcl.scanPending);
        assert(ic->ic_wcl_scan_preempt == 0);

        // Preempting directed Scan 1 with broadcast Scan 2 on non-preempt HAL must keep ic_wcl_scan_preempt == 0
        // and set scanSkipCompletion = true so Scan 1's natural completion is skipped.
        auto scan2 = make_scan_req(nullptr, {});
        assert(wcl.startWCLScan(&scan2) == kIOReturnSuccess);
        assert(wcl.scanPending);
        assert(ic->ic_wcl_scan_preempt == 0);
        assert(wcl.scanSkipCompletion);

        // Scan 1's completion is skipped; Scan 2's completion completes Scan 2.
        on_wcl_event(ic, IEEE80211_EVT_SCAN_DONE, nullptr);
        assert(!wcl.scanSkipCompletion && !wcl.scanCompleted);
        on_wcl_event(ic, IEEE80211_EVT_SCAN_DONE, nullptr);
        assert(wcl.scanCompleted);
        wcl.finishWCLScan(kIOReturnSuccess);

        // startWCLJoin during S_SCAN on non-preempt HAL must keep ic_wcl_scan_preempt == 0.
        auto join = make_join_req("JoinIwm", 0xd095);
        assert(wcl.startWCLJoin(join) == kIOReturnSuccess);
        assert(ic->ic_wcl_scan_preempt == 0);
        wcl.leaveWCLNetwork();
        g_wcl = nullptr;

        // 9b. hal_iwx (IEEE80211_C_SCAN_PREEMPT set): preempt clears scanSkipCompletion and sets ic_wcl_scan_preempt.
        init_driver(drv, bss);
        sc = &drv.com;
        ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;
        hal.ic = ic;
        wcl = AirportItlwmSkywalkInterface{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        assert(wcl.startWCLScan(&scan1) == kIOReturnSuccess);
        auto scan3 = make_scan_req("Net3", {149});
        assert(wcl.startWCLScan(&scan3) == kIOReturnSuccess);
        assert(ic->ic_wcl_scan_preempt == 1);
        assert(!wcl.scanSkipCompletion);
        g_wcl = nullptr;
    }

    // 10. [P2-3] 20s scan timeout (kIOReturnTimeout) aborts stuck firmware scan cleanly on preempt-capable HAL.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        auto scanReq = make_scan_req("TimeoutNet", {36});
        assert(wcl.startWCLScan(&scanReq) == kIOReturnSuccess);
        ItlIwx::iwx_newstate_task(sc);
        assert((sc->sc_flags & IWX_FLAG_SCANNING) != 0);

        g_driver_newstate_calls = 0;
        g_scan_abort_cmd_calls = 0;
        g_scan_calls = 0;
        wcl.finishWCLScan(kIOReturnTimeout);
        assert(!wcl.scanPending);
        assert(!ic->ic_wcl_scan_requested && !ic->ic_wcl_scan_active && ic->ic_wcl_scan_preempt == 0);
        assert(g_driver_newstate_calls == 1);
        assert(sc->ns_nstate == IEEE80211_S_SCAN && sc->ns_arg == 0);
        assert(!wcl.posted.empty() && wcl.posted.back().first == AirportWCL::ScanDone &&
               wcl.posted.back().second == kIOReturnTimeout);

        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));
        assert(g_scan_calls == 0);

        // On non-preempt HAL, timeout cleans state without issuing S_SCAN abort newstate.
        ic->ic_caps &= ~IEEE80211_C_SCAN_PREEMPT;
        assert(wcl.startWCLScan(&scanReq) == kIOReturnSuccess);
        g_driver_newstate_calls = 0;
        wcl.finishWCLScan(kIOReturnTimeout);
        assert(g_driver_newstate_calls == 0);
        assert(!ic->ic_wcl_scan_requested && !ic->ic_wcl_scan_active && ic->ic_wcl_scan_preempt == 0);

        // In S_RUN (bgscan timeout), timeout must not transition away from S_RUN even with IEEE80211_C_SCAN_PREEMPT.
        ic->ic_caps |= IEEE80211_C_SCAN_PREEMPT;
        ic->ic_state = IEEE80211_S_RUN;
        wcl.scanPending = true;
        ic->ic_wcl_scan_requested = true;
        g_driver_newstate_calls = 0;
        wcl.finishWCLScan(kIOReturnTimeout);
        assert(g_driver_newstate_calls == 0);
        assert(ic->ic_state == IEEE80211_S_RUN);
        g_wcl = nullptr;
    }

    // 11. [N2] iwx_scan returning EBUSY never triggers init_task / FW restart;
    //          SCAN -> SCAN with sc_scan_uid != 0 and IWX_FLAG_SCANNING cleared aborts cleanly.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        // 11a: iwx_scan returns EBUSY in SCAN -> SCAN -> no init_task!
        ic->ic_state = IEEE80211_S_SCAN;
        sc->ns_nstate = IEEE80211_S_SCAN;
        sc->sc_flags = 0;
        sc->sc_scan_uid = 0;
        ic->ic_wcl_scan_requested = true;
        g_scan_ret = EBUSY;
        g_init_task_calls = 0;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1);
        assert(g_init_task_calls == 0);

        // 11b: iwx_scan returns EBUSY in RUN -> SCAN -> no init_task!
        ic->ic_state = IEEE80211_S_RUN;
        sc->ns_nstate = IEEE80211_S_SCAN;
        g_scan_calls = 0;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1);
        assert(g_init_task_calls == 0);

        // 11c: iwx_scan returns EIO -> still triggers init_task!
        ic->ic_state = IEEE80211_S_SCAN;
        sc->ns_nstate = IEEE80211_S_SCAN;
        g_scan_ret = EIO;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_init_task_calls == 1);
        g_scan_ret = 0;

        // 11d: sc_scan_uid != 0 while IWX_FLAG_SCANNING transiently cleared + preempt=1 -> aborts cleanly
        init_driver(drv, bss);
        ic->ic_event_handler = on_wcl_event;
        ic->ic_state = IEEE80211_S_SCAN;
        sc->ns_nstate = IEEE80211_S_SCAN;
        sc->sc_flags = 0; // IWX_FLAG_SCANNING cleared
        sc->sc_scan_uid = 77;
        sc->sc_scan_next_uid = 77;
        ic->ic_wcl_scan_preempt = 1;
        ic->ic_wcl_join_requested = true;
        ic->ic_wcl_join_channel = 149;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1);
        assert(g_last_abort_uid == 77);
        assert(sc->sc_scan_abort_uid == 77);
        assert(sc->sc_scan_uid != 0 && sc->sc_scan_uid != 77);
        assert(g_scan_calls == 1);
        assert(g_init_task_calls == 0);
        g_wcl = nullptr;
    }

    // 12. Regression scenarios: scan_idle_probe (directed after leave), legacy-replace/BB,
    //     timeout-retry-before-abort, and autonomous UID 99 handover.
    {
        // 12a. scan_idle_probe: idle S_SCAN after leaveWCLNetwork + directed scan queues newstate and completes.
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_event_handler = on_wcl_event;

        IOService iosvc;
        TimerMock scanTimer, joinTimer;
        HalServiceMock hal{ic};
        AirportItlwmSkywalkInterface wcl{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;

        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        assert(wcl.leaveWCLNetwork() == kIOReturnSuccess);
        ItlIwx::iwx_newstate_task(sc);
        assert(!(sc->sc_flags & IWX_FLAG_SCANNING));

        g_driver_newstate_calls = 0;
        g_scan_calls = 0;
        auto dirReq = make_scan_req("DirectedNet", {149});
        assert(wcl.startWCLScan(&dirReq) == kIOReturnSuccess);
        assert(g_driver_newstate_calls == 1);
        assert(sc->ns_nstate == IEEE80211_S_SCAN && sc->ns_arg == -1);
        assert(!wcl.scanSkipCompletion);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1 && sc->sc_scan_uid != 0);
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, sc->sc_scan_uid);
        assert(wcl.scanCompleted);

        // 12b. legacy-replace/BB: non-preempt HAL broadcast -> broadcast sets scanSkipCompletion.
        init_driver(drv, bss);
        ic->ic_caps &= ~IEEE80211_C_SCAN_PREEMPT;
        ic->ic_state = IEEE80211_S_SCAN;
        ic->ic_event_handler = on_wcl_event;
        wcl = AirportItlwmSkywalkInterface{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;
        auto bcast1 = make_scan_req(nullptr, {6});
        auto bcast2 = make_scan_req(nullptr, {149});
        assert(wcl.startWCLScan(&bcast1) == kIOReturnSuccess);
        assert(!wcl.scanSkipCompletion);
        assert(wcl.startWCLScan(&bcast2) == kIOReturnSuccess);
        assert(wcl.scanSkipCompletion && ic->ic_wcl_scan_preempt == 0);
        wcl.handleScanDoneEvent();
        assert(!wcl.scanCompleted && !wcl.scanSkipCompletion && wcl.scanPending);
        wcl.handleScanDoneEvent();
        assert(wcl.scanCompleted);

        // 12c. timeout-retry-before-abort: retry before abort task runs aborts old once and starts next.
        init_driver(drv, bss);
        ic->ic_event_handler = on_wcl_event;
        wcl = AirportItlwmSkywalkInterface{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;
        assert(wcl.startWCLScan(&bcast1) == kIOReturnSuccess);
        ItlIwx::iwx_newstate_task(sc);
        const uint32_t oldUid = sc->sc_scan_uid;
        assert(oldUid != 0);
        wcl.finishWCLScan(kIOReturnTimeout);
        assert(wcl.wclScanAbortPending);
        assert(wcl.startWCLScan(&bcast2) == kIOReturnSuccess);
        assert(!wcl.wclScanAbortPending && ic->ic_wcl_scan_preempt == 1 && !wcl.scanSkipCompletion);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_abort_cmd_calls == 1 && g_scan_calls == 2);
        const uint32_t curUid = sc->sc_scan_uid;
        assert(curUid != 0 && curUid != oldUid);
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, oldUid);
        assert(!wcl.scanCompleted && wcl.scanPending && sc->sc_scan_uid == curUid);
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, curUid);
        assert(wcl.scanCompleted && sc->sc_scan_uid == 0);

        // 12d. autonomous UID 99 handover: suppresses SCAN_DONE for UID 99 and runs WCL scan after.
        init_driver(drv, bss);
        ic->ic_state = IEEE80211_S_SCAN;
        ic->ic_event_handler = on_wcl_event;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        sc->sc_scan_uid = 99;
        wcl = AirportItlwmSkywalkInterface{};
        wcl.fHalService = &hal;
        wcl.instance = &iosvc;
        wcl.scanSource = &scanTimer;
        wcl.joinTimer = &joinTimer;
        g_wcl = &wcl;
        assert(wcl.startWCLScan(&bcast2) == kIOReturnSuccess);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 0 && sc->sc_scan_uid == 99 && sc->sc_wcl_scan_uid == 0);
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, 99);
        assert(!wcl.scanCompleted && wcl.scanPending && sc->sc_scan_uid == 0);
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1 && sc->sc_scan_uid != 0 && sc->sc_scan_uid != 99);
        assert(sc->sc_wcl_scan_uid == sc->sc_scan_uid);
        drv.deliverScanNotif(sc, IWX_SCAN_COMPLETE_UMAC, sc->sc_scan_uid);
        assert(wcl.scanCompleted && sc->sc_scan_uid == 0 && sc->sc_wcl_scan_uid == 0);
        g_wcl = nullptr;
    }
#else
    // Non-WCL (Sonoma / Ventura) compile & scan abort race check + N2 EBUSY check.
    {
        ItlIwx drv;
        iwx_node bss;
        init_driver(drv, bss);
        auto *sc = &drv.com;
        auto *ic = &sc->sc_ic;
        ic->ic_state = IEEE80211_S_SCAN;
        sc->sc_flags |= IWX_FLAG_SCANNING;
        g_inject_endscan_in_abort = true;
        assert(drv.iwx_scan_abort(sc) == 0);
        assert(g_scan_abort_cmd_calls == 1);
        assert(g_endscan_calls == 0);
        assert(!(sc->sc_flags & (IWX_FLAG_SCANNING | IWX_FLAG_BGSCAN)));

        sc->ns_nstate = IEEE80211_S_SCAN;
        g_scan_ret = EBUSY;
        g_init_task_calls = 0;
        ItlIwx::iwx_newstate_task(sc);
        assert(g_scan_calls == 1);
        assert(g_init_task_calls == 0);

        drv.iwx_stop(&ic->ic_if);
        assert(ic->ic_state == IEEE80211_S_INIT);
    }
#endif

    puts("WCL scan preemption, targeted join scan, abort sleep race, and recovery: passed (ASan/UBSan)");
    return 0;
}
"""

program = (
    program.replace(
        "int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};",
        "int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};" if "sc_tx_timer[" in iwx_src else "int sc_tx_timer = 0;",
    )
    .replace("// IWX_FNS", iwx_fns)
    .replace("// SCAN_NOTIF_CASES", scan_notif_cases)
    .replace("// WCL_FNS", wcl_fns)
    .replace("// WCL_SCAN_DONE_CASE", scan_done_case)
)

with tempfile.TemporaryDirectory(prefix="wcl-scan-join-recover-") as directory:
    src = Path(directory) / "test.cpp"
    src.write_text(program)
    for mode in ("wcl", "non-wcl"):
        exe = Path(directory) / mode
        cmd = [
            "xcrun", "clang++", "-std=c++14",
            "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-unused-function",
            "-I" + str(root / "ForbiddenItlwm" / "WCL"),
            "-fsanitize=address,undefined",
        ]
        if mode == "wcl":
            cmd.append("-DAIRPORT_WCL=1")
        subprocess.run(cmd + [str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
