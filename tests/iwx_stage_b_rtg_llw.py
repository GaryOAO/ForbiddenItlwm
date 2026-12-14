#!/usr/bin/env python3
"""Exercise Stage B Round 2 P2-9 regression checks under ASan/UBSan.

Extracts real production functions from:
- itlwm/hal_iwx/ItlIwx.cpp (awdlCoexRtgWidth/Decide/Transition/Retarget, awdlSchedFollowPlan,
  iwx_mcc_request, iwx_stop, detach)
- itl80211/ItlDma.cpp (ItlDmaArena::highWaterBytes/failureCount/snapshotStats/publishTelemetry/publishForOwner)
- ForbiddenItlwm/AirportItlwmV2.cpp (ItlAWDLInterface::releaseNetworkResources/detachCompanionLocked/destroyCompanionLLW)
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
v2_src = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
dma_src = (root / "itl80211/ItlDma.cpp").read_text()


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
    extract_fn(iwx_src, "static bool awdlCoexPlanSnapshot("),
    extract_fn(iwx_src, "static int awdlCoexRtgWidth("),
    extract_fn(iwx_src, "static RtgStep awdlCoexRtgDecide("),
    extract_fn(iwx_src, "bool ItlIwx::\nawdlCoexRtgTransition("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexRetarget("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlSchedFollowPlan("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_mcc_request("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_stop("),
    extract_fn(iwx_src, "void ItlIwx::\ndetach("),
])

v2_fns = "\n\n".join([
    extract_fn(v2_src, "void ItlAWDLInterface::releaseNetworkResources()"),
    extract_fn(v2_src, "ItlLLWInterface *ItlAWDLInterface::detachCompanionLocked()"),
    extract_fn(v2_src, "void ItlAWDLInterface::destroyCompanionLLW()"),
])

dma_fns = "\n\n".join([
    extract_fn(dma_src, "uint32_t ItlDmaArena::highWaterBytes() const"),
    extract_fn(dma_src, "uint32_t ItlDmaArena::failureCount() const"),
    extract_fn(dma_src, "void ItlDmaArena::snapshotStats("),
    extract_fn(dma_src, "void ItlDmaArena::publishTelemetry() const"),
    extract_fn(dma_src, "void ItlDmaArena::publishForOwner("),
])

program = r"""
#define AIRPORT_WCL 1
#include <AWDLRtgShare.hpp>
#include <AWDLListenerWidth.hpp>
#include <AWDLServiceMerge.hpp>
#include <AWDLElection.hpp>
#include <AWDLSessionFollow.hpp>
#include <AWDLRegulatory.hpp>
#include <AWDLChannelMix.hpp>
#include <AWDLPeerSlot.hpp>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using IOReturn = int;
using OSObject = void;
struct MockPCI { void setBusMasterEnable(bool) {} };
using IOPCIDevice = MockPCI;
using IOService = struct MockIOService;
using u_int = unsigned int;
using mbuf_t = void *;

constexpr IOReturn kIOReturnSuccess = 0;

#define __packed __attribute__((packed))
#define XYLog(...) ((void)0)
#define DPRINTF(x) ((void)0)
#define KASSERT(cond, msg) assert(cond)
#define DEVNAME(sc) "iwx0"
#define awdlLog(...) ((void)0)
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
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define splnet() 0
#define splx(s) ((void)(s))
#define MBUF_DONTWAIT 1
static void mbuf_freem(mbuf_t) {}

namespace HalStageB {

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};
enum {
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_VHT80 = 0x10000,
    IEEE80211_CHAN_DFS = 0x080000,
    IEEE80211_CHAN_NOADHOC = 0x200000,
    IEEE80211_CHAN_WIDTH_20_NOHT = 20,
    IEEE80211_F_BGSCAN = 1 << 0,
    IEEE80211_F_ASCAN = 1 << 1,
    IEEE80211_EVT_DRIVER_STOPPED = 11,
    IEEE80211_M_STA = 1,
    IFF_UP = 0x01,
    IFF_RUNNING = 0x40,
};
enum {
    IWX_FLAG_SCANNING = 1 << 2,
    IWX_FLAG_BGSCAN = 1 << 3,
    IWX_FLAG_MAC_ACTIVE = 1 << 4,
    IWX_FLAG_BINDING_ACTIVE = 1 << 5,
    IWX_FLAG_STA_ACTIVE = 1 << 6,
    IWX_FLAG_HW_ERR = 1 << 7,
    IWX_FLAG_SHUTDOWN = 1 << 8,
    IWX_FLAG_TE_ACTIVE = 1 << 9,
    IWX_FLAG_TXFLUSH = 1 << 10,
    IWX_FLAG_RFKILL = 1 << 11,
    IWX_FLAG_PHY_ACTIVE = 1 << 12,
    IWX_SF_UNINIT = -1,
    IWX_SF_INIT_OFF = 0,
    IWX_SF_FULL_ON = 1,
    IWX_TXQ_FREE = 0,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 32,
    kCoexBaTxOff = 0,
    IWX_PHY_VHT_CHANNEL_MODE20 = 0,
    IWX_PHY_VHT_CHANNEL_MODE40 = 1,
    IWX_PHY_VHT_CHANNEL_MODE80 = 2,
    IWX_PHY_VHT_CHANNEL_MODE160 = 3,
    IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_BINDING_CONTEXT_CMD = 0x2b,
    IWX_MCC_UPDATE_CMD = 0xc8,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_CMD_FAILED_MSK = 1 << 7,
    IWX_CMD_RESP_MAX = 4096,
    IWX_NUM_UCODE_TLV_CAPA = 128,
    IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT = 89,
    IWX_MCC_RESP_SAME_CHAN_PROFILE = 1,
    IWX_MAX_MACS_IN_BINDING = 4,
    IWX_INVALID_QUEUE = 0xffff,
    kAwdlCoexPhyId = 1,
    kAwdlCoexMacId = 2,
    kAwdlSchedCh6MacId = 3,
    kAwdlSchedCh6Channel = 6,
    kAwdlCoexTxSetupTries = 3,
};

struct task { int id = 0; };
struct taskq {};
static taskq g_systq;
static taskq *const systq = &g_systq;
static void task_del(taskq *, task *) {}

struct CTimeout {};
static void timeout_del(CTimeout *) {}
static void timeout_free(CTimeout *) {}
static void taskq_destroy(taskq *) {}

struct IOWorkLoop {
    bool in_gate = true;
    bool inGate() { return in_gate; }
};
struct IOCommandGate {
    IOWorkLoop *wl = nullptr;
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       void *a0 = nullptr, void *a1 = nullptr, void *a2 = nullptr, void *a3 = nullptr) {
        bool prev = wl ? wl->in_gate : true;
        if (wl) wl->in_gate = true;
        IOReturn r = fn(nullptr, a0, a1, a2, a3);
        if (wl) wl->in_gate = prev;
        return r;
    }
    void commandWakeup(void *) {}
};

struct MockIntr { void disable() {} };
struct MockIh { MockIntr *intr = nullptr; };
struct _ifnet { void *if_softc = nullptr; unsigned if_flags = IFF_UP | IFF_RUNNING; int if_snd = 0; int if_timer = 0; };
struct arpcom { _ifnet ac_if; };
struct ieee80211_channel { uint16_t ic_freq = 5745; uint32_t ic_flags = 0; };
struct ieee80211_node { uint8_t ni_chw = 3; };
struct iwx_phy_ctxt { uint16_t id = 0; ieee80211_channel *channel = nullptr; };
struct iwx_node { ieee80211_node in_ni; iwx_phy_ctxt *in_phyctxt = nullptr; uint8_t in_macaddr[6] = {}; };
struct ieee80211com {
    arpcom ic_ac;
    _ifnet ic_if;
    void *ic_softc = nullptr;
    int ic_opmode = IEEE80211_M_STA;
    enum ieee80211_state ic_state = IEEE80211_S_RUN;
    uint32_t ic_flags = 0;
    CTimeout ic_bgscan_timeout;
    int ic_wcl_scan_requested = 0;
    int ic_wcl_scan_active = 0;
    int ic_wcl_scan_ssid_length = 0;
    int ic_wcl_join_requested = 0;
    int ic_wcl_join_channel = 0;
    int ic_wcl_scan_preempt = 0;
    ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    u_char ic_chan_active[howmany(IEEE80211_CHAN_MAX, NBBY)] = {};
    ieee80211_node *ic_bss = nullptr;
    void (*ic_event_handler)(ieee80211com *, int, void *) = nullptr;
};
#define IC2IFP(ic) (&(ic)->ic_ac.ac_if)
#define IEEE80211_ADDR_COPY(d, s) memcpy((d), (s), 6)
static uint8_t etheranyaddr[6] = {};
static void ifq_clr_oactive(int *) {}
static void ifq_flush(int *) {}
static unsigned ieee80211_chan2ieee(ieee80211com *ic, const ieee80211_channel *c) {
    return static_cast<unsigned>(c - ic->ic_channels);
}
static void ieee80211_stop_ampdu_tx(ieee80211com *, ieee80211_node *, int) {}
static void ieee80211_ba_del(ieee80211_node *) {}

struct iwx_tx_ring { int qid = IWX_INVALID_QUEUE; int queued = 0; };
struct iwx_rxba_data { int baid = 0; };
struct iwx_binding_cmd { uint32_t id_and_color, action, phy, macs[IWX_MAX_MACS_IN_BINDING], lmac_id; };
struct iwx_mcc_update_cmd { uint16_t mcc; uint8_t source_id; uint8_t reserved; } __packed;
struct iwx_mcc_update_resp_v3 {
    uint32_t status;
    uint16_t mcc;
    uint8_t cap;
    uint8_t source_id;
    uint16_t time;
    uint16_t geo_info;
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
static_assert(sizeof(iwx_mcc_update_resp_v3) == 16, "v3 header 16 bytes");
static_assert(sizeof(iwx_mcc_update_resp) == 20, "v4 header 20 bytes");

struct iwx_rx_packet {
    struct { uint8_t code, group_id; uint16_t seq; } hdr;
    uint8_t data[256];
};
struct iwx_host_cmd {
    uint32_t id;
    uint32_t flags;
    const void *data[2];
    uint16_t len[2];
    uint16_t resp_pkt_len;
    iwx_rx_packet *resp_pkt;
};

struct iwx_softc {
    ieee80211com sc_ic;
    int (*sc_newstate)(ieee80211com *, enum ieee80211_state, int) = [](ieee80211com *ic, enum ieee80211_state s, int) {
        ic->ic_state = s;
        return 0;
    };
    int sc_flags = 0;
    int sc_generation = 1;
    uint32_t sc_assoc_gen = 1;
    enum ieee80211_state ns_nstate = IEEE80211_S_RUN;
    int sc_sf_state = IWX_SF_FULL_ON;
    int sc_init_complete = 0;
    int sc_system_stats_cleared = 0;
    uint32_t sc_scan_uid = 0, sc_wcl_scan_uid = 0, sc_scan_abort_uid = 0;
    int sc_scan_aborting = 0;
    bool sc_uhb_supported = false;
    bool sc_awdl_coex_active = false;
    struct { int uc_intr = 0; } sc_uc;
    struct { int refs = 1; } task_refs;
    struct { uint32_t start_tidmask = 0, stop_tidmask = 0; } ba_rx;
    struct { uint32_t start_tidmask = 0, stop_tidmask = 0; uint16_t stop_qid[IWX_MAX_TID_COUNT] = {}; CTimeout lock_retry_to; } ba_tx;
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[9];
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint16_t sc_tid_disable_tx = 0xffff, sc_tid_disable_tx_desired = 0xffff;
    iwx_rxba_data sc_rxba_data[16] = {};
    iwx_tx_ring sc_orphan_quarantined_rings[4] = {};
    int sc_orphan_quarantined_count = 0;
    int rxq = 0, ict_dma = 0, ctxt_info_dma = 0, prph_info_dma = 0, prph_scratch_dma = 0, iml_dma = 0, fw_mon = 0, sc_fw = 0;
    int sc_tx_timer[16] = {};
    int sc_rx_ba_sessions = 0;
    int8_t sc_gtk_key_offsets[5] = {};
    uint32_t sc_fw_key_table = 0;
    iwx_phy_ctxt sc_phyctxt[3] = {};
    iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES] = {};
    uint8_t sc_enabled_capa[howmany(IWX_NUM_UCODE_TLV_CAPA, NBBY)] = {};
    MockIh *ih = nullptr;
    taskq *sc_nswq = &g_systq;
    task init_task, newstate_task, ba_task, mac_ctxt_task, chan_ctxt_task, setkey_task, awdl_start_task, port_auth_task;
};

static uint8_t iwx_nvm_channels_8000[1] = {36};
static uint8_t iwx_nvm_channels_uhb[1] = {36};
static size_t g_mock_resp_payload_len = 0;
static size_t iwx_rx_packet_payload_len(const iwx_rx_packet *) { return g_mock_resp_payload_len; }

static int g_api68_held = 0, g_he_held = 0;
static int &api68SysctlHeld = g_api68_held;
static int &heSysctlHeld = g_he_held;
static void itlwmIwxApi68SysctlUnregister(int *) {}
static void itlwmHeSysctlUnregister(int *) {}
static void pci_setBusMasterEnable(bool) {}

enum class PhyShareMode { None, ExactMatch, RtgShare };
enum class RtgStep { Normal, Share, Unshare, Hold };

static uint64_t g_now_us = 10000000ULL;
static uint64_t awdlUptimeUS() { return g_now_us; }
static uint32_t mccUptimeSeconds() { return uint32_t(g_now_us / 1000000ULL); }

static volatile uint32_t itlAWDLPlanVersion = 2;
static uint8_t itlAWDLPlanChannels[16] = {149, 149, 149, 149, 149, 149, 36, 36, 149, 149, 149, 149, 149, 149, 36, 36};
static volatile uint32_t itlAWDLMacChoiceVersion = 0;
static ItlAWDL::MacOSElectionChoice itlAWDLMacChoice{};
static uint8_t awdlCoexAddr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static uint8_t itlAWDLSelfMetric = 0, itlAWDLReqSecondaryMaster = 0;
static uint16_t itlAWDLSelfCounter = 0;
static int32_t itlAWDLElectionRssiFromMacOS = 0;
static bool itlAWDLSelfKnown = false, itlAWDLSelfElectionIdKnown = false;
static uint32_t itlAWDLSelfElectionId = 0;
static int32_t awdlSchedElectionMinRssi = 0;
static uint32_t itlAWDLRequestInterval = 1;

static bool awdlCoexRtgShareOff = false, awdlCoexMulti = true, awdlCoexMultiActive = true;
static bool awdlCoexAdded = true, awdlCoexPhyShared = false, awdlCoexMovePending = false;
static bool awdlCoexInFlight = false, awdlCoexTxHalted = false, awdlCoexTx = false;
static bool awdlCoexTxStaAdded = false, awdlStopping = false, awdlCoexAddrKnown = false;
static bool awdlSchedHandleAdded = false, awdlSchedCh6 = true, awdlSchedCh6Added = true;
static bool awdlSchedCh6Off = false, awdlSchedSecond = false, awdlSchedSecondSwitching = false;
static bool awdlSchedSecondDraining = false;
static ieee80211_channel *awdlSchedSecondTuned = nullptr;
static bool awdlSched80 = false, awdlSchedSp = false, awdlSchedSpOff = false;
static bool awdlSchedOverlapReady(int) { return false; }
static struct AwdlCoexWidthNote {
    uint8_t want = 0, wantWidth = 0, overlap = 0, blockUsable = 0;
    bool schedReady = false, sched80 = false, vht80 = false, failed80 = false;
    const char *wait = nullptr;
    uint64_t waitSinceUS = 0;
} awdlCoexWidthNote;
static bool awdlSchedFollowArmed = false, awdlSchedClock = false, awdlSchedElectionApple = false;
static bool awdlSchedFollowMacOS = false, awdlSchedSub = false, awdlSchedSharedChannel = false;
static bool awdlSchedExtend = true, awdlSchedCh6Peer = false, awdlSchedHandover = false, awdlSchedPaused = false;
static bool awdlFrameDump = false;
static int *awdlFrameDumpStore = nullptr;
static void IOFree(void *, size_t) {}
static void ieee80211_ifdetach(_ifnet *) {}
static void iwx_dma_contig_free(void *) {}
static void iwx_ctxt_info_free_fw_img(iwx_softc *) {}
static void iwx_ctxt_info_free_paging(iwx_softc *) {}
static void iwx_pnvm_free_dma(iwx_softc *) {}
static void iwx_fw_info_free(void *) {}
static void iwx_pnvm_free(void *) {}
static bool awdlCoexRtNoCh6 = false, awdlCoexRtGate = false, awdlCoexLlwActive = false;
static bool awdlCoexBaFilterOff = false, awdlCoexAddrApplied = false, awdlCoexPromiscLive = false;
static bool awdlCoexPromiscUncertain = false;
static bool awdlCh6TxStaAdded = false, awdlCh6TxSending = false;
static bool awdlCoexProbe = false, awdlCoexWant = false, awdlCoexData = false;
static int awdlCoexGeneration = 1, awdlCoexAddingGen = -1, awdlCoexRemovingGen = -1;
static int awdlCoexBrokenGeneration = -1, awdlCoexPhyUncertainGen = -1, awdlCoexWide80FailedGen = -1;
static int awdlCoexStationTransitionGen = -1, awdlCoexRtgFailedGen = -1, awdlCoexDrainRebuildsGen = -1;
static int awdlCoexSettleWant = 0, awdlCoexSettleGen = -1, awdlCoexPhyWidth = -1, awdlCoexOwnWidth = 80;
static int awdlCoexChannel = 149, awdlFixedChannel = 149, awdlCoexQueue = 6;
static int awdlCh6TxQueue = -1, awdlCoexPendingSlot = -1, awdlCoexOrphanQueue = -1, awdlCoexOrphanGen = -1, awdlBaTxQueue = -1;
static int awdlSchedCh6Gen = 1, awdlSchedHandleGen = -1, awdlSchedFollowArmedGen = -1, awdlSchedSecondOffGen = -1;
static int awdlSchedSpStation = 36, awdlSchedSpTargetMac = 0;
static uint32_t awdlCoexToken = 1, awdlCoexRtgWhy = ItlAWDL::kRtgWhyPlan, awdlCoexRtgPlanEntries = 0;
static uint32_t awdlCoexRtgShares = 0, awdlCoexRtgUnshares = 0, awdlCoexRtgSafetyUnshares = 0, awdlCoexRtgFailures = 0;
static uint32_t awdlCoexDrainRebuilds = 0, awdlCoexDrainRebuildsThisGen = 0, awdlCoexMoveDrainTimeouts = 0;
static uint32_t awdlCoexMoves = 0, awdlCoexMoveFailures = 0, awdlCoexWidenings = 0;
static uint32_t awdlCoexMovesSettleDropped = 0, awdlCoexTxSetupTried = 0, awdlCoexRateStep = 0;
static uint32_t awdlCoexRateWindowOK = 0, awdlCoexRateWindowFailed = 0, awdlCoexAwdlData = 0, awdlCoexDataTx = 0;
static uint32_t awdlSchedPlanTorn = 0, awdlSchedPlanVersionSeen = 0, awdlSchedPlanListener = 0, awdlSchedPlanStation = 0, awdlSchedPlanOther = 0;
static uint32_t awdlSchedOffSkips = 0, awdlSchedElectionWeakSkips = 0, awdlSchedMacOSDisagree = 0, awdlSchedMacOSUsed = 0, awdlSchedMacOSFallback = 0;
static uint32_t awdlSchedElectionChanges = 0, awdlSchedElectionClocked = 0;
static ItlAWDL::Clock awdlSchedPlanClockNow{}, awdlSchedFollowArmedClock{};
static uint32_t awdlSchedSecondStale = 0, awdlSchedSecondRuns = 0, awdlSchedFollowAligned = 0, awdlSchedFollowEntries = 0;
static uint32_t awdlSchedFollowArms = 0, awdlSchedFollowDuty = 0, awdlSchedFollowArmedPlan = 0;
static int awdlSchedFollowArmedMac = 0, awdlSchedFollowArmedChannel = 0;
static int awdlSchedFollowTimer = 0;
static void timeout_add_usec(int *, int) {}
static uint32_t awdlSchedSubTicks = 0, awdlSchedSecondNow = 0, awdlSchedExtLastRx = 0, awdlSchedExtLastTx = 0;
static uint32_t awdlSchedExtActiveTicks = 0, awdlSchedExtSlots = 0, awdlSchedExtIdleTicks = 0;
static uint32_t awdlSchedCh6SuppressedRealtime = 0, awdlSchedCh6PeerDecisions = 0, awdlSchedCh6PeerSlotsAdded = 0, awdlSchedCh6PeerRuns = 0;
static uint32_t awdlSchedHandoverTrims = 0, awdlSchedHandoverSkipped = 0;
static uint32_t awdlSchedFollowMisses = 0, awdlSchedSpSuperseded = 0, awdlSchedSpActive = 0, awdlSchedSpAwaitStart = 0;
static uint32_t awdlSchedFollowArmedToken = 0;
static uint64_t awdlCoexRtgLastUS = 0, awdlCoexLastMoveUS = 0, awdlCoexMovePendingUS = 0, awdlCoexSettleSinceUS = 0, awdlCoexLastWidenUS = 0;
static uint64_t awdlCoexLastDataUS = 0, awdlCoexPeer5GUS = 0, awdlCh6TxTplUS = 0, awdlSchedExtActiveUS = 0, awdlSchedExtPlanUS = 0;
static uint64_t awdlSchedFollowLastDutyUS = 0, awdlSchedLeadUS = 1000, awdlSchedHandoverTrimSumUS = 0;
static uint64_t awdlSchedElectionRunUS = 0, awdlSchedFollowLastDecisionPlan = 0;
static uint64_t awdlSchedSpRunStartUS = 0, awdlSchedSpPlannedEndUS = 0, awdlSchedFollowSendAtUS = 0, awdlSchedFollowEndUS = 0, awdlSchedFollowArmedRunStartUS = 0;
static constexpr uint64_t kAwdlCoexPeer5GLifeUS = 600000000ULL, kAwdlCoexMoveSettleUS = 60000000ULL;
static constexpr uint64_t kAwdlCoexMoveQuietUS = 30000000ULL, kAwdlSchedExtHoldUS = 1000000ULL, kAwdlSchedCh6PeerFreshUS = 1000000ULL;
static uint8_t awdlCoexRtgReturnWidth = IWX_PHY_VHT_CHANNEL_MODE20, awdlCoexSettleWidth = 0, awdlCoexPeer5G = 0;
static uint8_t awdlCoexPeerSeq[16] = {}, awdlSchedPlanLast[16] = {}, awdlSchedExtPlan[16] = {};
static uint8_t awdlSimSecondChan = 0;
static uint32_t awdlSimSecondMask = 0;
static unsigned awdlSimMacChan = 0;
static const char *awdlCoexRtgLast = "none", *awdlCoexMultiState = "off";
static ieee80211_channel *awdlCoexOwnChan = nullptr, *awdlCoexRtgReturnChan = nullptr;
static PhyShareMode awdlCoexPhyShareMode = PhyShareMode::None;
static ItlAWDL::RtgShareHold awdlCoexRtgHold;
static ItlAWDL::PlanSubstitution awdlSchedSubst{};
static ItlAWDL::PlanMix awdlPlanMix{};
static ItlAWDL::Election awdlSchedElection{};
static ItlAWDL::ElectionResult awdlSchedElectionNow{}, awdlSchedElectionLastApple{};
static ItlAWDL::MacOSElectionChoice awdlSchedMacOSLast{};
static struct { void reset() {} } awdlCoexPeerSchedule;
static struct { void reset() {} } awdlCoexSameChannelProbe;
static ItlAWDL::FollowDecision g_last_follow_decision{};

static inline void awdlCoexSetShareMode(PhyShareMode mode) {
    awdlCoexPhyShareMode = mode;
    awdlCoexPhyShared = (mode != PhyShareMode::None);
}
static struct { int txQueue = -1; bool added = false; int txState = 0; } awdlPeers[ItlAWDL::kMaxPeerSlots];
static void awdlPeerHoldFree(unsigned) {}
static std::vector<bool> g_umi_done_calls;
static void awdlUmiInFlightDone(bool acked) { g_umi_done_calls.push_back(acked); }
static bool awdlCoexLlwTrafficActive(uint64_t) { return awdlCoexLlwActive; }
static void awdlStopTimers() { awdlStopping = true; awdlUmiInFlightDone(false); }
static void awdlCoexPublish() {}
static void awdlSchedSpPublish() {}
static void awdlCoexStationBinding(iwx_softc *, iwx_node *, bool, bool, iwx_binding_cmd *b) { memset(b, 0, sizeof(*b)); }
static void awdlCoexOwnBinding(iwx_softc *, int, bool, iwx_binding_cmd *b) { memset(b, 0, sizeof(*b)); }
static bool awdlCoexCanSharePhy(iwx_softc *, iwx_node *in, ieee80211_channel *want, uint8_t) {
    return in && in->in_phyctxt && in->in_phyctxt->channel == want;
}
static bool awdlCoexChannelUsable(ieee80211com *ic, unsigned ch) {
    const auto &c = ic->ic_channels[ch];
    return c.ic_freq && isset(ic->ic_chan_active, ch) && !(c.ic_flags & (IEEE80211_CHAN_DFS | IEEE80211_CHAN_NOADHOC));
}
static unsigned awdlCoex80BlockFirst(unsigned ch) {
    if (ch >= 149 && ch <= 161 && ch % 4 == 1) return 149;
    if (ch >= 36 && ch <= 48 && ch % 4 == 0) return 36;
    return 0;
}
static bool awdlCoex80BlockSendable(ieee80211com *, unsigned, unsigned f) { return f != 0; }
static bool awdlCoexPeerVisits(const uint8_t *, unsigned) { return false; }
static bool awdlSchedSecondOwnsPhy() { return false; }
static bool awdlSchedAwdlOff() { return false; }
static bool g_ch6_session_started = false;

class ItlIwx {
public:
    IOWorkLoop wl;
    IOCommandGate gate;
    iwx_softc com;
    bool dmaDetaching = false;
    int dmaEpoch = 0;
    int pick_own_ch = 0;
    uint8_t pick_own_width = IWX_PHY_VHT_CHANNEL_MODE80;
    int sf_config_err = 0;
    std::vector<int> sf_calls;
    int phy_cmd_err = 0;
    int bind_err_seq[4] = {0, 0, 0, 0};
    uint32_t bind_status_seq[4] = {0, 0, 0, 0};
    int bind_call_idx = 0;
    int teardown_err = 0;
    int teardown_calls = 0;
    int mcc_cmd_err = 0;
    uint8_t mcc_resp_buf[64] = {};
    iwx_rx_packet mcc_pkt{};
    std::vector<int> init_chan_calls;

    ItlIwx() {
        gate.wl = &wl;
        com.sc_ic.ic_softc = &com;
        com.sc_ic.ic_ac.ac_if.if_softc = &com;
        com.sc_ic.ic_if.if_softc = &com;
    }
    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }
    void awdlCoexScheduleStart(iwx_softc *) {}
    void awdlCoexRetarget(iwx_softc *);
    bool awdlCoexRtgTransition(iwx_softc *, bool, bool, int, uint8_t, uint32_t);
    void awdlSchedFollowPlan(iwx_softc *, uint64_t);
    int iwx_mcc_request(iwx_softc *, uint16_t, uint8_t, ItlAWDL::MccSample *, bool);
    void iwx_stop(struct _ifnet *);
    void detach(IOPCIDevice *);
    void releaseAll() {}
    void iwx_leave_bss(iwx_softc *) {}
    void iwx_del_task(iwx_softc *, taskq *, task *) {}
    void iwx_drain_setkey_q(iwx_softc *) {}
    void iwx_stop_device(iwx_softc *) {}
    void iwx_reset_tx_ring(iwx_softc *, iwx_tx_ring *r) { r->queued = 0; }
    void iwx_free_tx_ring(iwx_softc *, iwx_tx_ring *) {}
    void iwx_free_rx_ring(iwx_softc *, int *) {}
    void iwx_clear_oactive(iwx_softc *, iwx_tx_ring *) {}
    void iwx_clear_sta_keys(iwx_softc *, iwx_node *) {}
    void iwx_clear_reorder_buffer(iwx_softc *, void *) {}
    int awdlCoexPickOwn(iwx_softc *, uint8_t *w) { if (w) *w = pick_own_width; return pick_own_ch; }
    bool awdlCoexWidthFor(iwx_softc *, unsigned, bool, uint8_t *w, uint8_t *) { if (w) *w = IWX_PHY_VHT_CHANNEL_MODE80; return true; }
    int awdlSchedSpCancel(iwx_softc *) { return 0; }
    int awdlSchedSpSend(iwx_softc *, uint32_t) {
        if (awdlSchedSpTargetMac == kAwdlSchedCh6MacId) g_ch6_session_started = true;
        return 0;
    }
    int awdlSchedSecondRetune(iwx_softc *, int) { return 0; }
    int awdlCoexBaRemoveAllPeers(iwx_softc *) { return 0; }
    void awdlSchedCh6Remove(iwx_softc *) {}
    int awdlCoexTxTeardown(iwx_softc *) {
        ++teardown_calls;
        awdlCoexTxHalted = false;
        return teardown_err;
    }
    int awdlCoexMacSend(iwx_softc *, int) { return 0; }
    int iwx_sf_config(iwx_softc *sc, int st) {
        sf_calls.push_back(st);
        if (!sf_config_err) sc->sc_sf_state = st;
        return sf_config_err;
    }
    int iwx_phy_ctxt_cmd(iwx_softc *, iwx_phy_ctxt *, int, int, int, int) { return phy_cmd_err; }
    int iwx_send_cmd_pdu_status(iwx_softc *, uint32_t, uint16_t, const void *, uint32_t *status) {
        int idx = bind_call_idx < 4 ? bind_call_idx++ : 3;
        if (status) *status = bind_status_seq[idx];
        return bind_err_seq[idx];
    }
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *h) {
        if (mcc_cmd_err) return mcc_cmd_err;
        memcpy(mcc_pkt.data, mcc_resp_buf, g_mock_resp_payload_len);
        h->resp_pkt = &mcc_pkt;
        return 0;
    }
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *) {}
    void iwx_init_channel_map(iwx_softc *, const void *, uint32_t *, uint32_t nchan) {
        init_chan_calls.push_back(int(nchan));
    }
    void awdlSchedSpStart(iwx_softc *, const ItlAWDL::FollowDecision &d, uint64_t, uint32_t) {
        g_last_follow_decision = d;
        if (awdlSchedSpTargetMac == kAwdlSchedCh6MacId)
            g_ch6_session_started = true;
    }
    void awdlSchedSpArm(iwx_softc *, const ItlAWDL::FollowDecision &d, uint64_t, uint32_t) {
        g_last_follow_decision = d;
        if (awdlSchedSpTargetMac == kAwdlSchedCh6MacId)
            g_ch6_session_started = true;
    }
};
""" + "\n" + iwx_fns + r"""

static void resetGlobals() {
    g_now_us = 10000000ULL;
    itlAWDLPlanVersion = 2;
    for (int i = 0; i < 16; ++i) itlAWDLPlanChannels[i] = (i % 8 < 6) ? 149 : 36;
    awdlCoexRtgShareOff = false;
    awdlCoexMulti = true;
    awdlCoexMultiActive = true;
    awdlCoexAdded = true;
    awdlCoexPhyShared = false;
    awdlCoexPhyShareMode = PhyShareMode::None;
    awdlCoexMovePending = false;
    awdlCoexInFlight = false;
    awdlCoexTxHalted = false;
    awdlStopping = false;
    awdlCoexGeneration = 1;
    awdlCoexAddingGen = -1;
    awdlCoexRemovingGen = -1;
    awdlCoexBrokenGeneration = -1;
    awdlCoexPhyUncertainGen = -1;
    awdlCoexWide80FailedGen = -1;
    awdlCoexStationTransitionGen = -1;
    awdlCoexRtgFailedGen = -1;
    awdlCoexDrainRebuildsGen = -1;
    awdlCoexDrainRebuilds = 0;
    awdlCoexDrainRebuildsThisGen = 0;
    awdlCoexMoveDrainTimeouts = 0;
    awdlCoexTxSetupTried = 0;
    awdlCoexChannel = 149;
    awdlCoexOwnWidth = 80;
    awdlCoexRtgLastUS = 0;
    awdlCoexLastMoveUS = 0;
    awdlCoexMovePendingUS = 0;
    awdlCoexRtgHold.reset();
    awdlCoexToken = 1;
    awdlCoexOwnChan = nullptr;
    awdlCoexRtgReturnChan = nullptr;
    awdlCoexMultiState = "off";
    g_umi_done_calls.clear();
}

static void runIwxStageBTests() {
    // 1. awdlCoexRtgDecide: stale want with why != 0 or failedGen returns Normal; if RtgShare, returns Unshare
    {
        resetGlobals();
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        iwx_phy_ctxt staPhy{};
        sc->sc_ic.ic_channels[36].ic_freq = 5180;
        sc->sc_ic.ic_channels[36].ic_flags = IEEE80211_CHAN_VHT80;
        setbit(sc->sc_ic.ic_chan_active, 36);
        setbit(sc->sc_ic.ic_chan_active, 40);
        setbit(sc->sc_ic.ic_chan_active, 44);
        setbit(sc->sc_ic.ic_chan_active, 48);
        sc->sc_ic.ic_channels[40].ic_freq = 5200;
        sc->sc_ic.ic_channels[44].ic_freq = 5220;
        sc->sc_ic.ic_channels[48].ic_freq = 5240;
        staPhy.channel = &sc->sc_ic.ic_channels[36];
        bss.in_phyctxt = &staPhy;
        sc->sc_ic.ic_bss = &bss.in_ni;

        // Stale want=true while plan doesn't name station (why == kRtgWhyPlan) -> Normal (never Share)
        awdlCoexRtgHold.want = true;
        bool safety = false;
        assert(awdlCoexRtgDecide(sc, g_now_us, &safety) == RtgStep::Normal);
        assert(!safety);

        // Even with RTG plan active, failedGen == sc_generation -> Normal when !shared
        for (int i = 0; i < 16; ++i) itlAWDLPlanChannels[i] = 36;
        awdlCoexRtgHold.want = true;
        awdlCoexRtgFailedGen = sc->sc_generation;
        assert(awdlCoexRtgDecide(sc, g_now_us, &safety) == RtgStep::Normal);

        // While already in RtgShare, failedGen or kRtgWhyOff returns Unshare immediately with safety=true
        awdlCoexSetShareMode(PhyShareMode::RtgShare);
        awdlCoexChannel = 36;
        awdlCoexOwnWidth = 80;
        assert(awdlCoexRtgDecide(sc, g_now_us, &safety) == RtgStep::Unshare && safety);

        awdlCoexRtgFailedGen = -1;
        awdlCoexRtgShareOff = true;
        awdlCoexRtgHold.want = true;
        assert(awdlCoexRtgDecide(sc, g_now_us, &safety) == RtgStep::Unshare && safety);
    }

    // 2. awdlCoexRetarget: drain timeout + refused RTG transition triggers rebuildIfDrained(Untouched)
    {
        resetGlobals();
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        iwx_phy_ctxt staPhy{};
        for (int ch : {36, 40, 44, 48, 149, 153, 157, 161}) {
            sc->sc_ic.ic_channels[ch].ic_freq = (ch <= 48 ? 5000 : 5000) + ch * 5;
            sc->sc_ic.ic_channels[ch].ic_flags = IEEE80211_CHAN_VHT80;
            setbit(sc->sc_ic.ic_chan_active, ch);
        }
        staPhy.channel = &sc->sc_ic.ic_channels[36];
        bss.in_phyctxt = &staPhy;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_phyctxt[kAwdlCoexPhyId].channel = &sc->sc_ic.ic_channels[149];
        awdlCoexOwnChan = &sc->sc_ic.ic_channels[149];

        // Put RTG plan on 36 & pre-arm RtgShareHold past 300ms
        for (int i = 0; i < 16; ++i) itlAWDLPlanChannels[i] = 36;
        awdlCoexRtgHold.update(true, g_now_us - 500000ULL);
        // Simulate drain started >2s ago and still in flight, and RTG transition refused by SF error
        awdlCoexMovePending = true;
        awdlCoexMovePendingUS = g_now_us - 2500000ULL;
        awdlCoexInFlight = true;
        drv.sf_config_err = EIO; // awdlCoexRtgTransition refuses with "rtg-share-sf-failed", brokenGen stays -1

        drv.awdlCoexRetarget(sc);
        assert(awdlCoexMoveDrainTimeouts == 1);
        assert(drv.teardown_calls == 1);
        assert(awdlCoexBrokenGeneration == -1);
        assert(awdlCoexDrainRebuilds == 1);
        assert(awdlCoexTxSetupTried == 0);
        assert(awdlCoexTxHalted); // watchdog setup retries (SetupTried==0) and lifts the halt
        assert(strcmp(awdlCoexMultiState, "move-drain-rebuild") == 0);
    }

    // 3. awdlCoexRtgTransition & awdlCoexRetarget (ExactMatch) restore IWX_SF_FULL_ON on post-unbind unshare aborts
    {
        // 3a: awdlCoexRtgTransition unshare post-unbind PHY modify failure restores IWX_SF_FULL_ON
        resetGlobals();
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        iwx_phy_ctxt staPhy{};
        sc->sc_ic.ic_channels[36].ic_freq = 5180;
        sc->sc_ic.ic_channels[149].ic_freq = 5745;
        setbit(sc->sc_ic.ic_chan_active, 36);
        setbit(sc->sc_ic.ic_chan_active, 149);
        staPhy.channel = &sc->sc_ic.ic_channels[36];
        bss.in_phyctxt = &staPhy;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_phyctxt[kAwdlCoexPhyId].channel = &sc->sc_ic.ic_channels[36];
        sc->sc_sf_state = IWX_SF_INIT_OFF;
        awdlCoexSetShareMode(PhyShareMode::RtgShare);
        drv.phy_cmd_err = EIO;

        assert(!drv.awdlCoexRtgTransition(sc, false, false, 149, IWX_PHY_VHT_CHANNEL_MODE20, awdlCoexToken));
        assert(!drv.sf_calls.empty() && drv.sf_calls.back() == IWX_SF_FULL_ON);
        assert(sc->sc_sf_state == IWX_SF_FULL_ON);

        // 3b: awdlCoexRetarget ExactMatch unshare post-unbind PHY modify failure restores IWX_SF_FULL_ON
        resetGlobals();
        ItlIwx drv2;
        iwx_softc *sc2 = &drv2.com;
        sc2->sc_ic.ic_channels[36].ic_freq = 5180;
        sc2->sc_ic.ic_channels[149].ic_freq = 5745;
        setbit(sc2->sc_ic.ic_chan_active, 36);
        setbit(sc2->sc_ic.ic_chan_active, 149);
        staPhy.channel = &sc2->sc_ic.ic_channels[36];
        bss.in_phyctxt = &staPhy;
        sc2->sc_ic.ic_bss = &bss.in_ni;
        sc2->sc_phyctxt[kAwdlCoexPhyId].channel = &sc2->sc_ic.ic_channels[36];
        awdlCoexOwnChan = &sc2->sc_ic.ic_channels[36];
        awdlCoexChannel = 36;
        awdlCoexOwnWidth = 20;
        awdlCoexSetShareMode(PhyShareMode::ExactMatch);
        sc2->sc_sf_state = IWX_SF_INIT_OFF;
        awdlCoexMovePending = true;
        drv2.pick_own_ch = 149;
        drv2.pick_own_width = IWX_PHY_VHT_CHANNEL_MODE20;
        drv2.phy_cmd_err = EIO;

        drv2.awdlCoexRetarget(sc2);
        assert(!drv2.sf_calls.empty() && drv2.sf_calls.back() == IWX_SF_FULL_ON);
        assert(sc2->sc_sf_state == IWX_SF_FULL_ON);
    }

    // 4. iwx_stop() and detach() quiesce lambda call awdlUmiInFlightDone(false)
    {
        resetGlobals();
        ItlIwx drv;
        drv.iwx_stop(&drv.com.sc_ic.ic_ac.ac_if);
        assert(g_umi_done_calls.size() == 1 && g_umi_done_calls[0] == false);

        g_umi_done_calls.clear();
        drv.detach(nullptr);
        // awdlStopTimers() + quiesce lambda both invoke awdlUmiInFlightDone(false)
        assert(g_umi_done_calls.size() == 2 && !g_umi_done_calls[0] && !g_umi_done_calls[1]);
    }

    // 5. -itlawdlrtnoch6 respects awdlSchedSpStation == kAwdlSchedCh6Channel
    {
        resetGlobals();
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        awdlCoexRtNoCh6 = true;
        awdlCoexLlwActive = true;
        awdlSchedCh6 = true;
        awdlSchedCh6Added = true;
        awdlSchedCh6Gen = sc->sc_generation;
        for (int i = 0; i < 16; ++i)
            itlAWDLPlanChannels[i] = (i % 8 < 4) ? 6 : 149;

        // Station IS on Ch6 -> must NOT suppress Ch6!
        awdlSchedSpStation = kAwdlSchedCh6Channel;
        awdlSchedCh6SuppressedRealtime = 0;
        drv.awdlSchedFollowPlan(sc, g_now_us);
        assert(awdlSchedCh6SuppressedRealtime == 0);

        // Station is on Ch36 (not Ch6) -> suppresses Ch6 and zeroes Ch6 listenerPlan slots!
        awdlSchedSpStation = 36;
        drv.awdlSchedFollowPlan(sc, g_now_us);
        assert(awdlSchedCh6SuppressedRealtime == 1);
        for (int i = 0; i < 16; ++i)
            assert(awdlSchedExtPlan[i] != kAwdlSchedCh6Channel);
    }

    // 6. iwx_mcc_request accepts 20 B v3 when !11AX and rejects 20 B / accepts 24 B when 11AX
    {
        resetGlobals();
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        ItlAWDL::MccSample sample{};

        // !11AX: 20 B (16B v3 header + 1 chan) succeeds
        clrbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
        iwx_mcc_update_resp_v3 v3{};
        v3.status = 0;
        v3.mcc = htole16(('U' << 8) | 'S');
        v3.source_id = 1;
        v3.n_channels = htole32(1);
        uint32_t ch0 = 0x3;
        memcpy(drv.mcc_resp_buf, &v3, sizeof(v3));
        memcpy(drv.mcc_resp_buf + sizeof(v3), &ch0, sizeof(ch0));
        g_mock_resp_payload_len = sizeof(v3) + sizeof(ch0); // 20 bytes
        assert(g_mock_resp_payload_len == 20);
        assert(drv.iwx_mcc_request(sc, ('U' << 8) | 'S', 1, &sample, true) == 0);
        assert(sample.mcc == (('U' << 8) | 'S') && drv.init_chan_calls.size() == 1);

        // 11AX: same 20 B payload with n_channels=1 fails EIO (needs 24 B), 24 B v4 succeeds
        setbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_MCC_UPDATE_11AX_SUPPORT);
        sample = {};
        assert(drv.iwx_mcc_request(sc, ('U' << 8) | 'S', 1, &sample, true) == EIO);

        iwx_mcc_update_resp v4{};
        v4.status = 0;
        v4.mcc = htole16(('D' << 8) | 'E');
        v4.source_id = 1;
        v4.n_channels = htole32(1);
        memcpy(drv.mcc_resp_buf, &v4, sizeof(v4));
        memcpy(drv.mcc_resp_buf + sizeof(v4), &ch0, sizeof(ch0));
        g_mock_resp_payload_len = sizeof(v4) + sizeof(ch0); // 24 bytes
        assert(g_mock_resp_payload_len == 24);
        assert(drv.iwx_mcc_request(sc, ('D' << 8) | 'E', 1, &sample, true) == 0);
        assert(sample.mcc == (('D' << 8) | 'E') && drv.init_chan_calls.size() == 2);
    }
}

} // namespace HalStageB

// ================= 7a. ItlDmaArena =================
namespace DmaStageB {
using IOSimpleLock = int;
static void IOSimpleLockLock(IOSimpleLock *) {}
static void IOSimpleLockUnlock(IOSimpleLock *) {}
struct IOService {
    uint32_t props[3] = {};
    int set_calls = 0;
    void setProperty(const char *k, uint32_t v, int bits) {
        assert(bits == 32);
        ++set_calls;
        if (strcmp(k, "ItlwmDMAPoolBytes") == 0) props[0] = v;
        else if (strcmp(k, "ItlwmDMAHighWaterBytes") == 0) props[1] = v;
        else if (strcmp(k, "ItlwmDMAFailures") == 0) props[2] = v;
    }
};
class ItlDmaArena {
public:
    static constexpr uint32_t PageSize = 4096, PagesPerBlock = 256, BlockSize = PageSize * PagesPerBlock, BlockCount = 32;
    IOSimpleLock *lock = nullptr;
    IOService *owner = nullptr;
    uint32_t highWaterPages = 0;
    uint32_t failures = 0;
    uint32_t poolTotalBytes() const { return BlockCount * BlockSize; }
    uint32_t highWaterBytes() const;
    uint32_t failureCount() const;
    void snapshotStats(uint32_t &outPoolBytes, uint32_t &outHighWaterBytes, uint32_t &outFailures) const;
    void publishTelemetry() const;
    static void publishForOwner(IOService *owner);
};
static constexpr uint32_t kMaxActiveDmaArenas = 8;
static struct { IOService *owner; ItlDmaArena *arena; } activeDmaArenas[kMaxActiveDmaArenas] = {};
static IOSimpleLock g_reg_lock = 1;
static IOSimpleLock *activeDmaArenasLock = &g_reg_lock;
""" + "\n" + dma_fns + r"""
static void runDmaTests() {
    IOService svc;
    IOSimpleLock arenaLock = 1;
    ItlDmaArena arena;
    arena.lock = &arenaLock;
    arena.owner = &svc;
    activeDmaArenas[0] = {&svc, &arena};

    assert(arena.failureCount() == 0);
    assert(arena.highWaterBytes() == 0);
    arena.highWaterPages = 7;
    assert(arena.highWaterBytes() == 7U * 4096U);
    ItlDmaArena::publishForOwner(&svc);
    assert(svc.set_calls == 3);
    assert(svc.props[0] == arena.poolTotalBytes());
    assert(svc.props[1] == 7U * 4096U);
    assert(svc.props[2] == 0);

    arena.failures = 2;
    assert(arena.failureCount() == 2);
    arena.publishTelemetry();
    assert(svc.props[2] == 2);
}
} // namespace DmaStageB

// ================= 7b. ItlAWDLInterface + ItlLLWInterface teardown =================
namespace LlwTeardownStageB {
using OSObject = void;
using IOService = void;
using IOReturn = int;
using UInt32 = uint32_t;
constexpr IOReturn kIOReturnSuccess = 0;
#define OSSafeReleaseNULL(p) do { (p) = nullptr; } while (0)
static volatile uint32_t itlAWDLLlwActive = 1U;
struct MockLoop {
    bool in_gate = false;
    int removed_sources = 0;
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       OSObject *owner, void *a0 = nullptr) {
        bool prev = in_gate;
        in_gate = true;
        IOReturn r = fn(owner, a0, nullptr, nullptr, nullptr);
        in_gate = prev;
        return r;
    }
    void removeEventSource(void *) { ++removed_sources; }
};
struct MockQueue {
    MockLoop *loop = nullptr;
    std::vector<bool> disable_in_gate;
    void disable() {
        disable_in_gate.push_back(loop && loop->in_gate);
    }
};
struct ItlLLWInterface {
    MockLoop *loop = nullptr;
    int refcount = 1;
    int prepare_calls = 0, stop_calls = 0, detach_calls = 0;
    void retain() { ++refcount; }
    void release() { --refcount; }
    IOService *getProvider() { return reinterpret_cast<IOService *>(0x1234); }
    void prepareForTeardown() {
        assert(loop && loop->in_gate);
        ++prepare_calls;
    }
    void stop(IOService *) {
        assert(loop && !loop->in_gate);
        ++stop_calls;
    }
    void detach(IOService *) {
        assert(loop && !loop->in_gate);
        ++detach_calls;
    }
};
static int g_clear_companion_calls = 0;
static void itlVirtualSetCompanionLLW(void *, ItlLLWInterface *llw) {
    assert(llw == nullptr);
    ++g_clear_companion_calls;
}
class ItlAWDLInterface {
public:
    MockLoop *queueWorkLoop = nullptr;
    ItlLLWInterface *companionLLW = nullptr;
    MockQueue *packetQueues[2] = {};
    unsigned addedQueues = 1;
    bool companionStopping = false;
    bool dataTransmitEnabled = true;
    bool llwTearingDown = false;
    bool registrationAttempted = false;
    unsigned transmitQueued = 3, transmitHead = 1;
    unsigned parkedQueued = 2, parkedHead = 1, parkedUsed = 1, parkedPeerCount = 1;
    void *txPool = nullptr, *rxPool = nullptr;
    int drain_calls = 0, set_prop_calls = 0;
    void deregisterEthernetInterface(int) {}
    void drainTransmitDone() {
        assert(queueWorkLoop && queueWorkLoop->in_gate);
        ++drain_calls;
    }
    void setProperty(const char *, bool) { ++set_prop_calls; }
    ItlLLWInterface *detachCompanionLocked();
    void destroyCompanionLLW();
    void releaseNetworkResources();
};
""" + "\n" + v2_fns + r"""
static void runLlwTeardownTests() {
    // Case A: destroyCompanionLLW detaches/prepares inside queueWorkLoop->runAction and stops outside
    {
        MockLoop loop;
        ItlLLWInterface llw{&loop};
        ItlAWDLInterface awdl;
        awdl.queueWorkLoop = &loop;
        awdl.companionLLW = &llw;
        itlAWDLLlwActive = 1U;
        g_clear_companion_calls = 0;

        awdl.destroyCompanionLLW();
        assert(awdl.companionLLW == nullptr);
        assert(!awdl.llwTearingDown);
        assert(itlAWDLLlwActive == 0U);
        assert(g_clear_companion_calls == 1);
        assert(llw.prepare_calls == 1 && llw.stop_calls == 1 && llw.detach_calls == 1);
        assert(llw.refcount == 0);
        assert(awdl.set_prop_calls == 1);
    }
    // Case B: releaseNetworkResources detaches companion, disables packetQueues[0], and drains TX inside runAction
    {
        MockLoop loop;
        MockQueue q{&loop};
        ItlLLWInterface llw{&loop};
        ItlAWDLInterface awdl;
        awdl.queueWorkLoop = &loop;
        awdl.companionLLW = &llw;
        awdl.packetQueues[0] = &q;
        itlAWDLLlwActive = 1U;
        g_clear_companion_calls = 0;

        awdl.releaseNetworkResources();
        assert(awdl.companionStopping && !awdl.dataTransmitEnabled);
        assert(awdl.companionLLW == nullptr);
        assert(q.disable_in_gate.size() == 2 && q.disable_in_gate[0] == true);
        assert(awdl.drain_calls == 1);
        assert(llw.prepare_calls == 1 && llw.stop_calls == 1 && llw.detach_calls == 1);
        assert(llw.refcount == 0);
        assert(awdl.transmitQueued == 0 && awdl.parkedQueued == 0);
    }
}
} // namespace LlwTeardownStageB

int main() {
    HalStageB::runIwxStageBTests();
    DmaStageB::runDmaTests();
    LlwTeardownStageB::runLlwTeardownTests();
    std::puts("iwx_stage_b_rtg_llw: passed (ASan/UBSan)");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-stage-b-rtg-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
        "-I" + str(root / "include"),
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
