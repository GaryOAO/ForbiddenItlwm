#!/usr/bin/env python3
"""Exercise Stage A AWDL coex demand gating and 20ms/1ms idle-spin elimination under ASan/UBSan."""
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


extracted_fns = "\n\n".join([
    extract_fn(iwx_src, "bool ItlIwx::\nawdlCoexDemandAllowed("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexScheduleStart("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexStartTask("),
    extract_fn(iwx_src, "void ItlIwx::\nawdlCoexTxTask("),
    extract_fn(iwx_src, "void ItlIwx::\nsetAWDLInterfaceActive("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate_task("),
])

program = r"""
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

using IOReturn = int;
using OSObject = void;
using u_int = unsigned int;

constexpr IOReturn kIOReturnSuccess = 0;

#define XYLog(...) ((void)0)
#define DEVNAME(sc) "iwx0"
#define DPRINTF(x) ((void)0)
#define splassert(x) ((void)0)
#define splnet() 0
#define splx(s) ((void)(s))
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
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
enum {
    IEEE80211_M_STA = 1,
    IEEE80211_F_RSNON = 1 << 21,
    IFF_RUNNING = 0x40,
    IWX_FLAG_SCANNING = 0x04,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_RFKILL = 0x800,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_MCC_SOURCE_GET_CURRENT = 2,
};
#define IEEE80211_CHAN_ANYC reinterpret_cast<ieee80211_channel *>(-1)
#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & 0x80U) != 0)
#define IC2IFP(ic) (&(ic)->ic_if)

struct task { const char *name = "t"; };
struct taskq {};
static taskq g_systq;
static taskq *const systq = &g_systq;
static task awdlCoexTxTaskEntry{"awdlCoexTxTask"};
static std::vector<task *> g_added_tasks, g_deleted_tasks;
static void task_add(taskq *, task *t) { g_added_tasks.push_back(t); }
static void task_del(taskq *, task *t) { g_deleted_tasks.push_back(t); }
static void itlFwNoteRestart(unsigned) {}

struct CTimeout {
    bool pending = false;
    int last_ms = -1;
    std::vector<int> arms;
};
static CTimeout g_tx_timer, g_cycle_timer;
static CTimeout *awdlCoexTxTimer = &g_tx_timer;
static CTimeout *awdlCoexTimer = &g_cycle_timer;
static unsigned awdlCoexCycleSecs = 0;
static bool timeout_pending(CTimeout **t) { return (*t)->pending; }
static void timeout_add_msec(CTimeout **t, int ms) {
    (*t)->pending = true;
    (*t)->last_ms = ms;
    (*t)->arms.push_back(ms);
}
static void timeout_add_sec(CTimeout **t, unsigned sec) {
    timeout_add_msec(t, int(sec * 1000U));
}
static void timeout_del(CTimeout **t) { (*t)->pending = false; }

struct _ifnet { void *if_softc = nullptr; unsigned if_flags = IFF_RUNNING; int if_snd = 0; void (*if_start)(struct _ifnet *) = nullptr; };
static bool ifq_empty(int *q) { return *q == 0; }
static bool mq_empty(int *q) { return *q == 0; }
struct ieee80211_channel { uint16_t ic_freq = 5745; uint32_t ic_flags = 0; };
struct ieee80211_node {
    ieee80211_channel *ni_chan = nullptr;
    uint8_t ni_chw = 80;
    int ni_port_valid = 1;
};
struct iwx_node { struct ieee80211_node in_ni; };
struct ieee80211com {
    struct _ifnet ic_if;
    int ic_mgtq = 0;
    void *ic_softc = nullptr;
    int ic_opmode = IEEE80211_M_STA;
    enum ieee80211_state ic_state = IEEE80211_S_ASSOC;
    uint32_t ic_flags = 0;
    struct ieee80211_node *ic_bss = nullptr;
    int (*ic_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
};
struct iwx_tx_ring { int tail = 0; int queued = 0; };
struct iwx_softc {
    ieee80211com sc_ic;
    int (*sc_newstate)(ieee80211com *, ieee80211_state, int) = nullptr;
    int sc_flags = 0;
    int sc_generation = 1;
    enum ieee80211_state ns_nstate = IEEE80211_S_RUN;
    int ns_arg = 0;
    task init_task{"init"}, awdl_start_task{"awdl_start"};
    iwx_tx_ring txq[16] = {};
    bool sc_bt_coex_active = false;
    bool sc_awdl_coex_required = true;
    bool sc_awdl_coex_active = false;
    bool sc_awdl_coex_always_on = false;
};

static int ieee80211_new_state(ieee80211com *ic, enum ieee80211_state ns, int arg) {
    return ic->ic_newstate ? ic->ic_newstate(ic, ns, arg) : 0;
}
static int ieee80211_chan2ieee(ieee80211com *, ieee80211_channel *) { return 149; }

namespace ItlAWDL {
constexpr uint64_t kSyncIdleIntervalUS = 45000ULL;
struct MccSample { uint16_t mcc; uint8_t source; };
static bool countryNoticeUsable(uint16_t, uint8_t) { return false; }
static bool mccEchoDue(bool, uint32_t, uint32_t) { return false; }
struct PeerSlot { uint32_t epoch = 0; bool paused = false; };
}
static struct { struct { bool paused = false; } pause; struct { bool active = false; } bulk; struct { bool bulk = false; } txBulk; uint32_t epoch = 0; int txQueue = -1; } awdlPeer;
static bool g_sched_current = false;
static uint64_t g_until_present_aw_us = 0;
static struct {
    bool calibrated = false;
    bool fresh(uint64_t) const { return false; }
    bool known() const { return false; }
    bool timingUsable(uint64_t, bool) const { return false; }
    bool inPresentAwStart(uint64_t, uint64_t, bool) const { return false; }
    uint64_t usUntilPresentAw(uint64_t, bool) const { return g_until_present_aw_us; }
    uint64_t eawUS = 0;
    bool shouldPause(uint64_t) const { return false; }
} awdlCoexPeerSchedule;
static struct { uint64_t a, b; uint32_t c, d, e; int queue = -1; int generation = 0; uint32_t listener = 0; uint8_t peer = 0; uint64_t uptimeUS = 0; uint16_t host = 0, reclaimed = 0, refilled = 0; } awdlCoexBaLastRefillSample;
struct CoexBaTimelineEntry { uint64_t a,b; uint32_t c,d,e,f,g,h,i,j; uint16_t k,l,m,n,o; uint8_t p,q; uint32_t r; };
static struct CoexBaTimeline { static constexpr unsigned capacity = 4; unsigned count = 0; CoexBaTimelineEntry entries[capacity]; } awdlCoexBaTimeline;
struct OSData { static OSData *withBytes(const void *, size_t) { return nullptr; } void release() {} };
struct IORegistryEntry { static IORegistryEntry *getRegistryRoot() { return nullptr; } void setProperty(const char *, const char *) {} bool setProperty(const char *, OSData *) { return false; } };

static bool awdlCoexInterfaceRequired = true;
static bool awdlCoexInterfaceActive = false;
static bool awdlCoexAlwaysOn = false;
static bool awdlStopping = false;
static bool awdlCoexProbe = true, awdlCoexWant = true, awdlCoexTx = true, awdlCoexData = true;
static bool awdlCoexAdded = false, awdlCoexTxStaAdded = false, awdlCoexTxHalted = false;
static bool awdlCoexInFlight = false, awdlCoexMovePending = false, awdlCoexBaRefillEnabled = false;
static bool awdlCoexBaPeerPauseEnabled = false, awdlCoexGate = false, awdlAwSync = false, awdlCoexAwSyncAssume = false;
static bool awdlCoexScheduleCalibrated = false, awdlSchedSp = false, awdlSchedSpOff = false;
// include/AWDLSchedRestart.hpp, SchedCmdOff: the generation a scheduler command was refused in.
namespace ItlAWDL { struct SchedCmdOff { int gen = -1; uint32_t count = 0, resumes = 0;
    void refused(int g) { if (g < 0) return; if (gen != g) ++count; gen = g; }
    bool pending() const { return gen >= 0; }
    bool over(int g) { if (gen < 0 || g == gen) return false; gen = -1; return true; } }; }
static ItlAWDL::SchedCmdOff awdlSchedCmdOff;
static bool awdlSchedHandover = false, awdlSchedCh6Tx = false, awdlUmi = false, awdlSyncFirst = false;
static bool awdlSlotDiag = false, awdlFrameDump = false, awdlRxLoss = false, awdlCoexBaTraceEnabled = false;
static bool awdlCoexRtGate = false, itlAWDLLlwActive = false;
static bool awdlCoexCountryLearned = true, awdlCoexCountryPending = false, itlFwCrashRec = false, itlBtCoexOff = false;
static int awdlCoexGeneration = -1, awdlCoexAddingGen = -1, awdlCoexRemovingGen = -1, awdlCoexTxSettingUpGen = -1;
static int awdlCoexStationReadyGen = -1, awdlCoexStationTransitionGen = -1, awdlCoexBrokenGeneration = -1;
static int awdlCoexCountryGen = -1, awdlCoexQueue = -1, awdlCoexLastSlot = -1, awdlCoexPendingSlot = -1;
static uint32_t awdlCoexStationTransitionNext = 0, awdlCoexStationTransitionOwner = 0;
static uint32_t awdlCoexToken = 0, awdlCoexLastSsn = 0, awdlCoexStuckStreak = 0;
static uint32_t awdlCoexCountryPolls = 0, awdlCoexCountryPollLast = 0, awdlCoexCountryPollFinds = 0;
static uint32_t awdlCoexCountryAnswers = 0, awdlCoexCountryAnswered = 0, awdlCoexCountryAnswerSeconds = 0, awdlCoexCountrySourceAnswered = 0;
static uint8_t awdlCoexCountrySource = 0; static uint16_t awdlCoexCountryNotice = 0;
static uint32_t awdlCoexTxSetupTried = 0, awdlCoexTxStuck = 0, awdlCoexWedgedRebuilds = 0, awdlCoexTxPauses = 0;
static uint32_t awdlDiagWifiChannel = 0, awdlDiagWifiWidth = 0;
static uint32_t awdlSyncFirstHolds = 0, awdlSyncFirstHeldTicks = 0, awdlSyncFirstTimeouts = 0;
static uint32_t awdlCoexSchedSyncTx = 0, awdlSchedSyncTxInSession = 0, awdlCoexAwSyncFrames = 0, awdlCoexIdleSyncFrames = 0;
static uint32_t awdlUmiInAw = 0, awdlUmiUntimed = 0, awdlUmiLate = 0, itlAWDLUmiPending = 0, itlAWDLUmiGo = 0;
static uint32_t awdlCoexBaTxNotifs = 0, awdlCoexBaTxAcked = 0, awdlCoexBaRefillFrames = 0;
static uint32_t awdlCoexBaEmptyWithReady = 0, awdlCoexBaEmptyNoReady = 0, awdlCoexBaRefillKicks = 0;
static uint32_t awdlCoexChannel = 149, awdlSchedHandoverWakes = 0;
static uint32_t awdlCoexAwdlData = 0, awdlCoexDataRxDelivered = 0, awdlCoexDataRxOffChannel = 0;
static uint32_t awdlCoexDataRxUnknownPeer = 0, awdlCoexDataRxMalformed = 0, awdlCoexDataRxNotCopied = 0;
static uint32_t itlAWDLRxDelivered = 0, itlAWDLRxNotOurs = 0, itlAWDLRxAllocFail = 0, itlAWDLRxPrepFail = 0;
static uint32_t itlAWDLRxCopyFail = 0, itlAWDLRxQueueFail = 0, itlAWDLRxParseBad = 0, itlAWDLRxSelf = 0;
static uint32_t itlAWDLRxDisabled = 0, itlAWDLRxMetaOther = 0, itlAWDLRxMetaLast = 0;
static uint32_t awdlRxSecondsNext = 0, awdlRxLast[11] = {};
struct AwdlRxSecond { uint32_t upS, heard, handed, refused, ok, notOurs, fails; };
static AwdlRxSecond awdlRxSeconds[30] = {};
static uint64_t awdlCoexCountryPollUS = 0, awdlCoexCountryRetryUS = 0, awdlSchedResumeAtUS = 0;
static uint64_t awdlCoexInFlightUS = 0, awdlCoexLastCompletionUS = 0, awdlCoexTxPauseUntilUS = 0;
static uint64_t awdlCoexLastDataUS = 0, awdlCoexLastSyncUS = 0, itlAWDLUmiAtUS = 0;
static uint64_t awdlSyncFirstHoldSinceUS = 0, awdlSyncFirstHoldMaxUS = 0, awdlCoexGateSinceUS = 0;
static uint64_t awdlCoexGateLimitUS = 0;
static int awdlCoexGateKind = 0;
static uint64_t awdlCoexBaTimelineLastUS = 0, awdlCoexBaTimelinePublishedUS = 0, awdlCoexLastRoutinePublishUS = 0;
static uint64_t awdlSlotNextPublishUS = 0, awdlFrameDumpNextPublishUS = 0, awdlRxLastSampleUS = 0, awdlSchedSpPlannedEndUS = 0;
static char awdlCoexFaultSnapshot[160] = {};
static unsigned awdlPeerSlotsUsable = 1;
static ItlAWDL::PeerSlot awdlPeers[2];
static constexpr unsigned kAwdlCoexTxPeriodMS = 113, kAwdlCoexTxSetupTries = 3;
static constexpr uint64_t kAwdlCoexTxStuckUS = 1000000ULL, kAwdlAwSyncMinGapUS = 8000ULL, kAwdlAwSyncWindowUS = 2000ULL;
static constexpr uint64_t kAwdlMcastWindowUS = 2000ULL, kAwdlMcastMaxHoldUS = 1100000ULL, kAwdlSyncFirstMaxHoldUS = 20000ULL;

static uint64_t g_now_us = 1000000ULL;
static uint64_t awdlUptimeUS() { return g_now_us; }
static uint32_t mccUptimeSeconds() { return uint32_t(g_now_us / 1000000ULL); }
static unsigned awdlChwMHz(uint8_t c) { return c; }
static void awdlCoexPublish() {}
static void awdlSchedResumeCheck(int) {}
static void awdlSchedSpPublish() {}
static void itlFwDiagPublish() {}
static void awdlSlotDiagPublish() {}
static void awdlFrameDumpPublish() {}
static void awdlAppendFmt(char *, size_t, size_t &, const char *, ...) {}
static bool awdlCoexScheduleCurrent() { return g_sched_current; }
static bool awdlSchedSyncTxGated() { return false; }
static bool awdlMcastAwPosition(uint64_t, uint32_t *, bool *) { return false; }
static bool awdlMiDue(uint64_t) { return false; }
static bool awdlSchedFollowTxWindow(uint64_t) { return true; }
static unsigned itlAWDLTransmitQueued(void *) { return 0; }
static void awdlTimelineTick() {}
static void awdlUmiInFlightDone(bool) {}
static bool awdlCoexLlwTrafficActive(uint64_t) { return false; }

struct IOWorkLoop { bool in_gate = true; bool inGate() { return in_gate; } };
struct IOCommandGate {
    IOWorkLoop *wl = nullptr;
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *), void *a0 = nullptr, void *a1 = nullptr) {
        bool p = wl->in_gate; wl->in_gate = true;
        IOReturn r = fn(nullptr, a0, a1, nullptr, nullptr);
        wl->in_gate = p; return r;
    }
};

class ItlIwx {
public:
    IOWorkLoop wl;
    IOCommandGate gate;
    iwx_softc com;
    struct { bool draining = false; bool busy() const { return false; } } nativeScan;
    bool nativeDeferredState = false;
    enum ieee80211_state nativeNextState = IEEE80211_S_INIT;
    int nativeNextArg = 0;
    int pollNativeScan(bool) { return 0; }
    int listener_adds = 0, listener_removes = 0;
    ItlIwx() {
        gate.wl = &wl;
        com.sc_ic.ic_softc = &com;
        com.sc_ic.ic_if.if_softc = &com;
    }
    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }
    void *getController() { return this; }
    void iwx_add_task(iwx_softc *, taskq *, task *t) { g_added_tasks.push_back(t); }
    void iwx_del_task(iwx_softc *, taskq *, task *t) { g_deleted_tasks.push_back(t); }
    void iwx_drain_setkey_q(iwx_softc *) {}
    void iwx_clear_sta_keys(iwx_softc *, iwx_node *) {}
    void iwx_leave_bss(iwx_softc *) {}
    void iwx_stop_device(iwx_softc *) {}
    int iwx_scan_abort(iwx_softc *) { return 0; }
    int iwx_run_stop(iwx_softc *) { return 0; }
    int iwx_deauth(iwx_softc *) { return 0; }
    int iwx_scan(iwx_softc *) { return 0; }
    int iwx_auth(iwx_softc *) { return 0; }
    int iwx_rs_init(iwx_softc *, iwx_node *, bool) { return 0; }
    int iwx_run(iwx_softc *) { return 0; }
    int iwx_mcc_request(iwx_softc *, uint16_t, uint8_t, ItlAWDL::MccSample *, bool) { return 0; }
    void awdlCoexCountryAnswer(iwx_softc *) {}
    void awdlCoexRetarget(iwx_softc *) {}
    void awdlSchedSpTick(iwx_softc *) {}
    int awdlSchedSpCancel(iwx_softc *) { return 0; }
    int awdlCoexTxSetup(iwx_softc *) { return 0; }
    int awdlCoexTxTeardown(iwx_softc *) { return 0; }
    void awdlCoexTxSend(iwx_softc *) {}
    void awdlCh6TxSend(iwx_softc *, uint64_t) {}
    void awdlCoexBaHandle(iwx_softc *) {}
    void awdlCoexBaPauseStep(iwx_softc *) {}
    void awdlCoexPeerPauseStep(iwx_softc *, ItlAWDL::PeerSlot &) {}
    void awdlCoexDataPump(iwx_softc *) {}
    void awdlSchedSecondMgmtStep(iwx_softc *) {}
    void awdlAirtimeSample(iwx_softc *) {}
    int awdlCoexListener(iwx_softc *sc, bool add) {
        if (add) {
            ++listener_adds;
            awdlCoexAdded = true;
            awdlCoexGeneration = sc->sc_generation;
        } else {
            ++listener_removes;
            awdlCoexAdded = false;
        }
        return 0;
    }

    static bool awdlCoexDemandAllowed(const struct iwx_softc *);
    void awdlCoexScheduleStart(iwx_softc *);
    static void awdlCoexStartTask(void *);
    static void awdlCoexTxTask(void *);
    void setAWDLInterfaceActive(bool active);
    static void iwx_newstate_task(void *);
};
""" + "\n" + extracted_fns + r"""
static int mock_newstate(ieee80211com *ic, enum ieee80211_state ns, int) {
    ic->ic_state = ns;
    return 0;
}

int main() {
    ItlIwx drv;
    iwx_softc *sc = &drv.com;
    iwx_node bss{};
    ieee80211_channel ch{};
    bss.in_ni.ni_chan = &ch;
    bss.in_ni.ni_port_valid = 1;
    sc->sc_ic.ic_bss = &bss.in_ni;
    sc->sc_ic.ic_newstate = mock_newstate;
    sc->sc_newstate = mock_newstate;

    // 1. With setAWDLInterfaceActive(false) (AirportItlwm start state):
    // Entering S_RUN + portReady must NOT schedule awdl_start_task, add MAC 1, or arm timer!
    sc->sc_awdl_coex_required = true;
    sc->sc_awdl_coex_active = true; // force transition to false
    sc->sc_awdl_coex_always_on = false;
    drv.setAWDLInterfaceActive(false);
    g_added_tasks.clear();
    g_tx_timer.arms.clear();
    g_tx_timer.pending = false;

    sc->sc_ic.ic_state = IEEE80211_S_ASSOC;
    sc->ns_nstate = IEEE80211_S_RUN;
    ItlIwx::iwx_newstate_task(sc);
    assert(sc->sc_ic.ic_state == IEEE80211_S_RUN);
    assert(awdlCoexStationReadyGen == sc->sc_generation);
    assert(g_added_tasks.empty());
    assert(!awdlCoexAdded && drv.listener_adds == 0);

    // Even if awdlCoexStartTask or awdlCoexTxTask runs, nothing arms or adds listener
    ItlIwx::awdlCoexStartTask(sc);
    assert(!awdlCoexAdded && drv.listener_adds == 0);
    ItlIwx::awdlCoexTxTask(sc);
    assert(!g_tx_timer.pending && g_tx_timer.arms.empty());

    // P1-4: Two independent iwx_softc structs keep isolated sc_awdl_coex_* state
    {
        ItlIwx drvA, drvB;
        drvA.com.sc_awdl_coex_required = true;
        drvA.com.sc_awdl_coex_active = true;
        drvA.com.sc_awdl_coex_always_on = false;
        drvB.com.sc_awdl_coex_required = true;
        drvB.com.sc_awdl_coex_active = false;
        drvB.com.sc_awdl_coex_always_on = false;
        assert(ItlIwx::awdlCoexDemandAllowed(&drvA.com));
        assert(!ItlIwx::awdlCoexDemandAllowed(&drvB.com));
        drvB.com.sc_awdl_coex_always_on = true;
        drvA.com.sc_awdl_coex_active = false;
        assert(!ItlIwx::awdlCoexDemandAllowed(&drvA.com));
        assert(ItlIwx::awdlCoexDemandAllowed(&drvB.com));
        assert(!ItlIwx::awdlCoexDemandAllowed(nullptr));
    }

    // 2. Activating AWDL while S_RUN && portReady arms timer and schedules listener cleanly
    drv.setAWDLInterfaceActive(true);
    assert(g_tx_timer.pending && g_tx_timer.last_ms == int(kAwdlCoexTxPeriodMS));
    assert(g_added_tasks.size() == 1 && g_added_tasks[0] == &sc->awdl_start_task);

    // P2-2: While !coexLive (!awdlCoexAdded), awdlCoexTxTask clears stale awdlCoexGateSinceUS/Kind/Limit
    // and NEVER drops to 20ms, 2ms, or 1ms!
    awdlCoexAdded = false;
    awdlCoexGate = true;
    awdlCoexGateSinceUS = g_now_us - 1000;
    awdlCoexGateKind = 2;
    awdlCoexGateLimitUS = 50000;
    awdlCoexBaPeerPauseEnabled = true;
    awdlPeer.pause.paused = true;
    awdlCoexLastDataUS = g_now_us - 1000;
    awdlCoexStationReadyGen = -1; // keep !awdlCoexAdded across TxTask tick
    g_tx_timer.arms.clear();
    ItlIwx::awdlCoexTxTask(sc);
    assert(awdlCoexGateSinceUS == 0 && awdlCoexGateKind == 0 && awdlCoexGateLimitUS == 0);
    assert(g_tx_timer.arms.size() == 1);
    assert(g_tx_timer.last_ms == int(kAwdlCoexTxPeriodMS));
    assert(g_tx_timer.last_ms != 20 && g_tx_timer.last_ms != 2 && g_tx_timer.last_ms != 1);

    // Unassociated (!running) re-arms at 250ms, never 20ms/1ms
    sc->sc_ic.ic_state = IEEE80211_S_SCAN;
    g_tx_timer.arms.clear();
    ItlIwx::awdlCoexTxTask(sc);
    assert(g_tx_timer.arms.size() == 1 && g_tx_timer.last_ms == 250);

    // Restore RUN & start listener via awdlCoexStartTask -> adds MAC 1
    sc->sc_ic.ic_state = IEEE80211_S_RUN;
    awdlCoexStationReadyGen = sc->sc_generation;
    ItlIwx::awdlCoexStartTask(sc);
    assert(awdlCoexAdded && drv.listener_adds == 1);

    // P2-3: BT 2.4 GHz 100 ms pacing applies only when idle and does NOT delay fast wakes
    {
        ieee80211_channel ch2g{};
        ch2g.ic_freq = 2412;
        ch2g.ic_flags = 0x80U; // 2 GHz
        bss.in_ni.ni_chan = &ch2g;
        sc->sc_bt_coex_active = true;
        itlBtCoexOff = false;
        awdlCoexAdded = true;
        awdlCoexGeneration = sc->sc_generation;

        // Clear all fast signals -> 20 ms coex tick clamps to 100 ms
        awdlCoexData = true;
        awdlCoexLastDataUS = 0;
        awdlCoexBaPeerPauseEnabled = false;
        awdlPeer.pause.paused = false;
        awdlPeer.bulk.active = false;
        awdlCoexGate = false;
        awdlCoexGateSinceUS = 0;
        awdlAwSync = false;
        g_sched_current = false;
        g_until_present_aw_us = 0;
        awdlSchedHandover = false;
        awdlSchedSpPlannedEndUS = 0;
        ItlIwx::awdlCoexTxTask(sc);
        assert(g_tx_timer.last_ms == 100);

        // dataActive -> 2 ms (NOT 100 ms)
        awdlCoexLastDataUS = g_now_us - 1000;
        ItlIwx::awdlCoexTxTask(sc);
        assert(g_tx_timer.last_ms == 2);
        awdlCoexLastDataUS = 0;

        // peerPauseFast -> 1 ms (NOT 100 ms)
        awdlCoexBaPeerPauseEnabled = true;
        awdlPeer.pause.paused = true;
        ItlIwx::awdlCoexTxTask(sc);
        assert(g_tx_timer.last_ms == 1);
        awdlPeer.pause.paused = false;
        awdlCoexBaPeerPauseEnabled = false;

        // gateFast -> 1 ms (NOT 100 ms)
        awdlCoexGate = true;
        awdlCoexGateSinceUS = g_now_us - 1000;
        ItlIwx::awdlCoexTxTask(sc);
        assert(g_tx_timer.last_ms == 1);
        awdlCoexGate = false;
        awdlCoexGateSinceUS = 0;

        // awSyncFast -> 5 ms (NOT 100 ms)
        awdlAwSync = true;
        g_sched_current = true;
        g_until_present_aw_us = 5000ULL;
        ItlIwx::awdlCoexTxTask(sc);
        assert(g_tx_timer.last_ms == 5);
        awdlAwSync = false;
        g_sched_current = false;
        g_until_present_aw_us = 0;

        // handoverFast -> 4 ms (NOT 100 ms)
        awdlSchedHandover = true;
        awdlSchedSpPlannedEndUS = g_now_us + 4000ULL;
        ItlIwx::awdlCoexTxTask(sc);
        assert(g_tx_timer.last_ms == 4);
        awdlSchedHandover = false;
        awdlSchedSpPlannedEndUS = 0;
        sc->sc_bt_coex_active = false;
        bss.in_ni.ni_chan = &ch;
    }

    // 2b. After a firmware restart, awdlCoexAdded is still true with the old awdlCoexGeneration.
    // Both awdlCoexScheduleStart and awdlCoexTxTask must treat it as not added in the new generation
    // so the listener is re-added instead of staying dead for the rest of the boot.
    {
        const int oldGen = sc->sc_generation;
        awdlCoexAdded = true;
        awdlCoexGeneration = oldGen;
        sc->sc_generation = oldGen + 1;
        awdlCoexStationReadyGen = sc->sc_generation;
        const int addsBefore = drv.listener_adds;
        g_added_tasks.clear();
        drv.awdlCoexScheduleStart(sc);
        assert(g_added_tasks.size() == 1 && g_added_tasks[0] == &sc->awdl_start_task);
        ItlIwx::awdlCoexTxTask(sc);
        assert(drv.listener_adds == addsBefore + 1);
        assert(awdlCoexAdded && awdlCoexGeneration == sc->sc_generation);
    }

    // 3. Deactivating AWDL removes listener cleanly, clears gate (P2-2), cancels timer, stops re-arming
    awdlCoexGateSinceUS = g_now_us - 500;
    awdlCoexGateKind = 1;
    awdlCoexGateLimitUS = 10000;
    g_deleted_tasks.clear();
    g_tx_timer.arms.clear();
    drv.setAWDLInterfaceActive(false);
    assert(awdlCoexGateSinceUS == 0 && awdlCoexGateKind == 0 && awdlCoexGateLimitUS == 0);
    assert(!awdlCoexAdded && drv.listener_removes == 1);
    assert(!g_tx_timer.pending);
    assert(!g_deleted_tasks.empty());

    ItlIwx::awdlCoexTxTask(sc);
    assert(!g_tx_timer.pending && g_tx_timer.arms.empty());

    std::puts("iwx_stage_a_awdl_idle: passed (ASan/UBSan)");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-stage-a-awdl-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
