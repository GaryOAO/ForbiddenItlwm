"""Run the driver's real per-peer receive Block Ack step (awdlCoexBaRxPeer, awdlCoexBaAddPeer, awdlCoexBaRemovePeer)
for several peers against mocked firmware commands.

Checks that each peer gets its own station and session and its own answer, that an idle further slot gives its
station back, and that one slot's failure stays in that slot. Bookkeeping and command order only: no firmware,
radio or timing.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def method(signature):
    start = source.index(signature)
    return source[start:source.index("\n}\n", start) + 3]


def static(name):
    start = source.index(name)
    return source[start:source.index("\n}\n", start) + 3]


bodies = "\n".join([
    static("static void awdlPeerHoldFree(unsigned slot)"),
    "static uint8_t awdlPeerIndex(const ItlAWDL::PeerSlot &slot) { return uint8_t(&slot - awdlPeers); }",
    source[source.index("struct AwdlSendingPeer {"):source.index("\n};\n", source.index("struct AwdlSendingPeer {")) + 4],
    static("static bool awdlPeerAnyAdded()"),
    static("static void awdlCoexBaFail(ItlAWDL::PeerSlot &slot, int gen)"),
    source[source.index("static uint32_t awdlRxBaidHeldRefusals;"):source.index("\n}\n", source.index("static bool awdlRxBaidHeld(")) + 3],
    method("int ItlIwx::\nawdlRxBaidCmd("),
    method("int ItlIwx::\nawdlRxBaSend("),
    method("int ItlIwx::\nawdlRxBaDropAll("),
    method("int ItlIwx::\nawdlCoexBaRemovePeer("),
    static("static bool iwx_fw_takes_legacy_tid_modify("),
    static("static bool iwx_fw_takes_native_awdl_tx_ba("),
    method("int ItlIwx::\nawdlCoexBaAddPeer("),
    method("bool ItlIwx::\nawdlCoexBaRxPeer("),
    static("static bool awdlCoexBaQueueCurrent(int generation, uint32_t listener, uint32_t peer, uint8_t slot)\n"),
    static("static bool awdlPeerScheduleCurrent(const ItlAWDL::PeerSlot &p)"),
    static("static bool awdlBaPeerAway(const ItlAWDL::PeerSlot &p, uint64_t now)"),
    static("static uint32_t &awdlBaAsks(ItlAWDL::PeerSlot &p)"),
    method("bool ItlIwx::\nawdlBaAskPass("),
    method("bool ItlIwx::\nawdlCoexBaTxPeer("),
    static("static inline bool awdlCoexLlwTrafficActive(uint64_t nowUS)"),
    static("static bool awdlPeerGateClosed(ItlAWDL::PeerSlot &p, uint64_t now)"),
    method("void ItlIwx::\nawdlCoexPeerPauseStep("),
])

program = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>
#include <AWDLObservation.hpp>
#include <AWDLBlockAck.hpp>
#include <AWDLPeerSlot.hpp>
#include <AWDLCacheStations.hpp>
#include <AWDLBaTxRules.hpp>
#define htole16(x) (x)
#define htole32(x) (x)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define IWX_AGG_SSN_TO_TXQ_IDX(x, n) ((x) & ((n) - 1))
#define IEEE80211_ADDR_COPY(d, s) memcpy(d, s, 6)
#define IWX_FW_CMD_ID_AND_COLOR(id, c) ((id) | ((c) << 8))
enum { IWX_ADD_STA = 0x18, IWX_REMOVE_STA = 0x19, IWX_STA_LINK = 0, IWX_STA_MODE_MODIFY = 1,
    IWX_STA_MODIFY_ADD_BA_TID = 0x8, IWX_STA_MODIFY_REMOVE_BA_TID = 0x10, IWX_ADD_STA_SUCCESS = 1,
    IWX_ADD_STA_STATUS_MASK = 0xff, IWX_ADD_STA_BAID_VALID_MASK = 0x8000, IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_ADD_STA_IMMEDIATE_BA_FAILURE = 0x4,
    IWX_STA_FLG_FAT_EN_20MHZ = 0, IWX_STA_FLG_FAT_EN_80MHZ = 1 << 26, IWX_STA_FLG_MIMO_EN_MIMO2 = 1 << 28,
    IWX_STA_FLG_MAX_AGG_SIZE_64K = 3 << 19, IWX_STA_FLG_MAX_AGG_SIZE_1024K = 6 << 19, IWX_STA_FLG_FAT_EN_MSK = 3 << 26,
    IWX_STA_FLG_MIMO_EN_MSK = 3 << 28, IWX_STA_FLG_MAX_AGG_SIZE_MSK = 15 << 19, IWX_STA_FLG_AGG_MPDU_DENS_MSK = 7 << 23,
    kAwdlCoexMacId = 2, kCoexSlotBaAnswer = 3, kCoexSlotBaAsk, kCoexSlotDelba,
    IWX_STA_MODIFY_TID_DISABLE_TX = 0x2, IWX_DEFAULT_QUEUE_SIZE = 256, IWX_STA_FLG_DISABLE_TX = 1 << 4,
    IWX_STA_FLG_DRAIN_FLOW = 1 << 12,
    IWX_CMD_ASYNC = 1, IWX_DATA_PATH_GROUP = 5, IWX_SCD_QUEUE_CONFIG_CMD = 0x17, IWX_BA_NOTIF = 0xc5,
    IWX_FW_CMD_VER_UNKNOWN = 99 };
// RX_BAID_ALLOCATION_CONFIG_CMD, which firmware with BAID_ML_SUPPORT (API 77) takes instead of ADD_STA's BA fields.
#define isset(a, i) ((a)[(i) >> 3] & (1 << ((i) & 7)))
#define setbit(a, i) ((a)[(i) >> 3] |= (1 << ((i) & 7)))
#define IWX_WIDE_ID(g, c) (((g) << 8) | (c))
enum { IWX_UCODE_TLV_CAPA_TLC_OFFLOAD = 43, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT = 63,
    IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT = 96, IWX_RX_BAID_ALLOCATION_CONFIG_CMD = 0x16, IWX_RX_BAID_ACTION_ADD = 0,
    IWX_RX_BAID_ACTION_REMOVE = 2, IWX_RX_REORDER_DATA_INVALID_BAID = 0x7f, IWX_MAX_BAID = 32, IWX_STATION_COUNT = 16,
    IWX_MAX_TID_COUNT = 8, IWX_ADD_STA_BAID_MASK = 0x7f00, IWX_ADD_STA_BAID_SHIFT = 8, kBaidCmd = 0x516 };
#define le32toh(x) (x)
enum { IWX_CMD_WANT_RESP = 0x2, IWX_CMD_FAILED_MSK = 0x40 };
struct iwx_cmd_header { uint8_t code, flags, idx, qid; } __attribute__((packed));
struct iwx_rx_packet { uint32_t len_n_flags; struct { uint8_t cmd, group_id; uint16_t sequence; } hdr; uint8_t data[]; }
    __attribute__((packed));
static uint32_t iwx_rx_packet_payload_len(const iwx_rx_packet *p) { return p->len_n_flags; }
struct iwx_host_cmd { const void *data[2]; iwx_rx_packet *resp_pkt; size_t resp_pkt_len; uint32_t flags; uint16_t len[2];
    uint32_t id; };
struct iwx_rx_baid_cfg_resp { uint32_t baid; } __attribute__((packed));
struct iwx_rx_baid_cfg_cmd {
    uint32_t action;
    union {
        struct { uint32_t sta_id_mask; uint8_t tid; uint8_t reserved[3]; uint16_t ssn, win_size; } __attribute__((packed)) alloc;
        struct { uint32_t baid; } __attribute__((packed)) remove_v1;
        struct { uint32_t sta_id_mask; uint32_t tid; } __attribute__((packed)) remove;
    };
} __attribute__((packed));
enum { kCoexBaTxOff, kCoexBaTxAsking, kCoexBaTxAgreed, kCoexBaTxFailed, kCoexBaTxEnabling };
constexpr uint8_t kAwdlBaStationId = 3, kAwdlBaTxTid = 0;
constexpr uint32_t kAwdlBaTxAsksMax = 40;
constexpr uint64_t kAwdlBaTxRestUS = 20000000, kAwdlCoexBaIdleAskUS = 30000000;
static bool awdlBaTx80Active, awdlBaTlc;
static uint8_t awdlBaTlcStation = kAwdlBaStationId;
static int awdlCoexGeneration = 7;
struct iwx_node {};
struct ieee80211_node_stub {};
struct iwx_add_sta_cmd { uint8_t add_modify; uint16_t tid_disable_tx; uint32_t mac_id_n_color; uint8_t addr[6];
    uint8_t sta_id, modify_mask; uint8_t station_type; uint32_t station_flags, station_flags_msk;
    uint8_t add_immediate_ba_tid, remove_immediate_ba_tid; uint16_t add_immediate_ba_ssn, rx_ba_window; };
struct iwx_rm_sta_cmd { uint8_t sta_id; };
struct iwx_tx_ring { int queued, cur, tail, qid, tid; unsigned ring_count; void *desc; };
struct ieee80211com { void *ic_bss = nullptr; };
struct iwx_softc { int sc_generation = 7; iwx_tx_ring txq[8] = {}; ieee80211com sc_ic; uint8_t sc_enabled_capa[16] = {};
                  int sc_awdl_rx_baid_gen = -1; uint8_t sc_awdl_rx_baid[IWX_STATION_COUNT][IWX_MAX_TID_COUNT] = {}; };
static ItlAWDL::PeerSlot awdlPeers[ItlAWDL::kMaxPeerSlots];
static ItlAWDL::PeerSlot &awdlPeer = awdlPeers[0];
static unsigned awdlPeerSlotsUsable = 3;
using mbuf_t = void *;
static void mbuf_freem(mbuf_t) {}
static ItlAWDL::BoundedFifo<mbuf_t, 128> awdlPeerHold[ItlAWDL::kMaxPeerSlots];
static bool awdlCacheStationsOn;   // off here: these cases test the old rules
static ItlAWDL::CacheStations awdlCacheStations;
static uint8_t awdlCoexSendingPeer;
static uint8_t sentFor[64];   // the slot each sent management frame was credited to
static uint32_t awdlPeerSlotAdds, awdlPeerSlotRemoves, awdlPeerSlotFailures;
// -itlslotdiag is off in this harness; station changes are only noted when it is on.
static bool awdlSlotDiag = false;
static struct { void noteEvent(uint64_t, char, uint8_t) {} } awdlSlotDiagState;
static uint32_t awdlPeerTxQueues, awdlPeerGateHolds, awdlPeerGateForced, awdlPeerPauses, awdlCoexPauseResumeFailures,
    awdlCoexResumeRetirements;
static bool awdlCoexBaPeerPauseEnabled = true, awdlCoexMovePending, awdlCoexTxHalted, awdlCoexGate = true;
static bool awdlCoexRtGate;
static volatile uint64_t awdlCoexLlwUntilUS;
static uint32_t awdlCoexRtGateBypass;
// Step 2b (-itlschedsecondtx) is off here: no peer is ever on a visited second channel.
static uint32_t awdlSchedSecondPeerHere;
static bool awdlSchedSecondPeerThere(ieee80211com *, const ItlAWDL::PeerSchedule &, uint64_t) { return false; }
static uint32_t awdlSchedSecondAnswersHeld;
static bool awdlSchedSecondHoldAtHome(const ItlAWDL::PeerSlot &, uint64_t) { return false; }   // step 2d off
static int awdlCoexBaGen = 7;
static unsigned awdlCoexChannel = 149;
constexpr uint64_t kAwdlGateAwWindowUS = 4000, kAwdlGateAwakeUS = 100000;
static int awdlCoexBaFailedGen = -1, awdlCoexBaTxResetting = -1;
static bool awdlCoexAdded = true, awdlCoexBaFilterOff, awdlCoexBaTxEnabled = true, awdlNativeBaTxEnabled = true;
static uint32_t awdlCoexToken = 5, awdlCoexBaStatus, awdlCoexBaSessions, awdlCoexBaAnswers, awdlCoexBaAnswerErrors,
    awdlCoexBaOtherPeer, awdlCoexBaRxIdleTeardowns, awdlCoexBaDelbasSent, awdlCoexDelbaForced, awdlCoexDelbaConfirmed,
    awdlCoexDelbaRxTidRemoved, awdlCoexRateWindowOK, awdlCoexRateWindowFailed, awdlCoexBaRxDeclined, awdlCoexBaRxCancelled,
    awdlPeerTxRetries;
constexpr uint64_t kAwdlPeerTxRetryUS = 30000000ULL;
static unsigned awdlCoexRateStep;
static uint16_t awdlCoexBaSequence, awdlCoexLastMgmtEnqueueId;
static bool awdlAmsduRx;
static uint32_t awdlAmsduRxAsked, awdlAmsduRxNotAsked, awdlAmsduRxAllowed;
static bool awdlAmsduTx;   // -itlawdlamsdutx off here: requests and agreements as before
static uint32_t awdlAmsduTxOffers, awdlAmsduTxAgreed, awdlAmsduTxRefused;
static uint64_t awdlCoexTxPauseUntilUS;
static uint8_t awdlCoexAddr[6] = {2, 9, 9, 9, 9, 9};
static ItlAWDL::BaFilterState awdlCoexBaFilter;
static struct { bool applied, restorePending; } awdlCoexSameChannelProbe;
static uint64_t clockUS = 100000000ULL;
static uint64_t awdlUptimeUS() { return clockUS; }
static bool known = true;
static bool awdlCoexPeerKnown(const uint8_t *, uint64_t, bool = false) { return known; }
static void awdlCoexBaEvent(char, unsigned, unsigned, unsigned, unsigned = 0, unsigned = 0) {}
// Slot 0's asking state and schedule (slot 0 isn't exercised here) and the further slots' asking counters.
static ItlAWDL::PeerSchedule awdlCoexPeerSchedule;
static bool awdlCoexScheduleCurrent() { return false; }
static uint32_t awdlCoexBaTxAsks, awdlCoexBaTxIdleHolds, awdlCoexBaAsksSkippedAway, awdlCoexAskSkipsSinceLast,
    awdlCoexBaTxAskRounds, awdlPeerBaAsksSent, awdlPeerBaAsksSkippedAway, awdlPeerBaAskRounds, awdlPeerBaIdleHolds;
static int awdlCoexBaWidth(ieee80211com *) { return 80; }
struct Command { int id; uint8_t sta, mask, tid; uint8_t addr[6]; uint32_t flags; uint16_t tidDisableTx = 0; };
static std::vector<Command> commands;
static std::vector<std::vector<uint8_t>> sent;
static int failAddFor = -1;     // ADD_STA (new station) fails for this station number
static int nextQueue = 5, queueFail;
static int declineBaFor = -1;   // ADD_BA_TID on this station answers "no room for another session"
static int baidVer = 2;         // RX_BAID_ALLOCATION_CONFIG_CMD version (1 removes by BAID)
static uint32_t nextBaid = 3;   // the BAID the next add gets
struct BaidCmd { uint32_t action, staMask, tid, baid; uint16_t ssn, window; };
static std::vector<BaidCmd> baidCmds;
static unsigned addStaBaFields;  // ADD_STA commands that carried add/remove_immediate_ba_tid
// How the firmware answers the next RX_BAID commands: normally; with its failure bit; with no packet; with an
// answer of the wrong size; or not at all (the transport's timeout).
enum BaidAnswer { kBaidNormal, kBaidFailedBit, kBaidNoPacket, kBaidBadLength, kBaidTimeout };
static BaidAnswer baidAnswerAdd = kBaidNormal, baidAnswerRemove = kBaidNormal;
static void (*duringBaid)() = nullptr;   // runs while an RX_BAID command waits (a restart, say)
static unsigned freedResponses, allocatedResponses;
static void (*duringAdd)(int station) = nullptr;   // runs while ADD_STA (new station) waits, as the gate lets RX in
static unsigned rateInits, rateStation;
class ItlIwx {
public:
    struct CoexBaQueueOwner { int generation; uint32_t listener, peer; uint8_t slot; };
    int iwx_tvqm_enable_txq(iwx_softc *, int tid, int, uint32_t, int station, const CoexBaQueueOwner *owner) {
        assert(!tid && owner && owner->slot < ItlAWDL::kMaxPeerSlots &&
               awdlPeers[owner->slot].station == station && awdlPeers[owner->slot].epoch == owner->peer);
        commands.push_back(Command{0x40, uint8_t(station), 0, 0, {}});
        return queueFail ? -5 : nextQueue++;
    }
    int iwx_rs_init(iwx_softc *, iwx_node *, bool) {
        assert(awdlBaTlc);
        ++rateInits;
        rateStation = awdlBaTlcStation;
        return 0;
    }
    int iwx_send_cmd(iwx_softc *, iwx_host_cmd *hcmd) {
        assert(hcmd->id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_RX_BAID_ALLOCATION_CONFIG_CMD));
        assert((hcmd->flags & IWX_CMD_WANT_RESP) && hcmd->len[0] == sizeof(iwx_rx_baid_cfg_cmd));
        const auto *b = static_cast<const iwx_rx_baid_cfg_cmd *>(hcmd->data[0]);
        BaidCmd k{b->action, 0, 0, 0, 0, 0};
        if (b->action == IWX_RX_BAID_ACTION_ADD) {
            k.staMask = b->alloc.sta_id_mask;
            k.tid = b->alloc.tid;
            k.ssn = b->alloc.ssn;
            k.window = b->alloc.win_size;
        } else if (baidVer == 1) {
            k.baid = b->remove_v1.baid;
        } else {
            k.staMask = b->remove.sta_id_mask;
            k.tid = b->remove.tid;
        }
        baidCmds.push_back(k);
        commands.push_back(Command{kBaidCmd, uint8_t(__builtin_ctz(k.staMask ? k.staMask : 1)), uint8_t(b->action),
                                   uint8_t(k.tid), {}});
        if (duringBaid)
            duringBaid();
        const BaidAnswer answer = b->action == IWX_RX_BAID_ACTION_ADD ? baidAnswerAdd : baidAnswerRemove;
        hcmd->resp_pkt = nullptr;
        if (answer == kBaidTimeout)
            return EWOULDBLOCK;
        if (answer == kBaidNoPacket)
            return 0;
        auto *pkt = static_cast<iwx_rx_packet *>(calloc(1, sizeof(iwx_rx_packet) + 8));
        ++allocatedResponses;
        pkt->len_n_flags = answer == kBaidBadLength ? 2 : sizeof(iwx_rx_baid_cfg_resp);
        pkt->hdr.group_id = answer == kBaidFailedBit ? IWX_CMD_FAILED_MSK : 0;
        // The firmware answers with the BAID (the add) or 0; "no room" is the invalid BAID.
        uint32_t baid = 0;
        if (b->action == IWX_RX_BAID_ACTION_ADD)
            baid = (declineBaFor >= 0 && k.staMask == (1U << declineBaFor)) ? uint32_t(IWX_RX_REORDER_DATA_INVALID_BAID) :
                nextBaid++;
        memcpy(pkt->data, &baid, sizeof(baid));
        hcmd->resp_pkt = pkt;
        return 0;
    }
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *hcmd) {
        free(hcmd->resp_pkt);
        hcmd->resp_pkt = nullptr;
        ++freedResponses;
    }
    int iwx_send_cmd_pdu_status(iwx_softc *, int id, size_t, const void *data, uint32_t *status) {
        assert(id == IWX_ADD_STA);
        const auto *c = static_cast<const iwx_add_sta_cmd *>(data);
        addStaBaFields += c->modify_mask == IWX_STA_MODIFY_ADD_BA_TID || c->modify_mask == IWX_STA_MODIFY_REMOVE_BA_TID;
        Command k{id, c->sta_id, c->modify_mask, c->modify_mask == IWX_STA_MODIFY_ADD_BA_TID ? c->add_immediate_ba_tid :
                  c->modify_mask == IWX_STA_MODIFY_TID_DISABLE_TX ? uint8_t(c->tid_disable_tx & 1) :
                  c->remove_immediate_ba_tid, {}};
        memcpy(k.addr, c->addr, 6);
        k.flags = c->station_flags_msk == IWX_STA_FLG_DISABLE_TX ? 0x100 | c->station_flags :
                  c->station_flags_msk == IWX_STA_FLG_DRAIN_FLOW ? 0x200 | c->station_flags : 0;
        k.tidDisableTx = c->tid_disable_tx;
        commands.push_back(k);
        if (c->add_modify && c->station_flags_msk == IWX_STA_FLG_DRAIN_FLOW) {
            const bool draining = (c->station_flags & IWX_STA_FLG_DRAIN_FLOW) != 0;
            g_close.push_back(draining ? 10 : 11);
            if (draining && g_drain_err) {
                *status = IWX_ADD_STA_SUCCESS;
                return g_drain_err;
            }
            if (!draining && g_undrain_err) {
                *status = IWX_ADD_STA_SUCCESS;
                return g_undrain_err;
            }
            *status = IWX_ADD_STA_SUCCESS;
            return 0;
        }
        if (!c->add_modify && duringAdd)
            duringAdd(c->sta_id);
        if (!c->add_modify && c->sta_id == failAddFor) {
            *status = 0;
            return 0;
        }
        if (c->modify_mask == IWX_STA_MODIFY_ADD_BA_TID && c->sta_id == declineBaFor) {
            *status = IWX_ADD_STA_IMMEDIATE_BA_FAILURE;
            return 0;
        }
        *status = IWX_ADD_STA_SUCCESS | (c->modify_mask == IWX_STA_MODIFY_ADD_BA_TID ? IWX_ADD_STA_BAID_VALID_MASK : 0);
        return 0;
    }
    int iwx_send_cmd_pdu(iwx_softc *, int id, int, size_t, const void *data) {
        if (id == IWX_ADD_STA) {   // the asynchronous pause
            const auto *c = static_cast<const iwx_add_sta_cmd *>(data);
            commands.push_back(Command{id, c->sta_id, 0xfe, 0, {}, c->station_flags});
            return 0;
        }
        const auto *c = static_cast<const iwx_rm_sta_cmd *>(data);
        commands.push_back(Command{id, c->sta_id, 0, 0, {}, 0});
        return 0;
    }
    int g_scd_ver = IWX_FW_CMD_VER_UNKNOWN;
    int g_ba_notif_ver = IWX_FW_CMD_VER_UNKNOWN;
    int g_disable_txq_err = 0;
    int g_drain_err = 0;
    int g_undrain_err = 0;
    std::vector<int> g_close;  // 10=drain, 1=flush, 11=undrain, 2=SCD remove, 3=ring free
    int g_flush_err = 0;
    int iwx_flush_sta_tids(iwx_softc *, int, int) { g_close.push_back(1); return g_flush_err; }
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, uint8_t, uint8_t cmd) {
        return uint8_t(cmd == IWX_RX_BAID_ALLOCATION_CONFIG_CMD ? baidVer : g_scd_ver);
    }
    uint8_t iwx_lookup_notif_ver(iwx_softc *, uint8_t, uint8_t cmd) {
        return uint8_t(cmd == IWX_BA_NOTIF ? g_ba_notif_ver : IWX_FW_CMD_VER_UNKNOWN);
    }
    int iwx_disable_txq(iwx_softc *, int, int, uint8_t) { g_close.push_back(2); return g_disable_txq_err; }
    void iwx_reset_tx_ring(iwx_softc *, iwx_tx_ring *) {}
    void iwx_free_tx_ring(iwx_softc *, iwx_tx_ring *r) { g_close.push_back(3); r->ring_count=0; }
    int awdlCoexMacSend(iwx_softc *, uint32_t) { return 0; }
    bool awdlCoexSendMgmt(iwx_softc *, const uint8_t *frame, size_t length, uint8_t) {
        if (sent.size() < sizeof(sentFor))
            sentFor[sent.size()] = awdlCoexSendingPeer;
        sent.push_back(std::vector<uint8_t>(frame, frame + length));
        return true;
    }
    int awdlRxBaidCmd(iwx_softc *, const iwx_rx_baid_cfg_cmd *, uint32_t *, bool *);
    int awdlRxBaSend(iwx_softc *, const iwx_add_sta_cmd *, uint32_t *);
    int awdlRxBaDropAll(iwx_softc *, uint8_t station, uint8_t tids);
    int awdlCoexBaRemovePeer(iwx_softc *, ItlAWDL::PeerSlot &);
    int awdlCoexBaAddPeer(iwx_softc *, ItlAWDL::PeerSlot &, const uint8_t *);
    bool awdlCoexBaRxPeer(iwx_softc *, ItlAWDL::PeerSlot &, int, uint32_t, uint64_t);
    bool awdlCoexBaTxPeer(iwx_softc *, ItlAWDL::PeerSlot &, int, uint32_t, uint64_t);
    bool awdlBaAskPass(iwx_softc *, ItlAWDL::PeerSlot &, unsigned, uint64_t);
    void awdlCoexPeerPauseStep(iwx_softc *, ItlAWDL::PeerSlot &);
};
''' + bodies + r'''
static ItlIwx driver;
static iwx_softc hardware;
static ItlAWDL::AddbaRequest request(uint8_t last, uint8_t tid, uint8_t token) {
    ItlAWDL::AddbaRequest r{};
    r.immediate = true;
    r.peer[0] = 2;
    r.peer[5] = last;
    r.tid = tid;
    r.token = token;
    r.window = 64;
    return r;
}
// What the receive path does with an ADDBA request (iwx_rx_frame).
static bool deliver(const ItlAWDL::AddbaRequest &r) {
    ItlAWDL::PeerSlot *slot = ItlAWDL::slotForRequest(awdlPeers, awdlPeerSlotsUsable, r.peer, hardware.sc_generation);
    return slot && slot->requests.note(r);
}
// The task's receive part: slot 0, then the others; a pass ends at the first slot that sent a command.
static void pass() {
    const int gen = hardware.sc_generation;
    if (!driver.awdlCoexBaRxPeer(&hardware, awdlPeer, gen, awdlCoexToken, clockUS))
        return;
    for (unsigned i = 1; i < awdlPeerSlotsUsable; ++i)
        if (!driver.awdlCoexBaRxPeer(&hardware, awdlPeers[i], gen, awdlCoexToken, clockUS))
            return;
}
static void settle() { for (int i = 0; i < 40; ++i) pass(); }
static unsigned count(int id, uint8_t sta, uint8_t mask = 0xff) {
    unsigned n = 0;
    for (const auto &c : commands)
        n += c.id == id && c.sta == sta && (mask == 0xff || c.mask == mask);
    return n;
}
static void reset() {
    // Every slot starts with the default station number (3), as after a reset that doesn't renumber: the
    // driver must still use its own number per slot (3, then 5 and up; the stick test on 2026-11-24 showed every slot
    // at 3).
    for (unsigned i = 0; i < ItlAWDL::kMaxPeerSlots; ++i)
        awdlPeers[i] = ItlAWDL::PeerSlot{};
    commands.clear();
    sent.clear();
    failAddFor = -1;
    declineBaFor = -1;
    baidVer = 2;
    nextBaid = 3;
    baidCmds.clear();
    addStaBaFields = 0;
    baidAnswerAdd = baidAnswerRemove = kBaidNormal;
    duringBaid = nullptr;
    awdlRxBaidHeldRefusals = 0;
    duringAdd = nullptr;
    awdlCoexBaFailedGen = -1;
    awdlPeerSlotsUsable = 3;
    hardware = iwx_softc{};
    clockUS = 100000000ULL;
    known = true;
    awdlCacheStationsOn = false;
    awdlCacheStations = ItlAWDL::CacheStations{};
}
int main() {
    unsigned cases = 0;
    // Two peers asking at once: each gets its own station, session and answer.
    reset();
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)) && deliver(request(11, 5, 3)));
    settle();
    assert(awdlPeers[0].added && awdlPeers[1].added && !awdlPeers[2].added);
    assert(ItlAWDL::sameAddress(awdlPeers[0].addr, request(10, 0, 0).peer));
    assert(ItlAWDL::sameAddress(awdlPeers[1].addr, request(11, 0, 0).peer));
    assert(count(0x18, 3, 0) == 1 && count(0x18, 5, 0) == 1);            // one new station each
    assert(awdlPeers[0].station == 3 && awdlPeers[1].station == 5);
    for (const auto &c : commands)                                         // channel 6's station 4 is never touched
        assert(c.sta != 4);
    for (const auto &c : commands)                                         // and each command names its own
        if (c.id == 0x18 && !c.mask)
            assert(c.sta == 3 ? ItlAWDL::sameAddress(c.addr, request(10, 0, 0).peer) :
                   ItlAWDL::sameAddress(c.addr, request(11, 0, 0).peer));
    assert(count(0x18, 3, 0x8) == 1 && count(0x18, 5, 0x8) == 2);        // A: TID 0; B: TIDs 0 and 5
    assert(awdlPeers[0].rxTids == 0x01 && awdlPeers[1].rxTids == 0x21);
    unsigned toA = 0, toB = 0;
    for (const auto &f : sent) {
        toA += ItlAWDL::sameAddress(f.data() + 4, request(10, 0, 0).peer);
        toB += ItlAWDL::sameAddress(f.data() + 4, request(11, 0, 0).peer);
    }
    assert(toA == 1 && toB == 2 && awdlCoexBaAnswers == 0 + sent.size());
    for (size_t i = 0; i < sent.size() && i < sizeof(sentFor); ++i)      // each answer credited to its own slot
        assert(sentFor[i] == (ItlAWDL::sameAddress(sent[i].data() + 4, request(10, 0, 0).peer) ? 0 : 1));
    assert(awdlCoexSendingPeer == 0);
    ++cases;
    // A third peer with a third slot; a fourth finds none.
    assert(deliver(request(12, 0, 4)));
    settle();
    assert(awdlPeers[2].added && count(0x18, 6, 0) == 1);
    assert(!deliver(request(13, 0, 5)));
    ++cases;
    // A further slot gives its station back once idle: receive sessions first (DELBA, forced after 3 s), then the
    // station after 60 s without data. Slot 0 keeps its station for ten minutes.
    clockUS += 61000000ULL;
    for (unsigned i = 0; i < 3; ++i)
        for (unsigned t = 0; t < 8; ++t)
            if (awdlPeers[i].rxTids & (1U << t))
                awdlPeers[i].rxTidLastUS[t] = clockUS - 61000000ULL;
    for (unsigned i = 0; i < 3; ++i)
        awdlPeers[i].lastUS = clockUS - 61000000ULL;
    for (int round = 0; round < 12; ++round) {
        settle();
        clockUS += 1000000ULL;
    }
    assert(awdlPeers[0].added && !awdlPeers[1].added && !awdlPeers[2].added);
    assert(count(0x19, 5) == 1 && count(0x19, 6) == 1 && count(0x19, 3) == 0 && count(0x19, 4) == 0);
    assert(count(0x18, 5, 0x10) == 2 && count(0x18, 6, 0x10) == 1);    // its sessions went first
    ++cases;
    // A failed station add takes only that slot out of use; others go on, and the next peer gets the next slot.
    reset();
    failAddFor = 5;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    assert(awdlPeers[0].added && !awdlPeers[1].added && awdlPeers[1].failedGen == hardware.sc_generation);
    assert(awdlCoexBaFailedGen == -1 && awdlPeerSlotFailures);
    assert(deliver(request(12, 0, 3)));
    settle();
    assert(awdlPeers[2].added && ItlAWDL::sameAddress(awdlPeers[2].addr, request(12, 0, 0).peer));
    assert(!deliver(request(11, 0, 4)));                                   // slot 1 stays out this generation
    ++cases;
    // Slot 0's failure still quarantines all Block Ack, as before.
    reset();
    failAddFor = 3;
    assert(deliver(request(10, 0, 1)));
    settle();
    assert(awdlCoexBaFailedGen == hardware.sc_generation && !awdlPeers[0].added);
    ++cases;
    // One slot (no -itlawdlmultipeer): a second peer is refused while the first has the station.
    reset();
    awdlPeerSlotsUsable = 1;
    assert(deliver(request(10, 0, 1)));
    settle();
    assert(awdlPeers[0].added && !deliver(request(11, 0, 2)) && count(0x18, 5) == 0);
    ++cases;
    // A peer that already has a station in slot 0 never gets a second one in another slot.
    reset();
    assert(deliver(request(10, 0, 1)));
    settle();
    assert(awdlPeers[1].requests.note(request(10, 3, 2)));
    settle();
    assert(!awdlPeers[1].added && awdlPeers[1].requests.empty() && count(0x18, 5) == 0);
    ++cases;
    // Sending to a further slot's peer: bulk data -> its own queue on its station with rate control for that
    // station -> ADDBA request to it, credited to its slot -> (its answer) -> aggregation enabled on its station.
    reset();
    nextQueue = 5;
    rateInits = 0;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    ItlAWDL::PeerSlot &b = awdlPeers[1];
    assert(b.added && b.station == 5 && b.txState == kCoexBaTxOff);
    auto txPass = [&]() { return driver.awdlCoexBaTxPeer(&hardware, b, hardware.sc_generation, awdlCoexToken, clockUS); };
    assert(txPass() && b.txState == kCoexBaTxOff);                         // no bulk yet: nothing
    for (int i = 0; i < 4 && b.txState == kCoexBaTxOff; ++i) {           // 300 payload frames a second
        b.txFrames += 300;
        clockUS += 1000000ULL;
        b.lastUS = clockUS;
        (void)txPass();
    }
    assert(b.txBulk.bulk && b.txState == kCoexBaTxAsking && b.txQueue == 5 && rateInits == 1 && rateStation == 5);
    assert(awdlBaTlcStation == kAwdlBaStationId && !awdlBaTlc);           // restored for slot 0
    sent.clear();
    clockUS += 300000ULL;
    assert(txPass() && b.txAsks == 1 && sent.size() == 1 && sentFor[0] == 1);
    assert(ItlAWDL::sameAddress(sent[0].data() + 4, request(11, 0, 0).peer) && sent[0][24] == 3 && sent[0][25] == 0);
    assert(awdlPeers[0].txState == kCoexBaTxOff && awdlPeers[0].txQueue == -1);   // slot 0 untouched
    b.txState = kCoexBaTxEnabling;                                         // what its answer does (iwx_rx_frame)
    (void)txPass();
    assert(b.txState == kCoexBaTxAgreed && count(0x18, 5, 0x2) == 1 && count(0x18, 3, 0x2) == 0);
    ++cases;
    // Firmware with BAID_ML_SUPPORT (API 77) asserts on ADD_STA's TID_DISABLE_TX, the agreement's last step (the
    // 2026-12-15 boot loop): a further slot's send agreement isn't started there (no queue, no rate control, no
    // ADDBA to the peer, no retry), and one found at that step fails without the command.
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    nextQueue = 5;
    rateInits = 0;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    {
        ItlAWDL::PeerSlot &e = awdlPeers[1];
        assert(e.added && e.station == 5 && e.txState == kCoexBaTxOff);
        e.txBulk.bulk = true;
        e.accepted = true;
        sent.clear();
        (void)driver.awdlCoexBaTxPeer(&hardware, e, hardware.sc_generation, awdlCoexToken, clockUS);
        assert(e.txState == kCoexBaTxFailed && e.txQueue < 0 && e.txFailedUS == 0 && !e.queueAllocPending);
        assert(rateInits == 0 && sent.empty());
        (void)driver.awdlCoexBaTxPeer(&hardware, e, hardware.sc_generation, awdlCoexToken, clockUS + 31000000ULL);
        assert(e.txState == kCoexBaTxFailed && sent.empty() && rateInits == 0);
        e.txState = kCoexBaTxEnabling;
        e.txQueue = 6;
        (void)driver.awdlCoexBaTxPeer(&hardware, e, hardware.sc_generation, awdlCoexToken, clockUS + 32000000ULL);
        assert(e.txState == kCoexBaTxFailed);
        for (const auto &c : commands)
            assert(!(c.id == 0x18 && (c.mask & 0x2)));
    }
    ++cases;
    // ... and the same on firmware with SCD_QUEUE_CONFIG_CMD (v3) but no BAID_ML_SUPPORT: queue management by that
    // command is the newer firmware's too, so the legacy TID modify isn't sent there either.
    reset();
    driver.g_scd_ver = 3;
    nextQueue = 5;
    rateInits = 0;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    {
        ItlAWDL::PeerSlot &e = awdlPeers[1];
        assert(e.added && e.station == 5 && e.txState == kCoexBaTxOff);
        e.txBulk.bulk = true;
        e.accepted = true;
        sent.clear();
        (void)driver.awdlCoexBaTxPeer(&hardware, e, hardware.sc_generation, awdlCoexToken, clockUS);
        assert(e.txState == kCoexBaTxFailed && e.txQueue < 0 && rateInits == 0 && sent.empty());
        for (const auto &c : commands)
            assert(!(c.id == 0x18 && (c.mask & 0x2)));
    }
    driver.g_scd_ver = IWX_FW_CMD_VER_UNKNOWN;
    ++cases;
    // Slot 0's start rule for a further slot too: a peer that acknowledged our answer gets a send agreement
    // without waiting for a bulk send.
    reset();
    nextQueue = 5;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    awdlPeers[1].accepted = true;
    (void)driver.awdlCoexBaTxPeer(&hardware, awdlPeers[1], hardware.sc_generation, awdlCoexToken, clockUS);
    assert(!awdlPeers[1].txBulk.bulk && awdlPeers[1].txState == kCoexBaTxAsking && awdlPeers[1].txQueue == 5);
    ++cases;
    // A queue that can't be had marks only that slot's sending as failed.
    reset();
    queueFail = 1;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    awdlPeers[1].txBulk.bulk = true;
    (void)driver.awdlCoexBaTxPeer(&hardware, awdlPeers[1], hardware.sc_generation, awdlCoexToken, clockUS);
    assert(awdlPeers[1].txState == kCoexBaTxFailed && awdlPeers[1].added && awdlCoexBaFailedGen == -1);
    queueFail = 0;
    ++cases;
    // Asking stops after kAwdlBaTxAsksMax requests and rests; an idle peer holds.
    reset();
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    ItlAWDL::PeerSlot &c = awdlPeers[1];
    c.txState = kCoexBaTxAsking;
    c.txBulk.bulk = true;
    c.accepted = true;   // keeps asking once the bulk detector cools (slot 0's start rule, which asking obeys too)
    c.txQueue = 6;
    for (unsigned i = 0; i < kAwdlBaTxAsksMax + 2; ++i) {
        clockUS += 250000ULL;
        c.lastUS = clockUS;
        (void)driver.awdlCoexBaTxPeer(&hardware, c, hardware.sc_generation, awdlCoexToken, clockUS);
    }
    assert(c.txRestUntilUS > clockUS && c.txAsks == 0);
    c.txRestUntilUS = 0;
    c.txBulk.bulk = false;
    c.lastUS = clockUS - kAwdlCoexBaIdleAskUS - 1;
    const size_t before = sent.size();
    (void)driver.awdlCoexBaTxPeer(&hardware, c, hardware.sc_generation, awdlCoexToken, clockUS + 1);
    assert(sent.size() == before);
    ++cases;
    // A further slot's own schedule: while it says the peer is away, the slot's aggregate queue pauses (its station
    // only) and resumes after, and a single frame for it waits behind its send gate, at most the gate's limit.
    reset();
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    {
        ItlAWDL::PeerSlot &d = awdlPeers[1];
        d.txState = kCoexBaTxAgreed;
        d.txQueue = 6;
        hardware.txq[6].queued = 3;                                         // frames waiting on its queue
        d.schedule.assumeZero = true;
        ItlAWDL::PeerSyncInfo info{};
        info.awCounter = 400;                                               // extended AW 100: entry 4
        info.downCounterTU = 20;
        info.awPeriodTU = 16;
        for (unsigned k = 0; k < 16; ++k)
            info.channels[k] = k < 4 ? 149 : 6;                             // on our channel in entries 0-3 only
        const uint64_t t0 = clockUS;
        d.schedule.note(info, t0, 149);
        d.scheduleToken = awdlCoexToken;
        assert(awdlPeerScheduleCurrent(d) && !awdlPeerScheduleCurrent(awdlPeers[2]));
        uint64_t away = 0;
        for (uint64_t t = t0; t < t0 + 2000000 && !away; t += 1000)
            if (d.schedule.shouldPause(t)) away = t;
        assert(away);
        clockUS = away;
        d.schedule.heardUS = away;
        commands.clear();
        driver.awdlCoexPeerPauseStep(&hardware, d);
        assert(d.pause.paused && commands.size() == 1 && commands[0].sta == 5 && commands[0].mask == 0xfe &&
               commands[0].flags == (1 << 4));                             // asynchronous DISABLE_TX
        assert(!awdlPeers[0].pause.paused);
        // Back on our channel: resumed (confirmed on station 5).
        uint64_t back = 0;
        for (uint64_t t = away; t < away + 2000000 && !back; t += 1000)
            if (!d.schedule.shouldPause(t)) back = t;
        clockUS = back + 2000;
        d.schedule.heardUS = clockUS;
        commands.clear();
        driver.awdlCoexPeerPauseStep(&hardware, d);
        assert(!d.pause.paused && commands.size() == 1 && commands[0].sta == 5 && commands[0].flags == 0x100);
        // The send gate (for frames sent singly): closed while away, open at the limit or when back.
        d.txState = kCoexBaTxAsking;
        clockUS = away + 16 * 65536;                                        // the same entry, one sequence later
        d.schedule.heardUS = clockUS;
        assert(d.schedule.shouldPause(clockUS));
        {
            // Asking follows slot 0's rule as well: no request is spent while the peer is away.
            const size_t sentBefore = sent.size();
            const uint32_t asksBefore = d.txAsks, skipsBefore = awdlPeerBaAsksSkippedAway;
            const bool bulkBefore = d.txBulk.bulk;
            d.txBulk.bulk = true;
            d.lastUS = clockUS;
            d.txLastAskUS = 0;
            assert(!driver.awdlBaAskPass(&hardware, d, 1, clockUS));
            assert(sent.size() == sentBefore && d.txAsks == asksBefore && awdlPeerBaAsksSkippedAway == skipsBefore + 1);
            d.txBulk.bulk = bulkBefore;
        }
        assert(awdlPeerGateClosed(d, clockUS));
        assert(!awdlPeerGateClosed(d, clockUS + 600000));                   // past the 450 ms ceiling: opens
        assert(awdlPeerGateForced == 1);
        awdlCoexGate = false;
        assert(!awdlPeerGateClosed(d, clockUS));                            // -itlawdlcoexnogate
        awdlCoexGate = true;
        // -itlawdlrtgate: off by default, idle llw0 keeps gate closed, active llw0 lease bypasses gate.
        awdlCoexRtGateBypass = 0;
        awdlCoexRtGate = false;
        awdlCoexLlwUntilUS = clockUS + 5000000ULL;
        assert(awdlPeerGateClosed(d, clockUS) && awdlCoexRtGateBypass == 0);
        awdlCoexRtGate = true;
        awdlCoexLlwUntilUS = 0;
        assert(awdlPeerGateClosed(d, clockUS) && awdlCoexRtGateBypass == 0);
        awdlCoexLlwUntilUS = clockUS + 5000000ULL;
        assert(!awdlPeerGateClosed(d, clockUS) && awdlCoexRtGateBypass == 1);
        awdlCoexRtGate = false;
        awdlCoexLlwUntilUS = 0;
        d.scheduleToken = awdlCoexToken + 1;                                // a schedule from another listener
        assert(!awdlPeerGateClosed(d, clockUS));
        hardware.txq[6].queued = 0;
    }
    ++cases;
    // The firmware has no room for another receive session: that request is declined (status 37) and nothing is
    // quarantined, for slot 0 as for the others; the next request is handled as usual.
    reset();
    declineBaFor = 5;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    assert(awdlPeers[0].rxTids == 1 && awdlPeers[1].added && !awdlPeers[1].rxTids);
    assert(awdlCoexBaFailedGen == -1 && awdlPeers[1].failedGen != hardware.sc_generation && awdlCoexBaRxDeclined == 1);
    {
        unsigned declined = 0;
        for (const auto &f : sent)
            declined += ItlAWDL::sameAddress(f.data() + 4, request(11, 0, 0).peer) && f[27] == 37;
        assert(declined == 1);
    }
    declineBaFor = 3;
    assert(deliver(request(10, 2, 3)));
    settle();
    assert(awdlCoexBaFailedGen == -1 && awdlPeers[0].rxTids == 1 && awdlCoexBaRxDeclined == 2);
    declineBaFor = -1;
    assert(deliver(request(10, 2, 4)));
    settle();
    assert(awdlPeers[0].rxTids == 0x5);
    ++cases;
    // The peer cancels (DELBA) while its station is being added: the station stays, no session is set up and no
    // answer goes. Before, the DELBA found no slot and the cancelled session was set up and answered.
    reset();
    duringAdd = [](int station) {
        if (station != 5)
            return;
        ItlAWDL::PeerSlot *slot = ItlAWDL::ownedSlotFor(awdlPeers, awdlPeerSlotsUsable, request(11, 0, 0).peer);
        assert(slot == &awdlPeers[1] && slot->adding);
        slot->rxTidTeardown |= 1;                                           // as iwx_rx_frame's DELBA branch does
    };
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    assert(awdlPeers[1].added && !awdlPeers[1].rxTids && count(0x18, 5, 0x8) == 0 && awdlCoexBaRxCancelled == 1);
    for (const auto &f : sent)
        assert(!ItlAWDL::sameAddress(f.data() + 4, request(11, 0, 0).peer));
    ++cases;
    // Another peer's request during the add goes to a free slot: the slot being added is taken. Before, it went to
    // that slot and was wiped once the add finished.
    reset();
    duringAdd = [](int station) {
        if (station == 3)
            assert(deliver(request(12, 0, 7)));
    };
    assert(deliver(request(10, 0, 1)));
    settle();
    assert(awdlPeers[0].added && ItlAWDL::sameAddress(awdlPeers[0].addr, request(10, 0, 0).peer));
    assert(awdlPeers[1].added && ItlAWDL::sameAddress(awdlPeers[1].addr, request(12, 0, 0).peer) && awdlPeers[1].rxTids == 1);
    ++cases;
    // A send agreement that failed before the firmware held a queue is tried again after 30 s.
    reset();
    queueFail = 1;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
    settle();
    awdlPeers[1].txBulk.bulk = true;
    (void)driver.awdlCoexBaTxPeer(&hardware, awdlPeers[1], hardware.sc_generation, awdlCoexToken, clockUS);
    assert(awdlPeers[1].txState == kCoexBaTxFailed && awdlPeers[1].txQueue < 0);
    queueFail = 0;
    (void)driver.awdlCoexBaTxPeer(&hardware, awdlPeers[1], hardware.sc_generation, awdlCoexToken, clockUS + 1000000ULL);
    assert(awdlPeers[1].txState == kCoexBaTxFailed);                        // not yet
    const uint32_t retriesBefore = awdlPeerTxRetries;
    (void)driver.awdlCoexBaTxPeer(&hardware, awdlPeers[1], hardware.sc_generation, awdlCoexToken, clockUS + 31000000ULL);
    assert(awdlPeerTxRetries == retriesBefore + 1 && awdlPeers[1].txState != kCoexBaTxFailed);
    ++cases;
    // Stations that follow macOS's peer cache (AWDLCacheStations.hpp): a cached peer keeps its station past the old
    // 60 s rule; one macOS uncached loses its sessions (DELBA) and then its station once the grace has passed with
    // no data; data after the delete cancels it.
    reset();
    awdlCacheStationsOn = true;
    assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)) && deliver(request(12, 0, 3)));
    settle();
    assert(awdlPeers[0].added && awdlPeers[1].added && awdlPeers[2].added);
    for (unsigned i = 0; i < 3; ++i)
        awdlCacheStations.cached(awdlPeers, awdlPeerSlotsUsable, awdlPeers[i].addr, clockUS);
    assert(awdlPeers[1].macCached && awdlPeers[2].macCached);
    clockUS += 61000000ULL;
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned t = 0; t < 8; ++t)
            if (awdlPeers[i].rxTids & (1U << t))
                awdlPeers[i].rxTidLastUS[t] = clockUS - 30000000ULL;
        awdlPeers[i].lastUS = clockUS - 61000000ULL;
        awdlPeers[i].dataRxUS = clockUS - 61000000ULL;
    }
    settle();
    assert(awdlPeers[1].added && awdlPeers[2].added);                     // cached: the 60 s rule doesn't apply
    const size_t commandsBefore = commands.size();
    awdlCacheStations.uncached(awdlPeers, awdlPeerSlotsUsable, awdlPeers[1].addr, clockUS);
    awdlCacheStations.uncached(awdlPeers, awdlPeerSlotsUsable, awdlPeers[2].addr, clockUS);
    clockUS += 4000000ULL;
    settle();
    assert(awdlPeers[1].added && awdlPeers[2].added && commands.size() == commandsBefore);   // inside the grace
    awdlPeers[2].dataTxUS = clockUS;                                       // slot 2's peer is in use again
    for (int round = 0; round < 8; ++round) {
        clockUS += 1000000ULL;
        settle();
    }
    assert(awdlPeers[0].added && !awdlPeers[1].added && awdlPeers[2].added);
    assert(count(0x18, 5, 0x10) == 1 && count(0x19, 5) == 1);           // its session went first, then the station
    assert(count(0x19, 6) == 0 && !awdlPeers[2].uncachedUS);
    assert(awdlCacheStations.stationRemoves == 1 && awdlCacheStations.cancels == 1);
    ++cases;
    // Without the feature the same deletes change nothing (the old rules).
    reset();
    assert(deliver(request(11, 0, 2)) && deliver(request(12, 0, 3)));
    settle();
    awdlCacheStations.uncached(awdlPeers, awdlPeerSlotsUsable, awdlPeers[1].addr, clockUS);
    for (int round = 0; round < 10; ++round) {
        clockUS += 1000000ULL;
        settle();
    }
    assert(awdlPeers[1].added);
    ++cases;
    // The add command sleeps with the work loop released: macOS's add or delete that lands meanwhile is kept, not
    // overwritten when the station's add finishes (audit H4).
    {
        ItlAWDL::CacheStations cs;
        ItlAWDL::PeerSlot slot{};
        const uint8_t mac[6] = {0x02, 1, 2, 3, 4, 5};
        memcpy(slot.addr, mac, 6);
        ItlAWDL::CacheStations::begin(slot);
        slot.adding = true;
        cs.uncached(&slot, 1, mac, 5000000);                               // delete during the add
        slot.adding = false;
        slot.added = true;
        cs.claim(slot);
        assert(slot.uncachedUS == 5000000 && !slot.macCached);
        ItlAWDL::PeerSlot slot2{};
        memcpy(slot2.addr, mac, 6);
        slot2.uncachedUS = 7;                                              // left over from the slot's last peer
        ItlAWDL::CacheStations::begin(slot2);
        slot2.adding = true;
        cs.cached(&slot2, 1, mac, 6000000);                                // add during the add
        slot2.adding = false;
        slot2.added = true;
        cs.claim(slot2);
        assert(slot2.macCached && !slot2.uncachedUS && !cs.wanting());
        // A want from before the add makes the new station cached.
        ItlAWDL::PeerSlot slot3{};
        const uint8_t mac3[6] = {0x02, 9, 9, 9, 9, 9};
        cs.cached(&slot3, 0, mac3, 6000000);
        memcpy(slot3.addr, mac3, 6);
        ItlAWDL::CacheStations::begin(slot3);
        slot3.added = true;
        cs.claim(slot3);
        assert(slot3.macCached && !cs.wanting());
    }
    ++cases;
    // A wanted peer not heard yet doesn't hold back a newer one that is (audit M1).
    {
        ItlAWDL::CacheStations cs;
        const uint8_t quiet[6] = {0x02, 0, 0, 0, 0, 1}, heard[6] = {0x02, 0, 0, 0, 0, 2};
        cs.cached(nullptr, 0, quiet, 1000);
        cs.cached(nullptr, 0, heard, 2000);
        ItlAWDL::CacheStations::Want *w = cs.next(nullptr, 0, 3000,
            [&](const uint8_t *a) { return !memcmp(a, heard, 6); });
        assert(w && !memcmp(w->addr, heard, 6) && cs.wanting() == 2);     // skipped, not dropped
        assert(cs.next(nullptr, 0, 3000) && !memcmp(cs.next(nullptr, 0, 3000)->addr, quiet, 6));
        ItlAWDL::CacheStations early;                                     // a want stamped at uptime 0 isn't
        early.cached(nullptr, 0, quiet, 0);                                // expired by a pass at uptime 0
        assert(early.next(nullptr, 0, 0) && early.wanting() == 1);
    }
    // Firmware with BAID_ML_SUPPORT (API 77): the peers' receive sessions go through RX_BAID_ALLOCATION_CONFIG_CMD and
    // never through ADD_STA's BA fields, which made that firmware assert (UMAC 0x20103121, station in data1) right after
    // an AWDL peer's ADDBA (live capture 2026-12-15: both joins). Same answers and bookkeeping as before.
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    {
        const uint32_t declinedBefore = awdlCoexBaRxDeclined;
        assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)) && deliver(request(11, 5, 3)));
        settle();
        assert(awdlPeers[0].added && awdlPeers[1].added && !awdlPeers[2].added);
        assert(addStaBaFields == 0);                                           // not one ADD_STA BA field
        assert(count(0x18, 3, 0) == 1 && count(0x18, 5, 0) == 1);             // the stations still come by ADD_STA
        assert(count(kBaidCmd, 3, IWX_RX_BAID_ACTION_ADD) == 1 && count(kBaidCmd, 5, IWX_RX_BAID_ACTION_ADD) == 2);
        for (const auto &b : baidCmds)
            assert(b.action == IWX_RX_BAID_ACTION_ADD && b.window == 64 &&
                   (b.staMask == 1U << 3 || b.staMask == 1U << 5) && b.tid < 8);
        assert(awdlPeers[0].rxTids == 0x01 && awdlPeers[1].rxTids == 0x21);
        assert(sent.size() == 3 && awdlCoexBaRxDeclined == declinedBefore);
        // The idle further slot: its sessions are removed (by station and TID, version 2) before its station.
        clockUS += 61000000ULL;
        for (unsigned i = 0; i < 2; ++i) {
            for (unsigned t = 0; t < 8; ++t)
                if (awdlPeers[i].rxTids & (1U << t))
                    awdlPeers[i].rxTidLastUS[t] = clockUS - 61000000ULL;
            awdlPeers[i].lastUS = clockUS - 61000000ULL;
        }
        for (int round = 0; round < 12; ++round) {
            settle();
            clockUS += 1000000ULL;
        }
        assert(awdlPeers[0].added && !awdlPeers[1].added);
        assert(addStaBaFields == 0 && count(kBaidCmd, 5, IWX_RX_BAID_ACTION_REMOVE) == 2 && count(0x19, 5) == 1);
        size_t lastRemove = 0, removeSta = 0;
        for (size_t i = 0; i < commands.size(); ++i) {
            if (commands[i].id == kBaidCmd && commands[i].sta == 5 && commands[i].mask == IWX_RX_BAID_ACTION_REMOVE)
                lastRemove = i;
            if (commands[i].id == 0x19 && commands[i].sta == 5)
                removeSta = i;
        }
        assert(lastRemove < removeSta);
        unsigned removedTids = 0;
        for (const auto &b : baidCmds)
            if (b.action == IWX_RX_BAID_ACTION_REMOVE) {
                assert((b.staMask == 1U << 5 || b.staMask == 1U << 3) && b.tid < 8);   // slot 0's idle session too
                if (b.staMask == 1U << 5)
                    removedTids |= 1U << b.tid;
            }
        assert(removedTids == 0x21);
    }
    ++cases;
    // The firmware has no BAID left (answers the invalid BAID): the peer is declined, as with ADD_STA's
    // IMMEDIATE_BA_FAILURE, and nothing is removed for it later.
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    declineBaFor = 3;
    {
        const uint32_t declinedBefore = awdlCoexBaRxDeclined;
        assert(deliver(request(10, 0, 1)));
        settle();
        assert(awdlPeers[0].added && awdlPeers[0].rxTids == 0 && awdlCoexBaRxDeclined == declinedBefore + 1);
        assert(count(kBaidCmd, 3, IWX_RX_BAID_ACTION_ADD) >= 1 && addStaBaFields == 0);
        const size_t before = baidCmds.size();
        driver.awdlRxBaDropAll(&hardware, 3, 0xff);
        assert(baidCmds.size() == before);                                     // nothing of ours to remove
    }
    ++cases;
    // Version 1 removes by the BAID the add got; a station's removal takes its sessions with it.
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    baidVer = 1;
    nextBaid = 9;
    {
        assert(deliver(request(10, 0, 1)) && deliver(request(11, 6, 2)));
        settle();
        assert(awdlPeers[1].added && awdlPeers[1].rxTids == 0x40 && awdlPeers[1].station == 5);
        uint32_t baid = 0xff;
        for (const auto &b : baidCmds)
            if (b.action == IWX_RX_BAID_ACTION_ADD && b.staMask == 1U << 5)
                baid = b.baid;
        (void)baid;
        // The add for station 5 came second: BAID 10.
        assert(driver.awdlCoexBaRemovePeer(&hardware, awdlPeers[1]) == 0);
        assert(!baidCmds.empty() && baidCmds.back().action == IWX_RX_BAID_ACTION_REMOVE && baidCmds.back().baid == 10);
        assert(!commands.empty() && commands.back().id == 0x19 && commands.back().sta == 5);
        const size_t before = baidCmds.size();
        driver.awdlRxBaDropAll(&hardware, 5, 0x40);                            // already gone: no second remove
        assert(baidCmds.size() == before);
    }
    ++cases;
    // After a firmware restart (new generation) the old BAIDs are gone with it: no remove is sent for them.
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    {
        assert(deliver(request(10, 0, 1)));
        settle();
        assert(awdlPeers[0].rxTids == 0x01);
        const size_t before = baidCmds.size();
        ++hardware.sc_generation;
        driver.awdlRxBaDropAll(&hardware, 3, 0x01);
        assert(baidCmds.size() == before);
        hardware.sc_generation = 7;
    }
    ++cases;
    // How the firmware's answer to an add is read: only its own refusal (failure bit, or no BAID) declines the
    // request; no answer, a timeout or an answer of the wrong size is an error, which fails the slot instead of
    // passing for a refusal (codex review P0-2). Every answer packet is freed.
    {
        const struct { BaidAnswer answer; bool declined; uint32_t status; } rows[] = {
            {kBaidFailedBit, true, 0}, {kBaidTimeout, false, 0x80000000U | EWOULDBLOCK},
            {kBaidNoPacket, false, 0x80000000U | EIO}, {kBaidBadLength, false, 0x80000000U | EPROTO},
        };
        for (const auto &row : rows) {
            reset();
            setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
            baidAnswerAdd = row.answer;
            const uint32_t declinedBefore = awdlCoexBaRxDeclined;
            assert(deliver(request(10, 0, 1)));
            pass();
            // A refusal leaves no session; an add without a usable answer may have made one, under a number
            // nobody knows: it is recorded as such and holds station 3 (review of round 2, item 5).
            assert(awdlPeers[0].added && awdlPeers[0].rxTids == 0);
            assert(hardware.sc_awdl_rx_baid[3][0] == (row.declined ? 0 : 0xff));
            if (row.declined) {
                assert(awdlCoexBaRxDeclined == declinedBefore + 1 && awdlCoexBaFailedGen != hardware.sc_generation);
            } else {
                assert(awdlCoexBaRxDeclined == declinedBefore && awdlCoexBaFailedGen == hardware.sc_generation);
                assert(awdlCoexBaStatus == row.status);
            }
            if (!row.declined) {
                // Its removal sends nothing (no number to name) and fails, so the slot's teardown fails and the
                // number isn't given to a new peer; a restart clears it.
                const size_t baidBefore = baidCmds.size();
                assert(driver.awdlRxBaDropAll(&hardware, 3, 0x1) == EIO && baidCmds.size() == baidBefore);
                assert(hardware.sc_awdl_rx_baid[3][0] == 0xff);
                const uint8_t newcomer[6] = {2, 0, 0, 0, 0, 13};
                awdlPeers[0].added = false;
                const uint32_t refusals = awdlRxBaidHeldRefusals;
                assert(driver.awdlCoexBaAddPeer(&hardware, awdlPeers[0], newcomer) == EBUSY);
                assert(awdlRxBaidHeldRefusals == refusals + 1);
                awdlPeers[0].added = true;
            }
            assert(allocatedResponses == freedResponses);
            ++cases;
        }
    }
    // A remove the firmware refuses keeps the session recorded and fails the slot, so its station isn't reused this
    // generation; a later add for the same station and TID removes the recorded session first (codex review P0-3).
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    {
        assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
        settle();
        assert(awdlPeers[1].station == 5 && awdlPeers[1].rxTids == 0x01 && hardware.sc_awdl_rx_baid[5][0]);
        baidAnswerRemove = kBaidFailedBit;
        assert(driver.awdlCoexBaRemovePeer(&hardware, awdlPeers[1]) == EIO);
        assert(awdlPeers[1].failedGen == hardware.sc_generation && hardware.sc_awdl_rx_baid[5][0]);
        assert(!commands.empty() && commands.back().id == 0x19 && commands.back().sta == 5);   // the station still goes
        baidAnswerRemove = kBaidNormal;
        iwx_add_sta_cmd add{};
        add.sta_id = 5;
        add.add_immediate_ba_tid = 0;
        add.rx_ba_window = 64;
        add.modify_mask = IWX_STA_MODIFY_ADD_BA_TID;
        uint32_t status = 0;
        const size_t before = baidCmds.size();
        assert(driver.awdlRxBaSend(&hardware, &add, &status) == 0 && (status & IWX_ADD_STA_BAID_VALID_MASK));
        assert(baidCmds.size() == before + 2 && baidCmds[before].action == IWX_RX_BAID_ACTION_REMOVE &&
               baidCmds[before].staMask == 1U << 5 && baidCmds[before + 1].action == IWX_RX_BAID_ACTION_ADD);
        // ... and if that first remove fails, so does the add, without asking the firmware for a second session.
        baidAnswerRemove = kBaidTimeout;
        const size_t before2 = baidCmds.size();
        assert(driver.awdlRxBaSend(&hardware, &add, &status) == EWOULDBLOCK);
        assert(baidCmds.size() == before2 + 1 && baidCmds.back().action == IWX_RX_BAID_ACTION_REMOVE && hardware.sc_awdl_rx_baid[5][0]);
        assert(allocatedResponses == freedResponses);
    }
    ++cases;
    // Station lifecycle (codex review of 8600814, item 6): while a session of station 5's last peer may still be in
    // the firmware (its removal refused), no new peer gets station 5: no ADD_STA is sent, the slot fails. After a
    // restart (the firmware's sessions are gone) the number is given again.
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    {
        assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
        settle();
        assert(awdlPeers[1].station == 5 && hardware.sc_awdl_rx_baid[5][0]);
        baidAnswerRemove = kBaidFailedBit;
        assert(driver.awdlCoexBaRemovePeer(&hardware, awdlPeers[1]) == EIO);
        baidAnswerRemove = kBaidNormal;
        assert(!awdlPeers[1].added && hardware.sc_awdl_rx_baid[5][0]);
        const uint8_t newcomer[6] = {2, 0, 0, 0, 0, 12};
        const size_t before = commands.size();
        assert(driver.awdlCoexBaAddPeer(&hardware, awdlPeers[1], newcomer) == EBUSY);
        for (size_t i = before; i < commands.size(); ++i)
            assert(!(commands[i].id == IWX_ADD_STA && commands[i].sta == 5));
        assert(!awdlPeers[1].added && awdlPeers[1].failedGen == hardware.sc_generation && awdlRxBaidHeldRefusals == 1);
        // The other slots' numbers are unaffected.
        assert(awdlPeers[0].added && hardware.sc_awdl_rx_baid[3][0]);
        ++hardware.sc_generation;                                      // a restart: every session is gone
        awdlPeers[1].failedGen = -1;
        const size_t before2 = commands.size();
        assert(driver.awdlCoexBaAddPeer(&hardware, awdlPeers[1], newcomer) == 0);
        bool added = false;
        for (size_t i = before2; i < commands.size(); ++i)
            added |= commands[i].id == IWX_ADD_STA && commands[i].sta == 5 && commands[i].mask == 0;
        assert(added && awdlPeers[1].added && awdlRxBaidHeldRefusals == 1);
        hardware.sc_generation = 7;
        assert(allocatedResponses == freedResponses);
    }
    ++cases;
    // A restart while the removals wait: the rest of the old generation's removals are dropped and the new
    // generation's records are left alone (codex review P0-3).
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    {
        assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)) && deliver(request(11, 5, 3)));
        settle();
        assert(awdlPeers[1].rxTids == 0x21 && hardware.sc_awdl_rx_baid[5][0] && hardware.sc_awdl_rx_baid[5][5]);
        duringBaid = [] {
            ++hardware.sc_generation;                                  // the firmware restarts meanwhile ...
            awdlRxBaidSync(&hardware);
            hardware.sc_awdl_rx_baid[5][5] = 7;                                      // ... and the new generation records a session
            duringBaid = nullptr;
        };
        const size_t before = baidCmds.size();
        assert(driver.awdlRxBaDropAll(&hardware, 5, 0x21) == ECANCELED);
        assert(baidCmds.size() == before + 1 && hardware.sc_awdl_rx_baid[5][5] == 7 && hardware.sc_awdl_rx_baid_gen == hardware.sc_generation);
        hardware.sc_generation = 7;
    }
    ++cases;
    // Firmware without it (API 68) keeps ADD_STA's BA fields and sends no RX_BAID command.
    reset();
    {
        assert(deliver(request(10, 0, 1)));
        settle();
        assert(awdlPeers[0].rxTids == 0x01 && addStaBaFields == 1 && baidCmds.empty());
    }
    ++cases;
    // P2-B: awdlCoexBaRemovePeer() propagates non-zero iwx_disable_txq() error under SCD v3
    {
        ItlAWDL::PeerSlot p{};
        p.added = true;
        p.station = 4;
        p.txQueue = 2;
        driver.g_scd_ver = 3;
        driver.g_disable_txq_err = EIO;
        assert(driver.awdlCoexBaRemovePeer(&hardware, p) == EIO);
        assert(p.failedGen == hardware.sc_generation);
        driver.g_scd_ver = IWX_FW_CMD_VER_UNKNOWN;
        driver.g_disable_txq_err = 0;
    }
    ++cases;
    // API77/SCD v3: only a known virgin live queue can skip TXPATH_FLUSH.
    {
        auto exercise=[&](bool untouched,int queued,int version,int disableErr,int flushErr,int expected,
                          const std::vector<int>& calls){
            auto &p=awdlPeers[1];
            p={}; p.added=true; p.station=5; p.txQueue=5; p.txV3NoDoorbell=untouched;
            auto &q=hardware.txq[5];
            q={queued,511,255,5,0,256,&q};
            if(queued) q.cur=512;
            awdlCoexBaGen=hardware.sc_generation;
            driver.g_scd_ver=version; driver.g_disable_txq_err=disableErr; driver.g_flush_err=flushErr;
            driver.g_close.clear();
            assert(driver.awdlCoexBaRemovePeer(&hardware,p)==expected && driver.g_close==calls);
            assert(!p.added && p.txQueue<0 && !p.txV3NoDoorbell);
            if(expected) assert(q.ring_count==256 && p.failedGen==hardware.sc_generation);
            else assert(q.ring_count==0);
        };
        exercise(true,0,3,0,0,0,{2,3});
        exercise(false,0,3,0,0,0,{10,1,11,2,3}); // emptied after past submission: drain -> flush -> undrain -> remove
        exercise(true,1,3,0,0,0,{10,1,11,2,3});  // any backlog overrides a contradictory witness
        exercise(true,0,2,0,0,0,{1,2,3});        // other firmware keeps the previous flush
        exercise(true,0,3,EIO,0,EIO,{2});        // remove refusal retains the ring and failed peer quarantine
        exercise(false,1,3,0,EIO,EIO,{10,1,11}); // failed flush still undrains and cannot disable/free
        // Drain failure on SCD v3 must NEVER call TXPATH_FLUSH (would assert UMAC on undrained station).
        driver.g_drain_err = EIO;
        exercise(false,1,3,0,0,EIO,{10});
        driver.g_drain_err = 0;
        // Undrain failure on SCD v3 must retain the ring and quarantine the peer.
        driver.g_undrain_err = EIO;
        exercise(false,1,3,0,0,EIO,{10,1,11});
        driver.g_undrain_err = 0;
        driver.g_scd_ver=IWX_FW_CMD_VER_UNKNOWN;
        driver.g_disable_txq_err=driver.g_flush_err=0;
        puts("V3 peer teardown: virgin/used/in-flight/old ABI, drain-flush-undrain and failed commands retained/quarantined (host mocks only)");
    }
    ++cases;
    // API 77 native AWDL TX BA (TLC_OFFLOAD + BAID_ML + MLD_API + SCD v3 + BA_NOTIF v5):
    // peer station is added with tid_disable_tx = 0, allocates TID 0 queue + TLC + ADDBA, and
    // transitions kCoexBaTxEnabling -> kCoexBaTxAgreed with ZERO ADD_STA (STA_MODIFY_TID_DISABLE_TX).
    reset();
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_TLC_OFFLOAD);
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    setbit(hardware.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT);
    driver.g_scd_ver = 3;
    driver.g_ba_notif_ver = 5;
    awdlNativeBaTxEnabled = true;
    nextQueue = 6;
    rateInits = 0;
    {
        assert(deliver(request(10, 0, 1)) && deliver(request(11, 0, 2)));
        settle();
        ItlAWDL::PeerSlot &p = awdlPeers[1];
        assert(p.added && p.station == 5 && p.txNativeBa && p.txState == kCoexBaTxOff);
        bool sawZeroTidDisable = false;
        for (const auto &c : commands)
            if (c.id == IWX_ADD_STA && c.sta == 5 && c.mask == 0 && c.tidDisableTx == 0)
                sawZeroTidDisable = true;
        assert(sawZeroTidDisable);
        p.accepted = true;
        sent.clear();
        (void)driver.awdlCoexBaTxPeer(&hardware, p, hardware.sc_generation, awdlCoexToken, clockUS);
        assert(p.txState == kCoexBaTxAsking && p.txQueue == 6 && p.txV3NoDoorbell && rateInits == 1 && rateStation == 5);
        clockUS += 300000ULL;
        assert(driver.awdlCoexBaTxPeer(&hardware, p, hardware.sc_generation, awdlCoexToken, clockUS));
        assert(p.txAsks == 1 && sent.size() == 1);
        p.txState = kCoexBaTxEnabling;
        const size_t cmdsBeforeEnable = commands.size();
        (void)driver.awdlCoexBaTxPeer(&hardware, p, hardware.sc_generation, awdlCoexToken, clockUS);
        assert(p.txState == kCoexBaTxAgreed && commands.size() == cmdsBeforeEnable);
        for (const auto &c : commands)
            assert(!(c.id == IWX_ADD_STA && (c.mask & IWX_STA_MODIFY_TID_DISABLE_TX)));
        // Opt-out (-itlawdlnonativebatx): falls back to tid_disable_tx = 0xffff and refuses TX BA on API 77.
        awdlNativeBaTxEnabled = false;
        assert(deliver(request(12, 0, 3)));
        settle();
        ItlAWDL::PeerSlot &q = awdlPeers[2];
        assert(q.added && !q.txNativeBa);
        q.accepted = true;
        (void)driver.awdlCoexBaTxPeer(&hardware, q, hardware.sc_generation, awdlCoexToken, clockUS);
        assert(q.txState == kCoexBaTxFailed && q.txQueue < 0);
        // Even if forced to Enabling without txNativeBa, must fail without STA_MODIFY_TID_DISABLE_TX.
        q.txState = kCoexBaTxEnabling;
        (void)driver.awdlCoexBaTxPeer(&hardware, q, hardware.sc_generation, awdlCoexToken, clockUS);
        assert(q.txState == kCoexBaTxFailed);
        for (const auto &c : commands)
            assert(!(c.id == IWX_ADD_STA && (c.mask & IWX_STA_MODIFY_TID_DISABLE_TX)));
        awdlNativeBaTxEnabled = true;
    }
    driver.g_scd_ver = IWX_FW_CMD_VER_UNKNOWN;
    driver.g_ba_notif_ver = IWX_FW_CMD_VER_UNKNOWN;
    ++cases;
    printf("PASS %u multi-peer receive and send Block Ack scenarios on the real task steps (host mocks only)\n", cases);
}
'''

with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-multipeer-") as directory:
    src = Path(directory) / "test.cpp"
    src.write_text(program)
    exe = Path(directory) / "test"
    subprocess.run(["xcrun", "clang++", "-std=c++14", "-I" + str(root / "include"),
                    "-fsanitize=address,undefined", str(src), "-o", str(exe)], check=True)
    print(subprocess.check_output([str(exe)], text=True), end="")
