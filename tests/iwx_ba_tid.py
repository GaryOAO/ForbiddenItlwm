#!/usr/bin/env python3
"""Exercise production Station tid_disable_tx BA lifecycle, rollback, and AX210 SSN mask.

Extracts the real production iwx_ba_task, iwx_ampdu_tx_stop, iwx_tvqm_disable_txq,
iwx_add_sta_cmd, and iwx_rx_tx_cmd SSN logic from itlwm/hal_iwx/ItlIwx.cpp and runs
them under ASan/UBSan with host mocks.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def extract_fn(signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (source[i] == "{") - (source[i] == "}")
        i += 1
    return source[start:i]


# P0 guardrail assertions on ItlIwx.cpp source
tx_fn = extract_fn("int ItlIwx::\niwx_tx(")
assert "ring->cur = (ring->cur + 1) % getTxQueueSize();" in tx_fn, "P0 guardrail violated in iwx_tx"
assert "% ring->ring_count" not in tx_fn, "P0 guardrail violated: ring->cur uses ring_count"

tvqm_enable_fn = extract_fn("int ItlIwx::\niwx_tvqm_enable_txq(")
assert "wr_idx >= getTxQueueSize()" in tvqm_enable_fn, "P0 guardrail violated in iwx_tvqm_enable_txq"
assert "wr_idx >= ring->ring_count" not in tvqm_enable_fn, "P0 guardrail violated: wr_idx uses ring_count"

disable_txq_fn = extract_fn("void ItlIwx::\niwx_tvqm_disable_txq(")
ba_task_fn = extract_fn("void ItlIwx::\niwx_ba_task(")
ampdu_stop_fn = extract_fn("void ItlIwx::\niwx_ampdu_tx_stop(")
add_sta_fn = extract_fn("int ItlIwx::\niwx_add_sta_cmd(")

rx_tx_fn = extract_fn("void ItlIwx::\niwx_rx_tx_cmd(")
ssn_marker = "memcpy(&ssn, &tx_resp->status + tx_resp->frame_count, sizeof(ssn));"
ssn_start = rx_tx_fn.index(ssn_marker)
ssn_end = rx_tx_fn.index("idx = IWX_AGG_SSN_TO_TXQ_IDX", ssn_start)
ssn_block = rx_tx_fn[ssn_start:ssn_end]
assert "IWX_DEVICE_FAMILY_AX210" in ssn_block and "0xffff" in ssn_block and "0xfff" in ssn_block

program = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using u_int32_t = uint32_t;
using OSObject = void;
using IOReturn = int;
constexpr IOReturn kIOReturnSuccess = 0;

#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define container_of(ptr, type, member) reinterpret_cast<type *>(reinterpret_cast<char *>(ptr) - offsetof(type, member))
#define XYLog(...) ((void)0)
#define DEVNAME(sc) "iwx0"
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)
#define IWX_FW_CMD_ID_AND_COLOR(id, color) (uint32_t(id) | (uint32_t(color) << 8))
#define IWX_AGG_SSN_TO_TXQ_IDX(x, a) ((x) & ((a) - 1))
#define u8_get_bits(v, m) (((v) & (m)) >> 0)

enum {
    IWX_MAX_TID_COUNT = 8,
    IEEE80211_NUM_TID = 16,
    IWX_INVALID_QUEUE = 0xFFFF,
    IWX_STATION_ID = 0,
    IWX_MONITOR_STA_ID = 2,
    IWX_STA_LINK = 0,
    IWX_STA_GENERAL_PURPOSE = 1,
    IWX_STA_MODE_MODIFY = 1,
    IWX_STA_MODIFY_TID_DISABLE_TX = 1 << 1,
    IWX_ADD_STA = 0x18,
    IWX_SCD_QUEUE_CFG = 0x1d,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_ADD_STA_SUCCESS = 0x1,
    IWX_ADD_STA_STATUS_MASK = 0xFF,
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_TFD_QUEUE_SIZE_MAX_GEN3 = 65536,
    IWX_DEFAULT_QUEUE_SIZE = 256,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 8,
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
    IEEE80211_BA_INIT = 0,
    IEEE80211_BA_REQUESTED = 1,
    IEEE80211_BA_AGREED = 2,
    IEEE80211_STATUS_UNSPECIFIED = 1,
    IEEE80211_NODE_HT = 0x0400,
    IEEE80211_NODE_VHT = 0x10000,
    IEEE80211_NODE_HE = 0x200000,
    IEEE80211_CHAN_WIDTH_20 = 20,
    IEEE80211_CHAN_WIDTH_40 = 40,
    IEEE80211_CHAN_WIDTH_80 = 80,
    IEEE80211_CHAN_WIDTH_160 = 160,
    IEEE80211_CHAN_WIDTH_80P80 = 88,
    IWX_STA_FLG_FAT_EN_MSK = 1 << 0,
    IWX_STA_FLG_FAT_EN_20MHZ = 0,
    IWX_STA_FLG_FAT_EN_40MHZ = 1 << 1,
    IWX_STA_FLG_FAT_EN_80MHZ = 1 << 2,
    IWX_STA_FLG_FAT_EN_160MHZ = 1 << 3,
    IWX_STA_FLG_MIMO_EN_MSK = 1 << 4,
    IWX_STA_FLG_MIMO_EN_SISO = 0,
    IWX_STA_FLG_MIMO_EN_MIMO2 = 1 << 5,
    IWX_STA_FLG_MAX_AGG_SIZE_MSK = 0x1c00,
    IWX_STA_FLG_MAX_AGG_SIZE_SHIFT = 10,
    IWX_STA_FLG_MAX_AGG_SIZE_4M = 7 << 10,
    IWX_STA_FLG_MAX_AGG_SIZE_64K = 3 << 10,
    IWX_STA_FLG_AGG_MPDU_DENS_MSK = 0xe000,
    IWX_STA_FLG_AGG_MPDU_DENS_2US = 1 << 13,
    IWX_STA_FLG_AGG_MPDU_DENS_4US = 2 << 13,
    IWX_STA_FLG_AGG_MPDU_DENS_8US = 3 << 13,
    IWX_STA_FLG_AGG_MPDU_DENS_16US = 4 << 13,
    IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK = 0x7,
    IEEE80211_VHTCAP_MAX_A_MPDU_LENGTH_EXPONENT_SHIFT = 0,
    IEEE80211_HE_MAC_CAP3_MAX_AMPDU_LEN_EXP_MASK = 0x18,
    IEEE80211_AMPDU_PARAM_SS = 0x1c,
    IEEE80211_AMPDU_PARAM_SS_2 = 1 << 2,
    IEEE80211_AMPDU_PARAM_SS_4 = 2 << 2,
    IEEE80211_AMPDU_PARAM_SS_8 = 3 << 2,
    IEEE80211_AMPDU_PARAM_SS_16 = 4 << 2,
};

static uint8_t etheranyaddr[6] = {};
static int splnet() { return 0; }
static void splx(int) {}

struct task {};
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;

struct ieee80211_tx_ba {
    int ba_state = IEEE80211_BA_INIT;
    uint16_t ba_winstart = 0;
    uint16_t ba_winend = 0;
    uint16_t ba_winsize = 64;
    int ba_timeout_val = 0;
};
struct ieee80211_rx_ba {
    uint16_t ba_winstart = 0;
    uint16_t ba_winsize = 64;
    int ba_timeout_val = 0;
};

struct ieee80211_node {
    struct ieee80211_tx_ba ni_tx_ba[IEEE80211_NUM_TID];
    struct ieee80211_rx_ba ni_rx_ba[IEEE80211_NUM_TID];
    uint32_t ni_flags = 0;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20;
    uint8_t ni_rx_nss = 1;
    uint32_t ni_vhtcaps = 0;
    struct { uint8_t mac_cap_info[6]; } ni_he_cap_elem = {};
};

struct iwx_node {
    struct ieee80211_node in_ni;
    uint16_t in_id = 0;
    uint16_t in_color = 0;
    uint8_t in_macaddr[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
};

struct ieee80211_stats {
    uint32_t is_ht_tx_ba_agreements = 0;
};
struct _ifnet {
    void *if_softc = nullptr;
};
struct ieee80211com {
    struct _ifnet ic_if;
    void *ic_softc = nullptr;
    int ic_opmode = IEEE80211_M_STA;
    int ic_state = IEEE80211_S_RUN;
    uint8_t ic_ampdu_params = 0;
    struct ieee80211_node *ic_bss = nullptr;
    struct ieee80211_stats ic_stats;
};
static struct _ifnet *IC2IFP(struct ieee80211com *ic) { return &ic->ic_if; }

struct iwx_tx_ring {
    int qid = IWX_INVALID_QUEUE;
    int ring_count = 0;
    int queued = 0;
    int cur = 0;
    int tail = 0;
};
struct iwx_tid_data {
    uint16_t seq_number = 0;
    uint16_t next_reclaimed = 0;
    uint16_t qid = IWX_INVALID_QUEUE;
    uint16_t ssn = 0;
};
struct iwx_ba_task_data {
    uint32_t start_tidmask = 0;
    uint32_t stop_tidmask = 0;
    uint16_t stop_qid[IWX_MAX_TID_COUNT] = {};
};
struct QFull {
    uint32_t mask = 0;
    void clear(int q) { if (q >= 0 && q < 32) mask &= ~(1U << q); }
};
struct iwx_add_sta_cmd {
    uint8_t add_modify;
    uint8_t reserved_mac;
    uint16_t tid_disable_tx;
    uint32_t mac_id_n_color;
    uint8_t addr[6];
    uint16_t reserved2;
    uint8_t sta_id;
    uint8_t modify_mask;
    uint8_t station_type;
    uint32_t station_flags;
    uint32_t station_flags_msk;
};
struct iwx_tx_queue_cfg_cmd {
    uint8_t sta_id;
    uint8_t tid;
    uint16_t flags;
};
struct iwx_tx_queue_cfg_rsp { uint16_t q; };
struct iwx_rx_packet { uint32_t len_n_flags; };
struct iwx_host_cmd {
    uint32_t id = 0;
    uint16_t len[2] = {};
    const void *data[2] = {};
    uint32_t flags = 0;
    size_t resp_pkt_len = 0;
    iwx_rx_packet *resp_pkt = nullptr;
};
struct iwx_tx_resp {
    uint16_t frame_count;
    struct { uint16_t status; uint16_t sequence; } status;
    uint32_t ssn_tail;
};

struct iwx_softc {
    struct ieee80211com sc_ic;
    int ns_nstate = IEEE80211_S_RUN;
    struct task ba_task;
    struct iwx_ba_task_data ba_rx;
    struct iwx_ba_task_data ba_tx;
    struct iwx_tid_data sc_tid_data[IWX_MAX_TID_COUNT + 1];
    struct iwx_tx_ring txq[16];
    QFull qfullmsk;
    int sc_generation = 1;
    int sc_flags = IWX_FLAG_STA_ACTIVE;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    int sc_nic_locks = 0;
    uint16_t sc_tid_disable_tx = 0xffff;
};

static std::vector<std::string> events;
static std::vector<iwx_add_sta_cmd> add_sta_history;
static int alloc_ret_qid = 3;
static int add_sta_err = 0;
static uint32_t add_sta_status = IWX_ADD_STA_SUCCESS;
static bool bump_gen_in_alloc = false;
static bool bump_gen_in_add_sta = false;
static bool drop_sta_active_in_add_sta = false;

static void ieee80211_addba_resp_accept(struct ieee80211com *ic, struct ieee80211_node *ni, uint8_t tid) {
    events.push_back("addba-accept:" + std::to_string(tid));
    ni->ni_tx_ba[tid].ba_state = IEEE80211_BA_AGREED;
    ic->ic_stats.is_ht_tx_ba_agreements++;
}
static void ieee80211_addba_resp_refuse(struct ieee80211com *, struct ieee80211_node *ni, uint8_t tid, uint16_t) {
    events.push_back("addba-refuse:" + std::to_string(tid));
    ni->ni_tx_ba[tid].ba_state = IEEE80211_BA_INIT;
}

struct Loop { bool inGate() { return true; } };
struct Gate {
    int runAction(IOReturn (*a)(OSObject *, void *, void *, void *, void *), void *p0 = nullptr, void * = nullptr) {
        return a(nullptr, p0, nullptr, nullptr, nullptr);
    }
};

class ItlIwx {
public:
    Loop loop;
    Gate gate;
    struct iwx_softc com;
    Loop *getMainWorkLoop() { return &loop; }
    Gate *getMainCommandGate() { return &gate; }

    int iwx_nic_lock(struct iwx_softc *sc) { sc->sc_nic_locks++; return 1; }
    void iwx_nic_unlock(struct iwx_softc *sc) { assert(sc->sc_nic_locks > 0); sc->sc_nic_locks--; }
    void iwx_add_task(struct iwx_softc *, struct taskq *, struct task *) { events.push_back("add-task:ba"); }
    int iwx_sta_rx_agg(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int) { return 0; }
    int iwx_mimo_enabled(struct iwx_softc *) { return 0; }
    void iwx_reset_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) {
        events.push_back("ring-reset:" + std::to_string(r->qid));
        r->queued = 0; r->cur = 0; r->tail = 0;
    }
    void iwx_clear_oactive(struct iwx_softc *, struct iwx_tx_ring *) { events.push_back("clear-oactive"); }
    void iwx_free_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) {
        events.push_back("ring-free:" + std::to_string(r->qid));
        r->qid = IWX_INVALID_QUEUE; r->ring_count = 0;
    }
    void iwx_free_resp(struct iwx_softc *, struct iwx_host_cmd *) {}
    int iwx_flush_sta_tids(struct iwx_softc *, int sta, uint16_t tids) {
        char buf[48];
        snprintf(buf, sizeof(buf), "flush:%d:0x%04x", sta, unsigned(tids));
        events.push_back(buf);
        return 0;
    }
    int iwx_tvqm_alloc_txq(struct iwx_softc *sc, int tid, int) {
        events.push_back("tvqm-alloc:" + std::to_string(tid));
        if (bump_gen_in_alloc) { sc->sc_generation++; return -ENXIO; }
        if (alloc_ret_qid < 0) return alloc_ret_qid;
        sc->txq[alloc_ret_qid].qid = alloc_ret_qid;
        sc->txq[alloc_ret_qid].ring_count = 256;
        sc->txq[alloc_ret_qid].cur = 17;
        sc->sc_tid_data[tid].qid = alloc_ret_qid;
        return alloc_ret_qid;
    }
    int iwx_send_cmd(struct iwx_softc *, struct iwx_host_cmd *h) {
        if (h->id == IWX_SCD_QUEUE_CFG) {
            const auto *c = static_cast<const iwx_tx_queue_cfg_cmd *>(h->data[0]);
            events.push_back("scd-disable:" + std::to_string(c->tid) + ":flags=" + std::to_string(c->flags));
        }
        return 0;
    }
    int iwx_send_cmd_pdu_status(struct iwx_softc *sc, uint32_t id, uint16_t, const void *data, uint32_t *status) {
        assert(id == IWX_ADD_STA);
        const auto *cmd = static_cast<const struct iwx_add_sta_cmd *>(data);
        add_sta_history.push_back(*cmd);
        char buf[64];
        snprintf(buf, sizeof(buf), "add-sta:mod=%u:mask=0x%x:dis=0x%04x",
                 cmd->add_modify, cmd->modify_mask, le16toh(cmd->tid_disable_tx));
        events.push_back(buf);
        if (bump_gen_in_add_sta) sc->sc_generation++;
        if (drop_sta_active_in_add_sta) sc->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        *status = add_sta_status;
        return add_sta_err;
    }

    void iwx_tvqm_disable_txq(struct iwx_softc *, int, int, int);
    static void iwx_ba_task(void *);
    static void iwx_ampdu_tx_stop(struct ieee80211com *, struct ieee80211_node *, uint8_t);
    int iwx_add_sta_cmd(struct iwx_softc *, struct iwx_node *, int);
};

// DISABLE_TXQ_FN
// BA_TASK_FN
// AMPDU_STOP_FN
// ADD_STA_FN

static uint32_t eval_ssn(int device_family, uint32_t raw_ssn) {
    struct { int sc_device_family; } s = { device_family }, *sc = &s;
    uint32_t ssn = 0;
    struct { uint16_t frame_count; uint32_t status; } resp = { 1, 0 };
    uint32_t tail = raw_ssn;
    // Build contiguous buffer matching &tx_resp->status + tx_resp->frame_count
    uint8_t buf[sizeof(iwx_tx_resp)];
    auto *tx_resp = reinterpret_cast<iwx_tx_resp *>(buf);
    tx_resp->frame_count = 1;
    memcpy(&tx_resp->status + tx_resp->frame_count, &tail, sizeof(tail));
    // SSN_BLOCK
    (void)sc; (void)resp;
    return ssn;
}

static void initTest(ItlIwx &drv, iwx_node &node) {
    events.clear();
    add_sta_history.clear();
    alloc_ret_qid = 3;
    add_sta_err = 0;
    add_sta_status = IWX_ADD_STA_SUCCESS;
    bump_gen_in_alloc = false;
    bump_gen_in_add_sta = false;
    drop_sta_active_in_add_sta = false;
    drv.com = iwx_softc{};
    node = iwx_node{};
    drv.com.sc_ic.ic_if.if_softc = &drv.com;
    drv.com.sc_ic.ic_softc = &drv.com;
    drv.com.sc_ic.ic_bss = &node.in_ni;
    for (int i = 0; i < IWX_MAX_TID_COUNT; i++) drv.com.ba_tx.stop_qid[i] = IWX_INVALID_QUEUE;
}

static size_t idxOf(const std::string &prefix) {
    for (size_t i = 0; i < events.size(); ++i) {
        if (events[i].rfind(prefix, 0) == 0) return i;
    }
    assert(false && "missing expected event");
    return 0;
}

int main() {
    ItlIwx drv;
    iwx_node node;

    // 1. iwx_add_sta_cmd initializes sc_tid_disable_tx = 0xffff when !update,
    //    and preserves sc_tid_disable_tx when update == 1.
    initTest(drv, node);
    drv.com.sc_flags = 0;
    drv.com.sc_tid_disable_tx = 0x1234;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(add_sta_history.back().tid_disable_tx == 0xffff);
    drv.com.sc_tid_disable_tx = 0xfffe; // TID 0 enabled
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 1) == 0);
    assert(add_sta_history.back().tid_disable_tx == 0xfffe);

    // 2. BA start clears (1U << tid) in tid_disable_tx via IWX_STA_MODIFY_TID_DISABLE_TX
    //    strictly BEFORE ieee80211_addba_resp_accept.
    initTest(drv, node);
    drv.com.ba_tx.start_tidmask = (1U << 2);
    node.in_ni.ni_tx_ba[2].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_disable_tx == uint16_t(0xffff & ~(1U << 2)));
    assert(drv.com.sc_tid_data[2].qid == 3);
    assert(node.in_ni.ni_tx_ba[2].ba_state == IEEE80211_BA_AGREED);
    assert(drv.com.sc_nic_locks == 0);
    assert(idxOf("tvqm-alloc:2") < idxOf("add-sta:mod=1:mask=0x2:dis=0xfffb"));
    assert(idxOf("add-sta:mod=1:mask=0x2:dis=0xfffb") < idxOf("addba-accept:2"));

    // 3. BA stop via iwx_ampdu_tx_stop + ba_task sets (1U << tid) back in tid_disable_tx,
    //    clears sc_tid_data[tid].qid immediately, and flushes/disables TVQM queue in ba_task.
    events.clear();
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 2);
    assert(drv.com.sc_tid_data[2].qid == IWX_INVALID_QUEUE);
    assert(drv.com.ba_tx.stop_tidmask == (1U << 2));
    assert(drv.com.ba_tx.stop_qid[2] == 3);
    assert(idxOf("add-task:ba") == 0);
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(drv.com.ba_tx.stop_tidmask == 0);
    assert(drv.com.txq[3].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_nic_locks == 0);
    assert(idxOf("add-sta:mod=1:mask=0x2:dis=0xffff") < idxOf("flush:0:0x0004"));
    assert(idxOf("flush:0:0x0004") < idxOf("scd-disable:2:flags=0"));
    assert(idxOf("scd-disable:2:flags=0") < idxOf("ring-free:3"));

    // 4. ADD_STA failure rolls back TVQM queue, preserves sc_tid_disable_tx bit, refuses BA.
    initTest(drv, node);
    add_sta_status = 0x04; // != IWX_ADD_STA_SUCCESS
    drv.com.ba_tx.start_tidmask = (1U << 1);
    node.in_ni.ni_tx_ba[1].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_data[1].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(node.in_ni.ni_tx_ba[1].ba_state == IEEE80211_BA_INIT);
    assert(drv.com.txq[3].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_nic_locks == 0);
    assert(idxOf("scd-disable:1:flags=0") < idxOf("addba-refuse:1"));
    for (const auto &e : events) assert(e.rfind("addba-accept", 0) != 0);

    // 5. sc_generation mismatch mid-sleep (during alloc and during ADD_STA) aborts cleanly
    //    without accepting BA or leaking sc_nic_locks.
    initTest(drv, node);
    bump_gen_in_alloc = true;
    drv.com.ba_tx.start_tidmask = (1U << 0);
    node.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_nic_locks == 0);
    for (const auto &e : events) assert(e.rfind("addba-accept", 0) != 0);

    initTest(drv, node);
    bump_gen_in_add_sta = true;
    drv.com.ba_tx.start_tidmask = (1U << 0);
    node.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(drv.com.sc_nic_locks == 0);
    for (const auto &e : events) {
        assert(e.rfind("addba-accept", 0) != 0);
        assert(e.rfind("scd-disable", 0) != 0); // must not send FW cmds to new generation
    }

    // 6. IWX_FLAG_STA_ACTIVE cleared mid-sleep rolls back host ring and refuses BA.
    initTest(drv, node);
    drop_sta_active_in_add_sta = true;
    drv.com.ba_tx.start_tidmask = (1U << 4);
    node.in_ni.ni_tx_ba[4].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_data[4].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(node.in_ni.ni_tx_ba[4].ba_state == IEEE80211_BA_INIT);
    assert(drv.com.txq[3].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_nic_locks == 0);
    assert(idxOf("addba-refuse:4") > 0);

    // 7. AX210 SSN mask keeps 0xffff, pre-AX210 masks 0xfff.
    assert(eval_ssn(IWX_DEVICE_FAMILY_AX210, 0x12345) == 0x2345);
    assert(eval_ssn(IWX_DEVICE_FAMILY_AX210, 0xfedc) == 0xfedc);
    assert(eval_ssn(IWX_DEVICE_FAMILY_22000, 0xfedc) == 0xedc);

    std::puts("Station tid_disable_tx BA lifecycle, rollback, AX210 SSN mask, and P0 guardrails: passed");
    return 0;
}
"""

program = (
    program.replace("// DISABLE_TXQ_FN", disable_txq_fn)
    .replace("// BA_TASK_FN", ba_task_fn)
    .replace("// AMPDU_STOP_FN", ampdu_stop_fn)
    .replace("// ADD_STA_FN", add_sta_fn)
    .replace("// SSN_BLOCK", ssn_block)
)

with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-ba-tid-") as directory:
    src = Path(directory) / "test.cpp"
    src.write_text(program)
    out = Path(directory) / "test"
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-fsanitize=address,undefined", str(src), "-o", str(out)],
        check=True,
    )
    subprocess.run([str(out)], check=True)
