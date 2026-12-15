#!/usr/bin/env python3
"""Exercise production Station tid_disable_tx BA lifecycle, DMA queue ownership, and AX210 SSN mask.

Extracts the real production iwx_tvqm_alloc_txq, iwx_tvqm_disable_txq, iwx_ba_task,
iwx_ampdu_tx_stop, iwx_add_sta_cmd, iwx_flush_sta_tids, iwx_stop TXQ reclaim, and
iwx_rx_tx_cmd SSN logic from itlwm/hal_iwx/ItlIwx.cpp and runs them under ASan/UBSan.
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
assert "sc->txq[fwqid].qid != IWX_INVALID_QUEUE" in tvqm_enable_fn, "P0 guardrail violated: iwx_tvqm_enable_txq must refuse non-free queue"

tvqm_alloc_fn = extract_fn("int ItlIwx::\niwx_tvqm_alloc_txq(")
tvqm_enable_raw_fn = extract_fn("int ItlIwx::\niwx_tvqm_enable_txq(")
disable_txq_fn = extract_fn("static bool iwx_tvqm_stop_owns(") + "\n\n" + extract_fn("void ItlIwx::\niwx_tvqm_disable_txq(")
ba_lock_retry_fn = extract_fn("void ItlIwx::\niwx_ba_lock_retry_timeout(")
ba_task_fn = extract_fn("void ItlIwx::\niwx_ba_task(")
ampdu_stop_fn = extract_fn("void ItlIwx::\niwx_ampdu_tx_stop(")
add_sta_fn = extract_fn("int ItlIwx::\niwx_add_sta_cmd(")
rm_sta_fn = extract_fn("int ItlIwx::\niwx_rm_sta(")
flush_fn = extract_fn("int ItlIwx::\niwx_flush_sta_tids(")

stop_fn = extract_fn("void ItlIwx::\niwx_stop(")
stop_reclaim_start = stop_fn.index("sc->ba_tx.start_tidmask = 0;")
stop_reclaim_end = stop_fn.index("for (i = 0; i < nitems(sc->sc_gtk_key_offsets); i++)", stop_reclaim_start)
stop_reclaim_block = stop_fn[stop_reclaim_start:stop_reclaim_end]

rx_tx_fn = extract_fn("void ItlIwx::\niwx_rx_tx_cmd(")
ssn_marker = "memcpy(&ssn, &tx_resp->status + tx_resp->frame_count, sizeof(ssn));"
ssn_start = rx_tx_fn.index(ssn_marker)
ssn_end = rx_tx_fn.index("idx = IWX_AGG_SSN_TO_TXQ_IDX", ssn_start)
ssn_block = rx_tx_fn[ssn_start:ssn_end]
assert "IWX_DEVICE_FAMILY_22000" in ssn_block and "0xffff" in ssn_block and "0xfff" in ssn_block

program = r"""
#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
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
#define htole64(x) static_cast<uint64_t>(x)
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define ARRAY_SIZE(a) nitems(a)
#define IWX_FIRST_TB_SIZE_ALIGN 64
#define MCLBYTES 2048
#define IWX_TFH_NUM_TBS 20
#define BUS_DMA_NOWAIT 1
#define IWX_TFD_QUEUE_CB_SIZE(x) (x)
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
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_INVALID_QUEUE = 0xFFFF,
    IWX_STATION_ID = 0,
    IWX_MONITOR_STA_ID = 2,
    IWX_STA_LINK = 0,
    IWX_STA_GENERAL_PURPOSE = 1,
    IWX_STA_MODE_MODIFY = 1,
    IWX_STA_MODIFY_TID_DISABLE_TX = 1 << 1,
    IWX_ADD_STA = 0x18,
    IWX_SCD_QUEUE_CFG = 0x1d,
    IWX_TXPATH_FLUSH = 0x1e,
    IWX_TX_FLUSH_QUEUE_RSP = 16,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_CMD_FAILED_MSK = 0x40,
    IWX_ADD_STA_SUCCESS = 0x1,
    IWX_ADD_STA_STATUS_MASK = 0xFF,
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_TFD_QUEUE_SIZE_MAX_GEN3 = 65536,
    IWX_DEFAULT_QUEUE_SIZE = 256,
    IWX_MIN_256_BA_QUEUE_SIZE_GEN3 = 256,
    IWX_TX_QUEUE_CFG_ENABLE_QUEUE = 1 << 0,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_DQA_AUX_QUEUE = 1,
    IWX_QID_MGMT = 2,
    IWX_FW_CMD_VER_UNKNOWN = 0xff,
    IWX_LONG_GROUP = 1,
    IWX_DATA_PATH_GROUP = 5,
    IWX_SCD_QUEUE_CONFIG_CMD = 0x17,
    IWX_SCD_QUEUE_ADD = 0,
    IWX_SCD_QUEUE_REMOVE = 1,
    kAwdlCh6TxStaId = 9,
    kAwdlBaStationId = 3,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_SF_UNINIT = 2,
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
static int splnet() { return 0; }
static void splx(int) {}
using CTimeout = void;
using bus_dma_tag_t = void *;
using bus_addr_t = uint64_t;
struct iwx_dma_info { void *vaddr = nullptr; bus_addr_t paddr = 0; size_t size = 0; };
struct iwx_tfh_tfd {};
struct iwx_gen3_bc_tbl {};
struct iwx_agn_scd_bc_tbl {};
struct iwx_device_cmd { uint8_t raw[64]; };
struct iwx_tx_data {
    uint64_t cmd_paddr = 0;
    void *map = nullptr;
};
static int bus_dmamap_create(bus_dma_tag_t, int, int, int, int, int, void **) { return 0; }
static std::vector<std::string> events;
static void timeout_del(CTimeout **) {}
static void timeout_add_msec(CTimeout **, int ms) {
    events.push_back("timeout-add:ba:" + std::to_string(ms));
    events.push_back("add-task:ba");
}
static void ieee80211_delba_request(struct ieee80211com *, struct ieee80211_node *, int, int, int) {}
static bool awdlBaStationAdded = false;
static int awdlBaGeneration = 0;
static size_t awdlBaResponseLength = 0;
static bool awdlBaPeerAccepted = false;
static bool awdlBaFilterOff = false;
enum { kBaTxOff = 0 };
static int awdlBaTxState = kBaTxOff;
static int awdlBaTxQueue = -1;
static uint32_t awdlBaTids;   // the monitor peer's receive sessions, dropped before its station (awdlRxBaDropAll)
static uint64_t awdlBaTxLastAskUS = 0;
static int awdlBaTxAsks = 0;
static uint64_t awdlBaTxRestUntilUS = 0;
static uint32_t awdlBaTxToken = 0;
namespace ItlAWDL {
    struct BaFilterState {};
    static bool isPeerStation(unsigned) { return false; }
}
static ItlAWDL::BaFilterState awdlBaFilter;
struct CoexBaQueueOwner {
    int generation = 0;
    const void *listener = nullptr;
    const void *peer = nullptr;
    int slot = 0;
};
static bool awdlCoexBaQueueCurrent(int, const void *, const void *, int) { return true; }
static bool awdlCoexTx = false;
static int awdlCoexQueueAssigned = -1;
static uint32_t awdlCoexQueueWritePointer = 0;
static const char *awdlCoexQueueStage = nullptr;
static void awdlLog(...) {}
struct iwx_rm_sta_cmd { uint8_t sta_id; };
enum { IWX_REMOVE_STA = 0x19 };
struct iwx_scd_queue_cfg_cmd {
    uint32_t operation;
    union {
        struct {
            uint32_t sta_mask;
            uint8_t tid;
            uint8_t reserved[3];
            uint32_t flags;
            uint32_t cb_size;
            uint64_t bc_dram_addr;
            uint64_t tfdq_dram_addr;
        } add;
        struct {
            uint32_t sta_mask;
            uint32_t tid;
        } remove;
    } u;
};
#ifndef IWX_WIDE_ID
#define IWX_WIDE_ID(g, c) (((uint32_t)(g) << 8) | ((uint32_t)(c) & 0xff))
#endif

struct task {};
struct taskq {};
static void task_add(struct taskq *, struct task *) {}
static unsigned g_test_restarts[16];
static void itlFwNoteRestart(unsigned s) { if (s < 16) ++g_test_restarts[s]; }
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
    struct iwx_dma_info desc_dma = {};
    struct iwx_tfh_tfd *desc = nullptr;
    struct iwx_dma_info bc_tbl = {};
    struct iwx_dma_info cmd_dma = {};
    struct iwx_device_cmd *cmd = nullptr;
    struct iwx_dma_info data_dma = {};
    struct iwx_tx_data *data = nullptr;
    int tid = 0;
};
struct iwx_diag_stats {
    uint16_t sta_tid_ba_mask = 0;
    uint32_t txq_quarantine = 0;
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
    uint16_t stop_qid[IWX_MAX_TID_COUNT] = {}; uint64_t stop_epoch[IWX_MAX_TID_COUNT] = {};
    uint8_t lock_retries = 0;
    CTimeout *lock_retry_to = nullptr;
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
    uint16_t flags;
    uint8_t sta_id;
    uint8_t tid;
    uint32_t cb_size;
    uint64_t byte_cnt_addr;
    uint64_t tfdq_addr;
    uint32_t read_ptr_addr;
    uint32_t write_ptr_addr;
    uint32_t ssn;
    uint8_t size;
};
struct iwx_tx_queue_cfg_rsp { uint16_t queue_number; uint16_t flags; uint16_t write_pointer; uint16_t reserved; };
struct iwx_tx_path_flush_cmd {
    uint32_t sta_id;
    uint16_t tid_mask;
    uint16_t reserved;
};
struct iwx_flush_queue_info {
    uint16_t tid;
    uint16_t queue_num;
    uint16_t read_after_flush;
    uint16_t reserved;
};
struct iwx_tx_path_flush_cmd_rsp {
    uint16_t sta_id;
    uint16_t num_flushed_queues;
    struct iwx_flush_queue_info queues[IWX_TX_FLUSH_QUEUE_RSP];
};
struct iwx_cmd_header {
    uint8_t code;
    uint8_t flags;
    uint8_t idx;
    uint8_t qid;
};
// Match ItlIwx's pkt->hdr.group_id field layout
struct iwx_cmd_header_compat {
    uint8_t code;
    uint8_t group_id;
    uint8_t idx;
    uint8_t qid;
};
struct iwx_rx_packet {
    uint32_t len_n_flags;
    struct iwx_cmd_header_compat hdr;
    uint8_t data[256];
    size_t payload_len = 0;
};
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
    struct task init_task;
    struct iwx_ba_task_data ba_rx;
    struct iwx_ba_task_data ba_tx;
    struct iwx_tid_data sc_tid_data[IWX_MAX_TID_COUNT + 1];
    struct iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    struct iwx_tx_ring sc_tvqm_ring;
    struct iwx_tx_ring sc_orphan_quarantined_rings[8];
    int sc_orphan_quarantined_count = 0;
    bus_dma_tag_t sc_dmat = nullptr;
    int first_data_qid = 1;
    QFull qfullmsk;
    int sc_generation = 1;
    int sc_flags = IWX_FLAG_STA_ACTIVE;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    int sc_nic_locks = 0;
    uint16_t sc_tid_disable_tx = 0xffff;
    uint16_t sc_tid_disable_tx_desired = 0xffff;
    uint32_t sc_fw_key_table = 0;
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {}; uint64_t sc_tvqm_alloc_seq = 0; uint32_t sc_sta_epoch = 0; int sc_awdl_rx_baid_gen = -1; uint8_t sc_awdl_rx_baid[16][8] = {};
    int sc_sf_state = IWX_SF_UNINIT;
    int sc_rx_ba_sessions = 0;
    struct iwx_diag_stats sc_diag;
};

static std::vector<iwx_add_sta_cmd> add_sta_history;
static int alloc_ret_qid = 3;
static int add_sta_err = 0;
static uint32_t add_sta_status = IWX_ADD_STA_SUCCESS;
static bool nic_lock_ok = true;
static int flush_err = 0;
static bool flush_advance_report = false;
static uint16_t flush_report_tid = 0;
static uint16_t flush_report_qid = 0;
static uint16_t flush_report_read_after = 0;
static int disable_cmd_err = 0;
static bool disable_null_resp = false;
static bool disable_cmd_failed_msk = false;
static size_t disable_resp_payload_len = sizeof(iwx_tx_queue_cfg_rsp);
static bool bump_gen_in_alloc = false;
static bool bump_gen_in_add_sta = false;
static bool bump_gen_in_flush = false;
static bool bump_gen_in_disable = false;
static bool set_hw_err_in_flush = false;
static bool set_hw_err_in_disable = false;
static bool use_real_enable_txq = false;
static int enable_fw_qid = 3;
static int rm_sta_cmd_err = 0;
static int rm_sta_flush_err = 0;
static bool drop_sta_active_in_add_sta = false;
static void (*during_add_sta)(struct iwx_softc *) = nullptr;   // runs once while an ADD_STA waits

static void ieee80211_addba_resp_accept(struct ieee80211com *ic, struct ieee80211_node *ni, uint8_t tid) {
    events.push_back("addba-accept:" + std::to_string(tid));
    ni->ni_tx_ba[tid].ba_state = IEEE80211_BA_AGREED;
    ic->ic_stats.is_ht_tx_ba_agreements++;
}
static void ieee80211_addba_resp_refuse(struct ieee80211com *, struct ieee80211_node *ni, uint8_t tid, uint16_t) {
    events.push_back("addba-refuse:" + std::to_string(tid));
    ni->ni_tx_ba[tid].ba_state = IEEE80211_BA_INIT;
}
static void awdlUmiInFlightDone(bool) {}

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

    int iwx_nic_lock(struct iwx_softc *sc) {
        if (!nic_lock_ok) {
            events.push_back("nic-lock-fail");
            return 0;
        }
        sc->sc_nic_locks++;
        return 1;
    }
    void iwx_nic_unlock(struct iwx_softc *sc) { assert(sc->sc_nic_locks > 0); sc->sc_nic_locks--; }
    void iwx_add_task(struct iwx_softc *, struct taskq *, struct task *) { events.push_back("add-task:ba"); }
    void iwx_tx_ring_init(struct iwx_softc *, struct iwx_tx_ring *r, int sz) {
        r->ring_count = sz ? sz : 256;
        r->data = static_cast<iwx_tx_data *>(std::calloc(size_t(r->ring_count), sizeof(iwx_tx_data)));
    }
    int iwx_dma_contig_alloc(bus_dma_tag_t, struct iwx_dma_info *d, size_t sz, int) {
        d->vaddr = std::calloc(1, sz ? sz : 64);
        d->paddr = 0x1000;
        d->size = sz;
        return d->vaddr ? 0 : ENOMEM;
    }
    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, int g, int c) {
        return (g == IWX_LONG_GROUP && c == IWX_ADD_STA) ? 12 : IWX_FW_CMD_VER_UNKNOWN;
    }
    int iwx_send_cmd_pdu(struct iwx_softc *, uint32_t, uint32_t, uint16_t, const void *) { return 0; }
    int iwx_flush_sta(struct iwx_softc *, struct iwx_node *) { return rm_sta_flush_err; }
    int iwx_rm_sta_cmd(struct iwx_softc *, struct iwx_node *) { return rm_sta_cmd_err; }
    void iwx_clear_sta_keys(struct iwx_softc *, struct iwx_node *) { events.push_back("clear-sta-keys"); }
    int iwx_sta_rx_agg(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int) { return 0; }
    int iwx_mimo_enabled(struct iwx_softc *) { return 0; }
    void iwx_reset_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) {
        events.push_back("ring-reset:" + std::to_string(r->qid));
        r->queued = 0; r->cur = 0; r->tail = 0;
    }
    void iwx_clear_oactive(struct iwx_softc *, struct iwx_tx_ring *) { events.push_back("clear-oactive"); }
    void iwx_free_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) {
        events.push_back("ring-free:" + std::to_string(r->qid));
        std::free(r->desc_dma.vaddr); r->desc_dma.vaddr = nullptr;
        std::free(r->bc_tbl.vaddr); r->bc_tbl.vaddr = nullptr;
        std::free(r->cmd_dma.vaddr); r->cmd_dma.vaddr = nullptr;
        std::free(r->data_dma.vaddr); r->data_dma.vaddr = nullptr;
        std::free(r->data); r->data = nullptr;
        r->qid = IWX_INVALID_QUEUE; r->ring_count = 0;
    }
    size_t iwx_rx_packet_payload_len(struct iwx_rx_packet *pkt) {
        return pkt ? pkt->payload_len : 0;
    }
    void iwx_free_resp(struct iwx_softc *, struct iwx_host_cmd *h) {
        if (h->resp_pkt) {
            std::free(h->resp_pkt);
            h->resp_pkt = nullptr;
        }
    }
    void iwx_ampdu_txq_advance(struct iwx_softc *, struct iwx_tx_ring *ring, int idx) {
        events.push_back("advance:" + std::to_string(ring->qid) + ":" + std::to_string(idx));
        ring->tail = idx;
    }
    int iwx_tvqm_enable_txq(struct iwx_softc *sc, int tid, int ssn, uint32_t size,
                            int stationId = IWX_STATION_ID, const CoexBaQueueOwner *owner = nullptr) {
        if (use_real_enable_txq)
            return iwx_tvqm_enable_txq_real(sc, tid, ssn, size, stationId, owner);
        events.push_back("tvqm-alloc:" + std::to_string(tid));
        if (bump_gen_in_alloc) { sc->sc_generation++; return -ENXIO; }
        if (alloc_ret_qid < 0) return alloc_ret_qid;
        if (sc->txq[alloc_ret_qid].qid != IWX_INVALID_QUEUE || sc->txq[alloc_ret_qid].ring_count != 0)
            return -EBUSY;
        sc->txq[alloc_ret_qid].qid = alloc_ret_qid;
        sc->txq[alloc_ret_qid].ring_count = 256;
        sc->txq[alloc_ret_qid].cur = 17;
        return alloc_ret_qid;
    }
    int iwx_tvqm_enable_txq_real(struct iwx_softc *, int, int, uint32_t, int = IWX_STATION_ID, const CoexBaQueueOwner * = nullptr);
    int iwx_send_cmd(struct iwx_softc *sc, struct iwx_host_cmd *h) {
        if (h->id == IWX_TXPATH_FLUSH) {
            const auto *f = static_cast<const iwx_tx_path_flush_cmd *>(h->data[0]);
            char buf[48];
            snprintf(buf, sizeof(buf), "flush:%u:0x%04x", f->sta_id, le16toh(f->tid_mask));
            events.push_back(buf);
            if (bump_gen_in_flush) sc->sc_generation++;
            if (set_hw_err_in_flush) sc->sc_flags |= IWX_FLAG_HW_ERR;
            if (flush_err) return flush_err;
            auto *pkt = static_cast<iwx_rx_packet *>(std::calloc(1, sizeof(iwx_rx_packet)));
            if (flush_advance_report) {
                pkt->payload_len = sizeof(iwx_tx_path_flush_cmd_rsp);
                auto *rsp = reinterpret_cast<iwx_tx_path_flush_cmd_rsp *>(pkt->data);
                rsp->sta_id = htole16(uint16_t(f->sta_id));
                rsp->num_flushed_queues = htole16(1);
                rsp->queues[0].tid = htole16(flush_report_tid);
                rsp->queues[0].queue_num = htole16(flush_report_qid);
                rsp->queues[0].read_after_flush = htole16(flush_report_read_after);
            } else {
                pkt->payload_len = 0;
            }
            h->resp_pkt = pkt;
            return 0;
        }
        if (h->id == IWX_SCD_QUEUE_CFG) {
            const auto *c = static_cast<const iwx_tx_queue_cfg_cmd *>(h->data[0]);
            if (c->flags & IWX_TX_QUEUE_CFG_ENABLE_QUEUE) {
                events.push_back("scd-enable:" + std::to_string(c->tid));
                auto *pkt = static_cast<iwx_rx_packet *>(std::calloc(1, sizeof(iwx_rx_packet)));
                pkt->payload_len = sizeof(iwx_tx_queue_cfg_rsp);
                auto *rsp = reinterpret_cast<iwx_tx_queue_cfg_rsp *>(pkt->data);
                rsp->queue_number = htole16(uint16_t(enable_fw_qid));
                rsp->write_pointer = htole16(17);
                h->resp_pkt = pkt;
                return 0;
            }
            events.push_back("scd-disable:" + std::to_string(c->tid) + ":flags=" + std::to_string(c->flags));
            if (bump_gen_in_disable) sc->sc_generation++;
            if (set_hw_err_in_disable) sc->sc_flags |= IWX_FLAG_HW_ERR;
            if (disable_cmd_err) return disable_cmd_err;
            if (!disable_null_resp) {
                auto *pkt = static_cast<iwx_rx_packet *>(std::calloc(1, sizeof(iwx_rx_packet)));
                pkt->hdr.group_id = disable_cmd_failed_msk ? IWX_CMD_FAILED_MSK : 0;
                pkt->payload_len = disable_resp_payload_len;
                h->resp_pkt = pkt;
            }
            return 0;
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
        if (during_add_sta) { auto f = during_add_sta; during_add_sta = nullptr; f(sc); }
        *status = add_sta_status;
        return add_sta_err;
    }

    int iwx_drain_sta(struct iwx_softc *, struct iwx_node *, int drain) {
        events.push_back(std::string("drain:") + (drain ? "1" : "0"));
        return 0;
    }
    int iwx_flush_sta_tids(struct iwx_softc *, int, uint16_t);
    int iwx_disable_mgmt_queue(struct iwx_softc *) { return 0; }
    int iwx_disable_txq(struct iwx_softc *, int, int, uint8_t) { return 0; }
    int awdlRxBaDropAll(struct iwx_softc *, uint8_t, uint8_t) { return 0; }
    int iwx_tvqm_alloc_txq(struct iwx_softc *, int, int);
    void iwx_tvqm_disable_txq(struct iwx_softc *, int, int, int, uint64_t);
    static void iwx_ba_lock_retry_timeout(void *);
    static void iwx_ba_task(void *);
    static void iwx_ampdu_tx_stop(struct ieee80211com *, struct ieee80211_node *, uint8_t);
    int iwx_add_sta_cmd(struct iwx_softc *, struct iwx_node *, int);
    int iwx_rm_sta(struct iwx_softc *, struct iwx_node *);

    void reset_in_stop(struct iwx_softc *sc) {
        int i;
        // STOP_RECLAIM_BLOCK
    }
};

// FLUSH_FN
// ALLOC_TXQ_FN
// ENABLE_TXQ_FN
// DISABLE_TXQ_FN
// BA_LOCK_RETRY_FN
// BA_TASK_FN
// AMPDU_STOP_FN
// ADD_STA_FN
// RM_STA_FN

static uint32_t eval_ssn(int device_family, uint32_t raw_ssn) {
    struct { int sc_device_family; } s = { device_family }, *sc = &s;
    uint32_t ssn = 0;
    struct { uint16_t frame_count; uint32_t status; } resp = { 1, 0 };
    uint32_t tail = raw_ssn;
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
    nic_lock_ok = true;
    flush_err = 0;
    flush_advance_report = false;
    flush_report_tid = 0;
    flush_report_qid = 0;
    flush_report_read_after = 0;
    disable_cmd_err = 0;
    disable_null_resp = false;
    disable_cmd_failed_msk = false;
    disable_resp_payload_len = sizeof(iwx_tx_queue_cfg_rsp);
    bump_gen_in_alloc = false;
    bump_gen_in_add_sta = false;
    bump_gen_in_flush = false;
    bump_gen_in_disable = false;
    set_hw_err_in_flush = false;
    set_hw_err_in_disable = false;
    drop_sta_active_in_add_sta = false;
    during_add_sta = nullptr;
    drv.com = iwx_softc{};
    node = iwx_node{};
    drv.com.sc_ic.ic_if.if_softc = &drv.com;
    drv.com.sc_ic.ic_softc = &drv.com;
    drv.com.sc_ic.ic_bss = &node.in_ni;
    for (int i = 0; i < IWX_MAX_TID_COUNT; i++) drv.com.ba_tx.stop_qid[i] = IWX_INVALID_QUEUE;
    for (int i = 0; i < IWX_MAX_TVQM_QUEUES; i++) {
        drv.com.sc_tvqm_q_state[i] = IWX_TXQ_FREE;
        drv.com.sc_tvqm_q_tid[i] = -1;
        drv.com.sc_tvqm_q_gen[i] = 0;
    }
}

static bool hasEvent(const std::string &prefix) {
    for (const auto &e : events) {
        if (e.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

static size_t idxOf(const std::string &prefix) {
    for (size_t i = 0; i < events.size(); ++i) {
        if (events[i].rfind(prefix, 0) == 0) return i;
    }
    assert(false && "missing expected event");
    return 0;
}

static void startTid(ItlIwx &drv, iwx_node &node, int tid, int qid) {
    alloc_ret_qid = qid;
    drv.com.ba_tx.start_tidmask = (1U << tid);
    node.in_ni.ni_tx_ba[tid].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_data[tid].qid == qid);
    assert(drv.com.sc_tvqm_q_state[qid] == IWX_TXQ_ACTIVE);
    assert(drv.com.sc_tvqm_q_tid[qid] == tid);
    assert(drv.com.sc_tvqm_q_gen[qid] == drv.com.sc_generation);
    assert((drv.com.sc_tid_disable_tx & (1U << tid)) == 0);
    assert(node.in_ni.ni_tx_ba[tid].ba_state == IEEE80211_BA_AGREED);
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
    assert(drv.com.sc_tid_disable_tx_desired == 0xffff);
    assert(add_sta_history.back().tid_disable_tx == 0xffff);
    drv.com.sc_tid_disable_tx = 0xfffe; // TID 0 enabled
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 1) == 0);
    assert(add_sta_history.back().tid_disable_tx == 0xfffe);

    // 2. All 7 fault modes across all 8 TIDs (0..7)
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid) {
        const int q = 3 + tid;

        // Mode 0: Happy path start + stop
        initTest(drv, node);
        startTid(drv, node, tid, q);
        events.clear();
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
        assert(drv.com.sc_tid_data[tid].qid == IWX_INVALID_QUEUE);
        assert((drv.com.sc_tid_disable_tx_desired & (1U << tid)) != 0);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_STOP_PENDING);
        assert(drv.com.ba_tx.stop_tidmask == (1U << tid));
        assert(drv.com.ba_tx.stop_qid[tid] == q);
        assert(idxOf("add-task:ba") == 0);
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.sc_tid_disable_tx == 0xffff);
        assert(drv.com.ba_tx.stop_tidmask == 0);
        assert(drv.com.ba_tx.stop_qid[tid] == IWX_INVALID_QUEUE);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_FREE);
        assert(drv.com.sc_tvqm_q_tid[q] == -1);
        assert(drv.com.txq[q].qid == IWX_INVALID_QUEUE);
        assert(drv.com.sc_nic_locks == 0);
        assert(idxOf("add-sta:mod=1:mask=0x2:dis=0xffff") < idxOf("flush:0:"));
        assert(idxOf("flush:0:") < idxOf("scd-disable:"));
        assert(idxOf("scd-disable:") < idxOf("ring-free:"));

        // Mode 1: Lock failure retains stop_tidmask & stop_qid, schedules retry, leaves sc_tid_disable_tx untouched
        initTest(drv, node);
        startTid(drv, node, tid, q);
        events.clear();
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
        events.clear();
        nic_lock_ok = false;
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.ba_tx.stop_tidmask == (1U << tid));
        assert(drv.com.ba_tx.stop_qid[tid] == q);
        assert((drv.com.sc_tid_disable_tx & (1U << tid)) == 0);
        assert(drv.com.txq[q].qid == q);
        assert(hasEvent("add-task:ba"));
        assert(!hasEvent("add-sta") && !hasEvent("ring-free"));
        assert(drv.com.sc_nic_locks == 0);
        // Retry once lock recovers
        nic_lock_ok = true;
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.ba_tx.stop_tidmask == 0);
        assert(drv.com.sc_tid_disable_tx == 0xffff);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_FREE);

        // Mode 2: Flush timeout quarantines without freeing ring, blocks reuse until iwx_stop
        initTest(drv, node);
        startTid(drv, node, tid, q);
        events.clear();
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
        flush_err = ETIMEDOUT;
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.sc_tid_disable_tx == 0xffff);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_QUARANTINED);
        assert(drv.com.txq[q].qid == q);
        assert(!hasEvent("scd-disable") && !hasEvent("ring-free"));
        assert(drv.com.sc_nic_locks == 0);
        // Reuse of quarantined queue q must be refused
        alloc_ret_qid = q;
        assert(drv.iwx_tvqm_alloc_txq(&drv.com, tid, 0) < 0);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_QUARANTINED);
        assert(drv.com.txq[q].qid == q);
        // iwx_stop reclaims quarantined ring safely after halting DMA
        drv.reset_in_stop(&drv.com);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_FREE);
        assert(drv.com.txq[q].qid == IWX_INVALID_QUEUE);

        // Mode 3: Disable timeout / CMD_FAILED_MSK / empty resp / null resp all quarantine without free
        for (int sub = 0; sub < 4; ++sub) {
            initTest(drv, node);
            startTid(drv, node, tid, q);
            events.clear();
            ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
            if (sub == 0) disable_cmd_err = ETIMEDOUT;
            else if (sub == 1) disable_cmd_failed_msk = true;
            else if (sub == 2) disable_resp_payload_len = 0;
            else disable_null_resp = true;
            ItlIwx::iwx_ba_task(&drv.com);
            assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_QUARANTINED);
            assert(drv.com.txq[q].qid == q);
            assert(!hasEvent("ring-free"));
            assert(drv.com.sc_nic_locks == 0);
            drv.reset_in_stop(&drv.com);
            assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_FREE);
        }

        // Mode 4: ADD_STA rejection preserves confirmed sc_tid_disable_tx and quarantines without free
        initTest(drv, node);
        startTid(drv, node, tid, q);
        events.clear();
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
        add_sta_status = 0x04;
        ItlIwx::iwx_ba_task(&drv.com);
        assert((drv.com.sc_tid_disable_tx & (1U << tid)) == 0); // confirmed NOT updated!
        assert((drv.com.sc_tid_disable_tx_desired & (1U << tid)) != 0);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_QUARANTINED);
        assert(drv.com.txq[q].qid == q);
        assert(drv.com.ba_tx.stop_tidmask == 0);
        assert(!hasEvent("scd-disable") && !hasEvent("ring-free"));
        assert(drv.com.sc_nic_locks == 0);

        // Mode 5: HW_ERR quarantines without immediate ring free
        initTest(drv, node);
        startTid(drv, node, tid, q);
        events.clear();
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
        drv.com.sc_flags |= IWX_FLAG_HW_ERR;
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_QUARANTINED);
        assert(drv.com.txq[q].qid == q);
        assert(drv.com.ba_tx.stop_tidmask == 0);
        assert(!hasEvent("add-sta") && !hasEvent("ring-free"));
        assert(drv.com.sc_nic_locks == 0);
        drv.reset_in_stop(&drv.com);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_FREE);

        // Mode 6: Generation change mid-sleep avoids touching new FW / new generation's ring
        initTest(drv, node);
        startTid(drv, node, tid, q);
        events.clear();
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
        bump_gen_in_flush = true;
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.txq[q].qid == q);
        assert(!hasEvent("scd-disable") && !hasEvent("ring-free"));
        assert(drv.com.sc_nic_locks == 0);
    }

    // 3. Batch lock failure across all 8 TIDs retains all 8 pending stops, then drains cleanly
    initTest(drv, node);
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid)
        startTid(drv, node, tid, 3 + tid);
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid)
        ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
    assert(drv.com.ba_tx.stop_tidmask == 0xff);
    nic_lock_ok = false;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.ba_tx.stop_tidmask == 0xff);
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid) {
        assert(drv.com.ba_tx.stop_qid[tid] == 3 + tid);
        assert(drv.com.txq[3 + tid].qid == 3 + tid);
    }
    assert(drv.com.sc_tid_disable_tx == 0xff00);
    nic_lock_ok = true;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.ba_tx.stop_tidmask == 0);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid)
        assert(drv.com.sc_tvqm_q_state[3 + tid] == IWX_TXQ_FREE);

    // 4. iwx_flush_sta_tids matches sc_tvqm_q_tid after sc_tid_data[tid].qid is revoked!
    initTest(drv, node);
    startTid(drv, node, 5, 9);
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 5);
    assert(drv.com.sc_tid_data[5].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tvqm_q_tid[9] == 5);
    assert(drv.com.sc_tvqm_q_state[9] == IWX_TXQ_STOP_PENDING);
    events.clear();
    flush_advance_report = true;
    flush_report_tid = 5;
    flush_report_qid = 9;
    flush_report_read_after = 42;
    assert(drv.iwx_flush_sta_tids(&drv.com, IWX_STATION_ID, 1U << 5) == 0);
    assert(hasEvent("advance:9:42"));

    // 5. Start-path ADD_STA failure rolls back TVQM queue cleanly (or quarantines on disable failure)
    initTest(drv, node);
    add_sta_status = 0x04;
    drv.com.ba_tx.start_tidmask = (1U << 1);
    node.in_ni.ni_tx_ba[1].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_data[1].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(node.in_ni.ni_tx_ba[1].ba_state == IEEE80211_BA_INIT);
    assert(drv.com.txq[3].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_FREE);
    assert(drv.com.sc_nic_locks == 0);
    assert(idxOf("scd-disable:1:flags=0") < idxOf("addba-refuse:1"));
    assert(!hasEvent("addba-accept"));

    // Start-path ADD_STA failure + SCD_QUEUE_CFG failure -> quarantined without freeing ring
    initTest(drv, node);
    add_sta_status = 0x04;
    disable_cmd_failed_msk = true;
    drv.com.ba_tx.start_tidmask = (1U << 1);
    node.in_ni.ni_tx_ba[1].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_QUARANTINED);
    assert(drv.com.txq[3].qid == 3);
    assert(!hasEvent("ring-free"));
    assert(drv.com.sc_nic_locks == 0);

    // 6. sc_generation mismatch mid-sleep (during alloc and during ADD_STA) aborts cleanly
    initTest(drv, node);
    bump_gen_in_alloc = true;
    drv.com.ba_tx.start_tidmask = (1U << 0);
    node.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_nic_locks == 0);
    assert(!hasEvent("addba-accept"));

    initTest(drv, node);
    bump_gen_in_add_sta = true;
    drv.com.ba_tx.start_tidmask = (1U << 0);
    node.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(drv.com.sc_nic_locks == 0);
    assert(!hasEvent("addba-accept") && !hasEvent("scd-disable"));

    // 7. IWX_FLAG_STA_ACTIVE cleared mid-sleep quarantines ring (never frees while FW active) and refuses BA
    initTest(drv, node);
    drop_sta_active_in_add_sta = true;
    drv.com.ba_tx.start_tidmask = (1U << 4);
    node.in_ni.ni_tx_ba[4].ba_state = IEEE80211_BA_REQUESTED;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tid_data[4].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tid_disable_tx == 0xffff);
    assert(node.in_ni.ni_tx_ba[4].ba_state == IEEE80211_BA_INIT);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_QUARANTINED);
    assert(drv.com.txq[3].qid == 3);
    assert(!hasEvent("ring-free"));
    assert(drv.com.sc_nic_locks == 0);
    assert(idxOf("addba-refuse:4") > 0);

    // 8. Gen2/22000+ SSN mask keeps 0xffff, pre-22000 masks 0xfff (P2-14).
    assert(eval_ssn(IWX_DEVICE_FAMILY_AX210, 0x12345) == 0x2345);
    assert(eval_ssn(IWX_DEVICE_FAMILY_AX210, 0xfedc) == 0xfedc);
    assert(eval_ssn(IWX_DEVICE_FAMILY_22000, 0xfedc) == 0xfedc);
    assert(eval_ssn(IWX_DEVICE_FAMILY_22000 - 1, 0xfedc) == 0xedc);

    // 9. P1-1: Production iwx_rm_sta releases ACTIVE/STOP_PENDING/FLUSHING/DISABLING/RELEASED queues
    //    while preserving QUARANTINED; subsequent iwx_tvqm_alloc_txq via real iwx_tvqm_enable_txq succeeds.
    initTest(drv, node);
    use_real_enable_txq = true;
    enable_fw_qid = 3;
    startTid(drv, node, 0, 3);
    drv.com.sc_tvqm_q_state[4] = IWX_TXQ_STOP_PENDING; drv.com.txq[4].qid = 4; drv.com.txq[4].ring_count = 256;
    drv.com.sc_tvqm_q_state[5] = IWX_TXQ_FLUSHING;     drv.com.txq[5].qid = 5; drv.com.txq[5].ring_count = 256;
    drv.com.sc_tvqm_q_state[6] = IWX_TXQ_DISABLING;    drv.com.txq[6].qid = 6; drv.com.txq[6].ring_count = 256;
    drv.com.sc_tvqm_q_state[7] = IWX_TXQ_RELEASED;     drv.com.txq[7].qid = 7; drv.com.txq[7].ring_count = 256;
    drv.com.sc_tvqm_q_state[8] = IWX_TXQ_QUARANTINED;  drv.com.txq[8].qid = 8; drv.com.txq[8].ring_count = 256;
    events.clear();
    assert(drv.iwx_rm_sta(&drv.com, &node) == 0);
    for (int qi = 3; qi <= 7; ++qi) {
        assert(drv.com.sc_tvqm_q_state[qi] == IWX_TXQ_FREE);
        assert(drv.com.sc_tvqm_q_tid[qi] == -1);
        assert(drv.com.txq[qi].qid == IWX_INVALID_QUEUE);
    }
    assert(drv.com.sc_tvqm_q_state[8] == IWX_TXQ_QUARANTINED);
    assert(drv.com.txq[8].qid == 8);
    assert(drv.com.sc_diag.sta_tid_ba_mask == 0);
    // Reconnect and re-enable qid 3 via production iwx_tvqm_enable_txq
    drv.com.sc_generation++;
    drv.com.sc_flags |= IWX_FLAG_STA_ACTIVE;
    int re_qid = drv.iwx_tvqm_alloc_txq(&drv.com, 0, 17);
    assert(re_qid == 3);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_ACTIVE);
    assert(drv.com.txq[3].qid == 3);

    // 10. P2-6: iwx_tvqm_enable_txq checks sc_tvqm_q_state[fwqid] != FREE BEFORE overwriting txq[fwqid]
    initTest(drv, node);
    use_real_enable_txq = true;
    enable_fw_qid = 4;
    drv.com.sc_tvqm_q_state[4] = IWX_TXQ_QUARANTINED;
    drv.com.txq[4].qid = 4;
    drv.com.txq[4].ring_count = 256;
    events.clear();
    assert(drv.iwx_tvqm_enable_txq(&drv.com, 2, 0, 256) == -EBUSY);
    assert(drv.com.sc_tvqm_q_state[4] == IWX_TXQ_QUARANTINED);
    assert(drv.com.txq[4].qid == 4);
    assert(hasEvent("flush:0:0x0004"));
    use_real_enable_txq = false;

    // 11. P2-7: iwx_ba_task bounded nic_lock retry (5 retries -> quarantine + clear stop_tidmask)
    initTest(drv, node);
    startTid(drv, node, 1, 4);
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 1);
    assert(drv.com.sc_diag.sta_tid_ba_mask == 0);
    nic_lock_ok = false;
    for (int retry = 0; retry < 5; ++retry) {
        events.clear();
        ItlIwx::iwx_ba_task(&drv.com);
        assert(hasEvent("timeout-add:ba:20"));
        assert(drv.com.ba_tx.stop_tidmask == (1U << 1));
        ItlIwx::iwx_ba_lock_retry_timeout(&drv.com);
        assert(hasEvent("add-task:ba"));
    }
    events.clear();
    ItlIwx::iwx_ba_task(&drv.com);
    assert(!hasEvent("timeout-add:ba:20"));
    assert(drv.com.ba_tx.stop_tidmask == 0);
    assert(drv.com.sc_tvqm_q_state[4] == IWX_TXQ_QUARANTINED);
    assert(drv.com.ba_tx.lock_retries == 0);

    // 12. P2-12: sc_diag.sta_tid_ba_mask updated on BA start and stop
    initTest(drv, node);
    startTid(drv, node, 3, 5);
    assert(drv.com.sc_diag.sta_tid_ba_mask == (1U << 3));
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 3);
    assert(drv.com.sc_diag.sta_tid_ba_mask == 0);

    // 13. P2-13: iwx_add_sta_cmd must NOT set IWX_FLAG_STA_ACTIVE when err != 0 or status != SUCCESS
    initTest(drv, node);
    drv.com.sc_flags = 0;
    add_sta_err = ETIMEDOUT;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == ETIMEDOUT);
    assert((drv.com.sc_flags & IWX_FLAG_STA_ACTIVE) == 0);
    add_sta_err = 0;
    add_sta_status = 0x04;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == EIO);
    assert((drv.com.sc_flags & IWX_FLAG_STA_ACTIVE) == 0);
    add_sta_status = IWX_ADD_STA_SUCCESS;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0);
    assert((drv.com.sc_flags & IWX_FLAG_STA_ACTIVE) != 0);

    // 14. codex review (8600814) P0-2: a stop for a queue that is already QUARANTINED doesn't turn it back into
    //     STOP_PENDING, and the stop path doesn't close it (no flush, remove or free): it waits for the device stop.
    initTest(drv, node);
    startTid(drv, node, 2, 6);
    drv.com.sc_tvqm_q_state[6] = IWX_TXQ_QUARANTINED;
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 2);
    assert(drv.com.sc_tvqm_q_state[6] == IWX_TXQ_QUARANTINED);
    assert(drv.com.ba_tx.stop_qid[2] == 6 && drv.com.ba_tx.stop_epoch[2] == 0);
    assert(drv.com.sc_tid_data[2].qid == IWX_INVALID_QUEUE);
    events.clear();
    ItlIwx::iwx_ba_task(&drv.com);
    assert(hasEvent("add-sta:mod=1:mask=0x2:dis=0xffff"));              // the TID is still turned off
    assert(!hasEvent("flush:") && !hasEvent("scd-disable:") && !hasEvent("ring-free:"));
    assert(drv.com.sc_tvqm_q_state[6] == IWX_TXQ_QUARANTINED && drv.com.txq[6].qid == 6);
    assert(drv.com.ba_tx.stop_tidmask == 0 && drv.com.ba_tx.stop_epoch[2] == 0);

    // 15. P1-3: the stop path's own quarantine (here HW_ERR) applies only to the allocation it was handed: a queue
    //     given again (same QID and TID, same generation) between iwx_ampdu_tx_stop and the task is left alone.
    initTest(drv, node);
    startTid(drv, node, 1, 4);
    const uint64_t handed = drv.com.sc_tvqm_q_epoch[4];
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 1);
    assert(drv.com.ba_tx.stop_epoch[1] == handed && drv.com.sc_tvqm_q_state[4] == IWX_TXQ_STOP_PENDING);
    drv.com.sc_tvqm_q_state[4] = IWX_TXQ_ACTIVE;                          // closed and given again meanwhile
    drv.com.sc_tvqm_q_epoch[4] = ++drv.com.sc_tvqm_alloc_seq;
    drv.com.sc_flags |= IWX_FLAG_HW_ERR;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tvqm_q_state[4] == IWX_TXQ_ACTIVE && drv.com.sc_tvqm_q_epoch[4] != handed);
    assert(drv.com.ba_tx.stop_tidmask == 0 && drv.com.ba_tx.stop_epoch[1] == 0);
    drv.com.sc_flags &= ~IWX_FLAG_HW_ERR;
    //     ... the same when the other allocation is itself STOP_PENDING: only the number tells them apart.
    initTest(drv, node);
    startTid(drv, node, 1, 4);
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 1);
    drv.com.sc_tvqm_q_epoch[4] = ++drv.com.sc_tvqm_alloc_seq;
    drv.com.sc_flags |= IWX_FLAG_HW_ERR;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tvqm_q_state[4] == IWX_TXQ_STOP_PENDING);
    drv.com.sc_flags &= ~IWX_FLAG_HW_ERR;
    //     ... and its own allocation is quarantined as before.
    initTest(drv, node);
    startTid(drv, node, 1, 4);
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 1);
    drv.com.sc_flags |= IWX_FLAG_HW_ERR;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tvqm_q_state[4] == IWX_TXQ_QUARANTINED);
    drv.com.sc_flags &= ~IWX_FLAG_HW_ERR;

    // 15b. The stop is taken over while its ADD_STA(tid_disable_tx) waits: the station removed (which clears the
    //      hand-over) and a new agreement on the TID stopped again. The new hand-over is left for the next run, its
    //      queue STOP_PENDING; nothing of the old one is written.
    initTest(drv, node);
    startTid(drv, node, 2, 6);
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 2);
    during_add_sta = [](struct iwx_softc *s) {
        s->ba_tx.stop_epoch[2] = 0;                                     // iwx_rm_sta cleared it and freed queue 6
        s->sc_tvqm_q_state[6] = IWX_TXQ_FREE;
        s->sc_tvqm_q_epoch[6] = 0;
        s->sc_tvqm_q_state[7] = IWX_TXQ_STOP_PENDING;                   // a new agreement's queue, stopped again
        s->sc_tvqm_q_tid[7] = 2;
        s->sc_tvqm_q_gen[7] = s->sc_generation;
        s->sc_tvqm_q_epoch[7] = ++s->sc_tvqm_alloc_seq;
        s->ba_tx.stop_qid[2] = 7;
        s->ba_tx.stop_epoch[2] = s->sc_tvqm_q_epoch[7];
        s->ba_tx.stop_tidmask |= 1U << 2;
    };
    {
        const uint16_t disableBefore = drv.com.sc_tid_disable_tx;
        events.clear();
        ItlIwx::iwx_ba_task(&drv.com);
        assert(drv.com.ba_tx.stop_tidmask == (1U << 2) && drv.com.ba_tx.stop_qid[2] == 7);
        assert(drv.com.ba_tx.stop_epoch[2] == drv.com.sc_tvqm_q_epoch[7] && drv.com.sc_tvqm_q_state[7] == IWX_TXQ_STOP_PENDING);
        assert(!hasEvent("flush:") && !hasEvent("scd-disable:"));
        assert(drv.com.sc_tid_disable_tx == disableBefore);
        assert(drv.com.sc_nic_locks == 0);
    }
    //      ... and the same hand-over with the station removed and added again meanwhile: the answer was about the
    //      old station, so the stop fails (its own queue quarantined, the hand-over cleared).
    initTest(drv, node);
    startTid(drv, node, 2, 6);
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 2);
    during_add_sta = [](struct iwx_softc *s) { s->sc_sta_epoch += 2; };
    events.clear();
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.ba_tx.stop_tidmask == 0 && drv.com.ba_tx.stop_epoch[2] == 0);
    assert(drv.com.sc_tvqm_q_state[6] == IWX_TXQ_QUARANTINED && !hasEvent("flush:"));

    // 16. Every allocation gets its own number; a station ADD (not a modify) or REMOVE moves the station's.
    initTest(drv, node);
    startTid(drv, node, 0, 3);
    const uint64_t a1 = drv.com.sc_tvqm_q_epoch[3];
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, 0);
    ItlIwx::iwx_ba_task(&drv.com);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_FREE && drv.com.sc_tvqm_q_epoch[3] == 0);
    node.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_INIT;
    startTid(drv, node, 0, 3);
    assert(drv.com.sc_tvqm_q_epoch[3] != 0 && drv.com.sc_tvqm_q_epoch[3] != a1);
    {
        const uint32_t s0 = drv.com.sc_sta_epoch;
        assert(drv.iwx_add_sta_cmd(&drv.com, &node, 1) == 0 && drv.com.sc_sta_epoch == s0);
        drv.com.sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0 && drv.com.sc_sta_epoch != s0);
    }

    std::puts("Station tid_disable_tx BA lifecycle, DMA ownership/quarantine (7 modes x 8 TIDs), P1-1 reconnect, P2-6/7/12/13/14, and P0 guardrails: passed");
    return 0;
}
"""

tvqm_enable_fn = tvqm_enable_raw_fn.replace(
    "int ItlIwx::\niwx_tvqm_enable_txq(",
    "int ItlIwx::\niwx_tvqm_enable_txq_real(",
)

program = (
    program.replace("// FLUSH_FN", flush_fn)
    .replace("// ALLOC_TXQ_FN", tvqm_alloc_fn)
    .replace("// ENABLE_TXQ_FN", tvqm_enable_fn)
    .replace("// DISABLE_TXQ_FN", disable_txq_fn)
    .replace("// BA_LOCK_RETRY_FN", ba_lock_retry_fn)
    .replace("// BA_TASK_FN", ba_task_fn)
    .replace("// AMPDU_STOP_FN", ampdu_stop_fn)
    .replace("// ADD_STA_FN", add_sta_fn)
    .replace("// RM_STA_FN", rm_sta_fn)
    .replace("// STOP_RECLAIM_BLOCK", stop_reclaim_block)
    .replace("// SSN_BLOCK", ssn_block)
)

with tempfile.TemporaryDirectory(prefix="forbiddenitlwm-ba-tid-") as directory:
    src = Path(directory) / "test.cpp"
    src.write_text(program)
    out = Path(directory) / "test"
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-DIWX_TEST_BA_EXTENDED=1", "-fsanitize=address,undefined", str(src), "-o", str(out)],
        check=True,
    )
    subprocess.run([str(out)], check=True)
