#!/usr/bin/env python3
"""The station's TID queues on TLC-offload firmware: one queue per TID for the station's life, no ADD_STA.

Extracts the production iwx_ba_task, iwx_ampdu_tx_start/stop, iwx_tid_live_queue, iwx_tvqm_alloc_txq,
iwx_tvqm_enable_txq, iwx_add_sta_cmd, iwx_rm_sta, iwx_flush_sta_tids, iwx_stop's queue reclaim, iwx_tx's queue
choice and iwx_rx_tx_cmd's SSN mask from itlwm/hal_iwx/ItlIwx.cpp, and runs them under ASan/UBSan:

- a send agreement only takes a queue (OpenBSD's "Simply enable the queue"); its end and its start again send
  nothing (API 77 asserted on ADD_STA TID_DISABLE_TX, the 2026-12-15 boot loop);
- a queue taken again keeps the TID's sequence numbers running (codex: 300 became 44), and every QoS frame of a TID
  with a queue goes to it, so its numbers and the queue's write pointer stay equal modulo 4096 (255->256, 4095->0,
  100 stop/start rounds, 8 TIDs at once);
- the traffic is net80211's own: the frames come from the real ieee80211_encap code (itl80211/openbsd/net80211/
  ieee80211_output.c), QoS data only while the TID's agreement holds and plain data (the station's one counter, the
  default queue) otherwise. After a DELBA the TID's frames turn plain and leave its queue's pending frames alone; after
  the next agreement the queue's numbers go on behind them, and every frame is reported once, in order; each sequence
  space stays on one queue, so only frames of different spaces can pass each other (codex review 3, P1);
- only a request net80211 still waits for is answered, and the station's removal while a queue is being added
  quarantines it (codex P1-1, P1-4).
"""
from pathlib import Path
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
# ITL_IWX_SOURCE: a changed copy, for mutation checks.
source = Path(os.environ.get("ITL_IWX_SOURCE", root / "itlwm/hal_iwx/ItlIwx.cpp")).read_text()


def extract_fn(signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (source[i] == "{") - (source[i] == "}")
        i += 1
    return source[start:i]


def code_only(text: str) -> str:
    # Drops comments (the guards are about what the code does, not what its comments cite).
    out, i = [], 0
    while i < len(text):
        if text.startswith("//", i):
            i = text.find("\n", i)
            i = len(text) if i < 0 else i
        elif text.startswith("/*", i):
            i = text.index("*/", i) + 2
        elif text[i] == '"':
            j = i + 1
            while text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


# Guardrails on the source.
tx_fn = extract_fn("int ItlIwx::\niwx_tx(")
assert "ring->cur = (ring->cur + 1) % getTxQueueSize();" in tx_fn, "P0 guardrail violated in iwx_tx"
assert "% ring->ring_count" not in tx_fn, "P0 guardrail violated: ring->cur uses ring_count"
route_start = tx_fn.index("    /* Put QoS frames on the data queue which maps to their TID. */")
route_end = tx_fn.index("    // In every build (audit HL01 / S02)", route_start)
route_block = tx_fn[route_start:route_end]
assert "iwx_tid_live_queue(sc, tid)" in route_block and "ni == ic->ic_bss" in route_block
assert "ba_state" not in code_only(route_block), "a TID's frames go to its queue whatever net80211's agreement state"

tvqm_enable_fn = extract_fn("int ItlIwx::\niwx_tvqm_enable_txq(")
assert "wr_idx >= getTxQueueSize()" in tvqm_enable_fn, "P0 guardrail violated in iwx_tvqm_enable_txq"
assert "wr_idx >= ring->ring_count" not in tvqm_enable_fn, "P0 guardrail violated: wr_idx uses ring_count"
assert "sc->txq[fwqid].qid != IWX_INVALID_QUEUE" in tvqm_enable_fn, "iwx_tvqm_enable_txq must refuse a queue in use"

live_fn = extract_fn("static int iwx_tid_live_queue(const struct iwx_softc *sc, int tid)\n{")
tvqm_alloc_fn = extract_fn("int ItlIwx::\niwx_tvqm_alloc_txq(")
ba_task_fn = extract_fn("void ItlIwx::\niwx_ba_task(")
ampdu_start_fn = extract_fn("int ItlIwx::\niwx_ampdu_tx_start(")
ampdu_stop_fn = extract_fn("void ItlIwx::\niwx_ampdu_tx_stop(")
add_sta_fn = extract_fn("int ItlIwx::\niwx_add_sta_cmd(")
rm_sta_fn = extract_fn("int ItlIwx::\niwx_rm_sta(")
flush_fn = extract_fn("int ItlIwx::\niwx_flush_sta_tids(")

# No ADD_STA on a send agreement's start or end, on any firmware (TLC offload runs them).
for name, body in (("iwx_ba_task", ba_task_fn), ("iwx_ampdu_tx_start", ampdu_start_fn),
                   ("iwx_ampdu_tx_stop", ampdu_stop_fn)):
    for banned in ("IWX_ADD_STA", "STA_MODIFY_TID_DISABLE_TX", "sc_tid_disable_tx", "iwx_add_sta_cmd"):
        assert banned not in code_only(body), f"{name} must not touch {banned}"
for banned in ("iwx_disable_txq", "iwx_flush", "iwx_free_tx_ring", "iwx_add_task", "IWX_TXQ_"):
    assert banned not in code_only(ampdu_stop_fn), f"iwx_ampdu_tx_stop must leave the TID's queue alone ({banned})"
assert "ba->ba_winstart = ni->ni_qos_txseqs[tid] & 0xfff;" in ba_task_fn
assert "ni->ni_qos_txseqs[tid] = sc->txq[qid].cur & 0xfff;" in ba_task_fn
assert "IWX_AGG_SSN_TO_TXQ_IDX(ring->cur, ring->ring_count);\n" not in code_only(ba_task_fn)
assert "IEEE80211_BA_REQUESTED" in ba_task_fn

# net80211's header and number for a data frame (ieee80211_encap): the traffic the tests send.
net80211_output = Path(os.environ.get("ITL_NET80211_OUTPUT",
                                      root / "itl80211/openbsd/net80211/ieee80211_output.c")).read_text()
encap_at = net80211_output.index("\nieee80211_encap(struct _ifnet *ifp, mbuf_t m, struct ieee80211_node **pni)")
encap_qos_start = net80211_output.index("    if ((ic->ic_flags & IEEE80211_F_QOS) &&", encap_at)
encap_qos_end = net80211_output.index("    mbuf_adj(m, sizeof(struct ether_header) - LLC_SNAPFRAMELEN);", encap_qos_start)
encap_qos_block = net80211_output[encap_qos_start:encap_qos_end]
encap_seq_start = net80211_output.index("    if (addqos) {", encap_qos_end)
encap_seq_end = net80211_output.index("    switch (ic->ic_opmode) {", encap_seq_start)
encap_seq_block = net80211_output[encap_seq_start:encap_seq_end]
assert "ni->ni_tx_ba[tid]" in encap_qos_block and "addqos" in encap_qos_block
assert "ni->ni_qos_txseqs[tid]" in encap_seq_block and "ni->ni_txseq" in encap_seq_block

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
#include <arpa/inet.h>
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
static void ieee80211_delba_request(struct ieee80211com *, struct ieee80211_node *, int, int, int) {}
static bool awdlBaStationAdded = false;
static int awdlBaGeneration = 0;
static size_t awdlBaResponseLength = 0;
static bool awdlBaPeerAccepted = false;
static bool awdlBaFilterOff = false;
enum { kBaTxOff = 0 };
static int awdlBaTxState = kBaTxOff;
static int awdlBaTxQueue = -1;
static uint32_t awdlBaTids;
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
static void itlFwNoteRestart(unsigned s, bool = false) { if (s < 16) ++g_test_restarts[s]; }
static taskq g_systq;
static taskq *systq = &g_systq;

// What ItlIwx.cpp keeps beside the softc for these paths.
static uint64_t g_now_us = 1000000;
static uint64_t awdlUptimeUS() { return g_now_us; }
static bool g_txagg_paused = false;
static bool itlTxAggPaused(uint64_t) { return g_txagg_paused; }
static unsigned g_txagg_starts;
static uint64_t g_txagg_start_us;
static void itlTxAggStarted() { ++g_txagg_starts; g_txagg_start_us = g_now_us; }
static uint32_t itlTxAggPauseRefusals, itlTxAggReuses;
// Whether send aggregation is allowed (-itlwmnotxagg, a stalled TID queue: fw_degrade.cpp) is stubbed here.
static bool g_txagg_allowed = true;
static uint32_t itlTxAggPolicyRefusals;
static bool itlTxAggAllowed(const struct iwx_softc *) { return g_txagg_allowed; }
#ifndef IEEE80211_ADDBA_REQ_INTVAL_MAX
#define IEEE80211_ADDBA_REQ_INTVAL_MAX 30
#endif
static uint64_t itlTxqQuarantineSinceUS;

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
    uint16_t ni_qos_txseqs[IEEE80211_NUM_TID] = {};
    int ni_addba_req_intval[IEEE80211_NUM_TID] = {};
    uint16_t ni_txseq = 0;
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
    uint32_t ic_flags = 0x00080000 /* IEEE80211_F_QOS */ | 0x00200000 /* IEEE80211_F_RSNON */;
    uint32_t ic_caps = 0x00010000 /* IEEE80211_C_TX_AMPDU */ | 0x00040000 /* IEEE80211_C_TX_AMPDU_SETUP_IN_HW */;
    uint16_t ic_tid_noack = 0;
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

#ifndef IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT
#define IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT 110
#endif
#ifndef isset
#define isset(a, i) (((const uint8_t *)(a))[(i) / 8] & (1 << ((i) % 8)))
#define setbit(a, i) (((uint8_t *)(a))[(i) / 8] |= (1 << ((i) % 8)))
#endif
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
    uint8_t sc_enabled_capa[16] = {};   // the firmware's capability bits (only the MLD API one is read here)
    uint32_t sc_fw_key_table = 0;
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_alloc_seq = 0;
    uint32_t sc_sta_epoch = 0;
    int sc_awdl_rx_baid_gen = -1;
    uint8_t sc_awdl_rx_baid[16][8] = {};
    int sc_sf_state = IWX_SF_UNINIT;
    int sc_rx_ba_sessions = 0;
    struct iwx_diag_stats sc_diag;
};

static void itlTxqQuarantined(struct iwx_softc *sc)
{
    sc->sc_diag.txq_quarantine++;
    if (!itlTxqQuarantineSinceUS)
        itlTxqQuarantineSinceUS = g_now_us;
}

// LIVE_FN

// iwx_tx's queue choice, as written there.
struct ieee80211_frame {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
    uint8_t i_qos[2];
};
#define IEEE80211_FC0_TYPE_MASK 0x0c
#define IEEE80211_FC0_TYPE_MGT 0x00
#define IEEE80211_FC0_TYPE_DATA 0x08
#define IEEE80211_FC0_SUBTYPE_MASK 0xf0
#define IEEE80211_FC0_SUBTYPE_NODATA 0x40
#define IEEE80211_FC0_SUBTYPE_QOS 0x80
#define IEEE80211_QOS_TID 0x000f
#define IEEE80211_IS_MULTICAST(a) (*(a) & 0x01)
static bool ieee80211_has_qos(const struct ieee80211_frame *wh) {
    return (wh->i_fc[0] & (IEEE80211_FC0_TYPE_MASK | IEEE80211_FC0_SUBTYPE_QOS)) ==
        (IEEE80211_FC0_TYPE_DATA | IEEE80211_FC0_SUBTYPE_QOS);
}
static uint16_t ieee80211_get_qos(const struct ieee80211_frame *wh) {
    return uint16_t(wh->i_qos[0] | (wh->i_qos[1] << 8));
}
static int route(struct iwx_softc *sc, struct ieee80211_node *ni, struct ieee80211_frame *wh, int monitorQueue) {
    struct ieee80211com *ic = &sc->sc_ic;
    const uint8_t type = wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK;
    const uint8_t subtype = wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_MASK;
    int qid = monitorQueue >= 0 ? monitorQueue : sc->first_data_qid;
    // ROUTE_BLOCK
    (void)ic; (void)type; (void)subtype;
    return qid;
}

// ieee80211_encap's header and number for the station's data frames, as written there (ieee80211_output.c): QoS data
// only while the TID's agreement holds, numbered from the TID's counter; otherwise a plain data frame numbered from
// the station's one counter, and net80211 asks for an agreement (later, from INIT).
#define IEEE80211_F_QOS 0x00080000
#define IEEE80211_C_TX_AMPDU_SETUP_IN_RS 0x00100000
#define IEEE80211_NODE_QOS 0x0002
#define IEEE80211_QOS_ACK_POLICY_NORMAL 0x0000
#define IEEE80211_QOS_ACK_POLICY_NOACK 0x0020
#define IEEE80211_SEQ_SEQ_SHIFT 4
#define IEEE80211_FC0_VERSION_0 0x00
#define ETHERTYPE_IP 0x0800
#define ETHERTYPE_PAE 0x888e
#define ieee80211_qosframe ieee80211_frame
typedef void *mbuf_t;
static int g_classify_tid;
static int ieee80211_classify(struct ieee80211com *, mbuf_t) { return g_classify_tid; }
static int ieee80211_can_use_ampdu(struct ieee80211com *, struct ieee80211_node *) { return 1; }
static unsigned g_addba_triggers[IEEE80211_NUM_TID];
static void ieee80211_node_trigger_addba_req(struct ieee80211_node *ni, int tid) {
    if (ni->ni_tx_ba[tid].ba_state == IEEE80211_BA_INIT)
        ++g_addba_triggers[tid];
}
static ieee80211_frame encap(struct ieee80211com *ic, struct ieee80211_node *ni, int classified, uint16_t etherType) {
    struct { uint16_t ether_type; } eh = { htons(etherType) };
    mbuf_t m = nullptr;
    unsigned hdrlen = 0;
    int addqos = 0, tid = 0;
    g_classify_tid = classified;
    // ENCAP_QOS_BLOCK
    alignas(4) ieee80211_frame frame = {};
    struct ieee80211_frame *wh = &frame;
    wh->i_fc[0] = IEEE80211_FC0_VERSION_0 | IEEE80211_FC0_TYPE_DATA;
    // ENCAP_SEQ_BLOCK
    wh->i_addr1[0] = 0x02;                                     // to the AP
    (void)m; (void)hdrlen;
    return frame;
}

static std::vector<iwx_add_sta_cmd> add_sta_history;
static int alloc_ret_qid = 3;
static bool alloc_next_free = false;   // give the first free queue from 3 up
static int alloc_wr_idx = 17;          // the write pointer the firmware answers for a new queue
static int alloc_calls = 0;
static void (*during_alloc)(struct iwx_softc *) = nullptr;   // runs once while SCD_QUEUE_CONFIG waits
static void (*during_rm_sta_cmd)(struct iwx_softc *) = nullptr;
static int add_sta_err = 0;
static uint32_t add_sta_status = IWX_ADD_STA_SUCCESS;
static bool nic_lock_ok = true;
static int g_scd_ver = IWX_FW_CMD_VER_UNKNOWN;
static bool bump_gen_in_alloc = false;
static bool use_real_enable_txq = false;
static int enable_fw_qid = 3;
static int rm_sta_cmd_err = 0;
static int rm_sta_flush_err = 0;

static void ieee80211_addba_resp_accept(struct ieee80211com *ic, struct ieee80211_node *ni, uint8_t tid) {
    // As net80211 (ieee80211_input.c): agreed, and the window start becomes the TID's next sequence number.
    events.push_back("addba-accept:" + std::to_string(tid));
    ni->ni_tx_ba[tid].ba_state = IEEE80211_BA_AGREED;
    ic->ic_stats.is_ht_tx_ba_agreements++;
    ni->ni_qos_txseqs[tid] = ni->ni_tx_ba[tid].ba_winstart;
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
        if (g == IWX_LONG_GROUP && c == IWX_ADD_STA)
            return 12;
        if (g == IWX_DATA_PATH_GROUP && c == IWX_SCD_QUEUE_CONFIG_CMD)
            return uint8_t(g_scd_ver);
        return IWX_FW_CMD_VER_UNKNOWN;
    }
    int iwx_send_cmd_pdu(struct iwx_softc *, uint32_t, uint32_t, uint16_t, const void *) { return 0; }
    int iwx_flush_sta(struct iwx_softc *, struct iwx_node *) { return rm_sta_flush_err; }
    int iwx_rm_sta_cmd(struct iwx_softc *sc, struct iwx_node *) {
        events.push_back("rm-sta-cmd");
        if (during_rm_sta_cmd) { auto f = during_rm_sta_cmd; during_rm_sta_cmd = nullptr; f(sc); }
        if (!rm_sta_cmd_err) { ++sc->sc_sta_epoch; sc->sc_flags &= ~IWX_FLAG_STA_ACTIVE; }
        return rm_sta_cmd_err;
    }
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
        ++alloc_calls;
        if (bump_gen_in_alloc) { sc->sc_generation++; return -ENXIO; }
        int q = alloc_ret_qid;
        if (alloc_next_free) {
            q = -EBUSY;
            for (int i = 3; i < IWX_MAX_TVQM_QUEUES; ++i) {
                if (sc->txq[i].qid == IWX_INVALID_QUEUE && sc->txq[i].ring_count == 0 &&
                    sc->sc_tvqm_q_state[i] == IWX_TXQ_FREE) {
                    q = i;
                    break;
                }
            }
        }
        if (q < 0) return q;
        if (sc->txq[q].qid != IWX_INVALID_QUEUE || sc->txq[q].ring_count != 0)
            return -EBUSY;
        sc->txq[q].qid = q;
        sc->txq[q].ring_count = 256;
        sc->txq[q].cur = alloc_wr_idx;
        sc->txq[q].tail = alloc_wr_idx & 255;
        sc->txq[q].tid = tid;
        if (during_alloc) { auto f = during_alloc; during_alloc = nullptr; f(sc); }
        return q;
    }
    int iwx_tvqm_enable_txq_real(struct iwx_softc *, int, int, uint32_t, int = IWX_STATION_ID, const CoexBaQueueOwner * = nullptr);
    int iwx_send_cmd(struct iwx_softc *, struct iwx_host_cmd *h) {
        if (h->id == IWX_TXPATH_FLUSH) {
            const auto *f = static_cast<const iwx_tx_path_flush_cmd *>(h->data[0]);
            char buf[48];
            snprintf(buf, sizeof(buf), "flush:%u:0x%04x", f->sta_id, le16toh(f->tid_mask));
            events.push_back(buf);
            auto *pkt = static_cast<iwx_rx_packet *>(std::calloc(1, sizeof(iwx_rx_packet)));
            pkt->payload_len = 0;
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
            events.push_back("scd-disable:" + std::to_string(c->tid));
            auto *pkt = static_cast<iwx_rx_packet *>(std::calloc(1, sizeof(iwx_rx_packet)));
            pkt->payload_len = sizeof(iwx_tx_queue_cfg_rsp);
            h->resp_pkt = pkt;
            return 0;
        }
        return 0;
    }
    int iwx_send_cmd_pdu_status(struct iwx_softc *, uint32_t id, uint16_t, const void *data, uint32_t *status) {
        assert(id == IWX_ADD_STA);
        const auto *cmd = static_cast<const struct iwx_add_sta_cmd *>(data);
        add_sta_history.push_back(*cmd);
        char buf[64];
        snprintf(buf, sizeof(buf), "add-sta:mod=%u:mask=0x%x:dis=0x%04x",
                 cmd->add_modify, cmd->modify_mask, le16toh(cmd->tid_disable_tx));
        events.push_back(buf);
        *status = add_sta_status;
        return add_sta_err;
    }

    int iwx_drain_sta(struct iwx_softc *, struct iwx_node *, int drain) {
        events.push_back(std::string("drain:") + (drain ? "1" : "0"));
        return 0;
    }
    int iwx_flush_sta_tids(struct iwx_softc *, int, uint16_t);
    int iwx_disable_mgmt_queue(struct iwx_softc *) { return 0; }
    int iwx_disable_txq(struct iwx_softc *, int, int qid, uint8_t) {
        events.push_back("scd-remove:" + std::to_string(qid));
        return 0;
    }
    int awdlRxBaDropAll(struct iwx_softc *, uint8_t, uint8_t) { return 0; }
    int iwx_tvqm_alloc_txq(struct iwx_softc *, int, int);
    static void iwx_ba_task(void *);
    static int iwx_ampdu_tx_start(struct ieee80211com *, struct ieee80211_node *, uint8_t);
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
// BA_TASK_FN
// AMPDU_START_FN
// AMPDU_STOP_FN
// ADD_STA_FN
// RM_STA_FN

static uint32_t eval_ssn(int device_family, uint32_t raw_ssn) {
    struct { int sc_device_family; } s = { device_family }, *sc = &s;
    uint32_t ssn = 0;
    uint32_t tail = raw_ssn;
    uint8_t buf[sizeof(iwx_tx_resp)];
    auto *tx_resp = reinterpret_cast<iwx_tx_resp *>(buf);
    tx_resp->frame_count = 1;
    memcpy(&tx_resp->status + tx_resp->frame_count, &tail, sizeof(tail));
    // SSN_BLOCK
    (void)sc;
    return ssn;
}

static ItlIwx drv;
static iwx_node node;

// What each queue was given, in write-pointer order, and how many of those the firmware has reported done.
struct Sent { bool qos; int tid; uint16_t sn; int wp; };
static std::vector<Sent> g_qlog[IWX_MAX_TVQM_QUEUES];
static size_t g_qdone[IWX_MAX_TVQM_QUEUES];

static void initTest() {
    events.clear();
    add_sta_history.clear();
    alloc_ret_qid = 3;
    alloc_next_free = false;
    alloc_wr_idx = 17;
    alloc_calls = 0;
    during_alloc = nullptr;
    during_rm_sta_cmd = nullptr;
    add_sta_err = 0;
    add_sta_status = IWX_ADD_STA_SUCCESS;
    nic_lock_ok = true;
    g_scd_ver = IWX_FW_CMD_VER_UNKNOWN;
    bump_gen_in_alloc = false;
    use_real_enable_txq = false;
    rm_sta_cmd_err = 0;
    rm_sta_flush_err = 0;
    g_txagg_paused = false;
    itlTxAggPauseRefusals = itlTxAggReuses = 0;
    itlTxAggPolicyRefusals = 0;
    g_txagg_allowed = true;
    itlTxqQuarantineSinceUS = 0;
    g_txagg_starts = 0;
    g_txagg_start_us = 0;
    for (int q = 0; q < IWX_MAX_TVQM_QUEUES; ++q) {
        g_qlog[q].clear();
        g_qdone[q] = 0;
    }
    std::memset(g_addba_triggers, 0, sizeof(g_addba_triggers));
    for (auto &r : drv.com.txq)
        drv.iwx_free_tx_ring(&drv.com, &r);
    drv.com = iwx_softc{};
    node = iwx_node{};
    node.in_ni.ni_flags = IEEE80211_NODE_QOS;
    drv.com.sc_ic.ic_if.if_softc = &drv.com;
    drv.com.sc_ic.ic_softc = &drv.com;
    drv.com.sc_ic.ic_bss = &node.in_ni;
    for (int i = 0; i < IWX_MAX_TVQM_QUEUES; i++)
        drv.com.sc_tvqm_q_tid[i] = -1;
    drv.com.txq[1].qid = 1;            // the default data queue
    drv.com.txq[1].ring_count = 256;
    events.clear();
}

static bool hasEvent(const std::string &prefix) {
    for (const auto &e : events)
        if (e.rfind(prefix, 0) == 0) return true;
    return false;
}

static ieee80211_tx_ba &ba(int tid) { return node.in_ni.ni_tx_ba[tid]; }

// net80211's ieee80211_addba_request with IEEE80211_C_TX_AMPDU_SETUP_IN_HW (ieee80211_proto.c), then the task.
static void request(int tid, bool runTask = true) {
    if (ba(tid).ba_state != IEEE80211_BA_INIT)
        return;
    ba(tid).ba_state = IEEE80211_BA_REQUESTED;
    ba(tid).ba_winsize = 64;
    ba(tid).ba_winstart = node.in_ni.ni_qos_txseqs[tid];
    const int err = ItlIwx::iwx_ampdu_tx_start(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
    if (err && err != 16 /* EBUSY */)
        ieee80211_addba_resp_refuse(&drv.com.sc_ic, &node.in_ni, uint8_t(tid), IEEE80211_STATUS_UNSPECIFIED);
    else if (!err)
        ieee80211_addba_resp_accept(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
    if (runTask)
        ItlIwx::iwx_ba_task(&drv.com);
}

// net80211's ieee80211_recv_delba for our send agreement: the driver hears of it while still AGREED, then INIT.
static void delba(int tid) {
    if (ba(tid).ba_state != IEEE80211_BA_AGREED)
        return;
    ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic, &node.in_ni, uint8_t(tid));
    ba(tid).ba_state = IEEE80211_BA_INIT;
}

// iwx_tx placing a frame (route, the real iwx_tx code). A TID queue takes only its TID's QoS frames, each numbered at
// the queue's write pointer modulo 4096.
static int place(ieee80211_node *ni, ieee80211_frame &wh) {
    const bool qos = ieee80211_has_qos(&wh);
    const int tid = qos ? (ieee80211_get_qos(&wh) & IEEE80211_QOS_TID) : -1;
    const uint16_t sn = uint16_t((wh.i_seq[0] | (wh.i_seq[1] << 8)) >> IEEE80211_SEQ_SEQ_SHIFT);
    const int q = route(&drv.com, ni, &wh, -1);
    iwx_tx_ring &r = drv.com.txq[q];
    assert(r.ring_count);
    if (q != drv.com.first_data_qid) {
        assert(qos && drv.com.sc_tvqm_q_tid[q] == tid);
        if ((r.cur & 0xfff) != sn) {
            std::fprintf(stderr, "tid %d: frame sn %u on queue %d at write pointer %d\n", tid, sn, q, r.cur);
            assert(false && "a TID queue's sequence numbers left its write pointer");
        }
    }
    g_qlog[q].push_back({qos, tid, sn, r.cur});
    r.cur = (r.cur + 1) % IWX_TFD_QUEUE_SIZE_MAX_GEN3;
    ++r.queued;
    return q;
}

// The station's data frames of a TID as net80211 builds them (encap: QoS only while the TID's agreement holds) and
// iwx_tx queues them.
static void send(int tid, int n, ieee80211_node *ni = nullptr, uint16_t etherType = ETHERTYPE_IP) {
    if (!ni) ni = &node.in_ni;
    for (int i = 0; i < n; ++i) {
        ieee80211_frame wh = encap(&drv.com.sc_ic, ni, tid, etherType);
        place(ni, wh);
    }
}

// A QoS data frame of the TID whatever its agreement. This net80211 makes none outside an agreement, but iwx_tx's
// choice and the queue's numbering must hold for one anyway.
static void sendQos(int tid, int n, ieee80211_node *ni = nullptr) {
    if (!ni) ni = &node.in_ni;
    for (int i = 0; i < n; ++i) {
        ieee80211_frame wh = {};
        wh.i_fc[0] = IEEE80211_FC0_TYPE_DATA | IEEE80211_FC0_SUBTYPE_QOS;
        wh.i_addr1[0] = 0x02;
        wh.i_qos[0] = uint8_t(tid);
        const uint16_t sn = ni->ni_qos_txseqs[tid];
        ni->ni_qos_txseqs[tid] = (sn + 1) & 0xfff;
        wh.i_seq[0] = uint8_t(sn << IEEE80211_SEQ_SEQ_SHIFT);
        wh.i_seq[1] = uint8_t(sn >> (8 - IEEE80211_SEQ_SEQ_SHIFT));
        place(ni, wh);
    }
}

// The firmware's report for queue q up to descriptor index tfd (a BA notification's tfd_index; the 16-bit SSN of a
// TX response): the frames before it are done, oldest first. Returns how many.
static int complete(int q, int tfd) {
    iwx_tx_ring &r = drv.com.txq[q];
    const int mask = r.ring_count - 1;
    int n = 0;
    while (g_qdone[q] < g_qlog[q].size() && (g_qlog[q][g_qdone[q]].wp & mask) != (tfd & mask)) {
        ++g_qdone[q];
        --r.queued;
        r.tail = (r.tail + 1) & mask;
        ++n;
    }
    assert(r.queued >= 0);
    return n;
}

// Each sequence space (the station's plain frames; each TID's QoS frames) sits on one queue, in order with no number
// skipped or used twice. Queues are sent in order, so the receiver gets each space in order, whatever it gets from the
// other queues meanwhile: only frames of different spaces can pass each other (802.11 checks duplicates and order per
// space).
static void checkSpaces() {
    for (int space = -1; space < IWX_MAX_TID_COUNT; ++space) {
        int spaceQueue = -1, next = -1;
        for (int q = 0; q < IWX_MAX_TVQM_QUEUES; ++q) {
            for (const Sent &f : g_qlog[q]) {
                if ((f.qos ? f.tid : -1) != space)
                    continue;
                if (spaceQueue < 0)
                    spaceQueue = q;
                if (spaceQueue != q) {
                    std::fprintf(stderr, "space %d on queues %d and %d\n", space, spaceQueue, q);
                    assert(false && "a sequence space on two queues");
                }
                if (next >= 0 && f.sn != next) {
                    std::fprintf(stderr, "space %d: sn %u after %d\n", space, f.sn, next - 1);
                    assert(false && "a sequence space out of order");
                }
                next = (f.sn + 1) & 0xfff;
            }
        }
        if (space >= 0 && spaceQueue >= 0)
            assert(spaceQueue != drv.com.first_data_qid);      // a TID's QoS frames: its own queue only
    }
}

// A first agreement for the TID, on a new queue.
static int startNew(int tid, int qid, int wr = 17) {
    g_qlog[qid].clear();
    g_qdone[qid] = 0;
    alloc_ret_qid = qid;
    alloc_wr_idx = wr;
    const int allocsBefore = alloc_calls;
    events.clear();
    request(tid);
    assert(alloc_calls == allocsBefore + 1);
    assert(ba(tid).ba_state == IEEE80211_BA_AGREED);
    assert(drv.com.sc_tid_data[tid].qid == qid);
    assert(drv.com.sc_tvqm_q_state[qid] == IWX_TXQ_ACTIVE);
    assert(drv.com.sc_tvqm_q_tid[qid] == tid);
    assert(drv.com.sc_tvqm_q_gen[qid] == drv.com.sc_generation);
    assert(drv.com.sc_tvqm_q_epoch[qid] != 0);
    assert(iwx_tid_live_queue(&drv.com, tid) == qid);
    // The window start: the new queue's write pointer, modulo 4096; its descriptor slot is cur & 255.
    assert(ba(tid).ba_winstart == (wr & 0xfff));
    assert(node.in_ni.ni_qos_txseqs[tid] == (wr & 0xfff));
    assert(drv.com.txq[qid].tail == (wr & 255));
    assert(drv.com.sc_nic_locks == 0);
    assert(add_sta_history.empty());
    assert(drv.com.ba_tx.start_tidmask == 0);
    return qid;
}

// The agreement ended and asked for again: the TID's queue is taken again, with no command and no new number.
static void restart(int tid) {
    const int qid = iwx_tid_live_queue(&drv.com, tid);
    assert(qid > 0);
    const uint16_t next = node.in_ni.ni_qos_txseqs[tid];
    const uint64_t epoch = drv.com.sc_tvqm_q_epoch[qid];
    const iwx_tx_ring before = drv.com.txq[qid];
    const int allocsBefore = alloc_calls;
    const uint32_t reusesBefore = itlTxAggReuses;
    delba(tid);
    assert(ba(tid).ba_state == IEEE80211_BA_INIT);
    assert(iwx_tid_live_queue(&drv.com, tid) == qid);          // the queue stays the station's
    events.clear();
    request(tid);
    assert(ba(tid).ba_state == IEEE80211_BA_AGREED);
    assert(alloc_calls == allocsBefore && !hasEvent("tvqm-alloc") && !hasEvent("scd-"));
    assert(!hasEvent("ring-reset") && !hasEvent("ring-free") && add_sta_history.empty());
    assert(ba(tid).ba_winstart == next);                      // codex P0-1: no rewind to the ring
    assert(node.in_ni.ni_qos_txseqs[tid] == next);
    assert(drv.com.sc_tvqm_q_epoch[qid] == epoch);
    assert(drv.com.txq[qid].cur == before.cur && drv.com.txq[qid].tail == before.tail &&
           drv.com.txq[qid].queued == before.queued);       // frames in flight stay where a late report finds them
    assert(itlTxAggReuses == reusesBefore + 1);
    assert(drv.com.ba_tx.start_tidmask == 0 && drv.com.sc_nic_locks == 0);
}

int main() {
    unsigned cases = 0;

    // 1. A station ADD carries tid_disable_tx 0xffff; a modify never carries the TID_DISABLE_TX bit.
    initTest();
    drv.com.sc_flags = 0;
    drv.com.sc_tid_disable_tx = 0x1234;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0);
    assert(drv.com.sc_tid_disable_tx == 0xffff && add_sta_history.back().tid_disable_tx == 0xffff);
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 1) == 0);
    assert(!(add_sta_history.back().modify_mask & IWX_STA_MODIFY_TID_DISABLE_TX));
    ++cases;
    //    On firmware with the MLD API (77): none, as OpenBSD adds the station there.
    initTest();
    drv.com.sc_flags = 0;
    setbit(drv.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT);
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0);
    assert(drv.com.sc_tid_disable_tx == 0 && add_sta_history.back().tid_disable_tx == 0);
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 1) == 0);
    assert(!(add_sta_history.back().modify_mask & IWX_STA_MODIFY_TID_DISABLE_TX));
    memset(drv.com.sc_enabled_capa, 0, sizeof(drv.com.sc_enabled_capa));
    ++cases;

    // 2. Every TID: a start takes a queue (no ADD_STA), the end leaves it (no command, no task), the next start
    //    takes it again (no command) with the TID's numbers going on. net80211 sends the TID's frames as QoS data
    //    on the queue only during an agreement: before the first and between them, plain data on the default queue.
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid, ++cases) {
        initTest();
        send(tid, 5);                                          // no agreement yet: plain, the default queue
        assert(drv.com.txq[1].queued == 5 && node.in_ni.ni_txseq == 5 && node.in_ni.ni_qos_txseqs[tid] == 0);
        assert(g_addba_triggers[tid] == 5);                    // and net80211 asks for one
        const int q = startNew(tid, 3 + tid);
        assert(drv.com.sc_diag.sta_tid_ba_mask == (1U << tid));
        assert(drv.com.sc_ic.ic_stats.is_ht_tx_ba_agreements == 1);
        send(tid, 40);
        assert(drv.com.txq[q].queued == 40 && drv.com.txq[1].queued == 5);
        events.clear();
        delba(tid);
        assert(events.empty());                                // nothing for the firmware, no task
        assert(drv.com.sc_diag.sta_tid_ba_mask == 0 && drv.com.sc_ic.ic_stats.is_ht_tx_ba_agreements == 0);
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_ACTIVE && drv.com.sc_tid_data[tid].qid == q);
        send(tid, 9);                                          // no agreement now: plain again, the default queue
        assert(drv.com.txq[q].queued == 40 && drv.com.txq[1].queued == 14);
        assert(node.in_ni.ni_qos_txseqs[tid] == ((17 + 40) & 0xfff));
        request(tid);
        assert(ba(tid).ba_state == IEEE80211_BA_AGREED && alloc_calls == 1 && add_sta_history.empty());
        assert(ba(tid).ba_winstart == ((17 + 40) & 0xfff));
        assert(drv.com.sc_diag.sta_tid_ba_mask == (1U << tid));
        send(tid, 3);
        assert(drv.com.txq[q].queued == 43);
        checkSpaces();
    }

    // 3. codex's table: a queue taken again with the TID at 100, 255, 256, 300, 1024 and 4095 keeps the number
    //    (the old code gave 100, 255, 0, 44, 0, 255).
    for (int s : {100, 255, 256, 300, 1024, 4095}) {
        initTest();
        startNew(0, 3, s);
        restart(0);
        assert(ba(0).ba_winstart == s);
        send(0, 1);
        ++cases;
    }

    // 4. Across 255 -> 256 and 4095 -> 0.
    initTest();
    startNew(0, 3, 250);
    send(0, 5);
    restart(0);
    assert(ba(0).ba_winstart == 255);
    send(0, 1);
    restart(0);
    assert(ba(0).ba_winstart == 256 && (drv.com.txq[3].cur & 255) == 0);
    send(0, 2);
    ++cases;
    initTest();
    startNew(5, 4, 4090);
    send(5, 5);
    restart(5);
    assert(ba(5).ba_winstart == 4095);
    send(5, 1);
    assert(node.in_ni.ni_qos_txseqs[5] == 0 && drv.com.txq[4].cur == 4096);
    restart(5);
    assert(ba(5).ba_winstart == 0);
    send(5, 3);
    ++cases;

    // 5. A new queue's window start is its write pointer modulo 4096 (the slot is the write pointer modulo the ring).
    for (int wr : {0, 17, 255, 256, 300, 4095, 4096 + 5, 65535}) {
        initTest();
        startNew(2, 6, wr);
        send(2, 300);                                          // crosses a ring wrap and, for some, 65536
        ++cases;
    }

    // 6. 100 rounds of end and start on one TID, with traffic during and between agreements: one queue, one
    //    allocation, no command, numbers continuous through several 4096 wraps.
    initTest();
    startNew(3, 7);
    for (int round = 0; round < 100; ++round) {
        send(3, 37);
        restart(3);
        send(3, 11);
    }
    assert(alloc_calls == 1 && add_sta_history.empty() && itlTxAggReuses == 100);
    assert(drv.com.sc_diag.txq_quarantine == 0 && drv.com.sc_tvqm_q_state[7] == IWX_TXQ_ACTIVE);
    assert(drv.com.txq[7].cur == 17 + 100 * 48);
    cases += 100;

    // 7. Eight TIDs at once: one task run gives each its own queue; then all end, and all are taken again.
    initTest();
    alloc_next_free = true;
    for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid)
        request(tid, false);
    assert(drv.com.ba_tx.start_tidmask == 0xff);
    ItlIwx::iwx_ba_task(&drv.com);
    assert(alloc_calls == 8 && add_sta_history.empty() && drv.com.ba_tx.start_tidmask == 0);
    {
        uint32_t seen = 0;
        for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid) {
            const int q = iwx_tid_live_queue(&drv.com, tid);
            assert(q >= 3 && q < 11 && !(seen & (1U << q)));
            seen |= 1U << q;
            assert(ba(tid).ba_state == IEEE80211_BA_AGREED);
            send(tid, 20 + tid);
        }
        for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid)
            delba(tid);
        for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid)
            request(tid, false);
        ItlIwx::iwx_ba_task(&drv.com);
        assert(alloc_calls == 8 && itlTxAggReuses == 8);
        for (int tid = 0; tid < IWX_MAX_TID_COUNT; ++tid) {
            assert(ba(tid).ba_state == IEEE80211_BA_AGREED);
            assert(ba(tid).ba_winstart == ((17 + 20 + tid) & 0xfff));
            send(tid, 5);
        }
    }
    cases += 8;

    // 8. Only a request net80211 still waits for is answered (codex P1-1).
    for (int state : {IEEE80211_BA_INIT, IEEE80211_BA_AGREED}) {
        initTest();
        ba(1).ba_state = state;
        drv.com.ba_tx.start_tidmask = 1U << 1;                 // withdrawn before the task ran
        ItlIwx::iwx_ba_task(&drv.com);
        assert(alloc_calls == 0 && !hasEvent("addba-") && drv.com.ba_tx.start_tidmask == 0);
        assert(ba(1).ba_state == state);
        ++cases;
    }
    //    ... and one withdrawn while its queue is being added gets no answer; the queue stays the station's.
    initTest();
    during_alloc = [](struct iwx_softc *) { node.in_ni.ni_tx_ba[2].ba_state = IEEE80211_BA_INIT; };
    request(2);
    assert(alloc_calls == 1 && !hasEvent("addba-") && ba(2).ba_state == IEEE80211_BA_INIT);
    assert(iwx_tid_live_queue(&drv.com, 2) == 3 && drv.com.ba_tx.start_tidmask == 0 && drv.com.sc_nic_locks == 0);
    send(2, 4);                                                // no agreement: plain, the default queue
    assert(drv.com.txq[3].queued == 0 && drv.com.txq[1].queued == 4 && node.in_ni.ni_qos_txseqs[2] == 17);
    request(2);                                                // the next request takes it, at its write pointer
    assert(ba(2).ba_state == IEEE80211_BA_AGREED && alloc_calls == 1 && ba(2).ba_winstart == 17);
    checkSpaces();
    ++cases;
    //    ... and a QoS frame of the TID meanwhile (none from this net80211) would take the queue at its number.
    initTest();
    during_alloc = [](struct iwx_softc *) { node.in_ni.ni_tx_ba[2].ba_state = IEEE80211_BA_INIT; };
    request(2);
    sendQos(2, 4);
    assert(drv.com.txq[3].queued == 4);
    request(2);
    assert(ba(2).ba_state == IEEE80211_BA_AGREED && alloc_calls == 1 && ba(2).ba_winstart == 21);
    ++cases;
    //    ... while one made again meanwhile (same TID, same station) is answered with the queue.
    initTest();
    during_alloc = [](struct iwx_softc *) {
        node.in_ni.ni_tx_ba[2].ba_state = IEEE80211_BA_INIT;
        node.in_ni.ni_tx_ba[2].ba_state = IEEE80211_BA_REQUESTED;
    };
    request(2);
    assert(ba(2).ba_state == IEEE80211_BA_AGREED && hasEvent("addba-accept:2"));
    ++cases;
    //    ... and a request the driver no longer holds (dropped by the station's removal) isn't accepted.
    initTest();
    during_alloc = [](struct iwx_softc *s) { s->ba_tx.start_tidmask = 0; };
    request(2);
    assert(!hasEvent("addba-accept") && hasEvent("addba-refuse:2") && iwx_tid_live_queue(&drv.com, 2) == 3);
    ++cases;

    // 9. The station removed while the queue was being added (iwx_rm_sta from the newstate queue): its removal never
    //    saw the queue, so it is quarantined, its mapping dropped, and the request refused.
    initTest();
    during_alloc = [](struct iwx_softc *s) {
        ++s->sc_sta_epoch;
        s->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        s->ba_tx.start_tidmask = 0;
        s->ns_nstate = IEEE80211_S_AUTH;
    };
    g_now_us = 5000000;
    request(4);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_QUARANTINED && drv.com.txq[3].qid == 3);
    assert(drv.com.sc_tid_data[4].qid == IWX_INVALID_QUEUE && iwx_tid_live_queue(&drv.com, 4) < 0);
    assert(drv.com.sc_diag.txq_quarantine == 1 && itlTxqQuarantineSinceUS == 5000000);
    assert(ba(4).ba_state == IEEE80211_BA_INIT && !hasEvent("addba-accept") && !hasEvent("ring-free"));
    assert(drv.com.sc_nic_locks == 0);
    sendQos(4, 2);                                             // a quarantined queue takes no frames
    assert(drv.com.txq[3].queued == 0);
    drv.reset_in_stop(&drv.com);                               // the device stop frees it
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_FREE && drv.com.txq[3].qid == IWX_INVALID_QUEUE);
    assert(itlTxqQuarantineSinceUS == 0);
    ++cases;
    //    ... the same when it was removed and added again meanwhile (another station now).
    initTest();
    during_alloc = [](struct iwx_softc *s) { s->sc_sta_epoch += 2; };
    request(4);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_QUARANTINED && drv.com.sc_tid_data[4].qid == IWX_INVALID_QUEUE);
    assert(ba(4).ba_state == IEEE80211_BA_INIT && !hasEvent("addba-accept"));
    ++cases;
    //    ... the link going down meanwhile (same station): refused, the queue kept for the station's removal.
    initTest();
    during_alloc = [](struct iwx_softc *s) { s->ns_nstate = IEEE80211_S_AUTH; };
    request(4);
    assert(drv.com.sc_tvqm_q_state[3] == IWX_TXQ_ACTIVE && drv.com.sc_tid_data[4].qid == 3);
    assert(ba(4).ba_state == IEEE80211_BA_INIT && hasEvent("addba-refuse:4"));
    ++cases;
    //    ... another node the BSS meanwhile: the old node isn't read again or answered.
    initTest();
    {
        static iwx_node other;
        other = iwx_node{};
        during_alloc = [](struct iwx_softc *s) { s->sc_ic.ic_bss = &other.in_ni; };
        request(4);
        assert(ba(4).ba_state == IEEE80211_BA_REQUESTED && !hasEvent("addba-"));
        assert(other.in_ni.ni_tx_ba[4].ba_state == IEEE80211_BA_INIT);
        sendQos(4, 1, &node.in_ni);                            // the old node's frames: the default queue
        assert(drv.com.txq[3].queued == 0);
    }
    ++cases;
    //    ... a firmware restart meanwhile: nothing more is touched, the NIC lock is let go.
    initTest();
    bump_gen_in_alloc = true;
    request(4);
    assert(drv.com.sc_nic_locks == 0 && !hasEvent("addba-") && drv.com.sc_tvqm_q_state[3] == IWX_TXQ_FREE);
    ++cases;

    // 10. A start with the NIC lock unavailable is refused; nothing allocated.
    initTest();
    nic_lock_ok = false;
    request(6);
    assert(alloc_calls == 0 && ba(6).ba_state == IEEE80211_BA_INIT && hasEvent("addba-refuse:6"));
    ++cases;

    // 11. Paused after repeated faults (ItlFwDegrade.hpp): no new queue, the request refused; a queue the TID
    //     already has is still taken (no command).
    initTest();
    startNew(0, 3);
    g_txagg_paused = true;
    request(1);
    assert(alloc_calls == 1 && ba(1).ba_state == IEEE80211_BA_INIT && itlTxAggPauseRefusals == 1);
    restart(0);
    ++cases;

    // 12. iwx_tid_live_queue takes only the station's own allocation (codex P1-4): not one of another TID, another
    //     generation, a QUARANTINED one, one with no epoch, or one whose ring is another queue's.
    for (int mode = 0; mode < 5; ++mode, ++cases) {
        initTest();
        startNew(0, 3);
        switch (mode) {
            case 0: drv.com.sc_tvqm_q_tid[3] = 5; break;
            case 1: drv.com.sc_generation++; break;
            case 2: drv.com.sc_tvqm_q_state[3] = IWX_TXQ_QUARANTINED; break;
            case 3: drv.com.sc_tvqm_q_epoch[3] = 0; break;
            case 4: drv.com.txq[3].qid = 4; break;
        }
        assert(iwx_tid_live_queue(&drv.com, 0) < 0);
        const int queued = drv.com.txq[3].queued;
        send(0, 1);
        assert(drv.com.txq[3].queued == queued);               // no frame goes to it
    }

    // 13. iwx_tx's choice: multicast, no-data subtypes, management frames, the monitor's queue and another node's
    //     frames never take a TID queue; QoS data of a TID with one always does, agreement or not.
    initTest();
    startNew(0, 3);
    {
        ieee80211_frame wh = {};
        wh.i_fc[0] = IEEE80211_FC0_TYPE_DATA | IEEE80211_FC0_SUBTYPE_QOS;
        wh.i_addr1[0] = 0x02;
        assert(route(&drv.com, &node.in_ni, &wh, -1) == 3);
        for (int st : {IEEE80211_BA_INIT, IEEE80211_BA_REQUESTED, IEEE80211_BA_AGREED}) {
            ba(0).ba_state = st;
            assert(route(&drv.com, &node.in_ni, &wh, -1) == 3);
        }
        assert(route(&drv.com, &node.in_ni, &wh, 9) == 9);
        wh.i_addr1[0] = 0x01;
        assert(route(&drv.com, &node.in_ni, &wh, -1) == 1);
        wh.i_addr1[0] = 0x02;
        wh.i_fc[0] = IEEE80211_FC0_TYPE_DATA | IEEE80211_FC0_SUBTYPE_QOS | IEEE80211_FC0_SUBTYPE_NODATA;
        assert(route(&drv.com, &node.in_ni, &wh, -1) == 1);
        wh.i_fc[0] = IEEE80211_FC0_TYPE_MGT | IEEE80211_FC0_SUBTYPE_QOS;
        assert(route(&drv.com, &node.in_ni, &wh, -1) == 1);
        wh.i_fc[0] = IEEE80211_FC0_TYPE_DATA | IEEE80211_FC0_SUBTYPE_QOS;
        iwx_node stranger;
        assert(route(&drv.com, &stranger.in_ni, &wh, -1) == 1);
        wh.i_qos[0] = 1;                                       // a TID without a queue
        assert(route(&drv.com, &node.in_ni, &wh, -1) == 1);
    }
    cases += 9;

    // 14. iwx_ampdu_tx_start: queues the task once per pending TID; a TID out of range is refused.
    initTest();
    ba(3).ba_state = IEEE80211_BA_REQUESTED;
    assert(ItlIwx::iwx_ampdu_tx_start(&drv.com.sc_ic, &node.in_ni, 3) == EBUSY && hasEvent("add-task:ba"));
    events.clear();
    assert(ItlIwx::iwx_ampdu_tx_start(&drv.com.sc_ic, &node.in_ni, 3) == EBUSY && !hasEvent("add-task:ba"));
    assert(ItlIwx::iwx_ampdu_tx_start(&drv.com.sc_ic, &node.in_ni, IWX_MAX_TID_COUNT) == ENOSPC);
    cases += 3;
    //     Send aggregation not allowed (MLD firmware, -itlwmnotxagg, faults): refused at once, no task, no queue,
    //     net80211's next ADDBA attempt pushed to its longest interval.
    initTest();
    g_txagg_allowed = false;
    node.in_ni.ni_addba_req_intval[5] = 1;
    request(5);
    assert(ba(5).ba_state == IEEE80211_BA_INIT && hasEvent("addba-refuse:5") && !hasEvent("add-task:ba"));
    assert(alloc_calls == 0 && itlTxAggPolicyRefusals == 1);
    assert(node.in_ni.ni_addba_req_intval[5] == IEEE80211_ADDBA_REQ_INTVAL_MAX);
    {   // The TID's data still goes out, plain (no agreement), on the default queue.
        ieee80211_frame wh = encap(&drv.com.sc_ic, &node.in_ni, 5, ETHERTYPE_IP);
        assert(!ieee80211_has_qos(&wh) && route(&drv.com, &node.in_ni, &wh, -1) == 1);
    }
    ++cases;
    //     ... disallowed while the task was pending: the task refuses, nothing allocated.
    initTest();
    request(2, false);
    assert(ba(2).ba_state == IEEE80211_BA_REQUESTED && hasEvent("add-task:ba"));
    g_txagg_allowed = false;
    ItlIwx::iwx_ba_task(&drv.com);
    assert(alloc_calls == 0 && ba(2).ba_state == IEEE80211_BA_INIT && hasEvent("addba-refuse:2"));
    assert(itlTxAggPolicyRefusals == 1);
    ++cases;

    // 15. The station's removal (no SCD_QUEUE_CONFIG): every TID queue freed, the mappings dropped, a QUARANTINED one
    //     kept for the device stop; after a new station a start allocates again (no stale reuse).
    initTest();
    startNew(0, 3);
    startNew(1, 4);
    drv.com.sc_tvqm_q_state[8] = IWX_TXQ_QUARANTINED; drv.com.txq[8].qid = 8; drv.com.txq[8].ring_count = 256;
    assert(drv.iwx_rm_sta(&drv.com, &node) == 0);
    for (int q : {3, 4})
        assert(drv.com.sc_tvqm_q_state[q] == IWX_TXQ_FREE && drv.com.txq[q].qid == IWX_INVALID_QUEUE);
    assert(drv.com.sc_tvqm_q_state[8] == IWX_TXQ_QUARANTINED && drv.com.txq[8].qid == 8);
    assert(iwx_tid_live_queue(&drv.com, 0) < 0 && iwx_tid_live_queue(&drv.com, 1) < 0);
    assert(drv.com.sc_diag.sta_tid_ba_mask == 0);
    node.in_ni.ni_tx_ba[0].ba_state = IEEE80211_BA_INIT;
    node.in_ni.ni_tx_ba[1].ba_state = IEEE80211_BA_INIT;
    drv.com.sc_flags &= ~IWX_FLAG_STA_ACTIVE;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0);
    add_sta_history.clear();                                   // the station's own ADD; none from the start below
    startNew(0, 3, 40);
    assert(alloc_calls == 3);
    ++cases;
    //     ... with SCD_QUEUE_CONFIG: each queue removed before the station; one a start finished after the loop had
    //     passed (the other task queue) is quarantined, not freed.
    initTest();
    g_scd_ver = 3;
    startNew(0, 3);
    during_rm_sta_cmd = [](struct iwx_softc *s) {
        s->txq[5].qid = 5; s->txq[5].ring_count = 256;
        s->sc_tvqm_q_state[5] = IWX_TXQ_ACTIVE; s->sc_tvqm_q_tid[5] = 2;
        s->sc_tvqm_q_gen[5] = s->sc_generation; s->sc_tvqm_q_epoch[5] = ++s->sc_tvqm_alloc_seq;
        s->sc_tid_data[2].qid = 5;
    };
    assert(drv.iwx_rm_sta(&drv.com, &node) == 0);
    assert(hasEvent("scd-remove:3") && drv.com.sc_tvqm_q_state[3] == IWX_TXQ_FREE);
    assert(drv.com.sc_tvqm_q_state[5] == IWX_TXQ_QUARANTINED && drv.com.txq[5].qid == 5);
    assert(drv.com.sc_tid_data[2].qid == IWX_INVALID_QUEUE && drv.com.sc_diag.txq_quarantine == 1);
    ++cases;

    // 16. iwx_tvqm_enable_txq refuses a queue still held (QUARANTINED) before overwriting it.
    initTest();
    use_real_enable_txq = true;
    enable_fw_qid = 4;
    drv.com.sc_tvqm_q_state[4] = IWX_TXQ_QUARANTINED;
    drv.com.txq[4].qid = 4;
    drv.com.txq[4].ring_count = 256;
    assert(drv.iwx_tvqm_enable_txq(&drv.com, 2, 0, 256) == -EBUSY);
    assert(drv.com.sc_tvqm_q_state[4] == IWX_TXQ_QUARANTINED && drv.com.txq[4].qid == 4);
    use_real_enable_txq = false;
    ++cases;

    // 17. ADD_STA failures don't mark the station added; an ADD (not a modify) moves the station epoch.
    initTest();
    drv.com.sc_flags = 0;
    add_sta_err = ETIMEDOUT;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == ETIMEDOUT && !(drv.com.sc_flags & IWX_FLAG_STA_ACTIVE));
    add_sta_err = 0;
    add_sta_status = 0x04;
    assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == EIO && !(drv.com.sc_flags & IWX_FLAG_STA_ACTIVE));
    add_sta_status = IWX_ADD_STA_SUCCESS;
    {
        const uint32_t e0 = drv.com.sc_sta_epoch;
        assert(drv.iwx_add_sta_cmd(&drv.com, &node, 0) == 0 && (drv.com.sc_flags & IWX_FLAG_STA_ACTIVE));
        assert(drv.com.sc_sta_epoch != e0);
        const uint32_t e1 = drv.com.sc_sta_epoch;
        assert(drv.iwx_add_sta_cmd(&drv.com, &node, 1) == 0 && drv.com.sc_sta_epoch == e1);
    }
    cases += 4;

    // 18. The TX response SSN: 16 bits from the 22000 family on (a descriptor index), 12 before.
    assert(eval_ssn(IWX_DEVICE_FAMILY_AX210, 0x12345) == 0x2345);
    assert(eval_ssn(IWX_DEVICE_FAMILY_AX210, 0xfedc) == 0xfedc);
    assert(eval_ssn(IWX_DEVICE_FAMILY_22000, 0xfedc) == 0xfedc);
    assert(eval_ssn(IWX_DEVICE_FAMILY_22000 - 1, 0xfedc) == 0xedc);
    cases += 4;

    // 19. After a DELBA (codex review 3, P1; the real ieee80211_encap): the TID's frames are plain data on the
    //     default queue, numbered from the station's counter. The TID's number and its queue's write pointer stay
    //     where they were, the queue's pending frames are untouched, and net80211 asks for a new agreement. EAPOL is
    //     plain even during an agreement.
    initTest();
    startNew(2, 5, 300);
    send(2, 40);                                               // 300..339 on queue 5, none reported yet
    send(2, 1, nullptr, ETHERTYPE_PAE);
    assert(drv.com.txq[5].queued == 40 && drv.com.txq[1].queued == 1 && node.in_ni.ni_txseq == 1);
    assert(node.in_ni.ni_qos_txseqs[2] == 340);
    delba(2);
    {
        const iwx_tx_ring q5 = drv.com.txq[5];
        const unsigned asked = g_addba_triggers[2];
        send(2, 9);
        assert(drv.com.txq[1].queued == 10 && node.in_ni.ni_txseq == 10 && node.in_ni.ni_qos_txseqs[2] == 340);
        assert(drv.com.txq[5].cur == q5.cur && drv.com.txq[5].tail == q5.tail && drv.com.txq[5].queued == 40);
        assert(g_addba_triggers[2] == asked + 9);
        for (const Sent &f : g_qlog[1])
            assert(!f.qos);
    }
    //     The plain frames may be reported (and arrive) before the TID queue's older QoS frames: another sequence
    //     space, which the receiver takes as it comes. The TID queue's frames are reported by descriptor index as
    //     before the DELBA.
    assert(complete(1, drv.com.txq[1].cur) == 10);
    assert(complete(5, 340) == 40 && drv.com.txq[5].queued == 0);
    checkSpaces();
    ++cases;

    // 20. The next agreement while the old frames are still queued: the queue is taken again, the TID's numbers go on
    //     behind them (340, after 300..339), and one report covers old and new frames, in order.
    initTest();
    startNew(2, 5, 300);
    send(2, 40);
    delba(2);
    send(2, 9);
    request(2);
    assert(ba(2).ba_state == IEEE80211_BA_AGREED && ba(2).ba_winstart == 340 && alloc_calls == 1);
    send(2, 20);
    assert(drv.com.txq[5].queued == 60 && drv.com.txq[1].queued == 9);
    assert(complete(5, 360) == 60 && drv.com.txq[5].queued == 0);
    assert(g_qlog[5].size() == 60);
    for (size_t i = 0; i < g_qlog[5].size(); ++i)
        assert(g_qlog[5][i].qos && g_qlog[5][i].tid == 2 && g_qlog[5][i].sn == 300 + i &&
               g_qlog[5][i].wp == int(300 + i));
    checkSpaces();
    ++cases;

    // 21. Two TIDs across 4095 -> 0, their agreements ending and starting at different times: each TID's QoS frames
    //     on its own queue, every plain frame on the default queue, each space in order.
    initTest();
    alloc_next_free = true;
    alloc_wr_idx = 4090;
    request(0);
    request(5);
    {
        const int q0 = iwx_tid_live_queue(&drv.com, 0), q5 = iwx_tid_live_queue(&drv.com, 5);
        assert(q0 > 1 && q5 > 1 && q0 != q5);
        send(0, 4);
        send(5, 7);                                            // 4090..4095, 0
        delba(0);
        send(0, 3);                                            // plain
        send(5, 2);                                            // still QoS
        request(0);
        send(0, 6);
        send(5, 1);
        delba(5);
        send(5, 2);                                            // plain
        request(5);
        send(5, 3);
        assert(node.in_ni.ni_qos_txseqs[0] == ((4090 + 10) & 0xfff));
        assert(node.in_ni.ni_qos_txseqs[5] == ((4090 + 13) & 0xfff));
        assert(node.in_ni.ni_txseq == 5 && drv.com.txq[1].queued == 5);
        assert(drv.com.txq[q0].queued == 10 && drv.com.txq[q5].queued == 13 && alloc_calls == 2);
        assert(complete(q0, drv.com.txq[q0].cur) == 10 && complete(q5, drv.com.txq[q5].cur) == 13);
    }
    checkSpaces();
    ++cases;

    // 22. 100 rounds of DELBA, plain traffic and a new agreement with frames left queued, reports now and then: one
    //     queue, the TID's numbers continuous, every frame reported once, in order.
    initTest();
    startNew(3, 7);
    for (int round = 0; round < 100; ++round) {
        send(3, 37);
        delba(3);
        send(3, 5);
        request(3);
        assert(ba(3).ba_state == IEEE80211_BA_AGREED);
        send(3, 11);
        if (round % 3 == 0)
            complete(7, drv.com.txq[7].cur);
    }
    complete(7, drv.com.txq[7].cur);
    assert(alloc_calls == 1 && itlTxAggReuses == 100);
    assert(g_qlog[7].size() == 100 * 48 && g_qdone[7] == g_qlog[7].size() && drv.com.txq[7].queued == 0);
    assert(node.in_ni.ni_txseq == 500 && node.in_ni.ni_qos_txseqs[3] == ((17 + 100 * 48) & 0xfff));
    checkSpaces();
    cases += 100;

    // 23. A send agreement's start is noted for the fault accounting (ItlFwDegrade.hpp): when its queue is being added
    //     and when it is accepted, for a new queue or one taken again; a refused one adds nothing.
    initTest();
    g_now_us = 7000000;
    startNew(1, 4);
    assert(g_txagg_starts == 2 && g_txagg_start_us == 7000000);
    g_now_us = 8000000;
    restart(1);
    assert(g_txagg_starts == 3 && g_txagg_start_us == 8000000);
    g_txagg_paused = true;
    request(6);
    assert(g_txagg_starts == 3 && ba(6).ba_state == IEEE80211_BA_INIT);
    ++cases;

    initTest();
    std::printf("station TID queues: %u cases passed (no ADD_STA; SSN kept on reuse; net80211's own traffic across "
                "DELBA and re-agreement; 100 rounds; 8 TIDs; teardown during allocation)\n", cases);
    return 0;
}
"""

tvqm_enable_fn = tvqm_enable_fn.replace(
    "int ItlIwx::\niwx_tvqm_enable_txq(",
    "int ItlIwx::\niwx_tvqm_enable_txq_real(",
)

program = (
    program.replace("// LIVE_FN", live_fn)
    .replace("// ROUTE_BLOCK", route_block)
    .replace("// FLUSH_FN", flush_fn)
    .replace("// ALLOC_TXQ_FN", tvqm_alloc_fn)
    .replace("// ENABLE_TXQ_FN", tvqm_enable_fn)
    .replace("// BA_TASK_FN", ba_task_fn)
    .replace("// AMPDU_START_FN", ampdu_start_fn)
    .replace("// AMPDU_STOP_FN", ampdu_stop_fn)
    .replace("// ADD_STA_FN", add_sta_fn)
    .replace("// RM_STA_FN", rm_sta_fn)
    .replace("// STOP_RECLAIM_BLOCK", stop_reclaim_block)
    .replace("// SSN_BLOCK", ssn_block)
    .replace("// ENCAP_QOS_BLOCK", encap_qos_block)
    .replace("// ENCAP_SEQ_BLOCK", encap_seq_block)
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
