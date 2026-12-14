#!/usr/bin/env python3
"""Verify Stage U2-5D: SCD_QUEUE_CONFIG_CMD v0/v3 across all 4 queue paths + TVQM, RX_BAID_ALLOCATION_CONFIG_CMD v1/v2 vs ADD_STA, BA notif/txq_advance, binding MLD guard, and session protection."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
reg_src = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()

assert "IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD)" in iwx_src
assert "IWX_WIDE_ID(IWX_DATA_PATH_GROUP,\n                             IWX_RX_BAID_ALLOCATION_CONFIG_CMD)" in iwx_src
assert "#define IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT          63" in reg_src
assert "#define IWX_RX_BAID_ALLOCATION_CONFIG_CMD 0x16" in reg_src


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
    extract_fn(iwx_src, "int ItlIwx::\niwx_enable_txq("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tvqm_alloc_txq("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tvqm_enable_txq("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_tvqm_disable_txq("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_disable_txq("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_disable_mgmt_queue("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_schedule_protect_session("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_schedule_session_protection("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_sta_rx_agg_baid_cfg_cmd("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_sta_rx_agg_sta_cmd("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_sta_rx_agg("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_ampdu_txq_advance("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_txq_advance("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_compressed_ba("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_binding_cmd("),
    extract_fn(iwx_src, "struct iwx_rxba_data *ItlIwx::\niwx_find_rxba_data("),
])

program = r"""
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

#define __packed __attribute__((packed))
#define nitems(_a) (sizeof((_a)) / sizeof((_a)[0]))
#define ARRAY_SIZE(_a) nitems(_a)
#define htole16(x) ((uint16_t)(x))
#define htole32(x) ((uint32_t)(x))
#define htole64(x) ((uint64_t)(x))
#define le16toh(x) ((uint16_t)(x))
#define le32toh(x) ((uint32_t)(x))
#ifndef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#endif
#ifndef NBBY
#define NBBY 8
#endif
#define isset(a, i) (((const uint8_t *)(a))[(i) / NBBY] & (1 << ((i) % NBBY)))
#define setbit(a, i) (((uint8_t *)(a))[(i) / NBBY] |= (1 << ((i) % NBBY)))
#define clrbit(a, i) (((uint8_t *)(a))[(i) / NBBY] &= ~(1 << ((i) % NBBY)))
#define XYLog(...) do {} while (0)
#define DPRINTF(x) do {} while (0)
#define DPRINTFN(n, x) do {} while (0)
#define DEVNAME(sc) "iwx0"
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define splnet() 0
#define splx(s) ((void)(s))
#define getmicrouptime(tv) memset((tv), 0, sizeof(*(tv)))
#define timeout_add_usec(t, u) do {} while (0)
#define BUS_DMA_NOWAIT 0
#define MCLBYTES 2048
typedef void *bus_dma_tag_t;
typedef void *bus_dmamap_t;
typedef uint64_t bus_addr_t;
typedef uint64_t bus_size_t;
struct CTimeout {};
struct mbuf { int dummy; };
typedef struct mbuf *mbuf_t;

#define IWX_SCD_QUEUE_CONFIG_CMD 0x17
enum {
    IWX_LONG_GROUP = 1,
    IWX_MAC_CONF_GROUP = 3,
    IWX_DATA_PATH_GROUP = 5,
    IWX_FW_CMD_VER_UNKNOWN = 255,

    IWX_ADD_STA = 0x18,
    IWX_SCD_QUEUE_CFG = 0x1d,
    IWX_BINDING_CONTEXT_CMD = 0x2b,
    IWX_RX_BAID_ALLOCATION_CONFIG_CMD = 0x16,
    IWX_SESSION_PROTECTION_CMD = 0x5,
    IWX_FW_CMD_ID_AND_COLOR_DUMMY = 0,

    IWX_SCD_QUEUE_ADD = 0,
    IWX_SCD_QUEUE_REMOVE = 1,
    IWX_TX_QUEUE_CFG_ENABLE_QUEUE = 1 << 1,

    IWX_RX_BAID_ACTION_ADD = 0,
    IWX_RX_BAID_ACTION_MODIFY = 1,
    IWX_RX_BAID_ACTION_REMOVE = 2,

    IWX_STA_MODE_MODIFY = 1,
    IWX_STA_MODIFY_ADD_BA_TID = 1 << 4,
    IWX_STA_MODIFY_REMOVE_BA_TID = 1 << 5,
    IWX_ADD_STA_SUCCESS = 0x1,
    IWX_ADD_STA_STATUS_MASK = 0xff,
    IWX_ADD_STA_BAID_VALID_MASK = 1 << 31,
    IWX_ADD_STA_BAID_SHIFT = 16,
    IWX_ADD_STA_BAID_MASK = 0x00ff0000,

    IWX_CMD_ASYNC = 1 << 0,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_CMD_FAILED_MSK = 1 << 7,

    IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_FW_CTXT_INVALID = 0xffffffff,
    IWX_MAX_MACS_IN_BINDING = 4,
    IWX_LMAC_24G_INDEX = 0,
    IWX_LMAC_5G_INDEX = 1,
    IWX_SESSION_PROTECT_CONF_ASSOC = 0,

    IWX_STATION_ID = 0,
    IWX_MONITOR_STA_ID = 2,
    kAwdlCh6TxStaId = 15,
    IWX_MGMT_TID = 15,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_MAX_BAID = 32,
    IWX_MAX_RX_BA_SESSIONS = 16,
    IWX_RX_REORDER_DATA_INVALID_BAID = 0x7f,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_DQA_AUX_QUEUE = 1,
    IWX_QID_MGMT = 2,
    IWX_DEFAULT_QUEUE_SIZE = 256,
    IWX_MIN_256_BA_QUEUE_SIZE_GEN3 = 256,
    IWX_FIRST_TB_SIZE_ALIGN = 64,
    IWX_TFH_NUM_TBS = 25,

    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,

    IWX_FLAG_BINDING_ACTIVE = 0x10,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_TE_ACTIVE = 0x40,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,

    IWX_UCODE_TLV_CAPA_CDB_SUPPORT = 44,
    IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT = 63,
    IWX_NUM_UCODE_TLV_CAPA = 128,

    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 2,
    IEEE80211_CHAN_2GHZ = 0x01,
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

#define iwx_cmd_id(sub, grp, ver) (((uint32_t)(grp) << 8) | ((uint32_t)(sub) & 0xff))
#define IWX_WIDE_ID(grp, sub) iwx_cmd_id(sub, grp, 0)
#define IWX_FW_CMD_ID_AND_COLOR(id, color) (((uint32_t)(id) & 0xffff) | (((uint32_t)(color) & 0xffff) << 16))
#define IWX_TFD_QUEUE_CB_SIZE(n) ((n) / 16)
#define IWX_AGG_SSN_TO_TXQ_IDX(x, a) ((x) & ((a) - 1))
#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)

struct ieee80211_channel { uint16_t ic_freq, ic_flags; };
struct ieee80211_rx_ba { int ba_timeout_val; };
struct ieee80211_node { struct ieee80211_rx_ba ni_rx_ba[16]; };
struct iwx_node { struct ieee80211_node in_ni; struct iwx_phy_ctxt *in_phyctxt; uint16_t in_id, in_color; };
struct iwx_phy_ctxt { uint16_t id, color; struct ieee80211_channel *channel; };
struct ieee80211com {
    int ic_opmode = IEEE80211_M_STA;
    int ic_state = 5;
    struct ieee80211_node *ic_bss = nullptr;
};

struct iwx_dma_info { void *vaddr = nullptr; bus_addr_t paddr = 0; size_t size = 0; };
struct iwx_tfh_tfd { uint8_t b[8]; };
struct iwx_gen3_bc_tbl { uint8_t b[8]; };
struct iwx_agn_scd_bc_tbl { uint8_t b[8]; };
struct iwx_device_cmd { uint8_t b[8]; };
struct iwx_tx_data { bus_addr_t cmd_paddr = 0; bus_dmamap_t map = nullptr; mbuf_t m = nullptr; };
struct iwx_tx_ring {
    struct iwx_dma_info desc_dma = {};
    struct iwx_dma_info cmd_dma = {};
    struct iwx_dma_info bc_tbl = {};
    struct iwx_tfh_tfd *desc = nullptr;
    struct iwx_device_cmd *cmd = nullptr;
    struct iwx_tx_data data[256] = {};
    int qid = IWX_INVALID_QUEUE;
    int tid = 0;
    int ring_count = 0;
    int queued = 0;
    int cur = 0;
    int tail = 0;
};

struct iwx_reorder_buffer { uint16_t buf_size; bool removed; };
struct iwx_rxba_data {
    uint8_t sta_id = 0;
    uint8_t tid = 0;
    uint8_t baid = IWX_RX_REORDER_DATA_INVALID_BAID;
    int timeout = 0;
    struct timeval last_rx = {};
    CTimeout session_timer = {};
    struct iwx_reorder_buffer reorder_buf = {};
};

struct iwx_tx_queue_cfg_cmd {
    uint8_t sta_id;
    uint8_t tid;
    uint16_t flags;
    uint32_t cb_size;
    uint64_t byte_cnt_addr;
    uint64_t tfdq_addr;
} __packed;

struct iwx_tx_queue_cfg_rsp {
    uint16_t queue_number;
    uint16_t flags;
    uint16_t write_pointer;
    uint16_t reserved;
} __packed;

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
        } __packed add;
        struct {
            uint32_t sta_mask;
            uint32_t tid;
        } __packed remove;
        struct {
            uint32_t old_sta_mask;
            uint32_t tid;
            uint32_t new_sta_mask;
        } __packed modify;
    } __packed u;
} __packed;

struct iwx_rx_baid_cfg_cmd_alloc { uint32_t sta_id_mask; uint8_t tid; uint8_t reserved[3]; uint16_t ssn, win_size; } __packed;
struct iwx_rx_baid_cfg_cmd_modify { uint32_t old_sta_id_mask, new_sta_id_mask, tid; } __packed;
struct iwx_rx_baid_cfg_cmd_remove_v1 { uint32_t baid; } __packed;
struct iwx_rx_baid_cfg_cmd_remove { uint32_t sta_id_mask, tid; } __packed;
struct iwx_rx_baid_cfg_cmd {
    uint32_t action;
    union {
        struct iwx_rx_baid_cfg_cmd_alloc alloc;
        struct iwx_rx_baid_cfg_cmd_modify modify;
        struct iwx_rx_baid_cfg_cmd_remove_v1 remove_v1;
        struct iwx_rx_baid_cfg_cmd_remove remove;
    };
} __packed;

struct iwx_add_sta_cmd {
    uint8_t add_modify;
    uint8_t sta_id;
    uint32_t mac_id_n_color;
    uint32_t modify_mask;
    uint8_t add_immediate_ba_tid;
    uint16_t add_immediate_ba_ssn;
    uint16_t rx_ba_window;
    uint8_t remove_immediate_ba_tid;
} __packed;

struct iwx_binding_cmd {
    uint32_t id_and_color, action, macs[IWX_MAX_MACS_IN_BINDING], phy, lmac_id;
} __packed;

struct iwx_session_prot_cmd {
    uint32_t id_and_color, action, conf_id, duration_tu;
} __packed;

struct iwx_rx_packet { struct { uint8_t code, group_id; uint16_t seq; } hdr; uint8_t data[256]; };
struct iwx_rx_data { int dummy; };
struct iwx_host_cmd { uint32_t id; uint16_t len[2]; const void *data[2]; uint32_t flags; size_t resp_pkt_len; struct iwx_rx_packet *resp_pkt; };
struct CoexBaQueueOwner { int generation; const void *listener; const void *peer; int slot; };
namespace ItlAWDL { static bool isPeerStation(unsigned) { return false; } }
static uint32_t itlStationRxBa = 0;
static uint32_t awdlReclaimRefused = 0;
static bool awdlCoexTx = false;
static bool awdlCoexData = false;
static int awdlCoexQueueAssigned = -1;
static uint32_t awdlCoexQueueWritePointer = 0;
static const char *awdlCoexQueueStage = nullptr;
static bool awdlCoexBaQueueCurrent(int, const void *, const void *, int) { return true; }
static void awdlLog(...) {}

struct iwx_softc {
    struct ieee80211com sc_ic;
    int sc_generation = 1;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    uint32_t sc_flags = 0;
    bool sc_use_mld_api = false;
    uint8_t sc_enabled_capa[howmany(IWX_NUM_UCODE_TLV_CAPA, NBBY)] = {};
    int sc_rx_ba_sessions = 0;
    int first_data_qid = 1;
    bus_dma_tag_t sc_dmat = nullptr;
    struct iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES] = {};
    struct iwx_tx_ring sc_tvqm_ring = {};
    struct iwx_rxba_data sc_rxba_data[IWX_MAX_BAID] = {};
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[16] = {};
    int sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};
};

struct SentCmd { uint32_t id; std::vector<uint8_t> payload; };

struct ItlIwx {
    std::map<uint32_t, uint8_t> cmd_vers;
    std::vector<SentCmd> cmds;
    int send_err = 0;
    bool fail_next_resp = false;
    bool null_next_resp = false;
    uint16_t assign_qid = 5;
    uint16_t assign_wr = 0;
    uint32_t next_status = 0;
    int flush_err = 0;
    int reset_calls = 0;
    int txd_done_calls = 0;
    int ba_notif_calls = 0;
    int addba_accept_calls = 0;
    int addba_refuse_calls = 0;
    struct iwx_rx_packet resp_buf = {};

    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t g, uint8_t c) {
        auto it = cmd_vers.find(((uint32_t)g << 8) | c);
        return it == cmd_vers.end() ? IWX_FW_CMD_VER_UNKNOWN : it->second;
    }
    void iwx_tx_ring_init(struct iwx_softc *, struct iwx_tx_ring *r, int sz) { r->ring_count = sz; }
    int iwx_dma_contig_alloc(bus_dma_tag_t, struct iwx_dma_info *d, size_t sz, int) {
        d->vaddr = calloc(1, sz ? sz : 64); d->paddr = 0x10000; d->size = sz; return 0;
    }
    int bus_dmamap_create(bus_dma_tag_t, int, int, int, int, int, bus_dmamap_t *) { return 0; }
    void iwx_reset_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) {
        ++reset_calls; r->queued = r->cur = r->tail = 0; r->tid = 0;
    }
    void iwx_free_tx_ring(struct iwx_softc *, struct iwx_tx_ring *r) {
        ::free(r->desc_dma.vaddr); ::free(r->bc_tbl.vaddr); ::free(r->cmd_dma.vaddr);
        r->desc_dma.vaddr = r->bc_tbl.vaddr = r->cmd_dma.vaddr = nullptr;
        r->qid = IWX_INVALID_QUEUE; r->ring_count = 0;
    }
    void iwx_clear_oactive(struct iwx_softc *, struct iwx_tx_ring *) {}
    void iwx_txd_done(struct iwx_softc *, struct iwx_tx_data *t) { ++txd_done_calls; t->m = nullptr; }
    void iwx_clear_tx_desc(struct iwx_softc *, struct iwx_tx_ring *, int) {}
    bool iwx_txq_reclaim_ok(const struct iwx_tx_ring *, int) { return true; }
    int iwx_flush_sta_tids(struct iwx_softc *, int, uint16_t) { return flush_err; }
    void iwx_init_reorder_buffer(struct iwx_reorder_buffer *rb, uint16_t, uint16_t w) { rb->buf_size = w; rb->removed = false; }
    void iwx_clear_reorder_buffer(struct iwx_softc *, struct iwx_rxba_data *rxba) {
        rxba->baid = IWX_RX_REORDER_DATA_INVALID_BAID; rxba->reorder_buf.buf_size = 0; rxba->reorder_buf.removed = true;
    }
    void ieee80211_addba_req_accept(struct ieee80211com *, struct ieee80211_node *, uint8_t) { ++addba_accept_calls; }
    void ieee80211_addba_req_refuse(struct ieee80211com *, struct ieee80211_node *, uint8_t) { ++addba_refuse_calls; }
    void iwx_rx_tx_ba_notif(struct iwx_softc *, struct iwx_rx_packet *, struct iwx_rx_data *) { ++ba_notif_calls; }
    size_t iwx_rx_packet_payload_len(struct iwx_rx_packet *) { return sizeof(struct iwx_tx_queue_cfg_rsp); }
    void iwx_free_resp(struct iwx_softc *, struct iwx_host_cmd *h) { h->resp_pkt = nullptr; }

    int iwx_send_cmd(struct iwx_softc *, struct iwx_host_cmd *hcmd) {
        SentCmd s{hcmd->id, {}};
        if (hcmd->data[0] && hcmd->len[0]) {
            const uint8_t *p = (const uint8_t *)hcmd->data[0];
            s.payload.assign(p, p + hcmd->len[0]);
        }
        cmds.push_back(s);
        if (send_err) return send_err;
        if (hcmd->flags & IWX_CMD_WANT_RESP) {
            if (null_next_resp) { hcmd->resp_pkt = nullptr; null_next_resp = false; return 0; }
            memset(&resp_buf, 0, sizeof(resp_buf));
            resp_buf.hdr.group_id = fail_next_resp ? IWX_CMD_FAILED_MSK : 0;
            fail_next_resp = false;
            auto *rsp = (struct iwx_tx_queue_cfg_rsp *)resp_buf.data;
            rsp->queue_number = htole16(assign_qid);
            rsp->write_pointer = htole16(assign_wr);
            hcmd->resp_pkt = &resp_buf;
        }
        return 0;
    }
    int iwx_send_cmd_pdu(struct iwx_softc *sc, uint32_t id, uint32_t flags, uint16_t len, const void *data) {
        struct iwx_host_cmd h{id, {len, 0}, {data, nullptr}, flags, 0, nullptr};
        return iwx_send_cmd(sc, &h);
    }
    int iwx_send_cmd_pdu_status(struct iwx_softc *sc, uint32_t id, uint16_t len, const void *data, uint32_t *status) {
        int err = iwx_send_cmd_pdu(sc, id, 0, len, data);
        if (!err) *status = next_status;
        return err;
    }

    int iwx_enable_txq(struct iwx_softc *, int, int, int, int);
    int iwx_tvqm_alloc_txq(struct iwx_softc *, int, int);
    int iwx_tvqm_enable_txq(struct iwx_softc *, int, int, uint32_t, int = IWX_STATION_ID, const CoexBaQueueOwner * = nullptr);
    void iwx_tvqm_disable_txq(struct iwx_softc *, int, int, int);
    int iwx_disable_txq(struct iwx_softc *, int, int, uint8_t);
    int iwx_disable_mgmt_queue(struct iwx_softc *);
    int iwx_schedule_protect_session(struct iwx_softc *, struct iwx_node *, uint32_t);
    int iwx_schedule_session_protection(struct iwx_softc *, struct iwx_node *, uint32_t);
    int iwx_sta_rx_agg_baid_cfg_cmd(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int, uint8_t *, uint8_t = IWX_STATION_ID);
    int iwx_sta_rx_agg_sta_cmd(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int, uint8_t *, uint8_t = IWX_STATION_ID);
    int iwx_sta_rx_agg(struct iwx_softc *, struct ieee80211_node *, uint8_t, uint16_t, uint16_t, int, int);
    void iwx_ampdu_txq_advance(struct iwx_softc *, struct iwx_tx_ring *, int);
    void iwx_txq_advance(struct iwx_softc *, struct iwx_tx_ring *, uint16_t);
    void iwx_rx_compressed_ba(struct iwx_softc *, struct iwx_rx_packet *, struct iwx_rx_data *);
    int iwx_binding_cmd(struct iwx_softc *, struct iwx_node *, uint32_t);
    struct iwx_rxba_data *iwx_find_rxba_data(struct iwx_softc *, uint8_t);
};
"""

program += "\n" + iwx_fns + r"""

static void test_scd_queue_versions() {
    ItlIwx drv;
    struct iwx_softc sc{};
    for (int i = 0; i < IWX_MAX_TVQM_QUEUES; ++i)
        sc.txq[i].qid = IWX_INVALID_QUEUE;

    // 1. iwx_enable_txq v0 (UNKNOWN) vs v3 (-77) vs unsupported v4
    drv.assign_qid = 3; drv.assign_wr = 0;
    assert(drv.iwx_enable_txq(&sc, IWX_STATION_ID, 3, 2, 256) == 0);
    assert(drv.cmds[0].id == IWX_SCD_QUEUE_CFG);
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_tx_queue_cfg_cmd));
    assert(sc.txq[3].tid == 2);

    drv.cmds.clear();
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_SCD_QUEUE_CONFIG_CMD] = 3;
    drv.assign_qid = 4;
    assert(drv.iwx_enable_txq(&sc, IWX_STATION_ID, 4, 5, 256) == 0);
    assert(drv.cmds[0].id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD));
    assert(drv.cmds[0].payload.size() == sizeof(struct iwx_scd_queue_cfg_cmd));
    auto *add3 = (const struct iwx_scd_queue_cfg_cmd *)drv.cmds[0].payload.data();
    assert(add3->operation == IWX_SCD_QUEUE_ADD && add3->u.add.sta_mask == (1U << IWX_STATION_ID) && add3->u.add.tid == 5);

    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_SCD_QUEUE_CONFIG_CMD] = 4;
    assert(drv.iwx_enable_txq(&sc, IWX_STATION_ID, 4, 5, 256) == ENOTSUP);

    // 2. iwx_disable_txq + iwx_disable_mgmt_queue v3 + failed resp guard
    drv.cmds.clear();
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_SCD_QUEUE_CONFIG_CMD] = 3;
    assert(drv.iwx_disable_txq(&sc, IWX_STATION_ID, 4, 5) == 0);
    assert(drv.cmds[0].id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD));
    auto *rm3 = (const struct iwx_scd_queue_cfg_cmd *)drv.cmds[0].payload.data();
    assert(rm3->operation == IWX_SCD_QUEUE_REMOVE && rm3->u.remove.sta_mask == (1U << IWX_STATION_ID) && rm3->u.remove.tid == 5);

    int before_reset = drv.reset_calls;
    drv.fail_next_resp = true;
    assert(drv.iwx_disable_mgmt_queue(&sc) == EIO);
    assert(drv.reset_calls == before_reset); // never reset on failure

    // 3. TVQM dynamic allocation + disable under v3 (-77)
    drv.cmds.clear();
    drv.assign_qid = 7;
    sc.sc_flags |= IWX_FLAG_STA_ACTIVE;
    int q = drv.iwx_tvqm_alloc_txq(&sc, 0, 0);
    assert(q == 7 && sc.sc_tid_data[0].qid == 7 && sc.sc_tvqm_q_state[7] == IWX_TXQ_ACTIVE);
    assert(drv.cmds[0].id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD));
    auto *tadd = (const struct iwx_scd_queue_cfg_cmd *)drv.cmds[0].payload.data();
    assert(tadd->operation == IWX_SCD_QUEUE_ADD && tadd->u.add.sta_mask == (1U << IWX_STATION_ID));

    drv.cmds.clear();
    drv.iwx_tvqm_disable_txq(&sc, 0, 7, sc.sc_generation);
    assert(sc.sc_tvqm_q_state[7] == IWX_TXQ_FREE && sc.sc_tid_data[0].qid == IWX_INVALID_QUEUE);
    auto *trm = (const struct iwx_scd_queue_cfg_cmd *)drv.cmds[0].payload.data();
    assert(trm->operation == IWX_SCD_QUEUE_REMOVE && trm->u.remove.sta_mask == (1U << IWX_STATION_ID) && trm->u.remove.tid == 0);
}

static void test_baid_and_sta_rx_agg() {
    ItlIwx drv;
    struct iwx_softc sc{};
    struct iwx_node in{};
    in.in_id = 1; in.in_color = 2;

    // 1. BAID_ML_SUPPORT unset -> ADD_STA fallback
    drv.next_status = IWX_ADD_STA_SUCCESS | IWX_ADD_STA_BAID_VALID_MASK | (3U << IWX_ADD_STA_BAID_SHIFT);
    assert(drv.iwx_sta_rx_agg(&sc, &in.in_ni, 6, 100, 64, 0, 1) == 0);
    assert(drv.cmds[0].id == IWX_ADD_STA && sc.sc_rxba_data[3].baid == 3 && sc.sc_rx_ba_sessions == 1);
    drv.cmds.clear();
    drv.next_status = IWX_ADD_STA_SUCCESS;
    assert(drv.iwx_sta_rx_agg(&sc, &in.in_ni, 6, 0, 0, 0, 0) == 0);
    assert(drv.cmds[0].id == IWX_ADD_STA && sc.sc_rx_ba_sessions == 0);

    // 2. BAID_ML_SUPPORT set + v2 (-77): ADD + REMOVE use sta_id_mask/tid
    drv.cmds.clear();
    setbit(sc.sc_enabled_capa, IWX_UCODE_TLV_CAPA_BAID_ML_SUPPORT);
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_RX_BAID_ALLOCATION_CONFIG_CMD] = 2;
    drv.next_status = 4; // baid = 4
    assert(drv.iwx_sta_rx_agg(&sc, &in.in_ni, 0, 50, 64, 0, 1) == 0);
    assert(drv.cmds[0].id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_RX_BAID_ALLOCATION_CONFIG_CMD));
    auto *badd = (const struct iwx_rx_baid_cfg_cmd *)drv.cmds[0].payload.data();
    assert(badd->action == IWX_RX_BAID_ACTION_ADD && badd->alloc.sta_id_mask == (1U << IWX_STATION_ID) && badd->alloc.ssn == 50);
    assert(sc.sc_rxba_data[4].baid == 4 && sc.sc_rx_ba_sessions == 1);

    drv.cmds.clear();
    assert(drv.iwx_sta_rx_agg(&sc, &in.in_ni, 0, 0, 0, 0, 0) == 0);
    auto *brm2 = (const struct iwx_rx_baid_cfg_cmd *)drv.cmds[0].payload.data();
    assert(brm2->action == IWX_RX_BAID_ACTION_REMOVE && brm2->remove.sta_id_mask == (1U << IWX_STATION_ID) && brm2->remove.tid == 0);
    assert(sc.sc_rxba_data[4].baid == IWX_RX_REORDER_DATA_INVALID_BAID && sc.sc_rx_ba_sessions == 0);

    // 3. BAID v1 remove uses remove_v1.baid
    sc.sc_rxba_data[5].baid = 5;
    sc.sc_rxba_data[5].sta_id = IWX_STATION_ID;
    sc.sc_rxba_data[5].tid = 1;
    sc.sc_rxba_data[5].reorder_buf.buf_size = 64;
    sc.sc_rxba_data[5].reorder_buf.removed = false;
    sc.sc_rx_ba_sessions = 1;
    drv.cmds.clear();
    drv.cmd_vers[((uint32_t)IWX_DATA_PATH_GROUP << 8) | IWX_RX_BAID_ALLOCATION_CONFIG_CMD] = 1;
    assert(drv.iwx_sta_rx_agg(&sc, &in.in_ni, 1, 0, 0, 0, 0) == 0);
    auto *brm1 = (const struct iwx_rx_baid_cfg_cmd *)drv.cmds[0].payload.data();
    assert(brm1->remove_v1.baid == 5);

    // 4. Out-of-range BAID rejected cleanly
    drv.next_status = 99;
    assert(drv.iwx_sta_rx_agg(&sc, &in.in_ni, 2, 10, 64, 0, 1) == ERANGE);
}

static void test_binding_session_and_ba_wrappers() {
    ItlIwx drv;
    struct iwx_softc sc{};
    struct iwx_phy_ctxt phy{0, 0, nullptr};
    struct ieee80211_channel ch{2412, IEEE80211_CHAN_2GHZ};
    phy.channel = &ch;
    struct iwx_node in{};
    in.in_phyctxt = &phy;

    sc.sc_use_mld_api = true;
    assert(drv.iwx_binding_cmd(&sc, &in, IWX_FW_CTXT_ACTION_ADD) == 0);
    assert(drv.cmds.empty());

    sc.sc_use_mld_api = false;
    assert(drv.iwx_binding_cmd(&sc, &in, IWX_FW_CTXT_ACTION_ADD) == 0);
    assert(drv.cmds.size() == 1 && drv.cmds[0].id == IWX_BINDING_CONTEXT_CMD);

    assert(drv.iwx_schedule_session_protection(&sc, &in, 900) == 0);
    assert(sc.sc_flags & IWX_FLAG_TE_ACTIVE);

    struct iwx_tx_ring ring{};
    ring.ring_count = 16; ring.tail = 0; ring.queued = 2;
    struct mbuf m0{}, m1{};
    ring.data[0].m = &m0; ring.data[1].m = &m1;
    drv.iwx_txq_advance(&sc, &ring, 2);
    assert(drv.txd_done_calls == 2 && ring.tail == 2 && ring.queued == 0);

    struct iwx_rx_packet pkt{}; struct iwx_rx_data data{};
    drv.iwx_rx_compressed_ba(&sc, &pkt, &data);
    assert(drv.ba_notif_calls == 1);
}

int main() {
    test_scd_queue_versions();
    test_baid_and_sta_rx_agg();
    test_binding_session_and_ba_wrappers();
    printf("iwx_u2_txq_ba: ok\n");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-u2-5d-") as tmpdir:
    src = Path(tmpdir) / "test.cpp"
    exe = Path(tmpdir) / "test"
    src.write_text(program)
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
         "-fsanitize=address,undefined", str(src), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe)], check=True)
