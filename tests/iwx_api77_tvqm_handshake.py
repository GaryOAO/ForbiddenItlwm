#!/usr/bin/env python3
"""Host ASan/UBSan regression tests for API 77 TVQM queue lifecycle, undrained
TXPATH_FLUSH avoidance, recoverable IWX_FLAG_FW_ERR fast-abort, and 4-way
handshake M2 immediate drain / RSN session protection / G2 HIGH_PRI."""

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
iwx_src = (ROOT / "itlwm/hal_iwx/ItlIwx.cpp").read_text()


def extract_fn(source: str, sig: str) -> str:
    start = source.index(sig)
    brace = source.index("{", start)
    depth = 0
    i = brace
    while i < len(source):
        c = source[i]
        if c == '"':
            i += 1
            while i < len(source) and source[i] != '"':
                if source[i] == "\\":
                    i += 1
                i += 1
        elif c == "'":
            i += 1
            while i < len(source) and source[i] != "'":
                if source[i] == "\\":
                    i += 1
                i += 1
        elif c == "/" and i + 1 < len(source) and source[i + 1] == "/":
            i = source.index("\n", i)
        elif c == "/" and i + 1 < len(source) and source[i + 1] == "*":
            i = source.index("*/", i + 2) + 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return source[start : i + 1]
        i += 1
    raise ValueError(f"Unmatched braces for {sig}")


extracted = "\n\n".join([
    extract_fn(iwx_src, "void ItlIwx::\niwx_free_tx_ring("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_add_aux_sta("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_enable_mgmt_queue("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tvqm_alloc_txq("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tvqm_enable_txq("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_tvqm_disable_txq("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_run("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_deauth("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_try_promote_port_on_run("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate_task("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_init_task("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_leave_bss("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tx("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_send_cmd("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_intr_msix("),
])

program = r"""
#define AIRPORT_VTD 1
#define AIRPORT_WCL 1
#define IWX_TEST_M4_PORT_SYNC 1
#define IWX_SCD_QUEUE_CONFIG_CMD 0x17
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

using u_int = unsigned int;
using IOReturn = int;
using OSObject = void;
using AbsoluteTime = uint64_t;
using bus_addr_t = uint64_t;
using bus_size_t = size_t;
using mbuf_tag_id_t = uint32_t;

using IOInterruptEventSource = void;
#define __packed __attribute__((packed))
static inline void *malloc(size_t sz, int, int) { return std::calloc(1, sz); }
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define ARRAY_SIZE(a) nitems(a)
#define htole16(x) (uint16_t)(x)
#define le16toh(x) (uint16_t)(x)
#define htole32(x) (uint32_t)(x)
#define le32toh(x) (uint32_t)(x)
#define htole64(x) (uint64_t)(x)
#define le64toh(x) (uint64_t)(x)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define _ALIGN(p, a) (((p) + ((a) - 1)) & ~((a) - 1))
#define isset(a, i) (((a)[(i) / 8] & (1U << ((i) % 8))) != 0)
#define setbit(a, i) ((a)[(i) / 8] |= (1U << ((i) % 8)))
#define container_of(ptr, type, member) \
    (_Pragma("clang diagnostic push") _Pragma("clang diagnostic ignored \"-Winvalid-offsetof\"") \
     ((type *)((char *)(ptr) - offsetof(type, member))) \
     _Pragma("clang diagnostic pop"))
#define DEVNAME(sc) "iwx0"
#define XYLog(...) ((void)0)
#define DPRINTF(x) ((void)0)
#define DPRINTFN(n, x) ((void)0)
#define awdlLog(...) ((void)0)
#define awdlTxLog(...) ((void)0)
#define splnet() (0)
#define splx(x) ((void)(x))
#define splassert(x) ((void)0)
#define KASSERT(c, m) assert(c)
#define IC2IFP(ic) (&(ic)->ic_if)
#define IEEE80211_ADDR_COPY(d, s) memcpy((d), (s), 6)
#define IWX_FW_CMD_ID_AND_COLOR(id, col) (((uint32_t)(id) & 0xffffU) | (((uint32_t)(col) & 0xffffU) << 16))
#define IWX_WIDE_ID(g, c) ((((uint32_t)(g)) << 8) | ((uint32_t)(c) & 0xffU))
#define iwx_cmd_groupid(id) (((id) >> 8) & 0xffU)
#define iwx_cmd_opcode(id) ((id) & 0xffU)
#define iwx_cmd_version(id) (0)
#define IWX_TFD_QUEUE_CB_SIZE(x) (5U)
#define IWX_AGG_SSN_TO_TXQ_IDX(ssn, cnt) ((ssn) & ((cnt) - 1))

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};
static const char *ieee80211_state_name[] = {"INIT", "SCAN", "AUTH", "ASSOC", "RUN"};

enum ieee80211_cipher {
    IEEE80211_CIPHER_NONE = 0,
    IEEE80211_CIPHER_USEGROUP = 1,
    IEEE80211_CIPHER_CCMP = 4,
};

enum {
    kIOReturnSuccess = 0,
    kSecondScale = 1000000000,
    kMillisecondScale = 1000000,
    THREAD_AWAKENED = 0,
    THREAD_TIMED_OUT = 1,
    THREAD_UNINT = 0,
    M_NOWAIT = 1,
    M_ZERO = 2,
    MBUF_DONTWAIT = 1,
    MBUF_PKTHDR = 1,
    MCLBYTES = 2048,
    BUS_DMA_NOWAIT = 1,
    IFF_UP = 0x1,
    IFF_RUNNING = 0x40,
    LINK_STATE_UP = 4,
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 6,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_F_WEPON = 1 << 9,
    IEEE80211_C_TX_M4_ACK_WAIT = 1 << 28,
    IEEE80211_PROTO_WPA = 1,
    IEEE80211_PROTO_RSN = 2,
    IEEE80211_WEP_NKID = 4,
    IEEE80211_EVT_PORT_AUTHORIZED = 7,
    IEEE80211_FC0_TYPE_MASK = 0x0c,
    IEEE80211_FC0_TYPE_MGMT = 0x00,
    IEEE80211_FC0_TYPE_CTL = 0x04,
    IEEE80211_FC0_TYPE_DATA = 0x08,
    IEEE80211_FC0_SUBTYPE_MASK = 0xf0,
    IEEE80211_FC0_SUBTYPE_QOS = 0x80,
    IEEE80211_FC0_SUBTYPE_NODATA = 0x40,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_FC1_PROTECTED = 0x40,
    IEEE80211_FC1_RETRY = 0x08,
    IEEE80211_QOS_TID = 0x0f,
    IEEE80211_BA_AGREED = 2,
    IEEE80211_CHAN_PASSIVE = 1,
    IEEE80211_CHAN_DFS = 2,
    IEEE80211_CHAN_NOADHOC = 4,
    IEEE80211_CHAN_WIDTH_20_NOHT = 0,
    IEEE80211_CHAN_WIDTH_20 = 1,
    IEEE80211_CHAN_WIDTH_80P80 = 5,
    IEEE80211_NODE_HT = 1 << 0,
    IEEE80211_NODE_QOS = 1 << 1,
    IEEE80211_NODE_HT_SGI20 = 1 << 2,
    IEEE80211_NODE_HT_SGI40 = 1 << 3,
    IEEE80211_NODE_VHT = 1 << 4,
    IEEE80211_NODE_VHT_SGI80 = 1 << 5,
    IEEE80211_NODE_VHT_SGI160 = 1 << 6,
    IEEE80211_NODE_HE = 1 << 7,
    IEEE80211_NODE_MFP = 1 << 8,
    IEEE80211_NODE_TXPROT = 1 << 9,
    IEEE80211_NODE_TXRXPROT = 1 << 10,
    IEEE80211_NODE_TXMGMTPROT = 1 << 11,
    IEEE80211_KEY_IGTK = 1 << 4,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 31,
    IWX_MAX_QUEUES = 4,
    IWX_RX_MQ_RING_COUNT = 8,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_DQA_AUX_QUEUE = 1,
    IWX_QID_MGMT = 2,
    IWX_MGMT_TID = 15,
    IWX_STATION_ID = 0,
    IWX_AUX_STA_ID = 1,
    IWX_MONITOR_STA_ID = 2,
    kAwdlBaStationId = 3,
    kAwdlCh6TxStaId = 15,
    IWX_MAC_INDEX_AUX = 4,
    IWX_STA_AUX_ACTIVITY = 1,
    IWX_DEFAULT_QUEUE_SIZE = 256,
    IWX_MIN_256_BA_QUEUE_SIZE_GEN3 = 1024,
    IWX_FIRST_TB_SIZE = 128,
    IWX_FIRST_TB_SIZE_ALIGN = 64,
    IWX_MAX_CMD_PAYLOAD_SIZE = 320,
    IWX_TFH_NUM_TBS = 25,
    IWX_LONG_GROUP = 1,
    IWX_DATA_PATH_GROUP = 5,
    IWX_ADD_STA = 0x18,
    IWX_PHY_CONTEXT_CMD = 0x08,
    IWX_TX_CMD = 0x1c,
    IWX_SCD_QUEUE_CFG = 0x1d,
    IWX_SCD_QUEUE_ADD = 0,
    IWX_SCD_QUEUE_REMOVE = 1,
    IWX_TX_QUEUE_CFG_ENABLE_QUEUE = 1 << 1,
    IWX_FW_CMD_VER_UNKNOWN = 0xff,
    IWX_ADD_STA_SUCCESS = 1,
    IWX_ADD_STA_STATUS_MASK = 0xff,
    IWX_CMD_ASYNC = 1 << 0,
    IWX_CMD_WANT_RESP = 1 << 1,
    IWX_CMD_FAILED_MSK = 0x40,
    IWX_TXDATA_FLAG_CMD_IS_NARROW = 1 << 0,
    IWX_TXDATA_FLAG_CMD_PENDING = 1 << 1,
    IWX_TXDATA_FLAG_CMD_WAITING = 1 << 2,
    IWX_TXDATA_FLAG_SCD_CFG = 1 << 3,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_SF_FULL_ON = 1,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 1,
    IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA = 2,
    IWX_FLAG_RFKILL = 0x02,
    IWX_FLAG_SCANNING = 0x04,
    IWX_FLAG_MAC_ACTIVE = 0x08,
    IWX_FLAG_BINDING_ACTIVE = 0x10,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_TE_ACTIVE = 0x40,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_PHY_ACTIVE = 0x1000,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_TX_FLAGS_CMD_RATE = 1 << 1,
    IWX_TX_FLAGS_ENCRYPT_DIS = 1 << 12,
    IWX_TX_FLAGS_HIGH_PRI = 1 << 14,
    IWX_TX_CMD_OFFLD_PAD = 1 << 0,
    IWX_TX_CMD_OFFLD_AMSDU = 1 << 1,
    IWX_TX_CMD_OFFLD_MH_MASK = 0x1f,
    IWX_RATE_MCS_VHT_MSK = 2 << 8,
    IWX_RATE_MCS_CHAN_WIDTH_80 = 2 << 11,
    IWX_RATE_MCS_NSS_MSK = 1 << 14,
    IWX_RATE_MCS_ANT_AB_MSK = 3 << 16,
    IWX_RATE_MCS_ANT_POS = 16,
    IWX_HBUS_TARG_WRPTR = 0x460,
    IWX_CSR_MSIX_FH_INT_CAUSES_AD = 0x800,
    IWX_CSR_MSIX_HW_INT_CAUSES_AD = 0x808,
    IWX_CSR_MSIX_AUTOMASK_ST_AD = 0x810,
    IWX_RFH_Q0_FRBDCB_WIDX_TRG = 0x1c80,
    IWX_MSIX_FH_INT_CAUSES_Q0 = 1 << 0,
    IWX_MSIX_FH_INT_CAUSES_Q1 = 1 << 1,
    IWX_MSIX_FH_INT_CAUSES_D2S_CH0_NUM = 1 << 16,
    IWX_MSIX_FH_INT_CAUSES_FH_ERR = 1 << 21,
    IWX_MSIX_HW_INT_CAUSES_REG_ALIVE = 1 << 0,
    IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR_V2 = 1 << 5,
    IWX_MSIX_HW_INT_CAUSES_REG_RF_KILL = 1 << 7,
    IWX_MSIX_HW_INT_CAUSES_REG_TOP_FATAL_ERR = 1 << 16,
    IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR = 1 << 25,
    IWX_MSIX_HW_INT_CAUSES_REG_HW_ERR = 1 << 31,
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

static inline uint16_t IWX_TX_CMD_OFFLD_MH_SIZE(u_int v) { return uint16_t(v << 8); }
static inline uint16_t itlTxOffloadHeader(u_int) { return 0; }

struct mbuf_obj {
    std::vector<uint8_t> buf;
    size_t off = 0;
    uint32_t flags = MBUF_PKTHDR;
    mbuf_obj *next = nullptr;
};
using mbuf_t = mbuf_obj *;
static inline size_t mbuf_len(mbuf_t m) { return m->buf.size() - m->off; }
static inline size_t mbuf_pkthdr_len(mbuf_t m) {
    size_t n = 0;
    for (mbuf_t p = m; p; p = p->next) n += mbuf_len(p);
    return n;
}
static inline mbuf_t mbuf_next(mbuf_t m) { return m->next; }
static inline uint32_t mbuf_flags(mbuf_t m) { return m->flags; }
static inline void *mbuf_data(mbuf_t m) { return m->buf.data() + m->off; }
#define mtod(m, t) reinterpret_cast<t>(mbuf_data(m))
static inline void mbuf_adj(mbuf_t m, int len) { if (len > 0) m->off += size_t(len); }
static inline void mbuf_setlen(mbuf_t m, size_t l) { m->buf.resize(m->off + l); }
static inline void mbuf_pkthdr_setlen(mbuf_t, size_t) {}
static inline int mbuf_allocpacket(int, size_t sz, unsigned int *, mbuf_t *out) {
    auto *m = new mbuf_obj();
    m->buf.resize(sz);
    *out = m;
    return 0;
}
static inline void mbuf_freem(mbuf_t m) {
    while (m) {
        mbuf_t n = m->next;
        delete m;
        m = n;
    }
}
static inline int mbuf_tag_id_find(const char *, mbuf_tag_id_t *id) { *id = 0; return ENOENT; }
static inline int mbuf_tag_find(mbuf_t, mbuf_tag_id_t, int, size_t *, void **) { return ENOENT; }

struct DmaTag {
    int deferCount = 0;
    void deferRecycling() { ++deferCount; }
};
struct DmaMap { int dm_nsegs = 0; };
struct IOPhysicalSegment { uint64_t location = 0x4000; uint64_t length = 64; };
static int bus_dmamap_create(DmaTag *, int, int, int, int, int, DmaMap **out) { *out = new DmaMap(); return 0; }
static void bus_dmamap_destroy(DmaTag *, DmaMap *m) { delete m; }
static int bus_dmamap_packet(DmaMap *, mbuf_t, IOPhysicalSegment *segs, int, bool) {
    segs[0].location = 0x8000;
    segs[0].length = 64;
    return 1;
}
static bool bus_dmamap_write(DmaMap *, mbuf_t) { return true; }

struct iwx_dma_info { void *vaddr = nullptr; bus_addr_t paddr = 0; size_t size = 0; };
struct iwx_tfh_tb { uint64_t addr; uint16_t tb_len; } __packed;
struct iwx_tfh_tfd { uint16_t num_tbs; struct iwx_tfh_tb tbs[IWX_TFH_NUM_TBS]; } __packed;
struct iwx_gen3_bc_tbl { uint16_t tfd_offset[256]; } __packed;
struct iwx_agn_scd_bc_tbl { uint16_t tfd_offset[256]; } __packed;
struct iwx_cmd_header { uint8_t cmd, group_id, qid, idx; } __packed;
struct iwx_cmd_header_wide { uint8_t cmd, group_id, qid, idx; uint16_t length; uint8_t reserved, version; } __packed;
struct iwx_device_cmd {
    union {
        struct { struct iwx_cmd_header hdr; uint8_t data[320]; };
        struct { struct iwx_cmd_header_wide hdr_wide; uint8_t data_wide[316]; };
    };
};
struct iwx_rx_packet { uint32_t len_n_flags; struct iwx_cmd_header hdr; uint8_t data[64]; };
struct iwx_host_cmd {
    const void *data[2] = {};
    struct iwx_rx_packet *resp_pkt = nullptr;
    uint32_t id = 0;
    uint32_t flags = 0;
    uint16_t len[2] = {};
    uint16_t resp_pkt_len = 0;
};
struct iwx_tx_queue_cfg_cmd { uint8_t sta_id, tid; uint16_t flags; uint32_t cb_size; uint64_t byte_cnt_addr, tfdq_addr; } __packed;
struct iwx_tx_queue_cfg_rsp { uint16_t queue_number, write_pointer; } __packed;
struct iwx_scd_queue_cfg_cmd {
    uint32_t operation;
    union {
        struct { uint32_t sta_mask; uint8_t tid; uint8_t reserved[3]; } remove;
        struct { uint64_t tfdq_dram_addr, bc_dram_addr; uint32_t cb_size, flags, sta_mask; uint8_t tid; uint8_t reserved[3]; } add;
    } u;
} __packed;
struct iwx_add_sta_cmd {
    uint8_t add_modify, sta_id;
    uint32_t mac_id_n_color;
    uint8_t station_type;
    uint16_t tid_disable_tx;
} __packed;
struct iwx_tx_cmd_gen2 { uint16_t len, offload_assist; uint32_t flags, rate_n_flags; } __packed;
struct iwx_tx_cmd_gen3 { uint16_t len, flags; uint32_t offload_assist, rate_n_flags; } __packed;
struct iwx_rate { uint16_t rate; uint8_t plcp, ht_plcp; };

struct ieee80211_frame { uint8_t i_fc[2], i_dur[2], i_addr1[6], i_addr2[6], i_addr3[6], i_seq[2]; } __packed;
struct ieee80211_frame_min { uint8_t i_fc[2], i_dur[2], i_addr1[6], i_addr2[6]; } __packed;
static bool ieee80211_has_qos(const ieee80211_frame *wh) {
    return (wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) == IEEE80211_FC0_TYPE_DATA &&
           (wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_QOS) != 0;
}
static uint16_t ieee80211_get_qos(const ieee80211_frame *) { return 0; }
static u_int ieee80211_get_hdrlen(const ieee80211_frame *wh) { return ieee80211_has_qos(wh) ? 26U : 24U; }
static bool IEEE80211_IS_MULTICAST(const uint8_t *a) { return (a[0] & 1) != 0; }

struct ieee80211_key { enum ieee80211_cipher k_cipher = IEEE80211_CIPHER_NONE; uint32_t k_flags = 0; uint64_t k_tsc = 0; };
struct ieee80211_tx_ba { int ba_state = 0; };
struct ieee80211_channel { uint16_t ic_freq = 5745; uint32_t ic_flags = 0; };
struct ieee80211_node {
    ieee80211_channel *ni_chan = nullptr;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20;
    uint32_t ni_flags = IEEE80211_NODE_VHT;
    u_int ni_rsnprotos = IEEE80211_PROTO_RSN;
    enum ieee80211_cipher ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
    int ni_port_valid = 0;
    int ni_assoc_fail = 0;
    uint32_t ni_assoc_gen = 1;
    uint32_t ni_m4_gen = 0;
    uint8_t ni_m4_acked = 0;
    uint8_t ni_m4_wait_ticks = 0;
    uint16_t ni_tx_key_pending_mask = 0;
    int ni_txrate = 0, ni_txmcs = 0;
    struct { int rs_nrates = 1; } ni_rates;
    ieee80211_key ni_pairwise_key;
    ieee80211_tx_ba ni_tx_ba[16];
};
struct iwx_phy_ctxt { int id = 0; ieee80211_channel *channel = nullptr; };
struct iwx_node {
    ieee80211_node in_ni;
    iwx_phy_ctxt *in_phyctxt = nullptr;
    uint16_t in_id = 0, in_color = 0;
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
static int g_ifq_flush_calls = 0;
static void ifq_flush(int *q) { ++g_ifq_flush_calls; *q = 0; }

struct ieee80211com {
    _ifnet ic_if;
    int ic_mgtq = 0;
    void *ic_softc = nullptr;
    int ic_opmode = IEEE80211_M_STA;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = 0;
    uint32_t ic_caps = 0;
    enum ieee80211_cipher ic_rsngroupcipher = IEEE80211_CIPHER_NONE;
    ieee80211_key ic_nw_keys[IEEE80211_WEP_NKID];
    ieee80211_channel ic_channels[256];
    uint8_t ic_chan_active[32] = {};
    struct ieee80211_node *ic_bss = nullptr;
    void (*ic_event_handler)(ieee80211com *, int, void *) = nullptr;
    uint64_t ic_wcl_tx_packets[4] = {};
    bool ic_wcl_mac_reconfig = false;
    bool ic_wcl_scan_requested = false;
    bool ic_wcl_join_requested = false;
    unsigned ic_wcl_scan_preempt = 0;
};
static inline unsigned ieee80211_wcl_ac(unsigned) { return 0; }
enum { IEEE80211_EVT_DRIVER_STOPPED = 99, EDCA_AC_BE = 0, kCoexBaTxAgreed = 2 };

struct iwx_tx_data {
    DmaMap *map = nullptr;
    mbuf_t m = nullptr;
    iwx_node *in = nullptr;
    bus_addr_t cmd_paddr = 0;
    uint32_t flags = 0;
    uint8_t type = 0, is_eapol_m4 = 0;
    uint32_t m4_gen = 0, assoc_gen = 0;
};
struct iwx_tx_ring {
    iwx_dma_info desc_dma, cmd_dma, bc_tbl;
    iwx_tfh_tfd *desc = nullptr;
    iwx_device_cmd *cmd = nullptr;
    iwx_tx_data data[1024];
    int qid = IWX_INVALID_QUEUE;
    int tid = 0, queued = 0, cur = 0, tail = 0, hi_mark = 0, low_mark = 0, ring_count = 0;
};
struct iwx_rx_ring { int cur = 0; };
struct QFullMask {
    uint32_t bits = 0;
    void set(int q) { if (q < 32) bits |= (1U << q); }
    void clear(int q) { if (q < 32) bits &= ~(1U << q); }
};
struct task { const char *name = "t"; };
struct taskq {};
static taskq g_systq;
static taskq *const systq = &g_systq;

struct iwx_softc {
    ieee80211com sc_ic;
    int (*sc_newstate)(ieee80211com *, ieee80211_state, int) = [](ieee80211com *ic, ieee80211_state s, int) {
        ic->ic_state = s;
        return 0;
    };
    task init_task{"init"}, setkey_task{"setkey"}, awdl_start_task{"awdl"}, port_auth_task{"port"};
    enum ieee80211_state ns_nstate = IEEE80211_S_INIT;
    int ns_arg = 0;
    DmaTag *sc_dmat = nullptr;
    iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    iwx_rx_ring rxq;
    QFullMask qfullmsk;
    iwx_tx_ring sc_orphan_quarantined_rings[8];
    int sc_orphan_quarantined_count = 0;
    int first_data_qid = 0;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    int sc_flags = 0;
    int sc_generation = 1;
    uint32_t sc_assoc_gen = 1;
    uint32_t sc_fw_key_table = 0;
    int sc_fw_chunk_done = 0;
    uint32_t sc_fh_mask = 0xffffffffU, sc_hw_mask = 0xffffffffU;
    uint8_t sc_enabled_capa[16] = {};
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[IWX_MAX_TID_COUNT + 1];
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {}; uint64_t sc_tvqm_alloc_seq = 0; uint32_t sc_sta_epoch = 0; int sc_awdl_rx_baid_gen = -1; uint8_t sc_awdl_rx_baid[16][8] = {};
    uint8_t *sc_cmd_resp_pkt[1024] = {};
    size_t sc_cmd_resp_len[1024] = {};
    uint32_t sc_scan_uid = 0;
    uint32_t sc_wcl_scan_uid = 0;
    int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};
    int sc_fw = 0;
    iwx_phy_ctxt sc_phyctxt[2];
    struct { uint32_t txq_quarantine = 0; } sc_diag;
    taskq *sc_nswq = nullptr;
};

static std::vector<std::string> g_events;
static uint32_t g_csr_fh = 0, g_csr_hw = 0;
static uint32_t IWX_READ(iwx_softc *, uint32_t r) {
    if (r == IWX_CSR_MSIX_FH_INT_CAUSES_AD) return g_csr_fh;
    if (r == IWX_CSR_MSIX_HW_INT_CAUSES_AD) return g_csr_hw;
    return 0;
}
static void IWX_WRITE(iwx_softc *, uint32_t, uint32_t) {}
static void task_add(taskq *, task *t) { g_events.push_back(std::string("task_add:") + t->name); }
static void itlFwNoteRestart(unsigned s) { g_events.push_back("fw_restart:" + std::to_string(s)); }
static void itlFwDiagPublish() { g_events.push_back("fw_diag_publish"); }
static void rfkillPollArm(iwx_softc *) {}
static void ieee80211_set_link_state(ieee80211com *, int) { g_events.push_back("link_up"); }
static unsigned ieee80211_chan2ieee(ieee80211com *, ieee80211_channel *) { return 149; }
static ieee80211_key *ieee80211_get_txkey(ieee80211com *, ieee80211_frame *, ieee80211_node *ni) { return &ni->ni_pairwise_key; }
static mbuf_t ieee80211_encrypt(ieee80211com *, mbuf_t m, ieee80211_key *) { return m; }
static void IEEE80211_SEND_MGMT(ieee80211com *, ieee80211_node *, int, int) { g_events.push_back("send_deauth"); }
static void clock_interval_to_deadline(uint64_t n, uint64_t s, uint64_t *out) { *out = n * s; }

struct IORegistryEntry {
    static IORegistryEntry *getRegistryRoot() { static IORegistryEntry r; return &r; }
    void setProperty(const char *, const char *) {}
};

// Minimal AWDL / driver globals used by extracted functions
static bool awdlRx = false, awdlCoexAdded = false, awdlCoexMultiActive = false, awdlCoexTx = false, awdlCoexData = false;
static bool awdlCoexProbe = false, awdlCoexWant = false, awdlAmsduTx = false, awdlBaResponseInFlight = false;
static bool awdlCoexTxStaAdded = false, awdlCh6TxStaAdded = false, awdlSchedSecondTuned = false;
static int awdlCoexTxSettingUpGen = -1, awdlCoexBrokenGeneration = -1;
static unsigned awdlSchedSecondTxRefused = 0, awdlSchedSecondSyncSent = 0, awdlSchedSecondTxSent = 0;
static unsigned awdlAmsduTxLastLen = 0, awdlAmsduTxLastOffload = 0, awdlAmsduTxLastTb1 = 0;
static unsigned awdlAmsduTxLastSegs = 0, awdlAmsduTxLastSeg0 = 0, awdlAmsduTxLastSeg1 = 0, awdlAmsduTxLastQueue = 0;
static unsigned awdlPeerTxAggFrames = 0, awdlCoexBaTxFrames = 0;
static bool awdlCoexDataTx = false, awdlSchedSkew = false;
static uint64_t awdlCh6TxTplUS = 0, awdlSyncBuildUS = 0;
static unsigned awdlSyncLatEmptyN = 0, awdlSyncLatEmptySumUS = 0, awdlSyncLatEmptyMaxUS = 0;
static unsigned awdlSyncLatBusyN = 0, awdlSyncLatBusySumUS = 0, awdlSyncLatBusyMaxUS = 0;
static unsigned awdlSyncLatAggBusyN = 0, awdlSyncLatAggBusySumUS = 0;
static int awdlSyncSubmitRing = 0, awdlSyncSubmitAgg = 0;
static void awdlCoexPublish() {}
static bool awdlSchedSecondTxAllowed(const uint8_t *, bool) { return true; }
static unsigned kAwdlAmsduTxBuffer = 4096;
static bool awdlBurstSending = false, awdlTx80 = false, awdlBaTx = false, awdlBaTx80Active = false, awdlWide80Live = false, awdlWide80Refused = false;
static bool awdlCoexBaSendingAgg = false, awdlCoexSending = false, awdlCoexSendingData = false;
static bool awdlCoexSendingMgmt = false, awdlCh6TxSending = false;
static unsigned awdlCoexSendingPeer = 0;
static bool awdlMonitorTxArmed = false, awdlMonitorProbeStarted = false, awdlMonitorTxAttempted = false;
static bool awdlDataTx = false, awdlKickTransmit = false, awdlSyncTrain = false;
static int awdlMonitorQueue = -1, awdlMonitorGeneration = -1, awdlBaTxQueue = -1, awdlBaGeneration = -1;
static int awdlCoexQueue = -1, awdlCoexGeneration = -1, awdlCh6TxQueue = -1, awdlCh6TxGen = -1;
static int awdlCoexOrphanQueue = -1, awdlCoexOrphanGen = -1, awdlCoexPendingSlot = -1, awdlCoexLastSlot = -1;
static int awdlCoexPendingGeneration = -1, awdlBaTxFixedMcs = -1, awdlDataInFlight = 0, awdlFixedChannel = 0;
static int awdlCoexStationTransitionGen = -1, awdlCoexStationReadyGen = -1, awdlCoexRemovingGen = -1, awdlCoexAddingGen = -1;
static uint32_t awdlCoexStationTransitionOwner = 0, awdlCoexStationTransitionNext = 0;
static uint32_t awdlCoexQueueAssigned = 0, awdlCoexQueueWritePointer = 0, awdlCoexSendingMgmtToken = 0;
static uint32_t awdlCoexMgmtEnqueueId = 0, awdlCoexLastMgmtEnqueueId = 0, awdlCoexToken = 0;
static uint32_t awdlBaTxFixedFrames = 0, awdlTx80ConsecutiveMisses = 0, awdlTx80PeerGeneration = 0;
static uint32_t awdlTx80Requested = 0, awdlMonitorSubmitted = 0, awdlTxKicks = 0;
static uint64_t awdlTx80PeerUS = 0, awdlSubmitUS = 0;
static uint8_t awdlTx80Peer[6] = {};
static uint8_t awdlCoexSlotKind[256] = {}, awdlCoexSlotPeer[256] = {}, awdlCoexSlotToken[256] = {};
static uint32_t awdlCoexSlotBaPeerEpoch[256] = {}, awdlCoexSlotEnqueueId[256] = {};
static struct { int count = 0; void markNewestWideRate() {} } awdlBurst;
static struct { bool bulk = false; } awdlTx80Bulk;
static const char *awdlCoexQueueStage = "";
static bool itlLeaving = false;
static int itlLeaveWait = 0;
static unsigned itlLeaveSent = 0, itlLeaveProtected = 0, itlLeaveDrained = 0, itlLeaveTimedOut = 0;
static bool itlFwCrashRec = false;
static constexpr unsigned kItlFwCmdHist = 16;
static uint32_t itlFwCmdHistCode[kItlFwCmdHist], itlFwCmdHistNext = 0, itlFwCmdTimeouts = 0, itlFwLastTimeoutCmd = 0;
static uint64_t itlFwCmdHistUS[kItlFwCmdHist], itlFwLastTimeoutUS = 0;
static uint16_t itlFwCmdHistLen[kItlFwCmdHist];
static uint64_t awdlUptimeUS() { return 1000; }

namespace ItlAWDL {
enum class ParseResult { Valid, Invalid };
struct ActionFrame {};
static constexpr unsigned kAmsduMaxSubframes = 4;
static constexpr unsigned kMaxPeerSlots = 4;
struct PeerSlot { uint8_t station = 0; uint32_t epoch = 0; bool txAmsduAgreed = false; int txState = 0; bool added = false; };
static bool isPeerStation(unsigned) { return false; }
static bool sameAddress(const uint8_t *, const uint8_t *) { return false; }
static ParseResult parseAction(const uint8_t *, size_t, ActionFrame *) { return ParseResult::Invalid; }
static bool isAddbaFrame(const uint8_t *, size_t) { return false; }
static bool isDelbaFrame(const uint8_t *, size_t) { return false; }
static bool amsduWellFormed(const uint8_t *, size_t, unsigned) { return false; }
}
static ItlAWDL::PeerSlot awdlPeers[ItlAWDL::kMaxPeerSlots] = {};
static ItlAWDL::PeerSlot *awdlPeerForTxQueue(int) { return nullptr; }
static unsigned awdlPeerIndex(const ItlAWDL::PeerSlot &) { return 0; }
static void awdlCoexPeerHoldDrain(iwx_softc *, unsigned &) {}
static void awdlSessLog(const char *, ...) {}
static bool awdlCoexSetupCurrent(int) { return true; }
static bool awdlCoexOrphanMatches(iwx_softc *, int) { return false; }
static bool awdlCoexQueueMatches(iwx_softc *, int) { return false; }
static bool awdlCh6TxQueueMatches(iwx_softc *, int) { return false; }
static void *awdlPeerForTxQueueInGen(iwx_softc *, int) { return nullptr; }
static bool awdlCoexBaQueueCurrent(int, uint32_t, uint32_t, uint8_t) { return true; }
static bool awdlCoexDemandAllowed(iwx_softc *) { return false; }
static bool awdlMonitorRequestValid(mbuf_t) { return false; }
static bool awdlMonitorRequestValidCoex(mbuf_t) { return false; }
static void *awdlMonitorPending = nullptr;

struct CoexBaQueueOwner { int generation; uint32_t listener, peer; uint8_t slot; };
struct WorkLoop { bool inGate() { return true; } };
struct CommandGate {
    int wakeups = 0;
    int sleepResult = THREAD_AWAKENED;
    void (*onSleep)(iwx_softc *) = nullptr;
    iwx_softc *sleepSc = nullptr;
    template <typename F>
    IOReturn runAction(F, ...) { return kIOReturnSuccess; }
    int commandSleep(void *, AbsoluteTime, int) {
        if (onSleep && sleepSc) onSleep(sleepSc);
        return sleepResult;
    }
    void commandWakeup(void *) { ++wakeups; }
};

static uint8_t g_add_sta_ver = 12;
static uint8_t g_scd_ver = 3;
static uint8_t g_phy_ver = 4;
static int g_assign_qid = 2;
static bool g_use_real_send_cmd = false;
static bool g_fail_remove = false;
// Runs while the rollback's or the disable's SCD_QUEUE_REMOVE waits (a restart or a device stop, say).
static void (*g_during_remove)(iwx_softc *) = nullptr;
static void (*g_during_drain)(iwx_softc *) = nullptr;
static void (*g_during_flush)(iwx_softc *) = nullptr;
static int g_undrain_fail = 0;
static uint64_t *g_epoch = nullptr;
static iwx_rx_packet g_resp_pkt;
static uint32_t g_last_tx_flags = 0;

class ItlIwx {
public:
    iwx_softc com;
    WorkLoop wl;
    CommandGate gate;
    bool dmaDetaching = false;
    uint64_t dmaEpoch = 1;
    int awdl_starts = 0;
    int stop_calls = 0;
    int init_calls = 0;
    int alloc_ring_calls = 0;

    WorkLoop *getMainWorkLoop() { return &wl; }
    CommandGate *getMainCommandGate() { return &gate; }
    uint32_t getTxQueueSize() { return 65536; }

    void iwx_tx_ring_init(iwx_softc *, iwx_tx_ring *r, uint32_t sz) { r->ring_count = int(sz); }
    int iwx_dma_contig_alloc(DmaTag *, iwx_dma_info *d, size_t sz, size_t) {
        d->vaddr = calloc(1, sz);
        d->paddr = 0x10000;
        d->size = sz;
        return 0;
    }
    void iwx_dma_contig_free(iwx_dma_info *d) {
        free(d->vaddr);
        d->vaddr = nullptr;
        d->paddr = 0;
        d->size = 0;
    }
    int iwx_alloc_tx_ring(iwx_softc *sc, iwx_tx_ring *ring, int qid) {
        ++alloc_ring_calls;
        ring->qid = qid;
        ring->ring_count = 16;
        iwx_dma_contig_alloc(sc->sc_dmat, &ring->desc_dma, 16 * sizeof(iwx_tfh_tfd), 256);
        ring->desc = (iwx_tfh_tfd *)ring->desc_dma.vaddr;
        iwx_dma_contig_alloc(sc->sc_dmat, &ring->cmd_dma, 16 * sizeof(iwx_device_cmd), 64);
        ring->cmd = (iwx_device_cmd *)ring->cmd_dma.vaddr;
        iwx_dma_contig_alloc(sc->sc_dmat, &ring->bc_tbl, sizeof(iwx_gen3_bc_tbl), 128);
        return 0;
    }
    void iwx_reset_tx_ring(iwx_softc *, iwx_tx_ring *r) { r->queued = 0; r->cur = 0; r->tail = 0; }
    void iwx_clear_oactive(iwx_softc *, iwx_tx_ring *) {}
    void iwx_free_resp(iwx_softc *, iwx_host_cmd *h) { h->resp_pkt = nullptr; }
    size_t iwx_rx_packet_payload_len(iwx_rx_packet *) { return sizeof(iwx_tx_queue_cfg_rsp); }
    uint8_t iwx_lookup_cmd_ver(iwx_softc *, int g, int c) {
        if (g == IWX_LONG_GROUP && c == IWX_ADD_STA) return g_add_sta_ver;
        if (g == IWX_DATA_PATH_GROUP && c == IWX_SCD_QUEUE_CONFIG_CMD) return g_scd_ver;
        if (g == IWX_LONG_GROUP && c == IWX_PHY_CONTEXT_CMD) return g_phy_ver;
        return IWX_FW_CMD_VER_UNKNOWN;
    }
    int iwx_enable_txq(iwx_softc *, int sta_id, int qid, int tid, int) {
        g_events.push_back("enable_txq:" + std::to_string(sta_id) + ":" + std::to_string(qid) + ":" + std::to_string(tid));
        return 0;
    }
    int iwx_send_cmd_pdu_status(iwx_softc *, uint32_t id, uint16_t, const void *, uint32_t *status) {
        g_events.push_back("cmd_status:" + std::to_string(id));
        if (status) *status = IWX_ADD_STA_SUCCESS;
        return 0;
    }
    int iwx_drain_sta(iwx_softc *sc, iwx_node *, int drain) {
        g_events.push_back(std::string("drain:") + (drain ? "1" : "0"));
        if (drain && g_during_drain) g_during_drain(sc);
        if (!drain && g_undrain_fail > 0) { --g_undrain_fail; return ETIMEDOUT; }
        return 0;
    }
    int iwx_flush_sta_tids(iwx_softc *sc, int sta, uint16_t mask) {
        char buf[48];
        snprintf(buf, sizeof(buf), "flush:%d:0x%04x", sta, unsigned(mask));
        g_events.push_back(buf);
        if (g_during_flush) g_during_flush(sc);
        return 0;
    }
    int iwx_mimo_enabled(iwx_softc *) { return 1; }
    int iwx_auth(iwx_softc *) { g_events.push_back("auth"); return 0; }
    int iwx_phy_ctxt_update(iwx_softc *, iwx_phy_ctxt *, ieee80211_channel *, int, int, int) { g_events.push_back("phy_update"); return 0; }
    int iwx_phy_ctxt_cmd(iwx_softc *, iwx_phy_ctxt *, int, int, int, int) { return 0; }
    int iwx_add_sta_cmd(iwx_softc *, iwx_node *, int upd) { g_events.push_back("add_sta:" + std::to_string(upd)); return 0; }
    int iwx_mac_ctxt_cmd(iwx_softc *, iwx_node *, int act, int) { g_events.push_back("mac_ctxt:" + std::to_string(act)); return 0; }
    int iwx_cancel_session_protection(iwx_softc *sc, iwx_node *) {
        g_events.push_back("cancel_sp");
        sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE;
        return 0;
    }
    void iwx_unprotect_session(iwx_softc *sc, iwx_node *) { sc->sc_flags &= ~IWX_FLAG_TE_ACTIVE; }
    int iwx_sf_config(iwx_softc *, int) { return 0; }
    int iwx_allow_mcast(iwx_softc *) { return 0; }
    int iwx_effective_pslevel(iwx_softc *) { return 0; }
    int iwx_set_pslevel(iwx_softc *, int, int, int) { return 0; }
    int iwx_update_quotas(iwx_softc *, iwx_node *, int) { return 0; }
    int iwx_config_he_sta(iwx_softc *, ieee80211_node *) { return 0; }
    int iwx_rs_init(iwx_softc *, iwx_node *, bool) { return 0; }
    int iwx_rm_sta(iwx_softc *, iwx_node *) { return 0; }
    void iwx_clear_sta_keys(iwx_softc *, iwx_node *) {}
    int iwx_binding_cmd(iwx_softc *, iwx_node *, int) { return 0; }
    void iwx_del_task(iwx_softc *, taskq *, task *) {}
    void iwx_drain_setkey_q(iwx_softc *) {}
    int iwx_run_stop(iwx_softc *) { return 0; }
    int iwx_scan(iwx_softc *) { return 0; }
    int iwx_scan_abort(iwx_softc *) { return 0; }
    int awdlSchedSpCancel(iwx_softc *) { return 0; }
    void awdlCoexScheduleStart(iwx_softc *) { g_events.push_back("awdl_start"); ++awdl_starts; }
    void iwx_stop(_ifnet *ifp) { ++stop_calls; ifp->if_flags &= ~IFF_RUNNING; com.sc_flags &= ~(IWX_FLAG_HW_ERR | IWX_FLAG_FW_ERR); }
    int iwx_init(_ifnet *ifp) { ++init_calls; ifp->if_flags |= IFF_RUNNING; return 0; }
    void iwx_notif_intr(iwx_softc *) {}
    void iwx_nic_error(iwx_softc *) {}
    void iwx_update_rx_desc(iwx_softc *, iwx_rx_ring *, int) {}
    int iwx_check_rfkill(iwx_softc *) { return 0; }
    void wakeupOn(void *) {}
    uint8_t iwx_fw_valid_tx_ant(iwx_softc *) { return 3; }
    const iwx_rate *iwx_tx_fill_cmd(iwx_softc *, iwx_node *, ieee80211_frame *, uint32_t *flags, uint32_t *) {
        *flags = 0;
        static iwx_rate r{12, 0, 0};
        return &r;
    }
    void iwx_tx_update_byte_tbl(iwx_softc *, iwx_tx_ring *, int, uint16_t, uint16_t) {}
    int awdlCoexAmsduTry(iwx_softc *, ItlAWDL::PeerSlot &, mbuf_t) { return 0; }
    int awdlCoexAmsduTry(iwx_softc *, mbuf_t) { return 0; }
    int awdlCoexListener(iwx_softc *, bool) { return 0; }

    int iwx_send_cmd_mock(iwx_softc *sc, iwx_host_cmd *hcmd) {
        if (hcmd->id == IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_SCD_QUEUE_CONFIG_CMD)) {
            const auto *c = (const iwx_scd_queue_cfg_cmd *)hcmd->data[0];
            memset(&g_resp_pkt, 0, sizeof(g_resp_pkt));
            if (c->operation == IWX_SCD_QUEUE_ADD) {
                g_events.push_back("scd_v3_add:tid=" + std::to_string(c->u.add.tid));
                auto *rsp = (iwx_tx_queue_cfg_rsp *)g_resp_pkt.data;
                rsp->queue_number = htole16(uint16_t(g_assign_qid));
                rsp->write_pointer = 0;
            } else {
                g_events.push_back("scd_v3_remove:tid=" + std::to_string(c->u.remove.tid));
                if (g_fail_remove) g_resp_pkt.hdr.group_id = IWX_CMD_FAILED_MSK;
                if (g_during_remove) g_during_remove(sc);
            }
            hcmd->resp_pkt = &g_resp_pkt;
            return 0;
        }
        return iwx_send_cmd_real(sc, hcmd);
    }

    int iwx_send_cmd(iwx_softc *sc, iwx_host_cmd *hcmd) {
        return g_use_real_send_cmd ? iwx_send_cmd_real(sc, hcmd) : iwx_send_cmd_mock(sc, hcmd);
    }
    int iwx_send_cmd_real(iwx_softc *, iwx_host_cmd *);

    void iwx_free_tx_ring(iwx_softc *, iwx_tx_ring *);
    int iwx_add_aux_sta(iwx_softc *);
    int iwx_enable_mgmt_queue(iwx_softc *);
    int iwx_tvqm_alloc_txq(iwx_softc *, int, int);
    int iwx_tvqm_enable_txq(iwx_softc *, int, int, uint32_t, int = IWX_STATION_ID, const CoexBaQueueOwner * = nullptr);
    void iwx_tvqm_disable_txq(iwx_softc *, int, int, int, uint64_t);
    int iwx_run(iwx_softc *);
    int iwx_deauth(iwx_softc *);
    void iwx_try_promote_port_on_run(iwx_softc *);
    static void iwx_newstate_task(void *);
    static void iwx_init_task(void *);
    void iwx_leave_bss(iwx_softc *);
    int iwx_tx(iwx_softc *, mbuf_t, ieee80211_node *, int, int = -1);
    static int iwx_intr_msix(OSObject *, IOInterruptEventSource *, int);
};

// EXTRACTED_FNS

static int g_if_start_calls = 0;
static void test_if_start(_ifnet *) { ++g_if_start_calls; }

int main() {
    // 1. Bug A1 + A2: API 77 ADD_STA v12 releases pre-allocated txq[2] so fwqid=2 succeeds cleanly
    //    with 0 deferRecycling(), and iwx_tvqm_disable_txq brackets TXPATH_FLUSH with drain(1)/drain(0).
    {
        ItlIwx drv;
        DmaTag dma;
        iwx_softc *sc = &drv.com;
        sc->sc_dmat = &dma;
        iwx_node bss{};
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_flags = IWX_FLAG_STA_ACTIVE;
        g_add_sta_ver = 12; g_scd_ver = 3; g_assign_qid = 2; g_fail_remove = false;
        g_events.clear();

        // Simulate attach() pre-allocating txq[0..2]
        for (int q = 0; q <= IWX_QID_MGMT; ++q)
            assert(drv.iwx_alloc_tx_ring(sc, &sc->txq[q], q) == 0);
        assert(sc->txq[2].qid == 2 && sc->txq[2].ring_count == 16 && sc->txq[2].desc != nullptr);

        // iwx_add_aux_sta() on ADD_STA v12 frees unused txq[2] cleanly
        assert(drv.iwx_add_aux_sta(sc) == 0);
        assert(sc->txq[2].qid == IWX_INVALID_QUEUE && sc->txq[2].ring_count == 0);
        assert(sc->txq[2].desc == nullptr && sc->txq[2].cmd == nullptr);

        // iwx_enable_mgmt_queue() selects queue 1 (still allocated)
        assert(drv.iwx_enable_mgmt_queue(sc) == 0);
        assert(sc->first_data_qid == 1);

        // iwx_tvqm_alloc_txq(tid=0) receives fwqid=2 and SUCCEEDS (no -EBUSY, 0 deferRecycling)
        int q = drv.iwx_tvqm_alloc_txq(sc, 0, 0);
        assert(q == 2);
        assert(sc->sc_tid_data[0].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE);
        assert(dma.deferCount == 0);

        // iwx_tvqm_disable_txq() brackets TXPATH_FLUSH with drain:1 -> flush -> drain:0 -> scd_v3_remove
        g_events.clear();
        drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, sc->sc_tvqm_q_epoch[2]);
        assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE && sc->txq[2].qid == IWX_INVALID_QUEUE);
        auto pos = [&](const std::string &e) {
            auto it = std::find(g_events.begin(), g_events.end(), e);
            assert(it != g_events.end());
            return it - g_events.begin();
        };
        assert(pos("drain:1") < pos("flush:0:0x0001"));
        assert(pos("flush:0:0x0001") < pos("drain:0"));
        assert(pos("drain:0") < pos("scd_v3_remove:tid=0"));

        // Fallback to legacy ADD_STA < 12 re-allocates txq[2] if previously freed
        g_add_sta_ver = 11;
        int prev_allocs = drv.alloc_ring_calls;
        assert(drv.iwx_enable_mgmt_queue(sc) == 0);
        assert(sc->first_data_qid == 2 && drv.alloc_ring_calls == prev_allocs + 1);
        assert(sc->txq[2].qid == 2 && sc->txq[2].ring_count > 0);

        for (int qi = 0; qi <= IWX_QID_MGMT; ++qi)
            drv.iwx_free_tx_ring(sc, &sc->txq[qi]);
    }

    // 2. Bug B2: MSI-X SW_ERR_V2 sets IWX_FLAG_FW_ERR (not HW_ERR), wakes waiting cmd,
    //    iwx_send_cmd fast-aborts (no 1s timeout), iwx_leave_bss skips wait, and iwx_init_task reloads FW!
    {
        ItlIwx drv;
        DmaTag dma;
        iwx_softc *sc = &drv.com;
        sc->sc_dmat = &dma;
        sc->sc_ic.ic_if.if_softc = sc;
        sc->sc_ic.ic_if.if_flags = IFF_UP | IFF_RUNNING;
        assert(drv.iwx_alloc_tx_ring(sc, &sc->txq[0], 0) == 0);
        sc->txq[0].data[0].flags = IWX_TXDATA_FLAG_CMD_WAITING | IWX_TXDATA_FLAG_CMD_PENDING;

        g_csr_fh = 0;
        g_csr_hw = IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR_V2;
        g_events.clear();
        assert(ItlIwx::iwx_intr_msix(&drv, nullptr, 1) == 1);
        assert((sc->sc_flags & IWX_FLAG_FW_ERR) != 0);
        assert((sc->sc_flags & IWX_FLAG_HW_ERR) == 0);
        assert(drv.gate.wakeups == 1);

        // iwx_send_cmd returns ENXIO immediately on IWX_FLAG_FW_ERR
        g_use_real_send_cmd = true;
        iwx_host_cmd h{};
        h.id = IWX_ADD_STA;
        assert(drv.iwx_send_cmd(sc, &h) == ENXIO);

        // iwx_send_cmd sleeping when SW_ERR fires exits immediately with EIO (not EWOULDBLOCK)
        sc->sc_flags &= ~IWX_FLAG_FW_ERR;
        sc->txq[0].data[0].flags = 0;
        uint8_t dummy[8] = {};
        h.data[0] = dummy; h.len[0] = sizeof(dummy); h.flags = 0;
        drv.gate.sleepSc = sc;
        drv.gate.sleepResult = THREAD_AWAKENED;
        drv.gate.onSleep = [](iwx_softc *s) { s->sc_flags |= IWX_FLAG_FW_ERR; };
        assert(drv.iwx_send_cmd(sc, &h) == EIO);
        g_use_real_send_cmd = false;

        // iwx_leave_bss skips 100ms Deauth wait on IWX_FLAG_FW_ERR
        iwx_node bss{};
        bss.in_ni.ni_port_valid = 1;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_ic.ic_state = IEEE80211_S_RUN;
        sc->sc_flags |= IWX_FLAG_STA_ACTIVE | IWX_FLAG_FW_ERR;
        sc->first_data_qid = 1;
        g_events.clear();
        drv.iwx_leave_bss(sc);
        assert(std::find(g_events.begin(), g_events.end(), "send_deauth") == g_events.end());

        // iwx_init_task treats IWX_FLAG_FW_ERR as recoverable (reloads FW, clears FW_ERR)
        drv.stop_calls = 0; drv.init_calls = 0;
        ItlIwx::iwx_init_task(sc);
        assert(drv.stop_calls == 1 && drv.init_calls == 1);
        assert((sc->sc_flags & IWX_FLAG_FW_ERR) == 0);
        drv.iwx_free_tx_ring(sc, &sc->txq[0]);
    }

    // 3. Bug C1/C2/C3: iwx_run() runs add_sta before mac_ctxt, keeps RSN session protection until
    //    ni_port_valid (cancels immediately on Open), iwx_newstate_task(S_RUN) drains queued M2
    //    via if_start immediately, and iwx_deauth() flushes if_snd.
    {
        ItlIwx drv;
        iwx_softc *sc = &drv.com;
        iwx_node bss{};
        ieee80211_channel ch{};
        bss.in_ni.ni_chan = &ch;
        bss.in_ni.ni_port_valid = 0;
        bss.in_ni.ni_flags = IEEE80211_NODE_VHT | IEEE80211_NODE_TXRXPROT;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_ic.ic_flags = IEEE80211_F_RSNON;
        sc->sc_ic.ic_caps = IEEE80211_C_TX_M4_ACK_WAIT;
        sc->sc_ic.ic_if.if_softc = sc;
        sc->sc_ic.ic_if.if_start = test_if_start;
        setbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD);
        setbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_DYNAMIC_QUOTA);
        sc->sc_flags = IWX_FLAG_STA_ACTIVE | IWX_FLAG_TE_ACTIVE;

        // RSN iwx_run(): add_sta:1 before mac_ctxt:2, and session protection stays active!
        g_events.clear();
        assert(drv.iwx_run(sc) == 0);
        auto p_sta = std::find(g_events.begin(), g_events.end(), "add_sta:1");
        auto p_mac = std::find(g_events.begin(), g_events.end(), "mac_ctxt:2");
        assert(p_sta != g_events.end() && p_mac != g_events.end() && p_sta < p_mac);
        assert((sc->sc_flags & IWX_FLAG_TE_ACTIVE) != 0);
        assert(std::find(g_events.begin(), g_events.end(), "cancel_sp") == g_events.end());

        // M1 arrived during iwx_run() and left M2 in if_snd -> iwx_newstate_task(S_RUN) drains it immediately!
        sc->sc_ic.ic_state = IEEE80211_S_ASSOC;
        sc->ns_nstate = IEEE80211_S_RUN;
        sc->sc_ic.ic_if.if_snd = 1;
        g_if_start_calls = 0;
        g_events.clear();
        ItlIwx::iwx_newstate_task(sc);
        assert(sc->sc_ic.ic_state == IEEE80211_S_RUN);
        assert(g_if_start_calls == 1);
        // Port promotion cancelled session protection before awdl_start!
        assert(bss.in_ni.ni_port_valid == 1);
        assert((sc->sc_flags & IWX_FLAG_TE_ACTIVE) == 0);
        auto p_sp = std::find(g_events.begin(), g_events.end(), "cancel_sp");
        auto p_awdl = std::find(g_events.begin(), g_events.end(), "awdl_start");
        assert(p_sp != g_events.end() && p_awdl != g_events.end() && p_sp < p_awdl);

        // Open network cancels session protection immediately inside iwx_run()
        sc->sc_ic.ic_flags = 0;
        sc->sc_flags |= IWX_FLAG_TE_ACTIVE;
        g_events.clear();
        assert(drv.iwx_run(sc) == 0);
        assert((sc->sc_flags & IWX_FLAG_TE_ACTIVE) == 0);
        assert(std::find(g_events.begin(), g_events.end(), "cancel_sp") != g_events.end());

        // iwx_deauth() flushes stale if_snd frames
        sc->sc_ic.ic_if.if_snd = 3;
        g_ifq_flush_calls = 0;
        assert(drv.iwx_deauth(sc) == 0);
        assert(g_ifq_flush_calls == 1 && sc->sc_ic.ic_if.if_snd == 0);
    }

    // 4. Bug C4: iwx_tx() sets IWX_TX_FLAGS_HIGH_PRI on post-auth EAPOL G2 (contiguous AND chained mbuf),
    //    but NOT on ordinary IPv4 data frames.
    {
        ItlIwx drv;
        DmaTag dma;
        iwx_softc *sc = &drv.com;
        sc->sc_dmat = &dma;
        assert(drv.iwx_alloc_tx_ring(sc, &sc->txq[1], 1) == 0);
        sc->first_data_qid = 1;
        iwx_node bss{};
        bss.in_ni.ni_port_valid = 1;
        bss.in_ni.ni_pairwise_key.k_cipher = IEEE80211_CIPHER_CCMP;
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_ic.ic_flags = IEEE80211_F_RSNON;

        auto send_frame = [&](uint8_t et0, uint8_t et1, bool split_mbuf) -> uint16_t {
            mbuf_t head = new mbuf_obj();
            head->buf.assign(split_mbuf ? 24 : 36, 0);
            head->buf[0] = IEEE80211_FC0_TYPE_DATA;
            head->buf[1] = IEEE80211_FC1_PROTECTED;
            const uint8_t llc[8] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, et0, et1};
            if (split_mbuf) {
                mbuf_t body = new mbuf_obj();
                body->buf.assign(12, 0);
                memcpy(body->buf.data(), llc, 8);
                head->next = body;
            } else {
                memcpy(head->buf.data() + 24, llc, 8);
            }
            int idx = sc->txq[1].cur & (sc->txq[1].ring_count - 1);
            assert(drv.iwx_tx(sc, head, &bss.in_ni, 0) == 0);
            auto *tx3 = (const iwx_tx_cmd_gen3 *)sc->txq[1].cmd[idx].data;
            uint16_t f = le16toh(tx3->flags);
            mbuf_freem(sc->txq[1].data[idx].m);
            sc->txq[1].data[idx].m = nullptr;
            sc->txq[1].queued = 0;
            return f;
        };

        assert((send_frame(0x88, 0x8e, false) & IWX_TX_FLAGS_HIGH_PRI) != 0); // G2 contiguous
        assert((send_frame(0x88, 0x8e, true) & IWX_TX_FLAGS_HIGH_PRI) != 0);  // G2 prepended-mbuf
        assert((send_frame(0x08, 0x00, false) & IWX_TX_FLAGS_HIGH_PRI) == 0); // IPv4 normal data
        drv.iwx_free_tx_ring(sc, &sc->txq[1]);
    }

    // 7. codex review P0-1: a disable from an earlier generation (a task that slept through a restart) touches
    //    nothing; a disable for a queue number that is another TID's, or that the station doesn't own, touches
    //    nothing either. Only a mapping still naming the queue is cleared.
    {
        ItlIwx *drvp = new ItlIwx();   // the driver object is too large for main's frame many times over
        ItlIwx &drv = *drvp;
        DmaTag dma;
        iwx_softc *sc = &drv.com;
        sc->sc_dmat = &dma;
        iwx_node bss{};
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_flags = IWX_FLAG_STA_ACTIVE;
        g_add_sta_ver = 12; g_scd_ver = 3; g_assign_qid = 2; g_fail_remove = false;
        sc->first_data_qid = 1;
        int q = drv.iwx_tvqm_alloc_txq(sc, 0, 0);
        assert(q == 2 && sc->sc_tid_data[0].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE);
        const uint64_t e2 = sc->sc_tvqm_q_epoch[2];
        assert(e2 != 0);
        g_events.clear();
        drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation - 1, e2);     // stale generation
        assert(sc->sc_tid_data[0].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && g_events.empty());
        drv.iwx_tvqm_disable_txq(sc, 3, 2, sc->sc_generation, e2);         // queue 2 is TID 0's, not TID 3's
        assert(sc->sc_tid_data[0].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && g_events.empty());
        drv.iwx_tvqm_disable_txq(sc, 0, 5, sc->sc_generation, e2);         // never the station's (FREE)
        assert(sc->sc_tid_data[0].qid == 2 && g_events.empty());
        drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e2 + 1);     // another allocation's number
        assert(sc->sc_tid_data[0].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && g_events.empty());
        drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, 0);          // no allocation at all
        assert(sc->sc_tid_data[0].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && g_events.empty());
        // A restart while the disable's remove waits: the new generation's state is left as it is.
        g_during_remove = [](iwx_softc *s) { ++s->sc_generation; };
        drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e2);
        g_during_remove = nullptr;
        assert(sc->sc_tid_data[0].qid == IWX_INVALID_QUEUE);              // cleared before the wait, as its own
        assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_DISABLING);              // not freed or quarantined by the old call
        drv.iwx_free_tx_ring(sc, &sc->txq[2]);
        delete drvp;
    }

    // 8. codex review P0-4: a rollback whose remove fails after the device was stopped (dmaEpoch moved) writes no
    //    queue table of the next generation and leaves recycling alone; one that fails while a stop is only starting
    //    (generation moved, device not yet stopped) defers recycling but still records nothing.
    {
        for (int mode = 0; mode < 2; ++mode) {
            ItlIwx *drvp = new ItlIwx();
            ItlIwx &drv = *drvp;
            DmaTag dma;
            iwx_softc *sc = &drv.com;
            sc->sc_dmat = &dma;
            iwx_node bss{};
            sc->sc_ic.ic_bss = &bss.in_ni;
            sc->sc_flags = IWX_FLAG_STA_ACTIVE;
            g_add_sta_ver = 12; g_scd_ver = 3; g_assign_qid = 2;
            sc->first_data_qid = 1;
            // Queue 2 is taken by a ring the station doesn't know: the enable fails "queue-not-free", then rolls back.
            assert(drv.iwx_alloc_tx_ring(sc, &sc->txq[2], 2) == 0);
            g_fail_remove = true;
            g_epoch = &drv.dmaEpoch;
            g_during_remove = mode == 0 ? [](iwx_softc *s) { ++s->sc_generation; ++*g_epoch; }   // device stopped
                                        : [](iwx_softc *s) { ++s->sc_generation; };               // stop starting
            const int before = sc->sc_orphan_quarantined_count;
            const int err = drv.iwx_tvqm_enable_txq(sc, 0, 0, 16);
            g_during_remove = nullptr;
            g_fail_remove = false;
            assert(err < 0);
            assert(sc->sc_orphan_quarantined_count == before);
            assert(sc->txq[2].qid == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE);   // the other ring is untouched
            assert(dma.deferCount == (mode == 0 ? 0 : dma.deferCount) && (mode == 0 || dma.deferCount > 0));
            drv.iwx_free_tx_ring(sc, &sc->txq[2]);
            delete drvp;
        }
    }

    // 9. codex review (8600814) P0-1/P0-2/P1-3: the close's ownership after every wait, its entry states, and a QID
    //    given again to the same TID in the same generation (ABA).
    {
        ItlIwx *drvp = new ItlIwx();
        ItlIwx &drv = *drvp;
        DmaTag dma;
        iwx_softc *sc = &drv.com;
        sc->sc_dmat = &dma;
        static iwx_node bss{};
        sc->sc_ic.ic_bss = &bss.in_ni;
        sc->sc_flags = IWX_FLAG_STA_ACTIVE;
        g_add_sta_ver = 12; g_scd_ver = 3; g_assign_qid = 2; g_fail_remove = false;
        sc->first_data_qid = 1;
        auto count = [](const std::string &e) { return std::count(g_events.begin(), g_events.end(), e); };
        auto alloc = [&]() {
            const int q = drv.iwx_tvqm_alloc_txq(sc, 0, 0);
            assert(q == 2 && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && sc->sc_tvqm_q_epoch[2] != 0);
            return sc->sc_tvqm_q_epoch[2];
        };
        // (a) The queue changes hands while the drain waits (closed and given again to TID 0): no flush, no remove
        //     for the old allocation; the same station is still undrained; the new allocation is left ACTIVE.
        {
            const uint64_t old = alloc();
            static uint64_t g_new;
            g_during_drain = [](iwx_softc *s) {
                g_during_drain = nullptr;
                s->sc_tvqm_q_state[2] = IWX_TXQ_ACTIVE;
                s->sc_tvqm_q_tid[2] = 0;
                s->sc_tvqm_q_epoch[2] = g_new = ++s->sc_tvqm_alloc_seq;
                s->sc_tid_data[0].qid = 2;
            };
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, old);
            assert(count("drain:1") == 1 && count("drain:0") == 1);
            assert(count("flush:0:0x0001") == 0 && count("scd_v3_remove:tid=0") == 0);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && sc->sc_tvqm_q_epoch[2] == g_new);
            assert(sc->sc_tid_data[0].qid == 2 && sc->txq[2].qid == 2);
            // ... and a TID change during the drain is the same
            g_during_drain = [](iwx_softc *s) { g_during_drain = nullptr; s->sc_tvqm_q_tid[2] = 3; };
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, g_new);
            assert(count("flush:0:0x0001") == 0 && count("drain:0") == 1 && count("scd_v3_remove:tid=0") == 0);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FLUSHING && sc->sc_tvqm_q_tid[2] == 3);   // as found
            sc->sc_tvqm_q_tid[2] = 0;
            sc->sc_tvqm_q_state[2] = IWX_TXQ_ACTIVE;
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, g_new);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE && sc->sc_tvqm_q_epoch[2] == 0);
        }
        // (b) Entry states: QUARANTINED, FLUSHING, DISABLING, RELEASED start nothing and stay as they are; only
        //     ACTIVE and STOP_PENDING close.
        for (uint8_t st : {uint8_t(IWX_TXQ_QUARANTINED), uint8_t(IWX_TXQ_FLUSHING), uint8_t(IWX_TXQ_DISABLING),
                           uint8_t(IWX_TXQ_RELEASED)}) {
            const uint64_t e = alloc();
            sc->sc_tvqm_q_state[2] = st;
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(g_events.empty());
            assert(sc->sc_tvqm_q_state[2] == st && sc->txq[2].qid == 2 && sc->txq[2].desc != nullptr);
            assert(sc->sc_tid_data[0].qid == IWX_INVALID_QUEUE);    // the mapping never names a queue being closed
            sc->sc_tvqm_q_state[2] = IWX_TXQ_ACTIVE;
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE);
        }
        {
            const uint64_t e = alloc();
            sc->sc_tvqm_q_state[2] = IWX_TXQ_STOP_PENDING;
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE && sc->txq[2].qid == IWX_INVALID_QUEUE);
        }
        // (c) ABA: a finished close's number, called again after the QID went to TID 0 again, closes nothing.
        {
            const uint64_t first = alloc();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, first);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE);
            const uint64_t second = alloc();
            assert(second != first);
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, first);
            assert(g_events.empty() && sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && sc->sc_tid_data[0].qid == 2);
            //     ... and the same while the remove waits: freed and given again, the old close leaves it.
            static uint64_t g_third;
            g_during_remove = [](iwx_softc *s) {
                g_during_remove = nullptr;
                s->sc_tvqm_q_state[2] = IWX_TXQ_ACTIVE;
                s->sc_tvqm_q_epoch[2] = g_third = ++s->sc_tvqm_alloc_seq;
            };
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, second);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_ACTIVE && sc->sc_tvqm_q_epoch[2] == g_third);
            assert(sc->txq[2].qid == 2 && sc->txq[2].desc != nullptr);   // not freed under the new owner
            sc->sc_tid_data[0].qid = 2;
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, g_third);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE);
        }
        // (d) The station is removed and added again while the flush waits: no undrain or remove goes to the new
        //     station, and the queue (still the close's) is quarantined, not freed.
        {
            const uint64_t e = alloc();
            g_during_flush = [](iwx_softc *s) { g_during_flush = nullptr; s->sc_sta_epoch += 2; };
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(count("drain:1") == 1 && count("flush:0:0x0001") == 1);
            assert(count("drain:0") == 0 && count("scd_v3_remove:tid=0") == 0);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_QUARANTINED && sc->txq[2].desc != nullptr);
            drv.iwx_free_tx_ring(sc, &sc->txq[2]);
            sc->sc_tvqm_q_state[2] = IWX_TXQ_FREE;
            sc->sc_tvqm_q_epoch[2] = 0;
        }
        // (e) Undrain refused twice on the same station: the firmware is restarted (site 14), the queue
        //     quarantined. Once is retried and the close completes.
        {
            uint64_t e = alloc();
            g_undrain_fail = 1;
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(count("drain:0") == 2 && count("fw_restart:14") == 0 && sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE);
            e = alloc();
            g_undrain_fail = 2;
            g_events.clear();
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(count("drain:0") == 2 && count("fw_restart:14") == 1 && count("task_add:init") == 1);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_QUARANTINED && count("scd_v3_remove:tid=0") == 0);
            drv.iwx_free_tx_ring(sc, &sc->txq[2]);
            sc->sc_tvqm_q_state[2] = IWX_TXQ_FREE;
            sc->sc_tvqm_q_epoch[2] = 0;
        }
        // (f) The station changes while the SCD remove waits: the firmware's confirmation is about the queue, so
        //     the ring is freed; a refused remove (no confirmation) quarantines it.
        {
            const uint64_t e = alloc();
            g_during_remove = [](iwx_softc *s) { g_during_remove = nullptr; s->sc_sta_epoch += 2; };
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e);
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_FREE && sc->txq[2].qid == IWX_INVALID_QUEUE);
            const uint64_t e2 = alloc();
            g_fail_remove = true;
            drv.iwx_tvqm_disable_txq(sc, 0, 2, sc->sc_generation, e2);
            g_fail_remove = false;
            assert(sc->sc_tvqm_q_state[2] == IWX_TXQ_QUARANTINED && sc->txq[2].desc != nullptr);
            drv.iwx_free_tx_ring(sc, &sc->txq[2]);
        }
        delete drvp;
    }

    std::puts("API 77 TVQM lifecycle, FW_ERR fast-abort, and 4-way handshake M2/SP/G2: passed");
    return 0;
}
"""

extracted = extracted.replace("int ItlIwx::\niwx_send_cmd(", "int ItlIwx::\niwx_send_cmd_real(", 1)
extracted = extracted.replace("that->iwx_send_cmd(", "that->iwx_send_cmd_real(", 1)
program = program.replace("// EXTRACTED_FNS", extracted)

with tempfile.TemporaryDirectory(prefix="iwx-api77-tvqm-") as tmp:
    cpp = Path(tmp) / "test.cpp"
    exe = Path(tmp) / "test"
    cpp.write_text(program)
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all", str(cpp), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe)], check=True)
