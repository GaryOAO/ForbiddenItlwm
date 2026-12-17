#!/usr/bin/env python3
"""Exercise per-mbuf M4 ACK sync, multi-frame reclaim, and RSN/WPA Group Msg 1 EBUSY deferral.

Extracts real production functions from:
  - itl80211/openbsd/net80211/ieee80211_pae_output.c
  - itl80211/openbsd/net80211/ieee80211_pae_input.c
  - itlwm/hal_iwx/ItlIwx.cpp
and runs all 7 scenarios under ASan/UBSan.
"""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
pae_out_src = (root / "itl80211/openbsd/net80211/ieee80211_pae_output.c").read_text()
pae_in_src = (root / "itl80211/openbsd/net80211/ieee80211_pae_input.c").read_text()
input_c_src = (root / "itl80211/openbsd/net80211/ieee80211_input.c").read_text()
output_c_src = (root / "itl80211/openbsd/net80211/ieee80211_output.c").read_text()
proto_c_src = (root / "itl80211/openbsd/net80211/ieee80211_proto.c").read_text()
crypto_c_src = (root / "itl80211/openbsd/net80211/ieee80211_crypto.c").read_text()
awdl_hdr_src = (root / "include/AWDLBlockAck.hpp").read_text()
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
iwm_src = (root / "itlwm/hal_iwm/ItlIwm.cpp").read_text()
iwn_src = (root / "itlwm/hal_iwn/ItlIwn.cpp").read_text()


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


# Source capability opt-in checks: ItlIwx only, never ItlIwm/ItlIwn.
attach_fn = extract_fn(iwx_src, "bool ItlIwx::\niwx_attach(")
assert "IEEE80211_C_TX_M4_ACK_WAIT" in attach_fn, "iwx_attach must opt into IEEE80211_C_TX_M4_ACK_WAIT"
assert "IEEE80211_C_SCAN_PREEMPT" in attach_fn, "iwx_attach must opt into IEEE80211_C_SCAN_PREEMPT"
assert "IEEE80211_C_TX_M4_ACK_WAIT" not in iwm_src, "ItlIwm must not opt into IEEE80211_C_TX_M4_ACK_WAIT"
assert "IEEE80211_C_TX_M4_ACK_WAIT" not in iwn_src, "ItlIwn must not opt into IEEE80211_C_TX_M4_ACK_WAIT"

reclaim_status_slot_fn = extract_fn(awdl_hdr_src, "inline int reclaimStatusSlot(")

rx_decrypt_marker = """            if ((ic->ic_flags & IEEE80211_F_WEPON) ||
                ((ic->ic_flags & IEEE80211_F_RSNON) &&
                 (ni->ni_flags & IEEE80211_NODE_RXPROT))) {"""
rx_start = input_c_src.index(rx_decrypt_marker)
rx_brace = input_c_src.index("{", rx_start)
rx_depth = 1
rx_i = rx_brace + 1
while rx_depth:
    rx_depth += (input_c_src[rx_i] == "{") - (input_c_src[rx_i] == "}")
    rx_i += 1
rx_decrypt_block = input_c_src[rx_start:rx_i]
assert "(was_protected || (rxi->rxi_flags & IEEE80211_RXI_HWDEC))" in rx_decrypt_block, (
    "RA-P13-implicit-ack-plaintext: implicit confirm must require protected or HWDEC frame"
)

assoc_case_start = proto_c_src.index("\n\tcase IEEE80211_S_ASSOC:") + 1
assoc_case_end = proto_c_src.index("\n\tcase IEEE80211_S_RUN:", assoc_case_start)
assoc_case_block = proto_c_src[assoc_case_start:assoc_case_end]
crypto_clear_fn = extract_fn(crypto_c_src, "void\nieee80211_crypto_clear_groupkeys(")

proto_assoc_fn = f"""
static int run_proto_assoc_transition(struct ieee80211com *ic, enum ieee80211_state ostate, int mgt) {{
    struct _ifnet *ifp = &ic->ic_if;
    struct ieee80211_node *ni = ic->ic_bss;
    enum ieee80211_state nstate = IEEE80211_S_ASSOC;
    ic->ic_state = nstate;
    switch (nstate) {{
    {assoc_case_block}
    default: break;
    }}
    return 0;
}}
"""

input_rx_fn = f"""
static int run_data_rx_decrypt_and_confirm(struct ieee80211com *ic, mbuf_t m,
                                           struct ieee80211_node *ni,
                                           struct ieee80211_rxinfo *rxi) {{
    struct ieee80211_frame *wh = mtod(m, struct ieee80211_frame *);
    int hdrlen = ieee80211_get_hdrlen(wh);
    int hasqos = ieee80211_has_qos(wh);
    u_int16_t qos = hasqos ? ieee80211_get_qos(wh) : 0;
    {rx_decrypt_block}
    mbuf_freem(m);
    return 0;
err:
    if (m) mbuf_freem(m);
    return -1;
}}
"""

encap_start = output_c_src.index("mbuf_t\nieee80211_encap(")
output_encap_fn = output_c_src[encap_start : output_c_src.index("\n}\n", encap_start) + 2]

m4_tag_hdr_start = pae_out_src.index("#define IEEE80211_M4_TAG_MODULE")
m4_tag_hdr_end = pae_out_src.index("};", m4_tag_hdr_start) + 2
m4_tag_hdr = pae_out_src[m4_tag_hdr_start:m4_tag_hdr_end]

pae_out_fns = "\n\n".join([
    m4_tag_hdr,
    extract_fn(pae_out_src, "int\nieee80211_send_4way_msg4("),
    extract_fn(pae_out_src, "int\nieee80211_send_group_msg2("),
])

pae_in_fns = "\n\n".join([
    extract_fn(pae_in_src, "int\nieee80211_must_update_group_key("),
    extract_fn(pae_in_src, "void\nieee80211_recv_4way_msg3("),
    extract_fn(pae_in_src, "void\nieee80211_recv_rsn_group_msg1("),
    extract_fn(pae_in_src, "void\nieee80211_recv_wpa_group_msg1("),
])

# The station watchdog's clock and stall record (iwx_tx, the completions and iwx_watchdog use them), as is.
tx_clock_block = iwx_src[iwx_src.index("constexpr int kItlTxTimeoutTicks = 15;"):
                         iwx_src.index("static inline void itlFwNoteRestart(unsigned site, bool txAggStall = false)")]
iwx_fns = "\n\n".join([
    "#ifndef IWX_MAX_QUEUES\n#define IWX_MAX_QUEUES 31\n#endif\n" + tx_clock_block,
    extract_fn(iwx_src, "static inline uint16_t\niwx_pending_key_bit("),
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_alloc_gtk_slot("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_drain_setkey_q("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_remove_matching_setkey_q("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_clear_sta_keys("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_sta_igtk(") if "int ItlIwx::\niwx_set_sta_igtk(" in iwx_src else "int ItlIwx::iwx_set_sta_igtk(struct iwx_softc *, int, struct ieee80211_node *, struct ieee80211_key *, int) { return 0; }",
    extract_fn(iwx_src, "int ItlIwx::\niwx_install_key_sync("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_setkey_task("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_key("),
    extract_fn(iwx_src, "static bool\niwx_txq_reclaim_ok("),
    extract_fn(iwx_src, "static void\niwx_handle_m4_tx_done("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_queue_port_auth(") if "void ItlIwx::\niwx_queue_port_auth(" in iwx_src else "void ItlIwx::iwx_queue_port_auth(struct iwx_softc *, uint32_t, uint32_t) {}",
    extract_fn(iwx_src, "void ItlIwx::\niwx_port_auth_task(") if "void ItlIwx::\niwx_port_auth_task(" in iwx_src else "void ItlIwx::iwx_port_auth_task(void *) {}",
    extract_fn(iwx_src, "void ItlIwx::\niwx_try_promote_port_on_run("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_port_authorized(") if "void ItlIwx::\niwx_port_authorized(" in iwx_src else "void ItlIwx::iwx_port_authorized(struct ieee80211com *) {}",
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_fw_rateidx_ofdm(") if "uint32_t ItlIwx::\niwx_fw_rateidx_ofdm(" in iwx_src else "uint32_t ItlIwx::iwx_fw_rateidx_ofdm(uint8_t) { return 0; }",
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_fw_rateidx_cck(") if "uint32_t ItlIwx::\niwx_fw_rateidx_cck(" in iwx_src else "uint32_t ItlIwx::iwx_fw_rateidx_cck(uint8_t) { return 0; }",
    extract_fn(iwx_src, "const struct iwx_rate *ItlIwx::\niwx_tx_fill_cmd("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_tx_cmd_single("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_tx_ba_notif("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_txd_done("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_ampdu_txq_advance("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_rx_tx_cmd("),
    extract_fn(iwx_src, "static int iwx_tid_live_queue(const struct iwx_softc *sc, int tid)\n{"),
    extract_fn(iwx_src, "int ItlIwx::\niwx_tx("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_reset_tx_ring("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate(") if "void ItlIwx::\niwx_newstate(" in iwx_src else extract_fn(iwx_src, "int ItlIwx::\niwx_newstate("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_newstate_task("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_watchdog("),
])

program = r"""
#define IWX_TEST_WCL_SCAN_UID 1
#define IEEE80211_STA_ONLY 1
#include <sys/queue.h>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <vector>

using u_int = unsigned int;
using u_int8_t = uint8_t;
using u_int16_t = uint16_t;
using u_int32_t = uint32_t;
using u_int64_t = uint64_t;
using errno_t = int;
using OSObject = void;
using IOReturn = int;
using mbuf_tag_id_t = uint32_t;
using mbuf_tag_type_t = uint16_t;
using mbuf_how_t = uint32_t;
using caddr_t = char *;

#ifndef htons
static inline uint16_t htons(uint16_t x) { return uint16_t((x >> 8) | (x << 8)); }
#endif

constexpr IOReturn kIOReturnSuccess = 0;

#define XYLog(...) ((void)0)
#define DPRINTF(x) ((void)0)
#define DPRINTFN(n, x) ((void)0)
#define DEVNAME(sc) "iwx0"
#define KASSERT(cond, msg) assert(cond)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#define isset(a, i) (((a)[(i) / 8] & (1U << ((i) % 8))) != 0)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define _ALIGN(x, a) (((x) + ((a) - 1)) & ~((a) - 1))
#define splassert(x) ((void)0)
#define IC2IFP(ic) (&(ic)->ic_if)
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)
#define IEEE80211_IS_MULTICAST(addr) (((addr)[0] & 0x01) != 0)
#define explicit_bzero(p, n) memset((p), 0, (n))
#define container_of(ptr, type, member) reinterpret_cast<type *>(reinterpret_cast<char *>(ptr) - offsetof(type, member))

static inline uint16_t htole16(uint16_t x) { return x; }
static inline uint32_t htole32(uint32_t x) { return x; }
static inline uint64_t htole64(uint64_t x) { return x; }
static inline uint16_t le16toh(uint16_t x) { return x; }
static inline uint32_t le32toh(uint32_t x) { return x; }
static inline uint16_t le16_to_cpu(uint16_t x) { return x; }

static inline uint16_t BE_READ_2(const uint8_t *p) { return (uint16_t(p[0]) << 8) | p[1]; }
static inline uint64_t BE_READ_8(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}
static inline void BE_WRITE_2(uint8_t *p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v & 0xff); }
static inline void BE_WRITE_8(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; --i) { p[i] = uint8_t(v & 0xff); v >>= 8; }
}
static inline uint16_t LE_READ_2(const uint8_t *p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
static inline uint64_t LE_READ_6(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 5; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

#define M_NOWAIT 1
#define M_ZERO 2
static void *kern_malloc(size_t len, int, int) { return calloc(1, len); }
#define malloc(len, type, flags) kern_malloc((len), (type), (flags))

static int splnet() { return 0; }
static void splx(int) {}

enum {
    MBUF_WAITOK = 0,
    MBUF_DONTWAIT = 1,
    MT_DATA = 1,
    MBUF_PKTHDR = 0x02,
};

struct MbufTagEntry {
    mbuf_tag_id_t id;
    mbuf_tag_type_t type;
    void *data;
    size_t len;
};

struct MockMbuf {
    uint8_t buf[2048] = {};
    size_t offset = 64;
    size_t len = 0;
    size_t pkthdr_len = 0;
    uint32_t flags = MBUF_PKTHDR;
    std::vector<MbufTagEntry> tags;
};
using mbuf_t = MockMbuf *;

static int g_live_mbufs = 0;
static int g_live_mbuf_tags = 0;
static std::map<std::string, mbuf_tag_id_t> g_tag_registry;
static mbuf_tag_id_t g_next_tag_id = 100;
static bool g_fail_m4_tag_find = false;
static bool g_fail_m4_tag_alloc = false;

static errno_t mbuf_tag_id_find(const char *module_string, mbuf_tag_id_t *module_id) {
    if (g_fail_m4_tag_find && std::string(module_string) == "com.retropineaple.ForbiddenItlwm.m4")
        return ENOMEM;
    std::string key(module_string);
    auto it = g_tag_registry.find(key);
    if (it == g_tag_registry.end()) {
        it = g_tag_registry.emplace(key, g_next_tag_id++).first;
    }
    *module_id = it->second;
    return 0;
}

static errno_t mbuf_tag_allocate(mbuf_t m, mbuf_tag_id_t id, mbuf_tag_type_t type,
                                 size_t length, mbuf_how_t, void **data_p) {
    if (g_fail_m4_tag_alloc)
        return ENOMEM;
    if (!m || !(m->flags & MBUF_PKTHDR))
        return EINVAL;
    void *p = calloc(1, length);
    if (!p)
        return ENOMEM;
    m->tags.push_back({id, type, p, length});
    ++g_live_mbuf_tags;
    *data_p = p;
    return 0;
}

static errno_t mbuf_tag_find(mbuf_t m, mbuf_tag_id_t id, mbuf_tag_type_t type,
                             size_t *length, void **data_p) {
    if (!m)
        return ENOENT;
    for (auto &t : m->tags) {
        if (t.id == id && t.type == type) {
            if (length) *length = t.len;
            if (data_p) *data_p = t.data;
            return 0;
        }
    }
    return ENOENT;
}

static mbuf_t mbuf_alloc_test(size_t headroom = 64) {
    auto *m = new MockMbuf();
    m->offset = headroom;
    ++g_live_mbufs;
    return m;
}

static void mbuf_freem(mbuf_t m) {
    if (!m) return;
    for (auto &t : m->tags) {
        free(t.data);
        --g_live_mbuf_tags;
    }
    m->tags.clear();
    --g_live_mbufs;
    delete m;
}

static void *mbuf_data(mbuf_t m) { return m->buf + m->offset; }
static size_t mbuf_len(mbuf_t m) { return m->len; }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->pkthdr_len; }
static uint32_t mbuf_flags(mbuf_t m) { return m->flags; }
static mbuf_t mbuf_next(mbuf_t) { return nullptr; }
static void mbuf_setlen(mbuf_t m, size_t l) { m->len = l; }
static void mbuf_pkthdr_setlen(mbuf_t m, size_t l) { m->pkthdr_len = l; }
static void mbuf_adj(mbuf_t m, int delta) {
    if (delta >= 0) {
        m->offset += size_t(delta);
        m->len -= size_t(delta);
        m->pkthdr_len -= size_t(delta);
    }
}
static errno_t mbuf_prepend(mbuf_t *mp, size_t len, mbuf_how_t) {
    mbuf_t m = *mp;
    assert(m->offset >= len);
    m->offset -= len;
    m->len += len;
    m->pkthdr_len += len;
    return 0;
}
#define mtod(m, type) reinterpret_cast<type>(mbuf_data(m))

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};

enum ieee80211_cipher {
    IEEE80211_CIPHER_NONE = 0,
    IEEE80211_CIPHER_USEGROUP = 1,
    IEEE80211_CIPHER_WEP40 = 2,
    IEEE80211_CIPHER_TKIP = 4,
    IEEE80211_CIPHER_CCMP = 8,
    IEEE80211_CIPHER_BIP = 16,
};

enum ieee80211_akm {
    IEEE80211_AKM_PSK = 2,
};

enum {
    IEEE80211_WEP_NKID = 4,
    IEEE80211_GROUP_NKID = 6,
    IEEE80211_NUM_TID = 16,
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_WIDTH_20_NOHT = 20,
    IEEE80211_M_STA = 1,
    IEEE80211_M_IBSS = 0,
    IEEE80211_M_MONITOR = 8,
    IEEE80211_PROTO_NONE = 0,
    IEEE80211_PROTO_RSN = 1 << 0,
    IEEE80211_PROTO_WPA = 1 << 1,
    IEEE80211_KEY_GROUP = 0x00000001,
    IEEE80211_KEY_TX = 0x00000002,
    IEEE80211_KEY_IGTK = 0x00000004,
    IEEE80211_KEY_SWCRYPTO = 0x00000008,
    IEEE80211_NODE_QOS = 1 << 1,
    IEEE80211_NODE_HT = 1 << 2,
    IEEE80211_NODE_MFP = 1 << 7,
    IEEE80211_NODE_PMK = 1 << 8,
    IEEE80211_NODE_RSN_NEW_PTK = 1 << 9,
    IEEE80211_NODE_RXPROT = 1 << 10,
    IEEE80211_NODE_TXPROT = 1 << 11,
    IEEE80211_NODE_TXRXPROT = (IEEE80211_NODE_TXPROT | IEEE80211_NODE_RXPROT),
    IEEE80211_NODE_TXMGMTPROT = 1 << 12,
    IEEE80211_NODE_RXMGMTPROT = 1 << 13,
    IEEE80211_C_TX_M4_ACK_WAIT = 0x00400000,
    IEEE80211_C_TX_AMPDU_SETUP_IN_RS = 0x00800000,
    IEEE80211_F_RSNON = 1 << 21,
    IEEE80211_F_WEPON = 1 << 8,
    IEEE80211_F_COUNTERM = 1 << 22,
    IEEE80211_F_QOS = 1 << 23,
    IEEE80211_RXI_HWDEC = 1 << 1,
    IEEE80211_BA_AGREED = 2,
    IEEE80211_ADDR_LEN = 6,
    IEEE80211_FC0_VERSION_0 = 0x00,
    IEEE80211_FC0_TYPE_MASK = 0x0c,
    IEEE80211_FC0_TYPE_MGT = 0x00,
    IEEE80211_FC0_TYPE_CTL = 0x04,
    IEEE80211_FC0_TYPE_DATA = 0x08,
    IEEE80211_FC0_SUBTYPE_MASK = 0xf0,
    IEEE80211_FC0_SUBTYPE_NODATA = 0x40,
    IEEE80211_FC0_SUBTYPE_QOS = 0x80,
    IEEE80211_FC0_SUBTYPE_ASSOC_REQ = 0x00,
    IEEE80211_FC0_SUBTYPE_DEAUTH = 0xc0,
    IEEE80211_FC1_DIR_MASK = 0x03,
    IEEE80211_FC1_DIR_NODS = 0x00,
    IEEE80211_FC1_DIR_TODS = 0x01,
    IEEE80211_FC1_DIR_FROMDS = 0x02,
    IEEE80211_FC1_DIR_DSTODS = 0x03,
    IEEE80211_FC1_RETRY = 0x08,
    IEEE80211_FC1_PROTECTED = 0x40,
    IEEE80211_SEQ_SEQ_SHIFT = 4,
    IEEE80211_QOS_TID = 0x0f,
    IEEE80211_QOS_AMSDU = 0x0080,
    IEEE80211_QOS_ACK_POLICY_NORMAL = 0x0000,
    IEEE80211_QOS_ACK_POLICY_NOACK = 0x0020,
    IEEE80211_RATE_VAL = 0x7f,
    ETHERTYPE_PAE = 0x888e,
    LLC_SNAPFRAMELEN = 8,
    LLC_SNAP_LSAP = 0xaa,
    LLC_UI = 0x03,
    DLT_IEEE802_11 = 105,
    DLT_IEEE802_11_RADIO = 127,
    IEEE80211_REASON_AUTH_LEAVE = 3,
    IEEE80211_REASON_RSN_DIFFERENT_IE = 17,
    IEEE80211_REASON_BAD_PAIRWISE_CIPHER = 19,
    IEEE80211_ELEMID_RSN = 48,
    IEEE80211_ELEMID_RSNXE = 244,
    IEEE80211_ELEMID_VENDOR = 221,
    IEEE80211_KDE_GTK = 1,
    IEEE80211_KDE_IGTK = 9,
    EAPOL_KEY_NONCE_LEN = 32,
    EAPOL_KEY_MIC_LEN = 16,
    EAPOL_KEY_IV_LEN = 16,
    EAPOL_KEY_PAIRWISE = 0x0008,
    EAPOL_KEY_INSTALL = 0x0040,
    EAPOL_KEY_KEYACK = 0x0080,
    EAPOL_KEY_KEYMIC = 0x0100,
    EAPOL_KEY_SECURE = 0x0200,
    EAPOL_KEY_ENCRYPTED = 0x1000,
    EAPOL_KEY_WPA_TX = 0x0040,
    EAPOL_KEY_WPA_KID_SHIFT = 4,
    IEEE80211_CHAN_PASSIVE = 0x0200,
    IEEE80211_CHAN_DFS = 0x00080000,
    IEEE80211_CHAN_NOADHOC = 0x00200000,
    RSNA_SUPP_INITIALIZE = 0,
    RSNA_SUPP_PTKSTART = 1,
    RSNA_SUPP_PTKNEGOTIATING = 2,
    RNSA_SUPP_PTKDONE = 3,
    LINK_STATE_DOWN = 0,
    LINK_STATE_UP = 1,
    IEEE80211_EVT_PORT_AUTHORIZED = 10,
    IEEE80211_EVT_STA_DEAUTH = 2,
    IFF_UP = 0x1,
    IFF_RUNNING = 0x40,
    IFF_DEBUG = 0x04,
    EDCA_AC_BE = 0,
    IWX_MGMT_TID = 16,
    IWX_MAX_TID_COUNT = 8,
    IWX_MAX_TVQM_QUEUES = 32,
    IWX_MIN_256_BA_QUEUE_SIZE_GEN3 = 256,
    IWX_TFH_NUM_TBS = 25,
    IWX_FIRST_TB_SIZE = 128,
    IWX_RBUF_SIZE = 4096,
    IWX_RX_MQ_RING_COUNT = 512,
    IWX_INVALID_QUEUE = 0xffff,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_STATION_ID = 0,
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_TX_CMD = 0x1c,
    IWX_ADD_STA_KEY = 0x17,
    IWX_MGMT_MCAST_KEY = 0x1f,
    IWX_UCODE_TLV_CAPA_MULTI_QUEUE_RX_SUPPORT = 68,
    IWX_ADD_STA_STATUS_MASK = 0xff,
    IWX_ADD_STA_SUCCESS = 0x1,
    IWX_ADD_STA_MODIFY_NON_EXISTING_STA = 0x8,
    IWX_STA_KEY_MAX_DATA_KEY_NUM = 4,
    IWX_STA_KEY_FLG_NO_ENC = 0,
    IWX_STA_KEY_FLG_CCM = 2,
    IWX_STA_KEY_FLG_CMAC = 6,
    IWX_STA_KEY_FLG_WEP_KEY_MAP = 1 << 3,
    IWX_STA_KEY_FLG_KEYID_POS = 8,
    IWX_STA_KEY_FLG_KEYID_MSK = 3 << 8,
    IWX_STA_KEY_NOT_VALID = 1 << 11,
    IWX_STA_KEY_MULTICAST = 1 << 14,
    IWX_STA_KEY_MFP = 1 << 15,
    IWX_FLAG_SCANNING = 0x04,
    IWX_FLAG_MAC_ACTIVE = 0x08,
    IWX_FLAG_BINDING_ACTIVE = 0x10,
    IWX_FLAG_STA_ACTIVE = 0x20,
    IWX_FLAG_TE_ACTIVE = 0x40,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_BGSCAN = 0x200,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 1,
    IWX_TX_STATUS_MSK = 0xff,
    IWX_TX_STATUS_SUCCESS = 0x01,
    IWX_TX_STATUS_DIRECT_DONE = 0x02,
    IWX_TX_STATUS_POSTPONE_DELAY = 0x40,
    IWX_TX_STATUS_POSTPONE_CALC_TTAK = 0x44,
    IWX_TX_STATUS_FAIL_INTERNAL_CROSSED_RETRY = 0x81,
    IWX_TX_STATUS_FAIL_SHORT_LIMIT = 0x82,
    IWX_TX_FLAGS_ENCRYPT_DIS = 1 << 12,
    IWX_RATE_MCS_MOD_TYPE_MSK = 0x7 << 8,
    IWX_RATE_MCS_VHT_MSK = 2 << 8,
    IWX_RATE_MCS_CHAN_WIDTH_MSK = 0x7 << 11,
    IWX_RATE_MCS_CHAN_WIDTH_80 = 2 << 11,
    IWX_RATE_MCS_NSS_MSK = 0x7 << 14,
    IWX_RATE_MCS_ANT_AB_MSK = 0x3 << 16,
    IWX_RATE_MCS_ANT_POS = 16,
    IWX_RATE_MCS_CCK_MSK = 0,
    IWX_RATE_MCS_LEGACY_OFDM_MSK = 1 << 8,
    IWX_RATE_MCS_HT_MSK = 2 << 8,
    IWX_RATE_MCS_HT_MSK_V1 = 1 << 8,
    IWX_RATE_MCS_CCK_MSK_V1 = 1 << 9,
    IWX_RATE_HT_MCS_CODE_MSK = 0x7,
    IWX_RATE_LEGACY_RATE_MSK = 0x7,
    IWX_RATE_1M_INDEX = 0,
    IWX_RATE_2M_INDEX = 1,
    IWX_RATE_5M_INDEX = 2,
    IWX_RATE_11M_INDEX = 3,
    IWX_RATE_6M_INDEX = 4,
    IWX_RATE_MCS_0_INDEX = 4,
    IWX_RATE_9M_INDEX = 5,
    IWX_RATE_12M_INDEX = 6,
    IWX_RATE_MCS_1_INDEX = 6,
    IWX_RATE_MCS_8_INDEX = 7,
    IWX_RATE_18M_INDEX = 8,
    IWX_RATE_MCS_2_INDEX = 8,
    IWX_RATE_24M_INDEX = 9,
    IWX_RATE_MCS_3_INDEX = 9,
    IWX_RATE_MCS_9_INDEX = 10,
    IWX_RATE_36M_INDEX = 11,
    IWX_RATE_MCS_4_INDEX = 11,
    IWX_RATE_MCS_10_INDEX = 12,
    IWX_RATE_48M_INDEX = 13,
    IWX_RATE_MCS_5_INDEX = 13,
    IWX_RATE_MCS_11_INDEX = 14,
    IWX_RATE_54M_INDEX = 15,
    IWX_RATE_MCS_6_INDEX = 15,
    IWX_RATE_MCS_7_INDEX = 16,
    IWX_RATE_MCS_12_INDEX = 17,
    IWX_RATE_MCS_13_INDEX = 18,
    IWX_RATE_MCS_14_INDEX = 19,
    IWX_RATE_MCS_15_INDEX = 20,
    IWX_RIDX_OFDM = 4,
    IWX_RATE_1M_PLCP = 10,
    IWX_RATE_2M_PLCP = 20,
    IWX_RATE_5M_PLCP = 55,
    IWX_RATE_11M_PLCP = 110,
    IWX_RATE_6M_PLCP = 13,
    IWX_RATE_9M_PLCP = 15,
    IWX_RATE_12M_PLCP = 5,
    IWX_RATE_18M_PLCP = 7,
    IWX_RATE_24M_PLCP = 9,
    IWX_RATE_36M_PLCP = 11,
    IWX_RATE_48M_PLCP = 1,
    IWX_RATE_54M_PLCP = 3,
    IWX_RATE_INVM_PLCP = 0xff,
    IWX_RATE_HT_SISO_MCS_0_PLCP = 0,
    IWX_RATE_HT_SISO_MCS_1_PLCP = 1,
    IWX_RATE_HT_SISO_MCS_2_PLCP = 2,
    IWX_RATE_HT_SISO_MCS_3_PLCP = 3,
    IWX_RATE_HT_SISO_MCS_4_PLCP = 4,
    IWX_RATE_HT_SISO_MCS_5_PLCP = 5,
    IWX_RATE_HT_SISO_MCS_6_PLCP = 6,
    IWX_RATE_HT_SISO_MCS_7_PLCP = 7,
    IWX_RATE_HT_MIMO2_MCS_8_PLCP = 0x8,
    IWX_RATE_HT_MIMO2_MCS_9_PLCP = 0x9,
    IWX_RATE_HT_MIMO2_MCS_10_PLCP = 0xa,
    IWX_RATE_HT_MIMO2_MCS_11_PLCP = 0xb,
    IWX_RATE_HT_MIMO2_MCS_12_PLCP = 0xc,
    IWX_RATE_HT_MIMO2_MCS_13_PLCP = 0xd,
    IWX_RATE_HT_MIMO2_MCS_14_PLCP = 0xe,
    IWX_RATE_HT_MIMO2_MCS_15_PLCP = 0xf,
    IWX_RATE_HT_SISO_MCS_INV_PLCP = 0x1a,
    IWX_TX_FLAGS_HIGH_PRI = 1 << 2,
    IWX_TX_FLAGS_CMD_RATE = 1 << 6,
    IWX_FW_CMD_VER_UNKNOWN = 255,
    IWX_LONG_GROUP = 1,
    IWX_CMD_ASYNC = 1 << 0,
    BUS_DMASYNC_POSTREAD = 0,
};

#define IWX_TX_CMD_OFFLD_MH_SIZE(x) ((x) << 8)
#define IWX_TX_CMD_OFFLD_MH_MASK 0x1f

#define IWX_AGG_SSN_TO_TXQ_IDX(x, n) ((x) & ((n) - 1))

static const uint8_t IEEE80211_OUI[3] = {0x00, 0x0f, 0xac};
static const uint8_t MICROSOFT_OUI[3] = {0x00, 0x50, 0xf2};

struct task { const char *name = "t"; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static bool awdlCoexProbe = false, awdlCoexWant = false, awdlStopping = false;
static uint32_t awdlCoexStationTransitionNext = 0, awdlCoexStationTransitionOwner = 0;
static int awdlCoexStationTransitionGen = -1, awdlCoexStationReadyGen = -1;
static int awdlCoexAddingGen = -1, awdlCoexRemovingGen = -1, awdlCoexTxSettingUpGen = -1;
static int awdlCoexBrokenGeneration = -1;
static int g_init_task_calls = 0;
static bool g_port_auth_scheduled = false;
static int g_last_event_code = -1;
static void test_event_handler(struct ieee80211com *, int code, void *) { g_last_event_code = code; }
static bool task_add(taskq *, task *t) { if (t && strcmp(t->name, "init") == 0) ++g_init_task_calls; return true; }

struct ieee80211_eapol_key {
    uint8_t version;
    uint8_t type;
    uint8_t len[2];
    uint8_t desc;
    uint8_t info[2];
    uint8_t keylen[2];
    uint8_t replaycnt[8];
    uint8_t nonce[EAPOL_KEY_NONCE_LEN];
    uint8_t iv[EAPOL_KEY_IV_LEN];
    uint8_t rsc[8];
    uint8_t reserved[8];
    uint8_t mic[EAPOL_KEY_MIC_LEN];
    uint8_t paylen[2];
} __attribute__((packed));

struct ieee80211_frame {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
} __attribute__((packed));

struct ieee80211_frame_min {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
} __attribute__((packed));

struct ieee80211_qosframe {
    uint8_t i_fc[2];
    uint8_t i_dur[2];
    uint8_t i_addr1[6];
    uint8_t i_addr2[6];
    uint8_t i_addr3[6];
    uint8_t i_seq[2];
    uint8_t i_qos[2];
} __attribute__((packed));

struct ether_header {
    uint8_t ether_dhost[6];
    uint8_t ether_shost[6];
    uint16_t ether_type;
} __attribute__((packed));

struct llc {
    uint8_t llc_dsap;
    uint8_t llc_ssap;
    uint8_t llc_control;
    struct {
        uint8_t org_code[3];
        uint16_t ether_type;
    } __attribute__((packed)) llc_snap;
} __attribute__((packed));

struct ieee80211_key {
    u_int8_t k_id;
    enum ieee80211_cipher k_cipher;
    u_int k_flags;
    u_int k_len;
    u_int64_t k_rsc[IEEE80211_NUM_TID];
    u_int64_t k_mgmt_rsc;
    u_int64_t k_tsc;
    u_int8_t k_key[32];
    void *k_priv;
};

struct ieee80211_ptk {
    uint8_t kck[16];
    uint8_t kek[16];
    uint8_t tk[32];
};

struct ieee80211_sae { int sae_state = 0; int sae_h2e = 0; };
struct ieee80211_channel { uint16_t ic_freq = 5180; uint32_t ic_flags = 0; };
struct ieee80211_tx_ba { int ba_state = 0; };
struct ieee80211_rateset { uint8_t rs_nrates = 1; uint8_t rs_rates[16] = {12, 24, 48}; };
static const struct ieee80211_rateset ieee80211_std_rateset_11a = {8, {12, 18, 24, 36, 48, 72, 96, 108}};
static const struct ieee80211_rateset ieee80211_std_rateset_11b = {4, {2, 4, 11, 22}};

struct ieee80211_node {
    uint8_t ni_macaddr[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t ni_bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    struct ieee80211_channel *ni_chan = nullptr;
    uint8_t ni_chw = IEEE80211_CHAN_WIDTH_20_NOHT;
    uint32_t ni_flags = 0;
    uint32_t ni_rsn_supp_state = 0;
    u_int ni_rsnprotos = IEEE80211_PROTO_RSN;
    u_int ni_rsnakms = IEEE80211_AKM_PSK;
    u_int ni_rsnciphers = IEEE80211_CIPHER_CCMP;
    enum ieee80211_cipher ni_rsncipher = IEEE80211_CIPHER_CCMP;
    enum ieee80211_cipher ni_rsngroupcipher = IEEE80211_CIPHER_CCMP;
    enum ieee80211_cipher ni_rsngroupmgmtcipher = IEEE80211_CIPHER_BIP;
    uint8_t ni_nonce[EAPOL_KEY_NONCE_LEN] = {};
    uint8_t ni_pmk[32] = {};
    uint8_t *ni_rsnie = nullptr;
    uint8_t ni_rsnxe[18] = {};
    uint8_t ni_rsnxe_len = 0;
    uint64_t ni_replaycnt = 0;
    uint8_t ni_replaycnt_ok = 0;
    struct ieee80211_ptk ni_ptk = {};
    struct ieee80211_sae ni_sae;
    struct ieee80211_key ni_pairwise_key = {};
    u_int8_t ni_key_count = 0;
    int ni_port_valid = 0;
    int ni_assoc_fail = 0;
    uint32_t ni_assoc_gen = 0;
    uint32_t ni_m4_gen = 0;
    uint8_t ni_m4_acked = 0;
    uint8_t ni_m4_wait_ticks = 0;
    uint8_t ni_group_msg2_pending = 0;
    uint16_t ni_tx_key_pending_mask = 0;
    struct ieee80211_tx_ba ni_tx_ba[IEEE80211_NUM_TID] = {};
    struct ieee80211_rateset ni_rates = {};
    int ni_inact = 0;
    uint16_t ni_txseq = 0;
    uint16_t ni_qos_txseqs[IEEE80211_NUM_TID] = {};
    int ni_txrate = 0;
    int ni_txmcs = 0;
    int refcnt = 1;
};

struct iwx_node {
    struct ieee80211_node in_ni;
    void *in_phyctxt = nullptr;
    uint8_t in_macaddr[6] = {};
};

struct NetStats { uint64_t outputErrors = 0; uint64_t outputPackets = 0; };
struct _ifnet {
    void *if_softc = nullptr;
    const char *if_xname = "iwx0";
    unsigned if_flags = IFF_UP | IFF_RUNNING;
    int if_timer = 0;
    int if_snd = 0;
    void (*if_start)(struct _ifnet *) = nullptr;
    NetStats stats;
    NetStats *netStat = &stats;
};
static bool ifq_empty(int *q) { return *q == 0; }
static bool mq_empty(int *q) { return *q == 0; }

struct ieee80211_stats {
    uint64_t is_rx_eapol_replay = 0;
    uint64_t is_rx_eapol_badmic = 0;
    uint64_t is_rx_unencrypted = 0;
    uint64_t is_rx_wepfail = 0;
    uint64_t is_tx_nonode = 0;
    uint64_t is_tx_noauth = 0;
    uint64_t is_tx_nombuf = 0;
};
struct ieee80211_rxinfo {
    uint32_t rxi_flags = 0;
};

struct ieee80211com {
    struct _ifnet ic_if;
    int ic_mgtq = 0;
    void *ic_softc = nullptr;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = IEEE80211_F_RSNON;
    uint32_t ic_caps = 0;
    int ic_opmode = IEEE80211_M_STA;
    u_int ic_rsnciphers = IEEE80211_CIPHER_CCMP;
    enum ieee80211_cipher ic_rsngroupcipher = IEEE80211_CIPHER_NONE;
    int ic_igtk_kid = 4;
    uint8_t ic_myaddr[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    uint8_t ic_nonce[EAPOL_KEY_NONCE_LEN] = {};
    struct ieee80211_key ic_nw_keys[IEEE80211_GROUP_NKID] = {};
    struct ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
    uint8_t ic_chan_active[32] = {};
    struct ieee80211_node *ic_bss = nullptr;
    struct ieee80211_stats ic_stats;
    int (*ic_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
    int (*ic_set_key)(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) = nullptr;
    void (*ic_delete_key)(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *) = nullptr;
    void (*ic_event_handler)(struct ieee80211com *, int, void *) = nullptr;
    uint16_t ic_deauth_reason = 0;
    void (*ic_port_authorized)(struct ieee80211com *) = nullptr;
    uint32_t ic_tid_noack = 0;
    int ic_fixed_mcs = -1;
    int ic_fixed_rate = -1;
#ifdef AIRPORT_WCL
    uint64_t ic_wcl_tx_packets[4] = {};
    u_int ic_wcl_scan_preempt = 0;
    bool ic_wcl_join_requested = false;
    bool ic_wcl_scan_requested = false;
#endif
};
#ifdef AIRPORT_WCL
static inline unsigned ieee80211_wcl_ac(unsigned) { return 0; }
#endif

struct iwx_cmd_header {
    uint8_t cmd;
    uint8_t group_id;
    uint8_t qid;
    uint8_t idx;
};

struct iwx_cmd_header_compat {
    uint8_t cmd;
    uint8_t flags;
    uint16_t idx;
};

struct iwx_tx_cmd_gen2 {
    uint16_t len;
    uint16_t offload_assist;
    uint32_t flags;
    uint32_t rate_n_flags;
    uint8_t hdr_pad[4];
};

struct iwx_tx_cmd_gen3 {
    uint16_t len;
    uint16_t flags;
    uint32_t offload_assist;
    uint32_t rate_n_flags;
    uint8_t hdr_pad[4];
};

struct iwx_device_cmd {
    struct iwx_cmd_header hdr;
    uint8_t data[256];
};

struct iwx_tfh_tb {
    uint64_t addr;
    uint16_t tb_len;
};

struct iwx_tfh_tfd {
    uint16_t num_tbs;
    struct iwx_tfh_tb tbs[IWX_TFH_NUM_TBS];
};

struct iwx_agg_tx_status {
    uint16_t status;
    uint16_t sequence;
};

struct iwx_tx_resp {
    uint8_t frame_count;
    uint8_t bt_kill_count;
    uint8_t failure_rts;
    uint8_t failure_frame;
    uint32_t initial_rate;
    uint16_t wireless_media_time;
    uint8_t pa_status;
    uint8_t pa_integ_res_a[3];
    uint8_t pa_integ_res_b[3];
    uint8_t pa_integ_res_c[3];
    uint16_t measurement_req_id;
    uint8_t reduced_tpc;
    uint8_t reserved;
    uint32_t tfd_info;
    uint16_t seq_ctl;
    uint16_t byte_cnt;
    uint8_t tlc_info;
    uint8_t ra_tid;
    uint16_t frame_ctrl;
    uint16_t tx_queue;
    uint16_t reserved2;
    struct iwx_agg_tx_status status;
} __attribute__((packed));

struct iwx_compressed_ba_tfd {
    uint16_t q_num;
    uint16_t tfd_index;
} __attribute__((packed));

struct iwx_compressed_ba_notif {
    uint32_t flags;
    uint8_t sta_id;
    uint8_t reduced_txp;
    uint8_t tlc_rate_info;
    uint8_t retry_cnt;
    uint32_t query_frame_cnt;
    uint32_t wireless_time;
    uint32_t tx_rate;
    uint16_t txed;
    uint16_t done;
    uint16_t tfd_cnt;
    struct iwx_compressed_ba_tfd tfd[16];
} __attribute__((packed));

enum {
    IWX_BA_RESP_TX_AGG = 1 << 0,
    IWX_BA_RESP_TX_BAR = 1 << 1,
};

struct iwx_rx_packet {
    struct iwx_cmd_header_compat hdr;
    uint8_t data[256];
    size_t payload_len = sizeof(struct iwx_tx_resp) + sizeof(uint32_t);
};

struct iwx_tx_data {
    int map = 0;
    uint64_t cmd_paddr = 0x1000;
    mbuf_t m = nullptr;
    struct iwx_node *in = nullptr;
    int flags = 0;
    uint8_t type = 0;
    uint8_t is_eapol_m4 = 0;
    uint32_t m4_gen = 0;
    uint32_t assoc_gen = 0;
};

struct DmaBuf { void *vaddr = nullptr; size_t size = 0; };
struct iwx_tx_ring {
    struct DmaBuf desc_dma;
    struct DmaBuf bc_tbl;
    struct iwx_tfh_tfd *desc = nullptr;
    struct iwx_device_cmd *cmd = nullptr;
    struct iwx_tx_data data[IWX_MIN_256_BA_QUEUE_SIZE_GEN3];
    unsigned int ring_count = 0;
    unsigned int hi_mark = 200;
    unsigned int low_mark = 64;
    int qid = 0;
    int queued = 0;
    int cur = 0;
    int tail = 0;
    int tid = 0;
};

struct iwx_rx_data { int map = 0; };

struct iwx_add_sta_key_common {
    uint8_t sta_id;
    uint8_t key_offset;
    uint16_t key_flags;
    uint8_t key[32];
    uint8_t rx_secur_seq_cnt[16];
} __attribute__((packed));

struct iwx_add_sta_key_cmd {
    struct iwx_add_sta_key_common common;
    uint64_t rx_mic_key;
    uint64_t tx_mic_key;
    uint64_t transmit_seq_cnt;
} __attribute__((packed));

struct iwx_mgmt_mcast_key_cmd_v1 {
    uint32_t ctrl_flags;
    uint8_t IGTK[16];
    uint8_t K1[16];
    uint8_t K2[16];
    uint32_t key_id;
    uint32_t sta_id;
    uint64_t receive_seq_cnt;
} __attribute__((packed));

struct iwx_mgmt_mcast_key_cmd {
    uint32_t ctrl_flags;
    uint8_t igtk[32];
    uint32_t key_id;
    uint32_t sta_id;
    uint64_t receive_seq_cnt;
} __attribute__((packed));

struct iwx_setkey_item {
    TAILQ_ENTRY(iwx_setkey_item) next;
    struct ieee80211_node *ni;
    struct ieee80211_key k;
    int gen;
    uint32_t assoc_gen;
    uint8_t is_delete;
};

struct iwx_diag_stats {
    uint64_t tx_completed_ok = 0;
    uint64_t tx_completed_fail = 0;
    uint64_t tx_postponed = 0;
    uint64_t tx_unknown_status = 0;
    uint64_t ba_notif_ok = 0;
    uint64_t ba_notif_fail = 0;
    uint32_t key_submitted = 0;
    uint32_t key_confirmed = 0;
    uint32_t key_failed = 0;
    uint32_t key_timeout = 0;
    uint32_t m4_acked_count = 0;
    uint32_t rekey_count = 0;
    uint64_t tx_bt_kills = 0;
    uint64_t tx_bt_killed_frames = 0;
    uint64_t tx_rts_fails = 0;
    uint64_t tx_frame_retries = 0;
    uint32_t tx_media_us_max = 0;
    uint16_t tx_media_us_last = 0;
};

struct QFullMask {
    uint32_t bits = 0;
    void set(int q) { if (q < 32) bits |= (1U << q); }
    void clear(int q) { if (q < 32) bits &= ~(1U << q); }
    bool empty() const { return bits == 0; }
};

struct IOPhysicalSegment { uint64_t location = 0x2000; uint64_t length = 64; };
struct iwx_rate {
    uint16_t rate;
    uint8_t plcp;
    uint8_t ht_plcp;
};
static const struct iwx_rate iwx_rates[] = {
    {   2, IWX_RATE_1M_PLCP,  IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {   4, IWX_RATE_2M_PLCP,  IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {  11, IWX_RATE_5M_PLCP,  IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {  22, IWX_RATE_11M_PLCP, IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {  12, IWX_RATE_6M_PLCP,  IWX_RATE_HT_SISO_MCS_0_PLCP   },
    {  18, IWX_RATE_9M_PLCP,  IWX_RATE_HT_SISO_MCS_INV_PLCP },
    {  24, IWX_RATE_12M_PLCP, IWX_RATE_HT_SISO_MCS_1_PLCP   },
    {  26, IWX_RATE_12M_PLCP, IWX_RATE_HT_MIMO2_MCS_8_PLCP  },
    {  36, IWX_RATE_18M_PLCP, IWX_RATE_HT_SISO_MCS_2_PLCP   },
    {  48, IWX_RATE_24M_PLCP, IWX_RATE_HT_SISO_MCS_3_PLCP   },
    {  52, IWX_RATE_24M_PLCP, IWX_RATE_HT_MIMO2_MCS_9_PLCP  },
    {  72, IWX_RATE_36M_PLCP, IWX_RATE_HT_SISO_MCS_4_PLCP   },
    {  78, IWX_RATE_36M_PLCP, IWX_RATE_HT_MIMO2_MCS_10_PLCP },
    {  96, IWX_RATE_48M_PLCP, IWX_RATE_HT_SISO_MCS_5_PLCP   },
    { 104, IWX_RATE_48M_PLCP, IWX_RATE_HT_MIMO2_MCS_11_PLCP },
    { 108, IWX_RATE_54M_PLCP, IWX_RATE_HT_SISO_MCS_6_PLCP   },
    { 128, IWX_RATE_54M_PLCP, IWX_RATE_HT_SISO_MCS_7_PLCP   },
    { 156, IWX_RATE_54M_PLCP, IWX_RATE_HT_MIMO2_MCS_12_PLCP },
    { 208, IWX_RATE_54M_PLCP, IWX_RATE_HT_MIMO2_MCS_13_PLCP },
    { 234, IWX_RATE_54M_PLCP, IWX_RATE_HT_MIMO2_MCS_14_PLCP },
    { 260, IWX_RATE_54M_PLCP, IWX_RATE_HT_MIMO2_MCS_15_PLCP },
};
#define IWX_RIDX_IS_CCK(_i_) ((_i_) < IWX_RIDX_OFDM)
static const int iwx_mcs2ridx[] = {
    IWX_RATE_MCS_0_INDEX, IWX_RATE_MCS_1_INDEX, IWX_RATE_MCS_2_INDEX, IWX_RATE_MCS_3_INDEX,
    IWX_RATE_MCS_4_INDEX, IWX_RATE_MCS_5_INDEX, IWX_RATE_MCS_6_INDEX, IWX_RATE_MCS_7_INDEX,
    IWX_RATE_MCS_8_INDEX, IWX_RATE_MCS_9_INDEX, IWX_RATE_MCS_10_INDEX, IWX_RATE_MCS_11_INDEX,
    IWX_RATE_MCS_12_INDEX, IWX_RATE_MCS_13_INDEX, IWX_RATE_MCS_14_INDEX, IWX_RATE_MCS_15_INDEX,
};
struct iwx_phy_ctxt { struct ieee80211_channel *channel = nullptr; };

enum iwx_txq_owner_state { IWX_TXQ_FREE = 0, IWX_TXQ_ACTIVE, IWX_TXQ_STOP_PENDING, IWX_TXQ_FLUSHING,
                           IWX_TXQ_DISABLING, IWX_TXQ_RELEASED, IWX_TXQ_QUARANTINED };
struct iwx_softc {
    struct ieee80211com sc_ic;
    int (*sc_newstate)(struct ieee80211com *, enum ieee80211_state, int) = nullptr;
    struct task init_task = {"init"};
    struct task newstate_task = {"newstate"};
    enum ieee80211_state ns_nstate = IEEE80211_S_INIT;
    int ns_arg = -1;
    struct task ba_task = {"ba"};
    struct task mac_ctxt_task = {"mac_ctxt"};
    struct task chan_ctxt_task = {"chan_ctxt"};
    struct task setkey_task = {"setkey"};
    struct task awdl_start_task = {"awdl_start"};
    struct task port_auth_task = {"port_auth"};
    uint32_t port_auth_gen = 0;
    uint32_t port_auth_assoc_gen = 0;
    uint32_t port_auth_m4_gen = 0;
    TAILQ_HEAD(, iwx_setkey_item) sc_setkey_q;
    struct { uint16_t qid = IWX_INVALID_QUEUE; } sc_tid_data[17];
    uint8_t sc_tvqm_q_state[IWX_MAX_TVQM_QUEUES] = {};   // iwx_tid_live_queue (iwx_tx's TID queue choice)
    int8_t sc_tvqm_q_tid[IWX_MAX_TVQM_QUEUES] = {};
    int sc_tvqm_q_gen[IWX_MAX_TVQM_QUEUES] = {};
    uint64_t sc_tvqm_q_epoch[IWX_MAX_TVQM_QUEUES] = {};
    uint32_t sc_assoc_gen = 0;
    uint32_t sc_fw_key_table = 0;
    int8_t sc_gtk_key_offsets[IEEE80211_WEP_NKID + 1] = {-1, -1, -1, -1, -1};
    int sc_in_rx_intr = 0;
    struct iwx_diag_stats sc_diag;
    struct iwx_tx_ring txq[IWX_MAX_TVQM_QUEUES];
    QFullMask qfullmsk;
    int first_data_qid = 1;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    uint8_t sc_enabled_capa[16] = {};
    int sc_flags = 0;
    int sc_generation = 1;
    int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};
    int sc_fixed_ridx = 0;
    uint8_t sc_mgmt_last_antenna_idx = 0;
    struct taskq *sc_nswq = nullptr;
    struct iwx_phy_ctxt sc_phyctxt[1];
    int sc_dmat = 0;
    void *sc_drvbpf = nullptr;
    int sc_txtap_len = 0;
    void *sc_cmd_resp_pkt[256] = {};
    size_t sc_cmd_resp_len[256] = {};
#ifdef AIRPORT_WCL
    uint32_t sc_scan_uid = 0;
    uint32_t sc_wcl_scan_uid = 0;
#endif
};

// Mock helpers & globals
static int g_link_state = LINK_STATE_DOWN;
static int g_link_up_calls = 0;
static void ieee80211_set_link_state(struct ieee80211com *, int s) {
    g_link_state = s;
    if (s == LINK_STATE_UP) ++g_link_up_calls;
}
static int g_mgmt_deauth_calls = 0;
static std::vector<uint8_t> g_sent_mgmt_subtypes;
#define IEEE80211_SEND_MGMT(ic, ni, sub, reason) do { g_sent_mgmt_subtypes.push_back(uint8_t(sub)); if ((sub) == IEEE80211_FC0_SUBTYPE_DEAUTH) ++g_mgmt_deauth_calls; } while (0)
static int ieee80211_new_state(struct ieee80211com *ic, enum ieee80211_state nstate, int arg) {
    if (ic->ic_newstate) return ic->ic_newstate(ic, nstate, arg);
    return 0;
}
static void ieee80211_stop_ampdu_tx(struct ieee80211com *, struct ieee80211_node *, int) {}
static void ieee80211_ba_del(struct ieee80211_node *) {}
static void ieee80211_release_node(struct ieee80211com *, struct ieee80211_node *ni) { assert(ni->refcnt > 0); --ni->refcnt; }
static struct ieee80211_node *ieee80211_ref_node(struct ieee80211_node *ni) { ++ni->refcnt; return ni; }

static bool ieee80211_has_qos(const struct ieee80211_frame *wh) { return (wh->i_fc[0] & 0x80) != 0; }
static uint16_t ieee80211_get_qos(const struct ieee80211_frame *wh) {
    return ieee80211_has_qos(wh) ? LE_READ_2(reinterpret_cast<const uint8_t *>(wh) + sizeof(struct ieee80211_frame)) : 0;
}
static unsigned ieee80211_get_hdrlen(const struct ieee80211_frame *wh) {
    return sizeof(struct ieee80211_frame) + (ieee80211_has_qos(wh) ? 2 : 0);
}
static int mbuf_pullup(mbuf_t *, size_t) { return 0; }
static struct ieee80211_node *ieee80211_find_txnode(struct ieee80211com *ic, const uint8_t *) {
    return ic->ic_bss ? ieee80211_ref_node(ic->ic_bss) : nullptr;
}
static int ieee80211_classify(struct ieee80211com *, mbuf_t) { return 0; }
static int ieee80211_can_use_ampdu(struct ieee80211com *, struct ieee80211_node *) { return 0; }
static void ieee80211_node_trigger_addba_req(struct ieee80211_node *, int) {}
static int ieee80211_min_basic_rate(struct ieee80211com *) { return 12; }
static struct ieee80211_key *ieee80211_get_txkey(struct ieee80211com *, const struct ieee80211_frame *, struct ieee80211_node *ni) {
    return &ni->ni_pairwise_key;
}
static bool g_sw_encrypt_called = false;
static mbuf_t ieee80211_encrypt(struct ieee80211com *, mbuf_t m0, struct ieee80211_key *) {
    g_sw_encrypt_called = true;
    mbuf_t m1 = mbuf_alloc_test(64);
    m1->len = m0->len;
    m1->pkthdr_len = m0->pkthdr_len;
    memcpy(m1->buf + m1->offset, mbuf_data(m0), m0->len);
    mbuf_freem(m0);
    return m1;
}

static int ieee80211_set_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *k) {
    k->k_flags |= IEEE80211_KEY_SWCRYPTO;
    return 0;
}
static void ieee80211_delete_key(struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *k) {
    if (k) explicit_bzero(k, sizeof(*k));
}
static void ieee80211_watchdog(struct _ifnet *) {}
static bool g_decrypt_fail = false;
static int g_sw_decrypt_calls = 0;
static mbuf_t ieee80211_decrypt(struct ieee80211com *, mbuf_t m, struct ieee80211_node *) {
    ++g_sw_decrypt_calls;
    if (g_decrypt_fail) {
        mbuf_freem(m);
        return nullptr;
    }
    return m;
}
static mbuf_t ieee80211_input_hwdecrypt(struct ieee80211com *, struct ieee80211_node *, mbuf_t m, struct ieee80211_rxinfo *) {
    if (g_decrypt_fail) {
        mbuf_freem(m);
        return nullptr;
    }
    return m;
}
static int ieee80211_cipher_keylen(enum ieee80211_cipher c) {
    if (c == IEEE80211_CIPHER_CCMP) return 16;
    if (c == IEEE80211_CIPHER_TKIP) return 32;
    if (c == IEEE80211_CIPHER_BIP) return 16;
    return 0;
}
static int ieee80211_node_allow_wpa3(struct ieee80211com *, const struct ieee80211_node *) { return 0; }
static int ieee80211_rsnxe_matches(const uint8_t *, size_t, const uint8_t *, size_t) { return 1; }
struct ieee80211_rsnparams { u_int rsn_akms; u_int rsn_groupcipher; int rsn_nciphers; u_int rsn_ciphers; };
static int ieee80211_parse_rsn(struct ieee80211com *, const uint8_t *, struct ieee80211_rsnparams *) { return 1; }
static void ieee80211_derive_ptk(enum ieee80211_akm, const uint8_t *, const uint8_t *, const uint8_t *,
                                 const uint8_t *, const uint8_t *, struct ieee80211_ptk *ptk) {
    memset(ptk, 0x5a, sizeof(*ptk));
}
static int ieee80211_eapol_key_check_mic(struct ieee80211_eapol_key *, const uint8_t *) { return 0; }
static int ieee80211_eapol_key_decrypt(struct ieee80211_eapol_key *, const uint8_t *) { return 0; }
static const char *ether_sprintf(const uint8_t *) { return "..:ee:ff"; }

static mbuf_t ieee80211_get_eapol_key(int, int, u_int pktlen) {
    mbuf_t m = mbuf_alloc_test(64);
    m->len = sizeof(struct ieee80211_eapol_key) + pktlen;
    m->pkthdr_len = m->len;
    return m;
}

struct SentEapolFrame {
    bool is_m4;
    bool is_group_msg2;
    uint64_t replaycnt;
    uint16_t keylen;
    uint16_t info;
    uint32_t m4_gen;
    uint32_t assoc_gen;
};
static std::vector<SentEapolFrame> g_sent_eapol;
static std::function<void(struct ieee80211com *, mbuf_t, struct ieee80211_node *)> g_tx_forward_hook;

static int ieee80211_send_eapol_key(struct ieee80211com *ic, mbuf_t m,
                                    struct ieee80211_node *ni, const struct ieee80211_ptk *) {
    auto *key = mtod(m, struct ieee80211_eapol_key *);
    SentEapolFrame rec{};
    rec.info = BE_READ_2(key->info);
    rec.keylen = BE_READ_2(key->keylen);
    rec.replaycnt = BE_READ_8(key->replaycnt);
    rec.is_m4 = (rec.info & EAPOL_KEY_PAIRWISE) != 0;
    rec.is_group_msg2 = (rec.info & EAPOL_KEY_PAIRWISE) == 0 && (rec.info & EAPOL_KEY_SECURE) != 0;
    mbuf_tag_id_t tid = 0;
    mbuf_tag_id_find("com.retropineaple.ForbiddenItlwm.m4", &tid);
    struct { uint32_t m4_gen; uint32_t assoc_gen; } *tag = nullptr;
    size_t tlen = 0;
    if (mbuf_tag_find(m, tid, 1, &tlen, (void **)&tag) == 0 && tag) {
        rec.m4_gen = tag->m4_gen;
        rec.assoc_gen = tag->assoc_gen;
    }
    g_sent_eapol.push_back(rec);
    if (g_tx_forward_hook) {
        g_tx_forward_hook(ic, m, ni);
    } else {
        mbuf_freem(m);
    }
    return 0;
}

// AWDL & bus/HAL stubs for ItlIwx methods
static bool awdlCoexQueueMatches(struct iwx_softc *, int) { return false; }
static bool awdlCoexOrphanMatches(struct iwx_softc *, int) { return false; }
static bool awdlCh6TxQueueMatches(struct iwx_softc *, int) { return false; }
static bool awdlSchedSecondTxAllowed(const uint8_t *, bool) { return true; }
static bool awdlMonitorRequestValidCoex(mbuf_t) { return false; }
static bool awdlMonitorRequestValid(mbuf_t) { return false; }
static uint64_t awdlUptimeUS() { return 1000; }
static void awdlTxLog(const char *, ...) {}
static void awdlSessLog(const char *, ...) {}
static bool awdlRx = false, awdlCoexTx = false, awdlCoexData = false, awdlAmsduTx = false;
static bool awdlCoexBaSendingAgg = false, awdlCoexAdded = false, awdlCoexSending = false;
static bool awdlCoexSendingData = false, awdlCoexTxStaAdded = false, awdlCh6TxSending = false;
static bool awdlCh6TxStaAdded = false, awdlMonitorTxArmed = false, awdlMonitorPending_unused = false;
static bool awdlBaResponseInFlight = false, awdlBurstSending = false, awdlSyncTrain = false;
static bool awdlMonitorProbeStarted = false, awdlMonitorTxAttempted = false;
static bool awdlDataTx = false, awdlKickTransmit = false, awdlMonitorCompletedOK = false;
static bool awdlSchedSecondTuned = false, awdlCoexInFlight = false;
static bool awdlCoexBaTxAggResponses_unused = false;
static bool awdlCoexDataTx = false, awdlSchedSkew = false, awdlWide80Live = false, awdlWide80Refused = false;
static bool awdlTx80 = false, awdlBaTx = false, awdlBaTx80Active = false;
static int awdlMonitorQueue = -1, awdlMonitorGeneration = -1, awdlBaTxQueue = -1, awdlBaGeneration = -1;
static int awdlCoexQueue = -1, awdlCoexGeneration = -1, awdlCh6TxQueue = -1, awdlCh6TxGen = -1;
static int awdlCoexOrphanQueue = -1, awdlCoexOrphanGen = -1, awdlCoexBaTxResetting = -1;
static int awdlCoexPendingSlot = -1, awdlCoexLastSlot = -1, awdlCoexPendingGeneration = -1;
static int awdlBaTxFixedMcs = -1, awdlWindow = 1, awdlDataInFlight = 0, awdlFixedChannel = 0;
static int awdlAckTargetRssi = 0, awdlDataStepInFlight = 0;
static unsigned awdlBaResponsesDone = 0, awdlBaResponsesAcked = 0, awdlBaResponseLastStatus = 0;
static unsigned awdlMonitorSubmitted = 0, awdlTxKicks = 0, awdlReclaimRefused = 0;
static unsigned awdlCoexBaTxResponses = 0, awdlCoexBaTxResponseFrames = 0, awdlCoexBaTxAggResponses = 0;
static unsigned awdlCoexBaTxSinglesWithBacklog = 0, awdlCoexBaTxRespOK = 0, awdlCoexBaTxRespFailed = 0;
static unsigned awdlCoexBaTxRespLastFailStatus = 0, awdlBaTxSingles = 0, awdlTxLastIndex = 0, awdlTxLastStatus = 0;
static unsigned awdlBaTxNotifs = 0, awdlBaTxSentAir = 0, awdlBaTxAcked = 0;
static unsigned awdlPeerBaTxSentAir = 0, awdlPeerBaTxAcked = 0;
static unsigned awdlCoexBaTxSentAir = 0, awdlCoexBaTxAcked = 0, awdlCoexBaTxLastRate = 0;
static unsigned awdlCoexBaTxPeakReportedFrames = 0, awdlCoexBaTxVht80TwoStreamNotifs = 0, awdlCoexVhtFrames = 0;
static unsigned awdlCoexBaEmptyWithReady = 0, awdlCoexBaEmptyNoReady = 0;
static unsigned awdlCoexBaRefillKicks = 0, awdlCoexBaRefillFrames = 0, awdlCoexBaRefillStillEmptyReady = 0;
static unsigned awdlPeerBaRefillKicks = 0, awdlPeerBaRefillFrames = 0, awdlPeerTxAggFrames = 0, awdlCoexBaTxFrames = 0;
static bool awdlCoexBaTraceEnabled = false, awdlCoexBaRefillEnabled = false, awdlCoexMovePending = false;
#define MAX(a, b) ((a) > (b) ? (a) : (b))
static bool awdlVht80TwoStream(unsigned) { return false; }
static void awdlUmiInFlightDone(bool) {}
static unsigned itlAWDLTransmitQueued(void *) { return 0; }
static void *getController_stub = nullptr;
static unsigned awdlCoexBaTxQueuedCap() { return 64; }
static void awdlCoexDataPump(struct iwx_softc *, int) {}
static void awdlAirtimeSample(struct iwx_softc *) {}
static void itlFwNoteRestart(unsigned, bool = false) {}
static bool itlCcaWidthOnStall(struct iwx_softc *, uint64_t, bool) { return false; }
static int awdlCoexStartCalls = 0;
static unsigned awdlSchedSecondTxRefused = 0, awdlSchedSecondSyncSent = 0, awdlSchedSecondTxSent = 0;
static unsigned awdlTx80Completed = 0, awdlTx80Reported = 0, awdlTx80Acked = 0, awdlTx80ConsecutiveMisses = 0;
static unsigned awdlFlightOK[8] = {}, awdlFlightFail[8] = {}, awdlDataOK[4] = {}, awdlDataFailed[4] = {};
static unsigned awdlRateResults[8][4] = {}, awdlResendRecovered = 0, awdlResendGaveUp = 0, awdlDataLastFailure = 0;
static unsigned awdlBaTxFixedFrames = 0, awdlTx80Requested = 0, awdlCoexLastBoundary = 0, awdlCoexLastSsn = 0;
static unsigned awdlCoexBadCompletions = 0, awdlCoexStatusIdxHits = 0, awdlCoexStatusIdxMisses = 0;
static unsigned awdlCoexMultiReclaims = 0, awdlCoexSyncReclaimedUnknown = 0, awdlCoexReclaimUnknown = 0;
static unsigned awdlCoexLateCompletions = 0, awdlCoexTxOK = 0, awdlCoexTxFailed = 0, awdlCoexDataOK = 0, awdlCoexDataFailed = 0;
static unsigned awdlCoexUcastOK = 0, awdlCoexUcastFailed = 0, awdlCoexRateWindowOK = 0, awdlCoexRateWindowFailed = 0;
static unsigned awdlCoexRateStep = 0, awdlCoexRateDowns = 0, awdlCoexRateUps = 0, awdlCoexOwnWidth = 20;
static unsigned awdlCoexGroupOK = 0, awdlCoexGroupFailed = 0, awdlCoexMgmtOK = 0, awdlCoexMgmtFailed = 0;
static unsigned awdlCoexBaAskOK = 0, awdlCoexBaAskFailed = 0, awdlCoexDelbaFailedTx = 0;
static unsigned awdlCoexSendingMgmt = 0, awdlCoexSendingPeer = 0, awdlCoexSendingMgmtToken = 0;
static unsigned awdlCoexMgmtEnqueueId = 0, awdlCoexLastMgmtEnqueueId = 0;
static uint8_t awdlCoexSlotKind[256] = {}, awdlCoexSlotPeer[256] = {}, awdlCoexSlotToken[256] = {};
static uint32_t awdlCoexSlotBaPeerEpoch[256] = {}, awdlCoexSlotEnqueueId[256] = {};
static unsigned awdlCh6TxOK = 0, awdlCh6TxFailed = 0, awdlSyncTxLatN = 0, awdlSyncTxLatSumUS = 0, awdlSyncTxLatMaxUS = 0;
static unsigned awdlSyncTxLat1 = 0, awdlSyncTxLat2 = 0, awdlSyncTxLat4 = 0, awdlSyncTxLat8 = 0, awdlSyncTxLatMore = 0;
static unsigned awdlSyncLatEmptyN = 0, awdlSyncLatEmptySumUS = 0, awdlSyncLatEmptyMaxUS = 0;
static unsigned awdlSyncLatBusyN = 0, awdlSyncLatBusySumUS = 0, awdlSyncLatBusyMaxUS = 0;
static unsigned awdlSyncLatAggBusyN = 0, awdlSyncLatAggBusySumUS = 0;
static int awdlSyncSubmitRing = 0, awdlSyncSubmitAgg = 0;
static uint64_t awdlSubmitUS = 0, awdlLastDoneUS = 0, awdlFlightSumUS = 0, awdlTxLastCompletionUS = 0;
#include <AWDLLlwRecovery.hpp>
static uint64_t awdlCoexLastCompletionUS = 0, awdlCoexStuckStreak = 0, awdlSyncBuildUS = 0;
static uint64_t awdlAdv149PendingTplUS = 0, awdlCh6TxTplUS = 0, awdlTx80PeerUS = 0;
static uint32_t awdlCoexToken = 0, awdlAmsduTxLastLen = 0, awdlAmsduTxLastOffload = 0, awdlAmsduTxLastTb1 = 0;
static uint32_t awdlAmsduTxLastSegs = 0, awdlAmsduTxLastSeg0 = 0, awdlAmsduTxLastSeg1 = 0, awdlAmsduTxLastQueue = 0;
static unsigned awdlCoexBaTxNotifs = 0, awdlTx80PeerGeneration = 0;
static uint8_t awdlAckTarget[6] = {}, awdlTx80Peer[6] = {};
static uint32_t awdlRxAllFrames = 0, awdlRxFromPeer = 0;
static bool awdlBaPeerAccepted = false;
static char awdlCoexFaultSnapshot[64] = {};
static unsigned kAwdlAmsduTxBuffer = 4096;
static unsigned kAwdlCoexRateMcs[8] = {};
static uint8_t kCoexSlotDelba = 3, kCoexSlotBaAsk = 1, kCoexSlotBaAnswer = 2;
static int kCoexBaTxAgreed = 1;
namespace ItlAWDL {
constexpr unsigned kMaxPeerSlots = 8;
constexpr unsigned kAmsduMaxSubframes = 4;
constexpr unsigned kLegacyRateTop = 3;
static int htMcsForStep(unsigned) { return -1; }
enum class AckProbe { None, PeerForeign };
enum class ParseResult { Valid, Invalid };
struct ActionFrame {};
struct PeerSlot { bool txV3NoDoorbell = false;
    bool added = false;
    uint32_t epoch = 0;
    int txQueue = -1;
    int delbaWaitGen = 0;
    uint32_t delbaWaitEpoch = 0;
    int delbaWaitTid = 0;
    uint32_t delbaAttemptId = 0;
    int delbaResult = 0;
    bool accepted = false;
    int txState = 0;
    uint8_t txAmsduAgreed = 0;
    uint64_t txLastNotifUS = 0;
    uint64_t txLastAggUS = 0;
    struct { bool bulk = false; } txBulk;
    struct { bool paused = false; } pause;
};
static bool ackProbeIsPeer(AckProbe) { return false; }
static void recordAck(int, int, unsigned, uint8_t) {}
static void recordPeerProbe(int *, int, int, uint8_t *, bool, int) {}
template <typename T>
static void noteDataResult(const T &, bool) {}
static bool amsduWellFormed(const uint8_t *, size_t, unsigned) { return false; }
static ParseResult parseAction(const uint8_t *, size_t, ActionFrame *) { return ParseResult::Invalid; }
static bool isAddbaFrame(const uint8_t *, size_t) { return false; }
static bool isDelbaFrame(const uint8_t *, size_t) { return false; }
static bool sameAddress(const uint8_t *, const uint8_t *) { return false; }
static unsigned flightBin(uint64_t) { return 0; }
// RECLAIM_STATUS_SLOT_FN
struct ResendState { bool held = false; int attempts = 0; };
static bool resendAfterFailure(ResendState &, uint64_t) { return false; }
}
static ItlAWDL::PeerSlot awdlPeers[8];
struct { int txQueue = -1; uint64_t txLastNotifUS = 0; uint64_t txLastAggUS = 0; int txState = 0; struct { bool bulk = false; } txBulk; struct { bool paused = false; } pause; int epoch = 0; } awdlPeer;
struct { uint64_t a; uint32_t b; uint32_t c; int d; int e; uint16_t f; uint16_t g; uint16_t h; } awdlCoexBaLastRefillSample;
struct { void note(uint64_t, uint32_t, uint32_t, uint16_t, uint16_t, uint8_t, unsigned, unsigned, uint32_t) {} } awdlBaTrace, awdlCoexBaTrace;
static bool awdlPeerTxReady(const ItlAWDL::PeerSlot &, struct iwx_softc *) { return false; }
static unsigned awdlPeerTxCap(const ItlAWDL::PeerSlot &) { return 64; }
static unsigned awdlTrainLimit() { return 0; }
static void awdlCoexPublish() {}
static void awdlPeerHoldFree(unsigned) {}
static bool awdlCoexQueueMatches(struct iwx_softc *, int, bool) { return false; }
static bool awdlCoexOrphanMatches(struct iwx_softc *, int, bool) { return false; }
static bool awdlCh6TxQueueMatches(struct iwx_softc *, int, bool) { return false; }
static ItlAWDL::PeerSlot *awdlPeerForTxQueueInGen(struct iwx_softc *, int, bool) { return nullptr; }
static ItlAWDL::PeerSlot *awdlPeerForTxQueueInGen(struct iwx_softc *, int) { return nullptr; }
static ItlAWDL::PeerSlot *awdlPeerForTxQueue(int) { return nullptr; }
static struct { bool bulk = false; } awdlTx80Bulk;
#define IWX_TX_CMD_OFFLD_PAD (1 << 0)
#define IWX_TX_CMD_OFFLD_AMSDU (1 << 1)
static void awdlAdvNote(int, uint64_t, uint64_t) {}
static void awdlCoexBaEvent(char, uint8_t, uint8_t, unsigned, unsigned, uint32_t) {}
static int ieee80211_chan2ieee(struct ieee80211com *, const struct ieee80211_channel *) { return 36; }
static ItlAWDL::AckProbe awdlAckPending = ItlAWDL::AckProbe::None;
static int awdlAcks = 0, awdlPeerProbes[4] = {}, awdlPeerProbeCount = 0;
static struct { unsigned step = 0; } awdlDataRate;
static ItlAWDL::ResendState awdlResend;
struct {
    struct Entry { bool isRetry = false; bool requestedWideRate = false; uint64_t submitUS = 0; int step = 0; } e;
    int count = 0;
    const Entry *front() const { return &e; }
    void complete(bool) {}
    void markNewestWideRate() {}
} awdlBurst;
struct { uint64_t lastBusy = 0; void note(uint64_t, bool, uint16_t, uint8_t, uint8_t, uint8_t, uint32_t, uint32_t, uint32_t) {} } awdlTxService;
struct { void noteCompletion(uint64_t, uint64_t, uint64_t, bool, bool, uint16_t, int) {} } awdlTxTrace;

static bool dmaDetaching = false;
static uint32_t itlTxOffloadHeader(u_int) { return 0; }
static bool itlTxCompletionValid(int tail, int queued, int idx, int ring_count) {
    if (ring_count <= 0 || idx < 0 || idx >= ring_count) return false;
    int freed = (idx - tail + ring_count) % ring_count;
    return freed <= queued;
}
static int bus_dmamap_packet(int, mbuf_t, IOPhysicalSegment *segs, int, bool) {
    segs[0].location = 0x4000;
    segs[0].length = 64;
    return 1;
}
static void bus_dmamap_sync(int, int, int, int, int) {}
static size_t iwx_rx_packet_payload_len(const struct iwx_rx_packet *pkt) { return pkt ? pkt->payload_len : 0; }
static void iwx_clear_tx_desc(struct iwx_softc *, struct iwx_tx_ring *, int) {}
static void IWX_WRITE(struct iwx_softc *, uint32_t, uint32_t) {}
#define IWX_HBUS_TARG_WRPTR 0

struct WorkLoop {
    bool in_gate = true;
    bool inGate() { return in_gate; }
};
struct CommandGate {
    WorkLoop *wl = nullptr;
    IOReturn runAction(IOReturn (*fn)(OSObject *, void *, void *, void *, void *),
                       void *arg0 = nullptr, void *arg1 = nullptr,
                       void *arg2 = nullptr, void *arg3 = nullptr) {
        bool prev = wl->in_gate;
        wl->in_gate = true;
        IOReturn r = fn(nullptr, arg0, arg1, arg2, arg3);
        wl->in_gate = prev;
        return r;
    }
    void commandWakeup(void *) {}
};

static int g_next_cmd_err = 0;
static uint32_t g_next_cmd_status = IWX_ADD_STA_SUCCESS;
static std::function<void(struct iwx_softc *)> g_mid_cmd_hook;
struct RecordedKeyCmd { struct iwx_add_sta_key_cmd cmd; bool is_delete; };
static std::vector<RecordedKeyCmd> g_key_cmds;

// Declarations for extracted functions
struct ieee80211_m4_tag;
int ieee80211_must_update_group_key(struct ieee80211_key *, const uint8_t *, int);
int ieee80211_send_4way_msg4(struct ieee80211com *, struct ieee80211_node *);
int ieee80211_send_group_msg2(struct ieee80211com *, struct ieee80211_node *, const struct ieee80211_key *);
void ieee80211_recv_4way_msg3(struct ieee80211com *, struct ieee80211_eapol_key *, struct ieee80211_node *);
void ieee80211_recv_rsn_group_msg1(struct ieee80211com *, struct ieee80211_eapol_key *, struct ieee80211_node *);
void ieee80211_recv_wpa_group_msg1(struct ieee80211com *, struct ieee80211_eapol_key *, struct ieee80211_node *);

class ItlIwx {
public:
    struct iwx_softc com;
    WorkLoop work_loop;
    CommandGate cmd_gate;
    struct iwx_tx_data *awdlMonitorPending = nullptr;
#ifndef AIRPORT_WCL
    struct { bool draining = false; bool busy() const { return false; } } nativeScan;
    bool nativeDeferredState = false;
    enum ieee80211_state nativeNextState = IEEE80211_S_INIT;
    int nativeNextArg = -1;
    int pollNativeScan(bool) { return 0; }
#endif

    ItlIwx() { cmd_gate.wl = &work_loop; }
    WorkLoop *getMainWorkLoop() { return &work_loop; }
    CommandGate *getMainCommandGate() { return &cmd_gate; }
    uint32_t getTxQueueSize() { return 65536; }

    void iwx_add_task(struct iwx_softc *sc, struct taskq *, struct task *t) {
        if (t == &sc->port_auth_task) g_port_auth_scheduled = true;
    }
    void iwx_del_task(struct iwx_softc *, struct taskq *, struct task *) {}
    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t, uint8_t) { return 8; }
    uint8_t iwx_fw_valid_tx_ant(struct iwx_softc *) { return 0x3; }
    uint8_t iwx_ridx2rate(struct ieee80211_rateset *rs, int ridx) {
        for (int i = 0; i < rs->rs_nrates; i++) {
            uint8_t rval = (rs->rs_rates[i] & IEEE80211_RATE_VAL);
            if (rval == iwx_rates[ridx].rate)
                return rs->rs_rates[i];
        }
        return 0;
    }
    int iwx_rval2ridx(int rval) {
        for (size_t ridx = 0; ridx < nitems(iwx_rates); ridx++) {
            if (iwx_rates[ridx].plcp == IWX_RATE_INVM_PLCP)
                continue;
            if (rval == iwx_rates[ridx].rate)
                return int(ridx);
        }
        return int(nitems(iwx_rates));
    }
    int iwx_rate2idx(int) { return 0; }
    uint32_t iwx_get_tx_ant(struct iwx_softc *sc, struct ieee80211_node *,
                            const struct iwx_rate *, int, struct ieee80211_frame *) {
        return ((1U << sc->sc_mgmt_last_antenna_idx) << IWX_RATE_MCS_ANT_POS);
    }
    uint32_t iwx_fw_rateidx_ofdm(uint8_t);
    uint32_t iwx_fw_rateidx_cck(uint8_t);
    const struct iwx_rate *iwx_tx_fill_cmd(struct iwx_softc *sc, struct iwx_node *in,
                                           struct ieee80211_frame *wh, uint32_t *flags, uint32_t *rate_n_flags);
    void iwx_tx_update_byte_tbl(struct iwx_softc *, struct iwx_tx_ring *, int, int, int) {}
    void iwx_clear_oactive(struct iwx_softc *, struct iwx_tx_ring *) {}
    void awdlAfterCompletion(struct iwx_softc *) {}
    void *getController() { return getController_stub; }
    void awdlCoexScheduleStart(struct iwx_softc *) { ++awdlCoexStartCalls; }
    static bool awdlCoexDemandAllowed(const struct iwx_softc *) { return true; }
    int iwx_set_pslevel(struct iwx_softc *, int, int, int) { return 0; }
    int iwx_effective_pslevel(struct iwx_softc *) { return 0; }
    void iwx_toggle_tx_ant(struct iwx_softc *, uint8_t *ant) { *ant = (*ant + 1) & 1; }
    void iwx_nic_error(struct iwx_softc *) {}
    void iwx_dump_driver_status(struct iwx_softc *) {}
    int iwx_scan_abort(struct iwx_softc *) { return 0; }
    int awdlSchedSpCancel(struct iwx_softc *) { return 0; }
    int awdlCoexListener(struct iwx_softc *, bool) { return 0; }
    int iwx_run_stop(struct iwx_softc *) { return 0; }
    int iwx_deauth(struct iwx_softc *) { return 0; }
    int iwx_scan(struct iwx_softc *) { return 0; }
    int iwx_auth(struct iwx_softc *) { return 0; }
    int iwx_rs_init(struct iwx_softc *, struct iwx_node *, bool) { return 0; }
    int iwx_run(struct iwx_softc *) { return 0; }
    int iwx_cancel_session_protection(struct iwx_softc *, struct iwx_node *) { return 0; }
    int iwx_send_cmd_pdu(struct iwx_softc *sc, uint32_t id, uint32_t, uint16_t len, const void *data) {
        return iwx_send_cmd_pdu_status(sc, id, len, data, nullptr);
    }
    int iwx_send_cmd_pdu_status(struct iwx_softc *sc, uint32_t id, uint16_t len, const void *data, uint32_t *status) {
        if (id == IWX_ADD_STA_KEY) {
            struct iwx_add_sta_key_cmd copy;
            memcpy(&copy, data, sizeof(copy));
            bool is_del = (le16toh(copy.common.key_flags) & IWX_STA_KEY_NOT_VALID) != 0;
            g_key_cmds.push_back({copy, is_del});
        }
        if (g_mid_cmd_hook) {
            auto hook = std::move(g_mid_cmd_hook);
            g_mid_cmd_hook = nullptr;
            hook(sc);
        }
        if (status) *status = g_next_cmd_status;
        return g_next_cmd_err;
    }

    uint8_t iwx_alloc_gtk_slot(struct iwx_softc *sc, uint8_t kid, int8_t *out_prev);
    void iwx_drain_setkey_q(struct iwx_softc *sc);
    void iwx_remove_matching_setkey_q(struct iwx_softc *sc, const struct iwx_setkey_item *target);
    void iwx_clear_sta_keys(struct iwx_softc *sc, struct iwx_node *in);
    int iwx_set_sta_igtk(struct iwx_softc *sc, int cmd_id, struct ieee80211_node *ni, struct ieee80211_key *k, int remove_key);
    int iwx_install_key_sync(struct iwx_softc *sc, const struct iwx_setkey_item *item);
    static void iwx_setkey_task(void *arg);
    static int iwx_set_key(struct ieee80211com *ic, struct ieee80211_node *ni, struct ieee80211_key *k);
    void iwx_try_promote_port_on_run(struct iwx_softc *sc);
    static void iwx_port_authorized(struct ieee80211com *ic);
    void iwx_rx_tx_cmd_single(struct iwx_softc *sc, struct iwx_rx_packet *pkt, struct iwx_tx_data *txd, bool staFrame = true, bool m4StatusKnown = true);
    void iwx_rx_tx_ba_notif(struct iwx_softc *sc, struct iwx_rx_packet *pkt, struct iwx_rx_data *data);
    void iwx_txd_done(struct iwx_softc *sc, struct iwx_tx_data *txd);
    void iwx_ampdu_txq_advance(struct iwx_softc *sc, struct iwx_tx_ring *ring, int idx);
    void iwx_rx_tx_cmd(struct iwx_softc *sc, struct iwx_rx_packet *pkt, struct iwx_rx_data *data);
    int iwx_tx(struct iwx_softc *sc, mbuf_t m, struct ieee80211_node *ni, int ac, int monitorQueue = -1);
    void iwx_reset_tx_ring(struct iwx_softc *sc, struct iwx_tx_ring *ring);
    static int iwx_newstate(struct ieee80211com *ic, enum ieee80211_state nstate, int arg);
    static void iwx_newstate_task(void *psc);
    static void iwx_port_auth_task(void *arg);
    void iwx_queue_port_auth(struct iwx_softc *sc, uint32_t assoc_gen, uint32_t m4_gen);
    static void iwx_watchdog(struct _ifnet *ifp);
};

// PAE_OUT_FNS
// PAE_IN_FNS
// CRYPTO_CLEAR_FN
// PROTO_ASSOC_FN
// INPUT_RX_FN
// OUTPUT_ENCAP_FN
// IWX_FNS

static int mock_sc_newstate(struct ieee80211com *ic, enum ieee80211_state nstate, int) {
    ic->ic_state = nstate;
    return 0;
}

static uint8_t g_rsnie[20] = {IEEE80211_ELEMID_RSN, 18, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2};
static uint8_t g_wpaie[24] = {IEEE80211_ELEMID_VENDOR, 22, 0x00, 0x50, 0xf2, 1, 1, 0, 0x00, 0x50, 0xf2, 4, 1, 0, 0x00, 0x50, 0xf2, 4, 1, 0, 0x00, 0x50, 0xf2, 2};

struct EapolMsgBuf {
    std::vector<uint8_t> storage;
    struct ieee80211_eapol_key *key() { return reinterpret_cast<struct ieee80211_eapol_key *>(storage.data()); }
};

static EapolMsgBuf build_m3(bool is_wpa, uint64_t replay, bool include_gtk, uint8_t gtk_kid, uint8_t gtk_seed) {
    EapolMsgBuf out;
    std::vector<uint8_t> data;
    const uint8_t *ie = is_wpa ? g_wpaie : g_rsnie;
    data.insert(data.end(), ie, ie + 2 + ie[1]);
    if (include_gtk) {
        uint8_t kde[2 + 6 + 16] = {};
        kde[0] = IEEE80211_ELEMID_VENDOR;
        kde[1] = 6 + 16;
        kde[2] = 0x00; kde[3] = 0x0f; kde[4] = 0xac; kde[5] = IEEE80211_KDE_GTK;
        kde[6] = gtk_kid & 3;
        for (int i = 0; i < 16; ++i) kde[8 + i] = uint8_t(gtk_seed + i);
        data.insert(data.end(), kde, kde + sizeof(kde));
    }
    out.storage.resize(sizeof(struct ieee80211_eapol_key) + data.size(), 0);
    auto *k = out.key();
    uint16_t info = EAPOL_KEY_PAIRWISE | EAPOL_KEY_INSTALL | EAPOL_KEY_KEYACK | EAPOL_KEY_KEYMIC;
    if (!is_wpa)
        info |= EAPOL_KEY_ENCRYPTED | EAPOL_KEY_SECURE;
    BE_WRITE_2(k->info, info);
    BE_WRITE_2(k->keylen, 16);
    BE_WRITE_8(k->replaycnt, replay);
    BE_WRITE_2(k->paylen, uint16_t(data.size()));
    memcpy(out.storage.data() + sizeof(*k), data.data(), data.size());
    return out;
}

static EapolMsgBuf build_rsn_group_msg1(uint64_t replay, uint8_t kid, uint8_t gtk_seed) {
    EapolMsgBuf out;
    uint8_t kde[2 + 6 + 16] = {};
    kde[0] = IEEE80211_ELEMID_VENDOR;
    kde[1] = 6 + 16;
    kde[2] = 0x00; kde[3] = 0x0f; kde[4] = 0xac; kde[5] = IEEE80211_KDE_GTK;
    kde[6] = kid & 3;
    for (int i = 0; i < 16; ++i) kde[8 + i] = uint8_t(gtk_seed + i);
    out.storage.resize(sizeof(struct ieee80211_eapol_key) + sizeof(kde), 0);
    auto *k = out.key();
    BE_WRITE_2(k->info, EAPOL_KEY_KEYACK | EAPOL_KEY_KEYMIC | EAPOL_KEY_SECURE | EAPOL_KEY_ENCRYPTED);
    BE_WRITE_8(k->replaycnt, replay);
    BE_WRITE_2(k->paylen, sizeof(kde));
    memcpy(out.storage.data() + sizeof(*k), kde, sizeof(kde));
    return out;
}

static EapolMsgBuf build_wpa_group_msg1(uint64_t replay, uint8_t kid, uint8_t gtk_seed, size_t keylen = 16) {
    EapolMsgBuf out;
    out.storage.resize(sizeof(struct ieee80211_eapol_key) + keylen, 0);
    auto *k = out.key();
    uint16_t info = EAPOL_KEY_KEYACK | EAPOL_KEY_KEYMIC | EAPOL_KEY_SECURE | EAPOL_KEY_ENCRYPTED |
        uint16_t((kid & 3) << EAPOL_KEY_WPA_KID_SHIFT);
    BE_WRITE_2(k->info, info);
    BE_WRITE_2(k->keylen, uint16_t(keylen));
    BE_WRITE_8(k->replaycnt, replay);
    BE_WRITE_2(k->paylen, uint16_t(keylen));
    for (size_t i = 0; i < keylen; ++i)
        out.storage[sizeof(*k) + i] = uint8_t(gtk_seed + i);
    return out;
}

static void drain_port_auth(ItlIwx &drv) {
    if (g_port_auth_scheduled) {
        g_port_auth_scheduled = false;
        ItlIwx::iwx_port_auth_task(&drv.com);
    }
}

static void deliver_tx_cmd(ItlIwx &drv, int qid, int ssn_idx, int status, int hdr_idx = -1, bool drain = true) {
    struct iwx_rx_packet pkt{};
    pkt.payload_len = sizeof(struct iwx_tx_resp) + sizeof(uint32_t);
    if (hdr_idx < 0 && drv.com.txq[qid].ring_count > 0) {
        const auto &ring = drv.com.txq[qid];
        hdr_idx = (ssn_idx + int(ring.ring_count) - 1) % int(ring.ring_count);
    }
    pkt.hdr.idx = uint8_t(hdr_idx >= 0 ? hdr_idx : 0);
    auto *resp = reinterpret_cast<struct iwx_tx_resp *>(pkt.data);
    resp->frame_count = 1;
    resp->tx_queue = uint16_t(qid);
    resp->status.status = htole16(uint16_t(status));
    uint32_t ssn = htole32(uint32_t(ssn_idx));
    memcpy(&resp->status + 1, &ssn, sizeof(ssn));
    struct iwx_rx_data rxd{};
    drv.iwx_rx_tx_cmd(&drv.com, &pkt, &rxd);
    if (drain) drain_port_auth(drv);
}

static void deliver_ba_notif(ItlIwx &drv, int qid, int tfd_idx, uint16_t txed, uint16_t done, uint32_t flags = IWX_BA_RESP_TX_AGG) {
    struct iwx_rx_packet pkt{};
    pkt.payload_len = sizeof(struct iwx_compressed_ba_notif);
    auto *ba = reinterpret_cast<struct iwx_compressed_ba_notif *>(pkt.data);
    ba->flags = htole32(flags);
    ba->txed = htole16(txed);
    ba->done = htole16(done);
    ba->tfd_cnt = htole16(1);
    ba->tfd[0].q_num = htole16(uint16_t(qid));
    ba->tfd[0].tfd_index = htole16(uint16_t(tfd_idx));
    struct iwx_rx_data rxd{};
    drv.iwx_rx_tx_ba_notif(&drv.com, &pkt, &rxd);
    drain_port_auth(drv);
}

static void reset_env(ItlIwx &drv, struct iwx_node &bss, bool wait_m4_ack, bool is_wpa = false) {
    struct iwx_softc *sc = &drv.com;
    struct ieee80211com *ic = &sc->sc_ic;
    static struct iwx_tfh_tfd descs[32][256];
    static struct iwx_device_cmd cmds[32][256];
    static uint8_t bc_buf[32][64];
    drv.iwx_drain_setkey_q(sc);
    for (int q = 0; q < IWX_MAX_TVQM_QUEUES; ++q) {
        sc->txq[q].qid = q;
        sc->txq[q].ring_count = 16;
        sc->txq[q].desc = descs[q];
        sc->txq[q].desc_dma.vaddr = descs[q];
        sc->txq[q].desc_dma.size = sizeof(descs[q]);
        sc->txq[q].bc_tbl.vaddr = bc_buf[q];
        sc->txq[q].bc_tbl.size = sizeof(bc_buf[q]);
        sc->txq[q].cmd = cmds[q];
        drv.iwx_reset_tx_ring(sc, &sc->txq[q]);
        sc->txq[q].queued = 0;
        sc->txq[q].cur = 0;
        sc->txq[q].tail = 0;
    }
    sc->first_data_qid = 1;
    sc->sc_flags = IWX_FLAG_STA_ACTIVE | IWX_FLAG_MAC_ACTIVE | IWX_FLAG_BINDING_ACTIVE;
    sc->sc_generation = 1;
    sc->sc_assoc_gen = 1;
    sc->sc_fw_key_table = 0;
    for (int i = 0; i < 5; ++i) sc->sc_gtk_key_offsets[i] = -1;
    sc->sc_in_rx_intr = 0;
    sc->sc_diag = {};
    sc->sc_newstate = mock_sc_newstate;
    sc->ns_nstate = IEEE80211_S_RUN;
    TAILQ_INIT(&sc->sc_setkey_q);

    bss = iwx_node{};
    bss.in_ni.ni_chan = &ic->ic_channels[1];
    bss.in_ni.ni_rsnprotos = is_wpa ? IEEE80211_PROTO_WPA : IEEE80211_PROTO_RSN;
    bss.in_ni.ni_rsnie = is_wpa ? g_wpaie : g_rsnie;
    bss.in_ni.ni_rsn_supp_state = RSNA_SUPP_PTKNEGOTIATING;
    bss.in_ni.ni_flags = IEEE80211_NODE_PMK | IEEE80211_NODE_RSN_NEW_PTK;
    bss.in_ni.ni_assoc_gen = sc->sc_assoc_gen;
    bss.in_ni.ni_replaycnt = 10;
    bss.in_ni.ni_replaycnt_ok = 1;
    bss.in_ni.refcnt = 1;

    ic->ic_softc = sc;
    ic->ic_if.if_softc = sc;
    ic->ic_state = IEEE80211_S_RUN;
    ic->ic_flags = IEEE80211_F_RSNON;
    ic->ic_caps = wait_m4_ack ? IEEE80211_C_TX_M4_ACK_WAIT : 0;
    ic->ic_opmode = IEEE80211_M_STA;
    ic->ic_bss = &bss.in_ni;
    ic->ic_newstate = ItlIwx::iwx_newstate;
    ic->ic_set_key = ItlIwx::iwx_set_key;
    ic->ic_port_authorized = ItlIwx::iwx_port_authorized;
    memset(ic->ic_nw_keys, 0, sizeof(ic->ic_nw_keys));

    g_link_state = LINK_STATE_DOWN;
    g_link_up_calls = 0;
    g_mgmt_deauth_calls = 0;
    g_port_auth_scheduled = false;
    g_last_event_code = -1;
    ic->ic_event_handler = nullptr;
    ic->ic_deauth_reason = 0;
    g_sent_eapol.clear();
    g_key_cmds.clear();
    g_next_cmd_err = 0;
    g_next_cmd_status = IWX_ADD_STA_SUCCESS;
    g_mid_cmd_hook = nullptr;
    g_sw_encrypt_called = false;

    g_tx_forward_hook = [&drv](struct ieee80211com *c, mbuf_t m, struct ieee80211_node *ni) {
        auto *s = static_cast<struct iwx_softc *>(c->ic_softc);
        // Simulate ieee80211_encap prepending an unencrypted 802.11 DATA header onto the tagged mbuf
        mbuf_prepend(&m, sizeof(struct ieee80211_frame), MBUF_DONTWAIT);
        auto *wh = mtod(m, struct ieee80211_frame *);
        memset(wh, 0, sizeof(*wh));
        wh->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        ieee80211_ref_node(ni);
        int err = drv.iwx_tx(s, m, ni, EDCA_AC_BE);
        if (err != 0)
            ieee80211_release_node(c, ni);
    };
}

int main() {
    ItlIwx drv;
    struct iwx_softc *sc = &drv.com;
    struct ieee80211com *ic = &sc->sc_ic;
    struct iwx_node bss;

    // -------------------------------------------------------------------------
    // Case 0 (F1 first-lookup): mbuf_tag_id_find failure falls back cleanly (ni_m4_gen = 0)
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        g_fail_m4_tag_find = true;
        auto m3 = build_m3(false, 11, true, 1, 0x05);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        g_fail_m4_tag_find = false;
        assert(bss.in_ni.ni_m4_gen == 0 && bss.in_ni.ni_m4_acked == 0);
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 1: PTK/GTK finish before M4 ACK -> port waits until M4 ACK arrives
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0x10);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;

        assert(g_sent_eapol.size() == 1 && g_sent_eapol[0].is_m4);
        assert(g_sent_eapol[0].m4_gen == 1 && g_sent_eapol[0].assoc_gen == 1);
        assert(bss.in_ni.ni_m4_gen == 1 && bss.in_ni.ni_m4_acked == 0);
        assert(bss.in_ni.ni_tx_key_pending_mask == ((1U << 4) | (1U << 1)));
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);
        assert(sc->txq[1].queued == 1);
        assert(sc->txq[1].data[0].is_eapol_m4 == 1 && sc->txq[1].data[0].m4_gen == 1);

        // Install PTK/GTK in firmware first (M4 still unacked)
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);

        // Now deliver M4 TX ACK -> port opens!
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(sc->sc_diag.m4_acked_count == 1);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(sc->txq[1].queued == 0);
        assert(sc->txq[1].data[0].is_eapol_m4 == 0);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 2: M4 ACK arrives BEFORE setkey_task finishes -> port waits for keys
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 0, 0x20);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        assert(bss.in_ni.ni_tx_key_pending_mask == ((1U << 4) | (1U << 0)));

        // M4 ACK arrives while keys still pending
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(sc->sc_diag.m4_acked_count == 1);
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);

        // setkey_task completes -> port opens!
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 3: Duplicate M3 (both set_key==EBUSY and set_key==0) + stale gen 1 ACK
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        // M3 #1 -> M4 gen 1 queued in slot 0
        auto m3_1 = build_m3(false, 11, true, 1, 0x30);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3_1.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        assert(bss.in_ni.ni_m4_gen == 1);
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_port_valid == 0);

        // Duplicate M3 #2 with identical GTK and NEW_PTK already cleared -> no set_key EBUSY!
        auto m3_2 = build_m3(false, 12, true, 1, 0x30);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3_2.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        assert(bss.in_ni.ni_m4_gen == 2 && bss.in_ni.ni_m4_acked == 0);
        // Must STILL defer port even though all set_key calls returned 0/were skipped!
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);
        assert(sc->txq[1].queued == 2);

        // Late ACK for gen 1 (slot 0 -> idx 1) -> must be ignored!
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_m4_acked == 0);
        assert(sc->sc_diag.m4_acked_count == 0);
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);

        // ACK for gen 2 (slot 1 -> idx 2) -> opens port!
        deliver_tx_cmd(drv, 1, 2, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(sc->sc_diag.m4_acked_count == 1);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 4: Multi-frame reclaim [ring->tail, idx) + field zeroing on reuse/reset + SW crypto
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0x40);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni); // M4 into slot 0
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_port_valid == 0);

        // Enqueue a second non-M4 frame into slot 1
        mbuf_t extra = mbuf_alloc_test(64);
        extra->len = 40;
        extra->pkthdr_len = 40;
        auto *wh = mtod(extra, struct ieee80211_frame *);
        memset(wh, 0, sizeof(*wh));
        wh->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        ieee80211_ref_node(&bss.in_ni);
        assert(drv.iwx_tx(sc, extra, &bss.in_ni, EDCA_AC_BE) == 0);
        assert(sc->txq[1].queued == 2);
        assert(sc->txq[1].data[0].is_eapol_m4 == 1);
        assert(sc->txq[1].data[1].is_eapol_m4 == 0);

        // F3: Single TX_CMD advances idx from tail=0 to 2, but hdr.idx == 1 (extra frame's slot,
        //     NOT M4's slot 0) MUST NOT falsely credit M4 in slot 0!
        deliver_tx_cmd(drv, 1, 2, IWX_TX_STATUS_SUCCESS, 1);
        assert(bss.in_ni.ni_m4_acked == 0);
        assert(sc->sc_diag.m4_acked_count == 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(sc->txq[1].queued == 0);

        // Now send M4 again (slot 0) + extra frame (slot 1) with hdr.idx == 0 (M4's own slot) -> opens port!
        reset_env(drv, bss, true);
        auto m3_b = build_m3(false, 12, true, 1, 0x41);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3_b.key(), &bss.in_ni); // M4 into slot 0
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        mbuf_t extra2 = mbuf_alloc_test(64);
        extra2->len = 40; extra2->pkthdr_len = 40;
        memset(mtod(extra2, uint8_t *), 0, 40);
        mtod(extra2, struct ieee80211_frame *)->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        ieee80211_ref_node(&bss.in_ni);
        assert(drv.iwx_tx(sc, extra2, &bss.in_ni, EDCA_AC_BE) == 0);
        deliver_tx_cmd(drv, 1, 2, IWX_TX_STATUS_SUCCESS, 0);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(sc->sc_diag.m4_acked_count == 1);
        assert(bss.in_ni.ni_port_valid == 1);
        assert(sc->txq[1].queued == 0);
        assert(sc->txq[1].data[0].is_eapol_m4 == 0 && sc->txq[1].data[0].m4_gen == 0 && sc->txq[1].data[0].assoc_gen == 0);

        // Pre-poison slot 2 and verify iwx_tx entry zeroes is_eapol_m4/m4_gen/assoc_gen
        sc->txq[1].data[2].is_eapol_m4 = 1;
        sc->txq[1].data[2].m4_gen = 99;
        sc->txq[1].data[2].assoc_gen = 88;
        mbuf_t non_m4 = mbuf_alloc_test(64);
        non_m4->len = 40;
        non_m4->pkthdr_len = 40;
        memset(mtod(non_m4, uint8_t *), 0, 40);
        mtod(non_m4, struct ieee80211_frame *)->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        ieee80211_ref_node(&bss.in_ni);
        assert(drv.iwx_tx(sc, non_m4, &bss.in_ni, EDCA_AC_BE) == 0);
        assert(sc->txq[1].data[2].is_eapol_m4 == 0 && sc->txq[1].data[2].m4_gen == 0 && sc->txq[1].data[2].assoc_gen == 0);

        // Verify iwx_reset_tx_ring clears M4 metadata too
        sc->txq[1].data[3].is_eapol_m4 = 1;
        sc->txq[1].data[3].m4_gen = 77;
        sc->txq[1].data[3].assoc_gen = 66;
        drv.iwx_reset_tx_ring(sc, &sc->txq[1]);
        assert(sc->txq[1].data[3].is_eapol_m4 == 0 && sc->txq[1].data[3].m4_gen == 0 && sc->txq[1].data[3].assoc_gen == 0);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);

        // Verify iwx_tx with SW crypto (TKIP) captures M4 tag before ieee80211_encrypt replaces mbuf
        bss.in_ni.ni_m4_gen = 5;
        bss.in_ni.ni_m4_acked = 0;
        bss.in_ni.ni_port_valid = 0;
        bss.in_ni.ni_pairwise_key.k_cipher = IEEE80211_CIPHER_TKIP;
        mbuf_t sw_m4 = mbuf_alloc_test(64);
        sw_m4->len = 40;
        sw_m4->pkthdr_len = 40;
        memset(mtod(sw_m4, uint8_t *), 0, 40);
        auto *swh = mtod(sw_m4, struct ieee80211_frame *);
        swh->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        swh->i_fc[1] = IEEE80211_FC1_PROTECTED;
        mbuf_tag_id_t tid = 0;
        mbuf_tag_id_find("com.retropineaple.ForbiddenItlwm.m4", &tid);
        struct { uint32_t m4_gen; uint32_t assoc_gen; } *m4t = nullptr;
        assert(mbuf_tag_allocate(sw_m4, tid, 1, sizeof(*m4t), MBUF_DONTWAIT, (void **)&m4t) == 0);
        m4t->m4_gen = 5;
        m4t->assoc_gen = bss.in_ni.ni_assoc_gen;
        ieee80211_ref_node(&bss.in_ni);
        assert(drv.iwx_tx(sc, sw_m4, &bss.in_ni, EDCA_AC_BE) == 0);
        assert(g_sw_encrypt_called);
        const int sw_slot = (sc->txq[1].cur + sc->txq[1].ring_count - 1) % sc->txq[1].ring_count;
        assert(sc->txq[1].data[sw_slot].is_eapol_m4 == 1 && sc->txq[1].data[sw_slot].m4_gen == 5);
        // F3: iwx_ampdu_txq_advance flush MUST NOT credit M4 ACK or open port!
        drv.iwx_ampdu_txq_advance(sc, &sc->txq[1], sc->txq[1].cur);
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);
        assert(sc->txq[1].data[sw_slot].is_eapol_m4 == 0);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);

        // Now send SW crypto M4 again and verify genuine TX_CMD ACK opens port
        mbuf_t sw_m4_2 = mbuf_alloc_test(64);
        sw_m4_2->len = 40; sw_m4_2->pkthdr_len = 40;
        memset(mtod(sw_m4_2, uint8_t *), 0, 40);
        auto *swh2 = mtod(sw_m4_2, struct ieee80211_frame *);
        swh2->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        swh2->i_fc[1] = IEEE80211_FC1_PROTECTED;
        struct { uint32_t m4_gen; uint32_t assoc_gen; } *m4t2 = nullptr;
        assert(mbuf_tag_allocate(sw_m4_2, tid, 1, sizeof(*m4t2), MBUF_DONTWAIT, (void **)&m4t2) == 0);
        m4t2->m4_gen = 5; m4t2->assoc_gen = bss.in_ni.ni_assoc_gen;
        ieee80211_ref_node(&bss.in_ni);
        assert(drv.iwx_tx(sc, sw_m4_2, &bss.in_ni, EDCA_AC_BE) == 0);
        deliver_tx_cmd(drv, 1, sc->txq[1].cur, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_m4_acked == 1 && bss.in_ni.ni_port_valid == 1);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 5: M4 terminal TX failure -> port stays closed
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0x50);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);

        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_FAIL_SHORT_LIMIT);
        assert(bss.in_ni.ni_m4_acked == 0);
        assert(sc->sc_diag.m4_acked_count == 0);
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 6a: RSN Group Msg 1 EBUSY rekey deferral
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        bss.in_ni.ni_rsn_supp_state = RNSA_SUPP_PTKDONE;
        bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT;
        bss.in_ni.ni_port_valid = 1;
        bss.in_ni.ni_m4_gen = 1;
        bss.in_ni.ni_m4_acked = 1;
        sc->sc_fw_key_table = (1U << 0) | (1U << 1);
        sc->sc_gtk_key_offsets[1] = 1;
        g_link_state = LINK_STATE_UP;

        auto gm1 = build_rsn_group_msg1(25, 2, 0x60);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_rsn_group_msg1(ic, gm1.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;

        // Group Msg 2 MUST be deferred until setkey_task installs GTK kid 2!
        assert(g_sent_eapol.empty());
        assert(bss.in_ni.ni_group_msg2_pending != 0);
        assert(bss.in_ni.ni_tx_key_pending_mask == (1U << 2));
        assert(bss.in_ni.ni_replaycnt == 25);

        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_group_msg2_pending == 0);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(sc->sc_diag.rekey_count == 1);
        assert(g_sent_eapol.size() == 1 && g_sent_eapol[0].is_group_msg2);
        assert(g_sent_eapol[0].replaycnt == 25);

        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 6b & 6c: WPA1 M3 + WPA1 initial Group Msg 1 EBUSY + WPA1 rekey EBUSY
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true, true);
    {
        // WPA1 M3 does NOT carry GTK or EAPOL_KEY_SECURE
        auto m3 = build_m3(true, 11, false, 0, 0);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        // WPA1 must NOT open port before WPA1 Group Msg 1!
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);
        g_sent_eapol.clear();

        // WPA1 Group Msg 1 (initial join, kid=1, CCMP) -> EBUSY defers BOTH ni_port_valid and Group Msg 2!
        auto wpa_gm1 = build_wpa_group_msg1(12, 1, 0x70, 16);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_wpa_group_msg1(ic, wpa_gm1.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);
        assert(g_sent_eapol.empty());
        assert(bss.in_ni.ni_group_msg2_pending != 0);
        assert(bss.in_ni.ni_tx_key_pending_mask == (1U << 1));

        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(bss.in_ni.ni_group_msg2_pending == 0);
        assert(sc->sc_diag.rekey_count == 0); // initial GTK install, not a rekey
        assert(g_sent_eapol.size() == 1 && g_sent_eapol[0].is_group_msg2);
        assert(g_sent_eapol[0].replaycnt == 12);
        assert(g_sent_eapol[0].keylen == 16);
        assert(((g_sent_eapol[0].info >> EAPOL_KEY_WPA_KID_SHIFT) & 3) == 1);

        // WPA1 Group Msg 1 rekey (kid=2) -> EBUSY defers Group Msg 2 and increments rekey_count
        g_sent_eapol.clear();
        auto wpa_gm1_rekey = build_wpa_group_msg1(13, 2, 0x80, 16);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_wpa_group_msg1(ic, wpa_gm1_rekey.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        assert(g_sent_eapol.empty());
        assert(bss.in_ni.ni_group_msg2_pending != 0);
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_group_msg2_pending == 0);
        assert(sc->sc_diag.rekey_count == 1);
        assert(g_sent_eapol.size() == 1 && g_sent_eapol[0].is_group_msg2);
        assert(g_sent_eapol[0].replaycnt == 13);
        assert(((g_sent_eapol[0].info >> EAPOL_KEY_WPA_KID_SHIFT) & 3) == 2);

        deliver_tx_cmd(drv, 1, 3, IWX_TX_STATUS_SUCCESS);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 6d: Disconnect during setkey_task suppresses deferred Group Msg 2
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        bss.in_ni.ni_rsn_supp_state = RNSA_SUPP_PTKDONE;
        bss.in_ni.ni_port_valid = 1;
        auto gm1 = build_rsn_group_msg1(30, 1, 0x90);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_rsn_group_msg1(ic, gm1.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        assert(bss.in_ni.ni_group_msg2_pending != 0);
        assert(g_sent_eapol.empty());

        g_mid_cmd_hook = [&](struct iwx_softc *s) {
            ItlIwx::iwx_newstate(&s->sc_ic, IEEE80211_S_SCAN, 0);
            s->sc_flags &= ~IWX_FLAG_STA_ACTIVE;
        };
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_group_msg2_pending == 0);
        assert(bss.in_ni.ni_m4_gen == 0 && bss.in_ni.ni_m4_acked == 0);
        assert(g_sent_eapol.empty());
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 7: Non-IEEE80211_C_TX_M4_ACK_WAIT preserves immediate promotion
    // -------------------------------------------------------------------------
    reset_env(drv, bss, false);
    {
        auto m3 = build_m3(false, 11, true, 1, 0xa0);
        // Synchronous driver (sc_in_rx_intr == 0)
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        assert(bss.in_ni.ni_m4_gen == 0);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(g_sent_eapol.size() == 1 && g_sent_eapol[0].m4_gen == 0);

        g_sent_eapol.clear();
        auto gm1 = build_rsn_group_msg1(20, 2, 0xb0);
        ieee80211_recv_rsn_group_msg1(ic, gm1.key(), &bss.in_ni);
        assert(g_sent_eapol.size() == 1 && g_sent_eapol[0].is_group_msg2);
        assert(bss.in_ni.ni_group_msg2_pending == 0);

        deliver_tx_cmd(drv, 1, 2, IWX_TX_STATUS_SUCCESS);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 8 (Mutant 1): M4 completion with assoc_gen != ni_assoc_gen (matching m4_gen)
    //                    MUST NOT open port or increment m4_acked_count
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0xc0);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_m4_gen == 1 && bss.in_ni.ni_port_valid == 0);
        sc->txq[1].data[0].assoc_gen = bss.in_ni.ni_assoc_gen + 1;
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS, 0);
        assert(bss.in_ni.ni_m4_acked == 0);
        assert(sc->sc_diag.m4_acked_count == 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 9 (Mutant 2): iwx_rx_tx_ba_notif M4 ACK (done == txed > 0 opens; partial stays closed)
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0xc1);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_m4_gen == 1 && bss.in_ni.ni_port_valid == 0);
        // Partial BA (0 < done < txed) must NOT credit M4 ACK
        deliver_ba_notif(drv, 1, 1, 4, 2);
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);

        // Re-enqueue M4 and test done == 0 -> must NOT open port
        reset_env(drv, bss, true);
        auto m3_z = build_m3(false, 12, true, 1, 0xc2);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3_z.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        deliver_ba_notif(drv, 1, 1, 4, 0);
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);

        // Re-enqueue M4 and test done == txed > 0 -> MUST credit M4 ACK and open port!
        reset_env(drv, bss, true);
        auto m3_ok = build_m3(false, 13, true, 1, 0xc3);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3_ok.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        deliver_ba_notif(drv, 1, 1, 4, 4);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(sc->sc_diag.m4_acked_count == 1);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 10 (F1): Tag allocation failure falls back cleanly (ni_m4_gen = 0) without wedging
    // -------------------------------------------------------------------------
    {
        reset_env(drv, bss, true);
        g_fail_m4_tag_alloc = true;
        auto m3 = build_m3(false, 11, true, 1, 0xc4);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        g_fail_m4_tag_alloc = false;
        assert(bss.in_ni.ni_m4_gen == 0 && bss.in_ni.ni_m4_acked == 0);
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 11 (F2): M4 ACK in S_ASSOC records ni_m4_acked=1, defers port promote until S_RUN
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        ic->ic_state = IEEE80211_S_ASSOC;
        sc->ns_nstate = IEEE80211_S_ASSOC;
        auto m3 = build_m3(false, 11, true, 1, 0xc5);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert((bss.in_ni.ni_flags & IEEE80211_NODE_TXRXPROT) != 0);
        assert(bss.in_ni.ni_port_valid == 0); // Must NOT open in S_ASSOC!

        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(sc->sc_diag.m4_acked_count == 1);
        assert(bss.in_ni.ni_port_valid == 0 && g_link_state == LINK_STATE_DOWN);

        // Transition to S_RUN -> iwx_try_promote_port_on_run promotes cleanly!
        awdlCoexStartCalls = 0;
        ic->ic_state = IEEE80211_S_RUN;
        sc->ns_nstate = IEEE80211_S_RUN;
        drv.iwx_try_promote_port_on_run(sc);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(awdlCoexStartCalls == 1);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 11b (Kill Mutant RA-P13-no-run-promote): iwx_newstate_task ASSOC -> RUN
    //          must call iwx_try_promote_port_on_run directly when ni_m4_acked == 1
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        ic->ic_state = IEEE80211_S_ASSOC;
        sc->ns_nstate = IEEE80211_S_RUN;
        bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT;
        bss.in_ni.ni_m4_gen = 1;
        bss.in_ni.ni_m4_acked = 1;
        bss.in_ni.ni_port_valid = 0;
        bss.in_ni.ni_tx_key_pending_mask = 0;
        awdlCoexStartCalls = 0;
        // Do NOT call iwx_watchdog or iwx_try_promote_port_on_run directly:
        // iwx_newstate_task itself must promote port upon entering S_RUN!
        ItlIwx::iwx_newstate_task(sc);
        assert(ic->ic_state == IEEE80211_S_RUN);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(awdlCoexStartCalls == 1);
    }

    // -------------------------------------------------------------------------
    // Case 11c (Kill Mutant RA-P13-promote-ignores-pending-key):
    //          iwx_try_promote_port_on_run must keep port closed when ni_tx_key_pending_mask != 0
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        ic->ic_state = IEEE80211_S_RUN;
        sc->ns_nstate = IEEE80211_S_RUN;
        bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT;
        bss.in_ni.ni_m4_gen = 1;
        bss.in_ni.ni_m4_acked = 1;
        bss.in_ni.ni_port_valid = 0;
        bss.in_ni.ni_tx_key_pending_mask = (1U << 1); // GTK still pending in setkey_q!
        awdlCoexStartCalls = 0;
        drv.iwx_try_promote_port_on_run(sc);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(g_link_state == LINK_STATE_DOWN);
        assert(awdlCoexStartCalls == 0);
    }

    // -------------------------------------------------------------------------
    // Case 12: Implicit PTK-encrypted unicast RX confirm in ieee80211_input
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0xc6);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert(bss.in_ni.ni_m4_gen == 1 && !bss.in_ni.ni_m4_acked && !bss.in_ni.ni_port_valid);

        // Multicast encrypted frame MUST NOT confirm M4
        mbuf_t mcast = mbuf_alloc_test(64);
        mcast->len = 40; mcast->pkthdr_len = 40;
        auto *wh_mc = mtod(mcast, struct ieee80211_frame *);
        memset(wh_mc, 0, sizeof(*wh_mc));
        wh_mc->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        wh_mc->i_fc[1] = IEEE80211_FC1_PROTECTED;
        wh_mc->i_addr1[0] = 0x01; // multicast
        struct ieee80211_rxinfo rxi{};
        assert(run_data_rx_decrypt_and_confirm(ic, mcast, &bss.in_ni, &rxi) == 0);
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);

        // Failed decrypt MUST NOT confirm M4
        mbuf_t ucast_bad = mbuf_alloc_test(64);
        ucast_bad->len = 40; ucast_bad->pkthdr_len = 40;
        auto *wh_bad = mtod(ucast_bad, struct ieee80211_frame *);
        memset(wh_bad, 0, sizeof(*wh_bad));
        wh_bad->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        wh_bad->i_fc[1] = IEEE80211_FC1_PROTECTED;
        wh_bad->i_addr1[0] = 0x10; // unicast
        g_decrypt_fail = true;
        assert(run_data_rx_decrypt_and_confirm(ic, ucast_bad, &bss.in_ni, &rxi) == -1);
        g_decrypt_fail = false;
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);

        // Plaintext unicast data frame (!was_protected && !(rxi_flags & IEEE80211_RXI_HWDEC))
        // MUST be dropped and MUST NOT confirm M4!
        mbuf_t ucast_plain = mbuf_alloc_test(64);
        ucast_plain->len = 40; ucast_plain->pkthdr_len = 40;
        auto *wh_plain = mtod(ucast_plain, struct ieee80211_frame *);
        memset(wh_plain, 0, sizeof(*wh_plain));
        wh_plain->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        wh_plain->i_fc[1] = 0; // plaintext
        wh_plain->i_addr1[0] = 0x10; // unicast
        struct ieee80211_rxinfo rxi_plain{};
        ic->ic_stats.is_rx_unencrypted = 0;
        assert(run_data_rx_decrypt_and_confirm(ic, ucast_plain, &bss.in_ni, &rxi_plain) == -1);
        assert(ic->ic_stats.is_rx_unencrypted == 1);
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);

        // Valid PTK-encrypted unicast data frame confirms M4 and promotes port!
        awdlCoexStartCalls = 0;
        mbuf_t ucast_ok = mbuf_alloc_test(64);
        ucast_ok->len = 40; ucast_ok->pkthdr_len = 40;
        auto *wh_ok = mtod(ucast_ok, struct ieee80211_frame *);
        memset(wh_ok, 0, sizeof(*wh_ok));
        wh_ok->i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        wh_ok->i_fc[1] = IEEE80211_FC1_PROTECTED;
        wh_ok->i_addr1[0] = 0x10;
        assert(run_data_rx_decrypt_and_confirm(ic, ucast_ok, &bss.in_ni, &rxi) == 0);
        // Implicit confirmation now schedules the port-auth task instead of
        // running Apple framework callbacks on the RX interrupt thread.
        assert(bss.in_ni.ni_m4_acked == 1 && bss.in_ni.ni_port_valid == 0);
        assert(g_link_state == LINK_STATE_DOWN && awdlCoexStartCalls == 0);
        assert(g_port_auth_scheduled);
        g_port_auth_scheduled = false;
        ItlIwx::iwx_port_auth_task(sc);
        assert(bss.in_ni.ni_port_valid == 1);
        assert(g_link_state == LINK_STATE_UP && awdlCoexStartCalls == 1);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_FAIL_SHORT_LIMIT);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 13: M4 watchdog must not manufacture a successful ACK in S_RUN
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        ic->ic_event_handler = test_event_handler;
        auto m3 = build_m3(false, 11, true, 1, 0xc7);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_FAIL_SHORT_LIMIT);
        assert(!bss.in_ni.ni_m4_acked && !bss.in_ni.ni_port_valid);
        assert(g_mgmt_deauth_calls == 0 && g_last_event_code == -1);

        awdlCoexStartCalls = 0;
        const uint32_t assoc = sc->sc_assoc_gen;
        for (int tick = 1; tick < 5; ++tick) {
            ItlIwx::iwx_watchdog(&ic->ic_if);
            assert(bss.in_ni.ni_m4_wait_ticks == tick && ic->ic_if.if_timer == 1);
            assert(!bss.in_ni.ni_m4_acked && !bss.in_ni.ni_port_valid);
            assert(sc->ns_nstate == IEEE80211_S_RUN);
        }
        ItlIwx::iwx_watchdog(&ic->ic_if);
        assert(!bss.in_ni.ni_m4_acked && !bss.in_ni.ni_port_valid);
        assert(g_link_state == LINK_STATE_DOWN && !awdlCoexStartCalls);
        assert(sc->ns_nstate == IEEE80211_S_SCAN && sc->sc_assoc_gen != assoc);
        // The recovery leaves like a received deauthentication: tell the AP
        // and WCL, not just reset the local state machine.
        assert(ic->ic_deauth_reason == IEEE80211_REASON_AUTH_LEAVE);
        assert(g_mgmt_deauth_calls == 1);
        assert(g_last_event_code == IEEE80211_EVT_STA_DEAUTH);
        const auto next = sc->sc_assoc_gen;
        ItlIwx::iwx_watchdog(&ic->ic_if);
        assert(sc->sc_assoc_gen == next);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // M4 ACK arriving in the RX interrupt context is applied by a deferred
    // task under the gate; nothing Apple-visible runs on the RX thread.
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    awdlCoexStartCalls = 0;
    {
        ic->ic_event_handler = test_event_handler;
        auto m3 = build_m3(false, 11, true, 1, 0xca);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS, -1, false);
        assert(bss.in_ni.ni_m4_acked == 1);
        assert(!bss.in_ni.ni_port_valid && g_link_state == LINK_STATE_DOWN);
        assert(!bss.in_ni.ni_m4_wait_ticks && g_last_event_code == -1 && awdlCoexStartCalls == 0);
        assert(g_port_auth_scheduled);
        drain_port_auth(drv);
        assert(bss.in_ni.ni_port_valid == 1 && g_link_state == LINK_STATE_UP);
        assert(g_last_event_code == IEEE80211_EVT_PORT_AUTHORIZED && awdlCoexStartCalls == 1);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // Deferred authorization is discarded if the association generation,
    // M4 generation, or firmware generation changed, or the driver stopped.
    for (int mode = 0; mode < 4; ++mode) {
        reset_env(drv, bss, true);
        awdlCoexStartCalls = 0;
        auto m3 = build_m3(false, 11, true, 1, 0xcb + mode);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS, -1, false);
        assert(g_port_auth_scheduled);
        if (mode == 0) sc->sc_assoc_gen++;
        if (mode == 1) bss.in_ni.ni_m4_gen++;
        if (mode == 2) sc->sc_generation++;
        if (mode == 3) sc->sc_flags |= IWX_FLAG_SHUTDOWN;
        drain_port_auth(drv);
        assert(!bss.in_ni.ni_port_valid && g_link_state == LINK_STATE_DOWN);
        assert(g_last_event_code == -1 && awdlCoexStartCalls == 0);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // A real late ACK wins while the watchdog is still waiting.
    reset_env(drv, bss, true);
    {
        auto m3 = build_m3(false, 11, true, 1, 0xc8);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        for (int i = 0; i < 3; ++i) ItlIwx::iwx_watchdog(&ic->ic_if);
        assert(!bss.in_ni.ni_port_valid && g_link_up_calls == 0);
        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_SUCCESS);
        assert(bss.in_ni.ni_port_valid && bss.in_ni.ni_m4_acked);
        assert(!bss.in_ni.ni_m4_wait_ticks && g_link_up_calls == 1);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // Case 14 (P2-10 & P2-11): Exclude awdlMonitorQueue from STA telemetry &
    //                          keep outputErrors == tx_completed_fail
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        awdlMonitorQueue = 5;
        awdlMonitorGeneration = sc->sc_generation;
        struct iwx_rx_packet mpkt{};
        mpkt.payload_len = sizeof(struct iwx_tx_resp) + sizeof(uint32_t);
        auto *mresp = reinterpret_cast<struct iwx_tx_resp *>(mpkt.data);
        mresp->frame_count = 1;
        mresp->tx_queue = 5;
        mresp->status.status = htole16(IWX_TX_STATUS_FAIL_INTERNAL_CROSSED_RETRY);
        struct iwx_tx_data mtxd{};
        drv.iwx_rx_tx_cmd_single(sc, &mpkt, &mtxd, false, false);
        assert(sc->sc_diag.tx_completed_fail == 0);
        assert(sc->sc_diag.tx_unknown_status == 0);
        assert(ic->ic_if.netStat->outputErrors == 0);
        awdlMonitorQueue = -1;

        struct iwx_rx_packet spkt{};
        spkt.payload_len = sizeof(struct iwx_tx_resp) + sizeof(uint32_t);
        auto *sresp = reinterpret_cast<struct iwx_tx_resp *>(spkt.data);
        sresp->frame_count = 1;
        sresp->tx_queue = 1;
        struct iwx_tx_data stxd{};
        sresp->status.status = htole16(IWX_TX_STATUS_POSTPONE_DELAY);
        drv.iwx_rx_tx_cmd_single(sc, &spkt, &stxd, true, false);
        sresp->status.status = htole16(0x10); // unknown
        drv.iwx_rx_tx_cmd_single(sc, &spkt, &stxd, true, false);
        assert(sc->sc_diag.tx_postponed == 1);
        assert(sc->sc_diag.tx_unknown_status == 1);
        assert(ic->ic_if.netStat->outputErrors == 0);
        sresp->status.status = htole16(IWX_TX_STATUS_FAIL_INTERNAL_CROSSED_RETRY);
        drv.iwx_rx_tx_cmd_single(sc, &spkt, &stxd, true, false);
        assert(sc->sc_diag.tx_completed_fail == 1);
        assert(ic->ic_if.netStat->outputErrors == 1);
    }

    // -------------------------------------------------------------------------
    // Case 15 (N3): RUN -> ASSOC clears stale PTK / protection / M4 / group keys
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    {
        static int s_del_key_calls = 0;
        s_del_key_calls = 0;
        ic->ic_delete_key = [](struct ieee80211com *, struct ieee80211_node *, struct ieee80211_key *k) {
            ++s_del_key_calls;
            if (k) explicit_bzero(k, sizeof(*k));
        };
        bss.in_ni.ni_flags = IEEE80211_NODE_HT | IEEE80211_NODE_TXRXPROT | IEEE80211_NODE_RXPROT |
            IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT;
        bss.in_ni.ni_port_valid = 1;
        bss.in_ni.ni_m4_gen = 3;
        bss.in_ni.ni_m4_acked = 1;
        bss.in_ni.ni_m4_wait_ticks = 1;
        bss.in_ni.ni_group_msg2_pending = 0x81;
        bss.in_ni.ni_tx_key_pending_mask = 0x12;
        bss.in_ni.ni_replaycnt_ok = 1;
        bss.in_ni.ni_pairwise_key.k_cipher = IEEE80211_CIPHER_CCMP;
        ic->ic_nw_keys[1].k_cipher = IEEE80211_CIPHER_CCMP;
        g_sent_mgmt_subtypes.clear();

        run_proto_assoc_transition(ic, IEEE80211_S_RUN, 0);

        assert((bss.in_ni.ni_flags & (IEEE80211_NODE_TXRXPROT | IEEE80211_NODE_RXPROT |
                                      IEEE80211_NODE_TXMGMTPROT | IEEE80211_NODE_RXMGMTPROT)) == 0);
        assert((bss.in_ni.ni_flags & IEEE80211_NODE_HT) != 0);
        assert(bss.in_ni.ni_port_valid == 0);
        assert(bss.in_ni.ni_m4_gen == 0);
        assert(bss.in_ni.ni_m4_acked == 0);
        assert(bss.in_ni.ni_m4_wait_ticks == 0);
        assert(bss.in_ni.ni_group_msg2_pending == 0);
        assert(bss.in_ni.ni_tx_key_pending_mask == 0);
        assert(bss.in_ni.ni_replaycnt_ok == 0);
        assert(ic->ic_nw_keys[1].k_cipher == IEEE80211_CIPHER_NONE);
        assert(bss.in_ni.ni_pairwise_key.k_cipher == IEEE80211_CIPHER_NONE);
        assert(s_del_key_calls == 2); // group key 1 + pairwise key
        assert(!g_sent_mgmt_subtypes.empty() && g_sent_mgmt_subtypes.back() == IEEE80211_FC0_SUBTYPE_ASSOC_REQ);
    }

    // -------------------------------------------------------------------------
    // Case 16 (I-1a): Unencrypted EAPOL M3 retry allowed under RXPROT && !ni_port_valid
    //                 without calling ieee80211_decrypt or triggering implicit PTK confirm;
    //                 non-EAPOL, post-port_valid, A-MSDU, and short plaintext still drop.
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    ic->ic_if.netStat->outputErrors = 0;
    {
        auto m3 = build_m3(false, 11, true, 1, 0xd0);
        sc->sc_in_rx_intr = 1;
        ieee80211_recv_4way_msg3(ic, m3.key(), &bss.in_ni);
        sc->sc_in_rx_intr = 0;
        ItlIwx::iwx_setkey_task(sc);
        assert((bss.in_ni.ni_flags & IEEE80211_NODE_RXPROT) != 0);
        assert(!bss.in_ni.ni_port_valid && !bss.in_ni.ni_m4_acked && bss.in_ni.ni_m4_gen == 1);

        auto build_rx_snap = [&](uint16_t ether_type, bool qos_amsdu, size_t total_len) {
            mbuf_t m = mbuf_alloc_test(64);
            m->len = total_len;
            m->pkthdr_len = total_len;
            memset(mtod(m, uint8_t *), 0, total_len);
            auto *wh = mtod(m, struct ieee80211_frame *);
            wh->i_fc[0] = IEEE80211_FC0_TYPE_DATA | (qos_amsdu ? IEEE80211_FC0_SUBTYPE_QOS : 0);
            wh->i_fc[1] = 0; // unencrypted
            wh->i_addr1[0] = 0x10; // unicast
            if (qos_amsdu) {
                uint8_t *q = reinterpret_cast<uint8_t *>(wh) + sizeof(*wh);
                q[0] = IEEE80211_QOS_AMSDU;
                q[1] = 0;
            }
            const size_t hlen = ieee80211_get_hdrlen(wh);
            if (total_len >= hlen + LLC_SNAPFRAMELEN) {
                auto *llc = reinterpret_cast<struct llc *>(reinterpret_cast<caddr_t>(wh) + hlen);
                llc->llc_dsap = LLC_SNAP_LSAP;
                llc->llc_ssap = LLC_SNAP_LSAP;
                llc->llc_control = LLC_UI;
                llc->llc_snap.org_code[0] = 0;
                llc->llc_snap.org_code[1] = 0;
                llc->llc_snap.org_code[2] = 0;
                llc->llc_snap.ether_type = htons(ether_type);
            }
            return m;
        };

        // Valid unencrypted EAPOL M3 retry passes decrypt gate, skips ieee80211_decrypt, and does NOT confirm M4
        struct ieee80211_rxinfo rxi{};
        g_sw_decrypt_calls = 0;
        ic->ic_stats.is_rx_unencrypted = 0;
        mbuf_t m3_retry = build_rx_snap(ETHERTYPE_PAE, false, sizeof(struct ieee80211_frame) + LLC_SNAPFRAMELEN + 16);
        assert(run_data_rx_decrypt_and_confirm(ic, m3_retry, &bss.in_ni, &rxi) == 0);
        assert(g_sw_decrypt_calls == 0);
        assert(ic->ic_stats.is_rx_unencrypted == 0);
        assert(bss.in_ni.ni_m4_acked == 0 && bss.in_ni.ni_port_valid == 0);

        // Plaintext non-EAPOL (IPv4) MUST drop with is_rx_unencrypted++
        mbuf_t plain_ip = build_rx_snap(0x0800, false, sizeof(struct ieee80211_frame) + LLC_SNAPFRAMELEN + 16);
        assert(run_data_rx_decrypt_and_confirm(ic, plain_ip, &bss.in_ni, &rxi) == -1);
        assert(ic->ic_stats.is_rx_unencrypted == 1);

        // Plaintext QoS A-MSDU claiming EAPOL MUST drop with is_rx_unencrypted++
        mbuf_t amsdu_eapol = build_rx_snap(ETHERTYPE_PAE, true, sizeof(struct ieee80211_qosframe) + LLC_SNAPFRAMELEN + 16);
        assert(run_data_rx_decrypt_and_confirm(ic, amsdu_eapol, &bss.in_ni, &rxi) == -1);
        assert(ic->ic_stats.is_rx_unencrypted == 2);

        // Plaintext short frame (< hdrlen + LLC_SNAPFRAMELEN) MUST drop
        mbuf_t short_plain = build_rx_snap(ETHERTYPE_PAE, false, sizeof(struct ieee80211_frame) + LLC_SNAPFRAMELEN - 1);
        assert(run_data_rx_decrypt_and_confirm(ic, short_plain, &bss.in_ni, &rxi) == -1);
        assert(ic->ic_stats.is_rx_unencrypted == 3);

        // Plaintext EAPOL after ni_port_valid == 1 MUST drop with is_rx_unencrypted++
        bss.in_ni.ni_port_valid = 1;
        mbuf_t post_auth_eapol = build_rx_snap(ETHERTYPE_PAE, false, sizeof(struct ieee80211_frame) + LLC_SNAPFRAMELEN + 16);
        assert(run_data_rx_decrypt_and_confirm(ic, post_auth_eapol, &bss.in_ni, &rxi) == -1);
        assert(ic->ic_stats.is_rx_unencrypted == 4);

        deliver_tx_cmd(drv, 1, 1, IWX_TX_STATUS_FAIL_SHORT_LIMIT);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 17 (I-1b): ieee80211_encap leaves ETHERTYPE_PAE unencrypted under
    //                 TXRXPROT when !ni_port_valid, and encrypts rekey EAPOL
    //                 (ni_port_valid == 1) and normal data frames.
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    {
        bss.in_ni.ni_flags |= IEEE80211_NODE_TXRXPROT;
        auto make_eth_mbuf = [&](uint16_t ether_type) {
            mbuf_t m = mbuf_alloc_test(64);
            m->len = sizeof(struct ether_header) + 32;
            m->pkthdr_len = m->len;
            memset(mtod(m, uint8_t *), 0, m->len);
            auto *eh = mtod(m, struct ether_header *);
            memcpy(eh->ether_dhost, bss.in_ni.ni_bssid, 6);
            memcpy(eh->ether_shost, ic->ic_myaddr, 6);
            eh->ether_type = htons(ether_type);
            return m;
        };

        // Initial 4-way handshake EAPOL (!ni_port_valid) -> MUST NOT set IEEE80211_FC1_PROTECTED
        bss.in_ni.ni_port_valid = 0;
        struct ieee80211_node *out_ni = nullptr;
        mbuf_t m4_enc = ieee80211_encap(&ic->ic_if, make_eth_mbuf(ETHERTYPE_PAE), &out_ni);
        assert(m4_enc != nullptr && out_ni == &bss.in_ni);
        assert((mtod(m4_enc, struct ieee80211_frame *)->i_fc[1] & IEEE80211_FC1_PROTECTED) == 0);
        mbuf_freem(m4_enc);
        ieee80211_release_node(ic, out_ni);

        // Rekey EAPOL (ni_port_valid == 1) -> MUST set IEEE80211_FC1_PROTECTED
        bss.in_ni.ni_port_valid = 1;
        out_ni = nullptr;
        mbuf_t rekey_enc = ieee80211_encap(&ic->ic_if, make_eth_mbuf(ETHERTYPE_PAE), &out_ni);
        assert(rekey_enc != nullptr && out_ni == &bss.in_ni);
        assert((mtod(rekey_enc, struct ieee80211_frame *)->i_fc[1] & IEEE80211_FC1_PROTECTED) != 0);
        mbuf_freem(rekey_enc);
        ieee80211_release_node(ic, out_ni);

        // Normal data (IPv4) with ni_port_valid == 1 -> MUST set IEEE80211_FC1_PROTECTED
        out_ni = nullptr;
        mbuf_t data_enc = ieee80211_encap(&ic->ic_if, make_eth_mbuf(0x0800), &out_ni);
        assert(data_enc != nullptr && out_ni == &bss.in_ni);
        assert((mtod(data_enc, struct ieee80211_frame *)->i_fc[1] & IEEE80211_FC1_PROTECTED) != 0);
        mbuf_freem(data_enc);
        ieee80211_release_node(ic, out_ni);
        assert(g_live_mbufs == 0 && g_live_mbuf_tags == 0);
    }

    // -------------------------------------------------------------------------
    // Case 18 (I-1c): iwx_tx_fill_cmd in S_RUN does not lock EAPOL to CMD_RATE;
    //                 iwx_rx_tx_cmd_single failure on M4 / pre-auth DATA toggles antenna.
    // -------------------------------------------------------------------------
    reset_env(drv, bss, true);
    {
        struct ieee80211_frame wh{};
        wh.i_fc[0] = IEEE80211_FC0_TYPE_DATA;
        wh.i_addr1[0] = 0xaa; // unicast
        uint32_t tx_flags = 0, rate_n_flags = 0;

        // In S_ASSOC with !ni_port_valid: still locks to CMD_RATE
        ic->ic_state = IEEE80211_S_ASSOC;
        bss.in_ni.ni_port_valid = 0;
        drv.iwx_tx_fill_cmd(sc, &bss, &wh, &tx_flags, &rate_n_flags);
        assert((tx_flags & IWX_TX_FLAGS_CMD_RATE) != 0);

        // In S_RUN with !ni_port_valid: MUST NOT set IWX_TX_FLAGS_CMD_RATE (uses FW TLC)
        ic->ic_state = IEEE80211_S_RUN;
        tx_flags = 0;
        rate_n_flags = 0;
        drv.iwx_tx_fill_cmd(sc, &bss, &wh, &tx_flags, &rate_n_flags);
        assert((tx_flags & IWX_TX_FLAGS_CMD_RATE) == 0);

        // M4 failure in iwx_rx_tx_cmd_single toggles sc_mgmt_last_antenna_idx
        sc->sc_mgmt_last_antenna_idx = 0;
        struct iwx_rx_packet fpkt{};
        fpkt.payload_len = sizeof(struct iwx_tx_resp) + sizeof(uint32_t);
        auto *fresp = reinterpret_cast<struct iwx_tx_resp *>(fpkt.data);
        fresp->frame_count = 1;
        fresp->tx_queue = 1;
        fresp->status.status = htole16(IWX_TX_STATUS_FAIL_SHORT_LIMIT);

        struct iwx_tx_data m4_txd{};
        m4_txd.type = IEEE80211_FC0_TYPE_DATA;
        m4_txd.is_eapol_m4 = 1;
        bss.in_ni.ni_port_valid = 1; // even if port_valid already set, is_eapol_m4 toggles
        drv.iwx_rx_tx_cmd_single(sc, &fpkt, &m4_txd, true, false);
        assert(sc->sc_mgmt_last_antenna_idx == 1);

        // Pre-auth DATA failure (!ni_port_valid, is_eapol_m4 == 0) also toggles antenna
        struct iwx_tx_data preauth_txd{};
        preauth_txd.type = IEEE80211_FC0_TYPE_DATA;
        preauth_txd.is_eapol_m4 = 0;
        bss.in_ni.ni_port_valid = 0;
        drv.iwx_rx_tx_cmd_single(sc, &fpkt, &preauth_txd, true, false);
        assert(sc->sc_mgmt_last_antenna_idx == 0);

        // Post-auth non-M4 DATA failure does NOT toggle management antenna
        bss.in_ni.ni_port_valid = 1;
        drv.iwx_rx_tx_cmd_single(sc, &fpkt, &preauth_txd, true, false);
        assert(sc->sc_mgmt_last_antenna_idx == 0);

        // Coex failure MUST NOT toggle STA management antenna
        bss.in_ni.ni_port_valid = 0;
        drv.iwx_rx_tx_cmd_single(sc, &fpkt, &m4_txd, false, false);
        assert(sc->sc_mgmt_last_antenna_idx == 0);
    }

    std::puts("M4 ACK sync, F1/F2/F3, implicit RX & unconfirmed M4 recovery, P2-10/11, RSN/WPA Group Msg 1, I-1 TX/RX retry, and mutant kills: passed (ASan/UBSan)");
    return 0;
}
"""

program = (
    program
    .replace(
        "int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};",
        "int sc_tx_timer[IWX_MAX_TVQM_QUEUES] = {};" if "sc_tx_timer[" in iwx_src else "int sc_tx_timer = 0;",
    )
    .replace("// RECLAIM_STATUS_SLOT_FN", reclaim_status_slot_fn)
    .replace("// PAE_OUT_FNS", pae_out_fns)
    .replace("// PAE_IN_FNS", pae_in_fns)
    .replace("// CRYPTO_CLEAR_FN", crypto_clear_fn)
    .replace("// PROTO_ASSOC_FN", proto_assoc_fn)
    .replace("// INPUT_RX_FN", input_rx_fn)
    .replace("// OUTPUT_ENCAP_FN", output_encap_fn)
    .replace("// IWX_FNS", iwx_fns)
)

with tempfile.TemporaryDirectory(prefix="iwx-m4-group-sync-") as d:
    sched_prot_fn = extract_fn(iwx_src, "int ItlIwx::\niwx_schedule_protect_session(")
    assert ".duration_tu = htole32(duration)" in sched_prot_fn, "iwx_schedule_protect_session must pass TU directly"
    assert "IEEE80211_DUR_TU" not in sched_prot_fn, "iwx_schedule_protect_session must not multiply TU by 1024"

    start_task_fn = extract_fn(iwx_src, "IOReturn ItlIwx::\n_iwx_start_task(")
    assert "ic->ic_opmode != IEEE80211_M_MONITOR" in start_task_fn, "_iwx_start_task must gate non-monitor if_snd on S_RUN"
    assert "#ifndef AIRPORT" not in start_task_fn, "_iwx_start_task must not bypass S_RUN gate for STA under AIRPORT"

    cpp = Path(d) / "test.cpp"
    cpp.write_text(program)
    for wcl in (1, 0):
        exe = Path(d) / ("wcl" if wcl else "non-wcl")
        cmd = [
            "xcrun", "clang++", "-std=c++14", "-I", str(root / "include"),
            "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-unused-function",
            "-DIWX_TEST_M4_PORT_SYNC=1",
            "-fsanitize=address,undefined",
            f"-DAIRPORT_WCL={wcl}" if wcl else "-UAIRPORT_WCL",
        ]
        subprocess.run(cmd + [str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
