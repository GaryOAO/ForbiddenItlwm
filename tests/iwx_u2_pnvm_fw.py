#!/usr/bin/env python3
"""Verify Stage U2-FW + 5A: -77/-68 fallback, itlwm_iwx_api68, PNVM fix & fragmented DMA, and IML gating."""
from pathlib import Path
import re
import subprocess
import tempfile
import zlib

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
kernel_h = (root / "itl80211/linux/kernel.h").read_text()
fwbin_src = (root / "include/FwBinary.cpp").read_text()

# Verify -77 defaults across Qu/QuZ/Cc/Ty/So configs and API 68 fallback presence.
for sku in [
    "iwlwifi-Qu-b0-hr-b0-77.ucode",
    "iwlwifi-Qu-b0-jf-b0-77.ucode",
    "iwlwifi-Qu-c0-hr-b0-77.ucode",
    "iwlwifi-Qu-c0-jf-b0-77.ucode",
    "iwlwifi-QuZ-a0-hr-b0-77.ucode",
    "iwlwifi-QuZ-a0-jf-b0-77.ucode",
    "iwlwifi-cc-a0-77.ucode",
    "iwlwifi-so-a0-gf-a0-77.ucode",
    "iwlwifi-so-a0-gf4-a0-77.ucode",
    "iwlwifi-so-a0-hr-b0-77.ucode",
    "iwlwifi-so-a0-jf-b0-77.ucode",
    "iwlwifi-ty-a0-gf-a0-77.ucode",
]:
    assert sku in iwx_src, f"missing -77 default for {sku}"
    assert (root / "itlwm/firmware" / sku).is_file(), f"missing blob {sku}"
    sku68 = sku.replace("-77.ucode", "-68.ucode")
    assert (root / "itlwm/firmware" / sku68).is_file(), f"missing fallback blob {sku68}"

assert "itlwm_iwx_api68" in iwx_src
assert "SYSCTL_PROC(_kern, OID_AUTO, itlwm_iwx_api68" in iwx_src
assert "itlwmIwxApi68SysctlHandler" in iwx_src
assert "SYSCTL_PROC(_kern, OID_AUTO, itlwm_ps" in iwx_src


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


detach_fn = extract_fn(iwx_src, "void ItlIwx::\ndetach(")
for cleanup_call in [
    "iwx_ctxt_info_free_fw_img(sc);",
    "iwx_ctxt_info_free_paging(sc);",
    "iwx_dma_contig_free(&sc->prph_info_dma);",
    "iwx_dma_contig_free(&sc->prph_scratch_dma);",
    "iwx_dma_contig_free(&sc->iml_dma);",
    "iwx_pnvm_free_dma(sc);",
    "iwx_dma_contig_free(&sc->fw_mon);",
    "iwx_fw_info_free(&sc->sc_fw);",
    "iwx_pnvm_free(&sc->sc_fw);",
]:
    assert cleanup_call in detach_fn, f"missing {cleanup_call} in detach()"
vtd_block_start = detach_fn.index("#ifdef AIRPORT_VTD\n    if (sc->sc_dmat)")
vtd_block_end = detach_fn.index("#endif", vtd_block_start)
vtd_block = detach_fn[vtd_block_start:vtd_block_end]
assert "sc->sc_dmat->reclaim()" in vtd_block
assert "iwx_pnvm_free_dma" not in vtd_block and "iwx_fw_info_free" not in vtd_block

reverse_strchr_fn = extract_fn(kernel_h, "static inline const char *reverse_strchr(")

m_pnvm = re.search(r"const unsigned char iwlwifi_ty_a0_gf_a0_pnvm\[\] = \{([^}]*)\};", fwbin_src)
assert m_pnvm, "missing iwlwifi_ty_a0_gf_a0_pnvm in FwBinary.cpp"
pnvm_compressed = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m_pnvm.group(1)))
pnvm_decompressed = zlib.decompress(pnvm_compressed)
assert len(pnvm_decompressed) > 1024
pnvm_c_bytes = ", ".join(f"0x{b:02x}" for b in pnvm_decompressed)

iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "void ItlIwx::\niwx_fw_info_free("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_pnvm_free("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_pnvm_free_dma("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_read_firmware("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_pnvm_setup_fragmented("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_pnvm_setup("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_ctxt_info_gen3_set_pnvm("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_pnvm_handle_section("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_pnvm_parse("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_read_pnvm("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_load_pnvm("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_ctxt_info_gen3_init("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_preinit("),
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
#include <set>
#include <string>
#include <vector>

using u_int = unsigned int;
using u_char = unsigned char;
using uint = unsigned int;
using bus_size_t = size_t;
using OSObject = void;
using IOReturn = int;

#define XYLog(...) ((void)0)
#define DPRINTF(x) ((void)0)
#define DEVNAME(sc) "iwx0"
#define KASSERT(cond, msg) assert(cond)
#define nitems(a) (sizeof(a) / sizeof((a)[0]))
#ifndef howmany
#define howmany(x, y) (((x) + ((y) - 1)) / (y))
#endif
#ifndef roundup
#define roundup(x, y) ((((x) + ((y) - 1)) / (y)) * (y))
#endif
#ifndef NBBY
#define NBBY 8
#endif
#define isset(a, i) (((a)[(i) / NBBY] & (1U << ((i) % NBBY))) != 0)
#define setbit(a, i) ((a)[(i) / NBBY] |= (1U << ((i) % NBBY)))
#define OSSafeReleaseNULL(x) ((x) = nullptr)
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define htole64(x) ((uint64_t)(x))
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define le64toh(x) ((uint64_t)(x))
#define le16_to_cpup(p) le16toh(*(const uint16_t *)(p))
#define le32_to_cpup(p) le32toh(*(const uint32_t *)(p))
#define malloc(len, t, f) calloc(1, (len))

// REVERSE_STRCHR_HERE
#undef strrchr
#define strrchr(x, y) reverse_strchr((x), (y))

enum {
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_DEVICE_FAMILY_BZ = 3,
    IWX_UCODE_API_MAX = 77,
    IWX_UCODE_API_MIN = 68,
    IWX_MAX_DRAM_ENTRY = 64,
    IWX_FW_STATUS_NONE = 0,
    IWX_FW_STATUS_INPROGRESS = 1,
    IWX_FW_STATUS_DONE = 2,
    IWX_PNVM_COMPLETE = 0x04,
    IWX_DEFAULT_SCAN_CHANNELS = 40,
    IWX_MAX_SCAN_CHANNELS = 67,
    IWX_CMD_QUEUE_SIZE_GEN3 = 32,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_RX_MQ_RING_COUNT = 512,
    PAGE_SIZE = 4096,
    IWX_PRPH_SCRATCH_RB_SIZE_4K = 0,
    IWX_PRPH_SCRATCH_MTR_MODE = 1,
    IWX_PRPH_MTR_FORMAT_256B = 0,
    IWX_PRPH_SCRATCH_MTR_FORMAT = 0,
    IWX_CSR_GP_CNTRL = 0x024,
    IWX_CSR_GP_CNTRL_REG_FLAG_ROM_START = 1 << 7,
    IWX_CSR_HW_REV = 0x028,
    IWX_CSR_FUNC_SCRATCH = 0x02c,
    IWX_CSR_FUNC_SCRATCH_INIT_VALUE = 0x01010101,
    IWX_CSR_CTXT_INFO_ADDR = 0x118,
    IWX_CSR_IML_DATA_ADDR = 0x120,
    IWX_CSR_IML_SIZE_ADDR = 0x128,
    IWX_CSR_CTXT_INFO_BOOT_CTRL = 0x0,
    IWX_CSR_AUTO_FUNC_BOOT_ENA = 1 << 1,
    IWX_UREG_CPU_INIT_RUN = 0xa05c44,
    IWX_UREG_DOORBELL_TO_ISR6 = 0xa05c04,
    IWX_UREG_DOORBELL_TO_ISR6_PNVM = 0x20,
    IWX_TLV_UCODE_MAGIC = 0x0a4c5749,
    IWX_UCODE_TLV_PROBE_MAX_LEN = 6,
    IWX_UCODE_TLV_PAN = 7,
    IWX_UCODE_TLV_FLAGS = 18,
    IWX_UCODE_TLV_FLAGS_PAN = 1 << 1,
    IWX_UCODE_TLV_SEC_RT = 19,
    IWX_UCODE_TLV_SEC_INIT = 20,
    IWX_UCODE_TLV_SEC_WOWLAN = 21,
    IWX_UCODE_TLV_DEF_CALIB = 22,
    IWX_UCODE_TLV_PHY_SKU = 23,
    IWX_UCODE_TLV_NUM_OF_CPU = 27,
    IWX_UCODE_TLV_CSCHEME = 28,
    IWX_UCODE_TLV_API_CHANGES_SET = 29,
    IWX_UCODE_TLV_ENABLED_CAPABILITIES = 30,
    IWX_UCODE_TLV_N_SCAN_CHANNELS = 31,
    IWX_UCODE_TLV_PAGING = 32,
    IWX_UCODE_TLV_SEC_RT_USNIFFER = 34,
    IWX_UCODE_TLV_SDIO_ADMA_ADDR = 35,
    IWX_UCODE_TLV_FW_VERSION = 36,
    IWX_UCODE_TLV_FW_DBG_DEST = 38,
    IWX_UCODE_TLV_FW_DBG_CONF = 39,
    IWX_UCODE_TLV_CMD_VERSIONS = 48,
    IWX_UCODE_TLV_FW_GSCAN_CAPA = 50,
    IWX_UCODE_TLV_FW_MEM_SEG = 51,
    IWX_UCODE_TLV_IML = 52,
    IWX_UCODE_TLV_UMAC_DEBUG_ADDRS = 54,
    IWX_UCODE_TLV_LMAC_DEBUG_ADDRS = 55,
    IWX_UCODE_TLV_FW_RECOVERY_INFO = 57,
    IWX_UCODE_TLV_HW_TYPE = 58,
    IWX_UCODE_TLV_FW_FSEQ_VERSION = 60,
    IWX_UCODE_PHY_INTEGRATION_VERSION = 61,
    IWX_UCODE_TLV_PNVM_VERSION = 62,
    IWX_UCODE_TLV_PNVM_SKU = 64,
    IWX_UCODE_TLV_SEC_TABLE_ADDR = 66,
    IWX_UCODE_TLV_D3_KEK_KCK_ADDR = 67,
    IWX_UCODE_TLV_CURRENT_PC = 68,
    IWX_UCODE_TLV_PNVM_DATA = 74,
    IWX_UCODE_TLV_FW_NUM_STATIONS = 0x100,
    IWX_UCODE_TLV_FW_NUM_BEACONS = 0x102,
    IWX_UCODE_TLV_TYPE_DEBUG_INFO = 0x1000005,
    IWX_UCODE_TLV_TYPE_BUFFER_ALLOCATION = 0x1000006,
    IWX_UCODE_TLV_TYPE_HCMD = 0x1000007,
    IWX_UCODE_TLV_TYPE_REGIONS = 0x1000008,
    IWX_UCODE_TLV_TYPE_TRIGGERS = 0x1000009,
    IWX_UCODE_TLV_TYPE_CONF_SET = 0x100000a,
    IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG = 32,
    IWX_UCODE_TYPE_REGULAR = 0,
    IWX_UCODE_TYPE_INIT = 1,
    IWX_UCODE_TYPE_WOW = 2,
    IWX_UCODE_TYPE_REGULAR_USNIFFER = 3,
    IWX_UCODE_TYPE_MAX = 4,
    IWX_NUM_UCODE_TLV_API = 128,
    IWX_NUM_UCODE_TLV_CAPA = 128,
    IWX_STATION_COUNT_MAX = 32,
    IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE = 512,
    IWX_ERROR_EVENT_TABLE_UMAC = 1,
    IWX_ERROR_EVENT_TABLE_LMAC1 = 2,
    IWX_MAX_NUM_CMD_VERSIONS = 800,
    IWX_CSR_HW_REV_TYPE_MSK = 0x000fff0,
};

#define IEEE80211_MODE_11A 0
#define IEEE80211_ADDR_COPY(d, s) memcpy((d), (s), 6)

#define IWX_RX_QUEUE_CB_SIZE(x) (9)
#define IWX_TFD_QUEUE_CB_SIZE(x) (5)
#define IWX_FW_ADDR_CACHE_CONTROL 0xC0000000U
#define IWX_UCODE_MAJOR(v) (((v) >> 24) & 0xff)
#define IWX_UCODE_MINOR(v) (((v) >> 16) & 0xff)
#define IWX_UCODE_API(v) (((v) >> 8) & 0xff)
#define CSR_HW_REV_TYPE(v) (((v) & 0x000FFF0U) >> 4)
#define CSR_HW_RFID_TYPE(v) (((v) & 0x0FFF000U) >> 12)

struct iwx_ucode_tlv { uint32_t type; uint32_t length; uint8_t data[0]; };
struct iwx_tlv_ucode_header { uint32_t zero; uint32_t magic; uint8_t human_readable[64]; uint32_t ver; uint32_t build; uint64_t ignore; uint8_t data[0]; };
struct iwx_ucode_api { uint32_t api_index; uint32_t api_flags; } __attribute__((packed));
struct iwx_ucode_capa { uint32_t api_index; uint32_t api_capa; } __attribute__((packed));
struct iwx_tlv_calib_data { uint32_t ucode_type; uint32_t phy_cfg; } __attribute__((packed));
struct iwx_fw_dbg_dest_tlv_v1 {
    uint8_t version, monitor_mode, size_power, reserved;
    uint32_t base_reg, end_reg;
    uint8_t base_shift, end_shift, reserved2[2];
    struct { uint32_t addr, val; uint8_t op; } reg_ops[0];
};
struct iwx_fw_dbg_conf_tlv { uint8_t id; };
struct iwx_umac_debug_addrs { uint32_t error_info_addr; };
struct iwx_lmac_debug_addrs { uint32_t error_event_table_ptr; };
struct iwx_fw_cmd_version { uint8_t cmd; uint8_t group; uint8_t cmd_ver; uint8_t notif_ver; };
struct iwx_sku_id { uint32_t data[3]; } __attribute__((packed));
struct iwx_pnvm_section { uint32_t offset; const uint8_t data[]; } __attribute__((packed));
struct iwx_pnvm_info_dram { uint64_t pnvm_img[IWX_MAX_DRAM_ENTRY]; } __attribute__((packed));

struct iwx_fw_sects { int dummy = 0; };
struct iwx_fw_info {
    int fw_status = IWX_FW_STATUS_NONE;
    void *fw_rawdata = nullptr;
    size_t fw_rawsize = 0;
    void *pnvm_rawdata = nullptr;
    size_t pnvm_rawsize = 0;
    uint8_t *iml = nullptr;
    size_t iml_len = 0;
    uint8_t *pnvm = nullptr;
    size_t pnvm_len = 0;
    uint8_t *dbg_dest_ver = nullptr;
    bool dbg_dest_tlv_init = false;
    struct iwx_fw_dbg_dest_tlv_v1 *dbg_dest_tlv_v1 = nullptr;
    int n_dest_reg = 0;
    struct iwx_fw_dbg_conf_tlv *dbg_conf_tlv[4] = {};
    size_t dbg_conf_tlv_len[4] = {};
    struct iwx_fw_sects fw_sects[IWX_UCODE_TYPE_MAX] = {};
};

struct iwx_dma_info { void *vaddr = nullptr; uint64_t paddr = 0; size_t size = 0; };
struct iwx_context_info_gen3 {
    uint64_t prph_info_base_addr;
    uint64_t prph_scratch_base_addr;
    uint32_t prph_scratch_size;
    uint64_t cr_head_idx_arr_base_addr;
    uint64_t tr_tail_idx_arr_base_addr;
    uint64_t cr_tail_idx_arr_base_addr;
    uint64_t mtr_base_addr;
    uint64_t mcr_base_addr;
    uint16_t mtr_size;
    uint16_t mcr_size;
};
struct iwx_prph_scratch_pnvm_cfg {
    uint64_t pnvm_base_addr;
    uint32_t pnvm_size;
    uint32_t reserved;
} __attribute__((packed));
struct iwx_prph_scratch_ctrl_cfg {
    struct { uint16_t version; uint16_t mac_id; uint16_t size; uint16_t res; } version;
    struct { uint64_t free_rbd_addr; } rbd_cfg;
    struct { uint32_t control_flags; } control;
    struct iwx_prph_scratch_pnvm_cfg pnvm_cfg;
};
struct iwx_prph_scratch {
    struct iwx_prph_scratch_ctrl_cfg ctrl_cfg;
    uint8_t dram[64];
};
struct iwx_tx_ring { int qid = 0; struct iwx_dma_info desc_dma; };
struct iwx_rx_ring { struct iwx_dma_info free_desc_dma; struct iwx_dma_info used_desc_dma; struct iwx_dma_info stat_dma; };
struct iwl_cfg { const char *fwname = nullptr; const char *pnvm_name = nullptr; };

struct _ifnet { int if_flags = 0; };
struct arpcom { struct _ifnet ac_if; uint8_t ac_enaddr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}; };
struct ieee80211com {
    struct arpcom ic_ac;
    uint8_t ic_myaddr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t ic_sup_rates[4][16] = {};
};
struct iwx_softc {
    const struct iwl_cfg *sc_cfg = nullptr;
    const char *sc_fwname = nullptr;
    char sc_fwname_buf[64] = {};
    const char *sc_pnvm_name = nullptr;
    uint32_t sc_pnvm_ver = 0;
    bool sc_force_api68 = false;
    uint32_t sc_pnvm_status = 0;
    uint32_t sku_id[3] = {};
    char sc_fwver[64] = {};
    char sc_fw_mcc[3] = {};
    uint16_t sc_fw_mcc_int = 0;
    int sc_hw_rev = 0;
    int sc_hw_rf_id = 0;
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    int sc_init_complete = 0;
    int sc_generation = 1;
    int attached = 0;
    uint32_t sc_capaflags = 0;
    uint32_t sc_capa_max_probe_len = 0;
    uint32_t sc_capa_n_scan_channels = IWX_DEFAULT_SCAN_CHANNELS;
    uint32_t sc_capa_num_stations = 0;
    int sc_fw_phy_config = 0;
    uint8_t sc_enabled_capa[16] = {};
    uint8_t sc_ucode_api[16] = {};
    struct iwx_fw_cmd_version cmd_versions[IWX_MAX_NUM_CMD_VERSIONS] = {};
    int n_cmd_versions = 0;
    struct iwx_fw_info sc_fw;
    struct iwx_dma_info ctxt_info_dma;
    struct iwx_dma_info prph_scratch_dma;
    struct iwx_dma_info prph_info_dma;
    struct iwx_dma_info iml_dma;
    struct iwx_dma_info pnvm_dma;
    struct iwx_dma_info pnvm_seg_dma[IWX_MAX_DRAM_ENTRY];
    int pnvm_segs = 0;
    size_t pnvm_size = 0;
    void *sc_dmat = nullptr;
    struct {
        uint32_t uc_umac_error_event_table = 0;
        uint32_t uc_lmac_error_event_table[1] = {};
        uint32_t error_event_table_tlv_status = 0;
    } sc_uc;
    struct {
        uint8_t hw_addr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        bool sku_cap_11n_enable = false;
        bool sku_cap_11ac_enable = false;
        bool sku_cap_11ax_enable = false;
        bool sku_cap_band_52GHz_enable = true;
    } sc_nvm;
    struct ieee80211com sc_ic;
    struct iwx_tx_ring txq[4];
    struct iwx_rx_ring rxq;
};
#define IC2IFP(ic) (&(ic)->ic_ac.ac_if)
static const char *ether_sprintf(const uint8_t *) { return "02:00:00:00:00:01"; }
static void ieee80211_channel_init(struct _ifnet *) {}
static int if_setlladdr(struct _ifnet *, uint8_t *) { return 0; }
static void ieee80211_media_init(struct _ifnet *) {}

struct OSData {
    std::vector<uint8_t> bytes;
    size_t getLength() const { return bytes.size(); }
    const void *getBytesNoCopy() const { return bytes.data(); }
};

static std::map<std::string, OSData *> g_fw_map;
static std::vector<std::string> g_fw_lookups;
static bool g_uncompress_fail = false;
static int itlwmIwxApi68 = 0;
static unsigned awdlFirmwareStations = 0;

static OSData *getFWDescByName(const char *name) {
    g_fw_lookups.push_back(name ? name : "(null)");
    if (!name) return nullptr;
    auto it = g_fw_map.find(name);
    return it == g_fw_map.end() ? nullptr : it->second;
}
static bool uncompressFirmware(u_char *dst, uint *dstlen, u_char *src, uint srclen) {
    if (g_uncompress_fail)
        return false;
    memcpy(dst, src, srclen);
    *dstlen = srclen;
    return true;
}

static std::map<uint32_t, uint32_t> g_csr, g_prph;
static std::set<void *> g_active_dma;
static int g_dma_alloc_count = 0;
static int g_dma_alloc_fail_at = -1;
static uint64_t g_next_paddr = 0x100000ULL;
static bool g_nic_lock_ok = true;
static int g_init_fw_sec_ret = 0;
static int g_wait_notif_ret = 0;
static uint32_t g_wait_pnvm_status = 0;

static uint32_t IWX_READ(struct iwx_softc *, uint32_t reg) { return g_csr[reg]; }
static void IWX_WRITE(struct iwx_softc *, uint32_t reg, uint32_t val) { g_csr[reg] = val; }
static void IWX_WRITE64(struct iwx_softc *, uint32_t reg, uint64_t val) {
    g_csr[reg] = static_cast<uint32_t>(val & 0xffffffffU);
    g_csr[reg + 4] = static_cast<uint32_t>(val >> 32);
}
static void IWX_SETBITS(struct iwx_softc *s, uint32_t r, uint32_t b) { g_csr[r] |= b; }

class ItlIwx {
public:
    struct IOWorkLoop { bool inGate() { return true; } } wl;
    struct IOCommandGate {
        template <typename Fn>
        int runAction(Fn, void *, void *) { return 0; }
    } gate;
    struct iwx_softc com;
    struct iwx_context_info_gen3 ctxt_gen3_buf = {};
    int preinit_start_hw_calls = 0;
    int preinit_run_ucode_calls = 0;
    int preinit_fail_on_77 = 0;

    ItlIwx() {
        com.ctxt_info_dma.vaddr = &ctxt_gen3_buf;
        com.ctxt_info_dma.size = sizeof(ctxt_gen3_buf);
    }

    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }
    int iwx_prepare_card_hw(struct iwx_softc *) { return 0; }
    int iwx_start_hw(struct iwx_softc *) { ++preinit_start_hw_calls; return 0; }
    void iwx_stop_device(struct iwx_softc *) {}
    int iwx_run_init_mvm_ucode(struct iwx_softc *sc, int) {
        ++preinit_run_ucode_calls;
        int r = iwx_read_firmware(sc);
        if (r) return r;
        // Simulate parsed FW/CAPA/DMA state from init image
        sc->sc_capaflags = 0x1234;
        sc->sc_capa_max_probe_len = 512;
        sc->sc_capa_n_scan_channels = 67;
        sc->sc_capa_num_stations = 16;
        setbit(sc->sc_enabled_capa, IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG);
        sc->n_cmd_versions = 3;
        if (!sc->sc_force_api68 && preinit_fail_on_77 != 0) {
            (void)iwx_dma_contig_alloc(nullptr, &sc->iml_dma, 16, 0);
            (void)iwx_dma_contig_alloc(nullptr, &sc->pnvm_dma, 16, 0);
            return preinit_fail_on_77;
        }
        return 0;
    }
    void iwx_setup_ht_rates(struct iwx_softc *) {}
    void iwx_setup_vht_rates(struct iwx_softc *) {}
    void iwx_setup_he_rates(struct iwx_softc *) {}

    int iwx_nic_lock(struct iwx_softc *) { return g_nic_lock_ok ? 1 : 0; }
    void iwx_nic_unlock(struct iwx_softc *) {}
    void iwx_write_umac_prph(struct iwx_softc *, uint32_t r, uint32_t v) { g_prph[r] = v; }
    int iwx_init_fw_sec(struct iwx_softc *, const struct iwx_fw_sects *, void *) { return g_init_fw_sec_ret; }
    void iwx_ctxt_info_free_fw_img(struct iwx_softc *) {}
    void iwx_ctxt_info_free_paging(struct iwx_softc *) {}
    void iwx_enable_fwload_interrupt(struct iwx_softc *) {}
    void iwx_set_ltr(struct iwx_softc *) {}
    void wakeupOn(void *) {}
    int iwx_store_cscheme(struct iwx_softc *, uint8_t *, size_t) { return 0; }
    int iwx_firmware_store_section(struct iwx_softc *, int, uint8_t *, size_t) { return 0; }
    int iwx_set_default_calib(struct iwx_softc *, void *) { return 0; }
    void iwx_fw_version_str(char *buf, size_t len, uint32_t maj, uint32_t min, uint32_t api) {
        snprintf(buf, len, "%u.%u.%u", maj, min, api);
    }
    int iwx_wait_notification(struct iwx_softc *sc, int *, int, int) {
        if (g_wait_pnvm_status != 0)
            sc->sc_pnvm_status = g_wait_pnvm_status;
        return g_wait_notif_ret;
    }

    int iwx_dma_contig_alloc(void *, struct iwx_dma_info *d, size_t sz, size_t) {
        ++g_dma_alloc_count;
        if (g_dma_alloc_fail_at > 0 && g_dma_alloc_count == g_dma_alloc_fail_at)
            return ENOMEM;
        void *mem = calloc(1, sz ? sz : 1);
        assert(mem != nullptr);
        g_active_dma.insert(mem);
        d->vaddr = mem;
        d->size = sz;
        d->paddr = g_next_paddr;
        g_next_paddr += 0x10000ULL;
        return 0;
    }
    void iwx_dma_contig_free(struct iwx_dma_info *d) {
        if (d->vaddr == nullptr)
            return;
        assert(g_active_dma.erase(d->vaddr) == 1); // detects double-free / foreign free
        free(d->vaddr);
        d->vaddr = nullptr;
        d->paddr = 0;
        d->size = 0;
    }

    void iwx_fw_info_free(struct iwx_fw_info *);
    void iwx_pnvm_free(struct iwx_fw_info *);
    void iwx_pnvm_free_dma(struct iwx_softc *);
    int iwx_read_firmware(struct iwx_softc *);
    int iwx_pnvm_setup_fragmented(struct iwx_softc *, uint8_t **, size_t *, int);
    int iwx_pnvm_setup(struct iwx_softc *, uint8_t **, size_t *, int);
    void iwx_ctxt_info_gen3_set_pnvm(struct iwx_softc *);
    int iwx_pnvm_handle_section(struct iwx_softc *, const uint8_t *, size_t);
    int iwx_pnvm_parse(struct iwx_softc *, const uint8_t *, size_t);
    int iwx_read_pnvm(struct iwx_softc *);
    int iwx_load_pnvm(struct iwx_softc *);
    int iwx_ctxt_info_gen3_init(struct iwx_softc *, const struct iwx_fw_sects *);
    int iwx_preinit(struct iwx_softc *);
};

// IWX_FNS_HERE

static void append_tlv(std::vector<uint8_t> &buf, uint32_t type, const void *payload, uint32_t len) {
    size_t off = buf.size();
    size_t padded = (len + 3U) & ~3U;
    buf.resize(off + sizeof(struct iwx_ucode_tlv) + padded, 0);
    auto *tlv = reinterpret_cast<struct iwx_ucode_tlv *>(buf.data() + off);
    tlv->type = htole32(type);
    tlv->length = htole32(len);
    if (len && payload)
        memcpy(buf.data() + off + sizeof(*tlv), payload, len);
}

static std::vector<uint8_t> make_fw_blob(bool with_iml, bool with_pnvm) {
    std::vector<uint8_t> out(sizeof(struct iwx_tlv_ucode_header), 0);
    auto *uh = reinterpret_cast<struct iwx_tlv_ucode_header *>(out.data());
    uh->magic = htole32(IWX_TLV_UCODE_MAGIC);
    uh->ver = htole32((77U << 8) | (1U << 16));
    if (with_iml) {
        uint8_t iml[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
        append_tlv(out, IWX_UCODE_TLV_IML, iml, sizeof(iml));
    }
    if (with_pnvm) {
        uint8_t pnvm[8] = {0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04};
        append_tlv(out, IWX_UCODE_TLV_PNVM_DATA, pnvm, sizeof(pnvm));
    }
    return out;
}

static std::vector<uint8_t> make_pnvm_blob(uint32_t sku0, uint16_t mac_type, uint16_t rf_id,
                                           int n_segs, bool include_sep = true) {
    std::vector<uint8_t> out;
    struct iwx_sku_id sku = {{htole32(sku0), htole32(2), htole32(3)}};
    append_tlv(out, IWX_UCODE_TLV_PNVM_SKU, &sku, sizeof(sku));
    uint32_t ver = htole32(0x12345678U);
    append_tlv(out, IWX_UCODE_TLV_PNVM_VERSION, &ver, sizeof(ver));
    uint16_t hw[2] = {htole16(mac_type), htole16(rf_id)};
    append_tlv(out, IWX_UCODE_TLV_HW_TYPE, hw, sizeof(hw));
    if (include_sep) {
        uint32_t sep = htole32(0xddddeeeeU);
        append_tlv(out, IWX_UCODE_TLV_SEC_RT, &sep, sizeof(sep));
    }
    for (int i = 0; i < n_segs; i++) {
        uint8_t sec[8] = {};
        uint32_t off = htole32(static_cast<uint32_t>(i * 4));
        memcpy(sec, &off, 4);
        sec[4] = static_cast<uint8_t>(0x10 + i);
        sec[5] = 0x20;
        sec[6] = 0x30;
        sec[7] = 0x40;
        append_tlv(out, IWX_UCODE_TLV_SEC_RT, sec, sizeof(sec));
    }
    return out;
}

static const uint8_t g_real_ty_pnvm[] = {
    // REAL_TY_PNVM_HERE
};

int main() {
    // 0. Real reverse_strchr() from kernel.h + strrchr macro unit edge cases
    {
        const char *fw77 = "iwlwifi-ty-a0-gf-a0-77.ucode";
        const char *p = strrchr(fw77, '-');
        assert(p && strcmp(p, "-77.ucode") == 0);

        const char *so77 = "so-a0-gf-a0-77.ucode";
        const char *ps = strrchr(so77, '-');
        assert(ps && strcmp(ps, "-77.ucode") == 0);

        assert(strrchr("nodelim", '-') == nullptr);
        assert(strrchr(nullptr, '-') == nullptr);

        const char *nul_src = "abc";
        const char *pn = strrchr(nul_src, '\0');
        assert(pn == nul_src + 3 && *pn == '\0');

        const char *lead = "-abc";
        assert(strrchr(lead, '-') == lead);
    }

    // 1. iwx_read_pnvm name truncation fix (-77 and -68 both -> -ty-a0-gf-a0.pnvm, so-a0-gf-a0-77 -> so-a0-gf-a0.pnvm, error edge cases) & uncompress fail.
    {
        ItlIwx drv;
        g_fw_map.clear();
        g_fw_lookups.clear();
        OSData pnvm;
        pnvm.bytes = make_pnvm_blob(0x1111, 0x42, 0x10d, 1);
        g_fw_map["iwlwifi-ty-a0-gf-a0.pnvm"] = &pnvm;
        g_fw_map["so-a0-gf-a0.pnvm"] = &pnvm;
        drv.com.sku_id[0] = 0x1111; drv.com.sku_id[1] = 2; drv.com.sku_id[2] = 3;
        drv.com.sc_hw_rev = 0x42 << 4;
        drv.com.sc_hw_rf_id = 0x10d << 12;

        // With -77.ucode
        drv.com.sc_fwname = "iwlwifi-ty-a0-gf-a0-77.ucode";
        assert(drv.iwx_read_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.back() == "iwlwifi-ty-a0-gf-a0.pnvm");
        assert(drv.com.sc_pnvm_ver == 0x12345678U);
        assert(drv.com.pnvm_size == 4);
        drv.iwx_pnvm_free(&drv.com.sc_fw);
        drv.iwx_pnvm_free_dma(&drv.com);
        assert(g_active_dma.empty());

        // With so-a0-gf-a0-77.ucode -> so-a0-gf-a0.pnvm
        g_fw_lookups.clear();
        drv.com.sc_fwname = "so-a0-gf-a0-77.ucode";
        assert(drv.iwx_read_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.back() == "so-a0-gf-a0.pnvm");
        drv.iwx_pnvm_free(&drv.com.sc_fw);
        drv.iwx_pnvm_free_dma(&drv.com);
        assert(g_active_dma.empty());

        // No delimiter or leading '-' returns EINVAL without consulting getFWDescByName
        g_fw_lookups.clear();
        drv.com.sc_fwname = "nodelim.ucode";
        assert(drv.iwx_read_pnvm(&drv.com) == EINVAL);
        assert(g_fw_lookups.empty());
        drv.com.sc_fwname = "-leading.ucode";
        assert(drv.iwx_read_pnvm(&drv.com) == EINVAL);
        assert(g_fw_lookups.empty());

        // With -68.ucode
        g_fw_lookups.clear();
        drv.com.sc_fwname = "iwlwifi-ty-a0-gf-a0-68.ucode";
        assert(drv.iwx_read_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.back() == "iwlwifi-ty-a0-gf-a0.pnvm");
        drv.iwx_pnvm_free(&drv.com.sc_fw);
        drv.iwx_pnvm_free_dma(&drv.com);
        assert(g_active_dma.empty());

        // uncompressFirmware failure frees pnvm_rawdata and returns EINVAL
        g_uncompress_fail = true;
        assert(drv.iwx_read_pnvm(&drv.com) == EINVAL);
        assert(drv.com.sc_fw.pnvm_rawdata == nullptr && drv.com.sc_fw.pnvm_rawsize == 0);
        g_uncompress_fail = false;

        // Explicit sc_pnvm_name honored
        OSData custom;
        custom.bytes = make_pnvm_blob(0x1111, 0x42, 0x10d, 1);
        g_fw_map["iwlwifi-so-a0-gf4-a0.pnvm"] = &custom;
        drv.com.sc_pnvm_name = "iwlwifi-so-a0-gf4-a0.pnvm";
        g_fw_lookups.clear();
        assert(drv.iwx_read_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.back() == "iwlwifi-so-a0-gf4-a0.pnvm");
        drv.iwx_pnvm_free(&drv.com.sc_fw);
        drv.iwx_pnvm_free_dma(&drv.com);
        assert(g_active_dma.empty());
    }

    // 2. itlwm_iwx_api68=1 and missing -77 fallback (-77 -> -68), plus uncompress fail, IML & PNVM_DATA TLVs.
    {
        for (const char *name77 : {
                 "iwlwifi-Qu-b0-hr-b0-77.ucode",
                 "iwlwifi-QuZ-a0-hr-b0-77.ucode",
                 "iwlwifi-cc-a0-77.ucode",
                 "iwlwifi-ty-a0-gf-a0-77.ucode",
                 "iwlwifi-so-a0-gf-a0-77.ucode",
             }) {
            ItlIwx drv;
            iwl_cfg cfg{name77, nullptr};
            drv.com.sc_cfg = &cfg;
            drv.com.sc_fwname = name77;
            std::string name68 = std::string(name77).substr(0, strlen(name77) - 9) + "-68.ucode";

            OSData d68;
            d68.bytes = make_fw_blob(true, false);
            g_fw_map.clear();
            g_fw_map[name68] = &d68;

            // Missing -77 descriptor -> falls back automatically to -68
            itlwmIwxApi68 = 0;
            g_fw_lookups.clear();
            drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
            assert(drv.iwx_read_firmware(&drv.com) == 0);
            assert(std::string(drv.com.sc_fwname) == name68);
            assert(g_fw_lookups.size() >= 2 && g_fw_lookups.front() == name77 && g_fw_lookups.back() == name68);
            assert(drv.com.sc_fw.iml != nullptr && drv.com.sc_fw.iml_len == 6);
            drv.iwx_fw_info_free(&drv.com.sc_fw);
            assert(drv.com.sc_fw.iml == nullptr && drv.com.sc_fw.iml_len == 0);

            // itlwm_iwx_api68=1 selects -68 directly even when -77 exists
            OSData d77;
            d77.bytes = make_fw_blob(true, true);
            g_fw_map[name77] = &d77;
            itlwmIwxApi68 = 1;
            g_fw_lookups.clear();
            drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
            assert(drv.iwx_read_firmware(&drv.com) == 0);
            assert(std::string(drv.com.sc_fwname) == name68);
            assert(g_fw_lookups.size() == 1 && g_fw_lookups[0] == name68);
            drv.iwx_fw_info_free(&drv.com.sc_fw);

            // Normal -77 path parses TLV_IML and TLV_PNVM_DATA
            itlwmIwxApi68 = 0;
            drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
            assert(drv.iwx_read_firmware(&drv.com) == 0);
            assert(std::string(drv.com.sc_fwname) == name77);
            assert(drv.com.sc_fw.iml != nullptr && drv.com.sc_fw.iml_len == 6);
            assert(drv.com.sc_fw.pnvm != nullptr && drv.com.sc_fw.pnvm_len == 8);
            drv.iwx_fw_info_free(&drv.com.sc_fw);
            assert(drv.com.sc_fw.pnvm == nullptr && drv.com.sc_fw.pnvm_len == 0);
        }

        // itlwm_iwx_api68=1 with only -77 bundled (slim iwx77-only): -68 looked up first, then the card still gets
        // the -77 there is.
        ItlIwx drvSlim;
        OSData dSlim77;
        dSlim77.bytes = make_fw_blob(true, true);
        g_fw_map.clear();
        g_fw_map["iwlwifi-cc-a0-77.ucode"] = &dSlim77;
        g_fw_lookups.clear();
        drvSlim.com.sc_fwname = "iwlwifi-cc-a0-77.ucode";
        itlwmIwxApi68 = 1;
        assert(drvSlim.iwx_read_firmware(&drvSlim.com) == 0);
        assert(std::string(drvSlim.com.sc_fwname) == "iwlwifi-cc-a0-77.ucode");
        assert(g_fw_lookups.size() == 2 && g_fw_lookups[0] == "iwlwifi-cc-a0-68.ucode" &&
               g_fw_lookups[1] == "iwlwifi-cc-a0-77.ucode");
        drvSlim.iwx_fw_info_free(&drvSlim.com.sc_fw);
        // Neither bundled: ENOENT.
        ItlIwx drvNone;
        g_fw_map.clear();
        g_fw_lookups.clear();
        drvNone.com.sc_fwname = "iwlwifi-cc-a0-77.ucode";
        assert(drvNone.iwx_read_firmware(&drvNone.com) == ENOENT);
        itlwmIwxApi68 = 0;

        // uncompressFirmware failure returns EINVAL & cleans up fw_rawdata
        ItlIwx drv;
        OSData bad;
        bad.bytes = make_fw_blob(false, false);
        g_fw_map.clear();
        g_fw_map["iwlwifi-cc-a0-77.ucode"] = &bad;
        drv.com.sc_fwname = "iwlwifi-cc-a0-77.ucode";
        g_uncompress_fail = true;
        assert(drv.iwx_read_firmware(&drv.com) == EINVAL);
        assert(drv.com.sc_fw.fw_rawdata == nullptr && drv.com.sc_fw.fw_rawsize == 0);
        g_uncompress_fail = false;
    }

    // 3. iwx_pnvm_parse / _handle_section / _setup_fragmented / iwx_load_pnvm.
    {
        ItlIwx drv;
        drv.com.sku_id[0] = 0x99; drv.com.sku_id[1] = 2; drv.com.sku_id[2] = 3;
        drv.com.sc_hw_rev = 0x44 << 4;
        drv.com.sc_hw_rf_id = 0x10d << 12;
        drv.com.sc_fwname = "iwlwifi-ty-a0-gf-a0-77.ucode";
        g_dma_alloc_count = 0; g_dma_alloc_fail_at = -1;
        assert(drv.iwx_dma_contig_alloc(nullptr, &drv.com.prph_scratch_dma, sizeof(struct iwx_prph_scratch), 0) == 0);

        // Embedded fw->pnvm preferred over external .pnvm AND preserved across re-init (P2-A)
        auto emb = make_pnvm_blob(0x99, 0x44, 0x10d, 3);
        drv.com.sc_fw.pnvm = static_cast<uint8_t *>(malloc(emb.size(), 0, 0));
        memcpy(drv.com.sc_fw.pnvm, emb.data(), emb.size());
        drv.com.sc_fw.pnvm_len = emb.size();
        setbit(drv.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG);
        g_fw_map.clear();
        g_fw_lookups.clear();
        g_prph.clear();
        assert(drv.iwx_load_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.empty()); // external .pnvm NOT queried!
        assert(drv.com.sc_fw.pnvm != nullptr && drv.com.sc_fw.pnvm_len == emb.size());
        // Simulate stop/re-init: pnvm DMA cleared, second iwx_load_pnvm() still finds embedded fw->pnvm
        drv.iwx_pnvm_free_dma(&drv.com);
        assert(drv.iwx_load_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.empty());
        assert(drv.com.pnvm_segs == 3 && drv.com.pnvm_size == 12);
        assert(drv.com.pnvm_segs == 3 && drv.com.pnvm_size == 12);
        assert(g_prph[IWX_UREG_DOORBELL_TO_ISR6] == IWX_UREG_DOORBELL_TO_ISR6_PNVM);
        auto *dram = reinterpret_cast<struct iwx_pnvm_info_dram *>(drv.com.pnvm_dma.vaddr);
        assert(le64toh(dram->pnvm_img[0]) == drv.com.pnvm_seg_dma[0].paddr);
        assert(le64toh(dram->pnvm_img[2]) == drv.com.pnvm_seg_dma[2].paddr);
        drv.iwx_pnvm_free_dma(&drv.com);
        drv.iwx_pnvm_free_dma(&drv.com); // idempotent double-free check!
        drv.iwx_fw_info_free(&drv.com.sc_fw);

        // SKU and HW_TYPE mismatches return ENOENT
        auto bad_sku = make_pnvm_blob(0x777, 0x44, 0x10d, 1);
        assert(drv.iwx_pnvm_parse(&drv.com, bad_sku.data(), bad_sku.size()) == ENOENT);
        auto bad_hw = make_pnvm_blob(0x99, 0x37, 0x10d, 1);
        assert(drv.iwx_pnvm_parse(&drv.com, bad_hw.data(), bad_hw.size()) == ENOENT);

        // Missing external .pnvm for -gf- + -77.ucode returns ENOENT WITHOUT ringing PNVM doorbell
        g_fw_map.clear();
        g_prph.clear();
        drv.com.sc_fwname = "iwlwifi-ty-a0-gf-a0-77.ucode";
        assert(drv.iwx_load_pnvm(&drv.com) == ENOENT);
        assert(g_prph.find(IWX_UREG_DOORBELL_TO_ISR6) == g_prph.end());

        // Missing external .pnvm for non-'-gf-' preserves ENOENT passthrough & rings PNVM doorbell cleanly
        g_prph.clear();
        drv.com.sc_fwname = "iwlwifi-so-a0-hr-b0-77.ucode";
        assert(drv.iwx_load_pnvm(&drv.com) == 0);
        assert(g_prph[IWX_UREG_DOORBELL_TO_ISR6] == IWX_UREG_DOORBELL_TO_ISR6_PNVM);

        // Non-zero informational PNVM status bitmasks (e.g. AX210 0x20001) succeed per Linux/OpenBSD
        g_wait_pnvm_status = 0x20001U;
        assert(drv.iwx_load_pnvm(&drv.com) == 0);
        assert(drv.com.sc_pnvm_status == 0x20001U);
        g_wait_pnvm_status = 0;

        // MAX_DRAM_ENTRY=64 overflow -> ERANGE
        auto too_many = make_pnvm_blob(0x99, 0x44, 0x10d, IWX_MAX_DRAM_ENTRY + 1);
        assert(drv.iwx_pnvm_parse(&drv.com, too_many.data(), too_many.size()) == ERANGE);
        assert(drv.com.pnvm_segs == 0);

        // Embedded fw->pnvm parse error frees fw->pnvm cleanly (P2-3)
        auto bad_emb = make_pnvm_blob(0x99, 0x44, 0x10d, IWX_MAX_DRAM_ENTRY + 1);
        drv.com.sc_fw.pnvm = static_cast<uint8_t *>(malloc(bad_emb.size(), 0, 0));
        memcpy(drv.com.sc_fw.pnvm, bad_emb.data(), bad_emb.size());
        drv.com.sc_fw.pnvm_len = bad_emb.size();
        assert(drv.iwx_load_pnvm(&drv.com) == ERANGE);
        assert(drv.com.sc_fw.pnvm == nullptr && drv.com.sc_fw.pnvm_len == 0);

        // Partial alloc failure in iwx_pnvm_setup_fragmented frees all prior segments & pnvm_dma cleanly
        size_t active_before = g_active_dma.size();
        g_dma_alloc_count = 0;
        g_dma_alloc_fail_at = 3; // 1=pnvm_dma, 2=seg[0], 3=seg[1] fails!
        assert(drv.iwx_pnvm_parse(&drv.com, emb.data(), emb.size()) == ENOMEM);
        assert(drv.com.pnvm_segs == 0 && drv.com.pnvm_size == 0 && drv.com.pnvm_dma.vaddr == nullptr);
        assert(g_active_dma.size() == active_before);
        g_dma_alloc_fail_at = -1;

        // Truncated TLV and tlv_len <= sizeof(iwx_pnvm_section) rejected cleanly with EINVAL
        uint8_t trunc[sizeof(struct iwx_ucode_tlv)] = {};
        reinterpret_cast<struct iwx_ucode_tlv *>(trunc)->type = htole32(IWX_UCODE_TLV_PNVM_SKU);
        reinterpret_cast<struct iwx_ucode_tlv *>(trunc)->length = htole32(100);
        assert(drv.iwx_pnvm_parse(&drv.com, trunc, sizeof(trunc)) == EINVAL);

        std::vector<uint8_t> bad_sec;
        uint32_t empty_sec = htole32(0);
        append_tlv(bad_sec, IWX_UCODE_TLV_SEC_RT, &empty_sec, sizeof(empty_sec));
        assert(drv.iwx_pnvm_handle_section(&drv.com, bad_sec.data(), bad_sec.size()) == EINVAL);

        drv.iwx_dma_contig_free(&drv.com.prph_scratch_dma);
        assert(g_active_dma.empty());
    }

    // 4. iwx_ctxt_info_gen3_init IML gate & cleanup on lock / init_fw_sec failure.
    {
        ItlIwx drv;
        // iml == NULL preserves -68 / non-IML path without touching CSR_IML_*
        g_csr.clear();
        g_nic_lock_ok = true;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == 0);
        assert(drv.com.iml_dma.vaddr == nullptr);
        assert(g_csr.find(IWX_CSR_IML_SIZE_ADDR) == g_csr.end());
        drv.iwx_dma_contig_free(&drv.com.prph_info_dma);
        drv.iwx_dma_contig_free(&drv.com.prph_scratch_dma);
        assert(g_active_dma.empty());

        // iml != NULL populates CSR_IML_DATA_ADDR / SIZE_ADDR
        drv.com.sc_fw.iml = static_cast<uint8_t *>(malloc(12, 0, 0));
        memset(drv.com.sc_fw.iml, 0x5a, 12);
        drv.com.sc_fw.iml_len = 12;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == 0);
        assert(drv.com.iml_dma.vaddr != nullptr && g_csr[IWX_CSR_IML_SIZE_ADDR] == 12);
        assert(memcmp(drv.com.iml_dma.vaddr, drv.com.sc_fw.iml, 12) == 0);
        drv.iwx_dma_contig_free(&drv.com.iml_dma);
        drv.iwx_dma_contig_free(&drv.com.prph_info_dma);
        drv.iwx_dma_contig_free(&drv.com.prph_scratch_dma);
        assert(g_active_dma.empty());

        // nic_lock failure frees iml_dma + prph_info_dma + prph_scratch_dma
        g_nic_lock_ok = false;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == EBUSY);
        assert(drv.com.iml_dma.vaddr == nullptr);
        assert(g_active_dma.empty());
        g_nic_lock_ok = true;

        // init_fw_sec failure frees prph_scratch_dma cleanly
        g_init_fw_sec_ret = ENOMEM;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == ENOMEM);
        assert(g_active_dma.empty());
        g_init_fw_sec_ret = 0;

        drv.iwx_fw_info_free(&drv.com.sc_fw);
        assert(g_active_dma.empty());

        // 5. P2-7: BZ gen3 boot sets mac_id = sc->sc_hw_rev, CSR_FUNC_SCRATCH, and ROM_START (< BZ keeps CSR_HW_REV + CPU_INIT_RUN)
        g_csr.clear(); g_prph.clear();
        drv.com.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        drv.com.sc_hw_rev = 0x4210;
        g_csr[IWX_CSR_HW_REV] = 0x3999;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == 0);
        auto *sc_ax = reinterpret_cast<const struct iwx_prph_scratch *>(drv.com.prph_scratch_dma.vaddr);
        assert(le16toh(sc_ax->ctrl_cfg.version.mac_id) == 0x3999);
        assert(g_prph[IWX_UREG_CPU_INIT_RUN] == 1);
        assert((g_csr[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_ROM_START) == 0);
        drv.iwx_dma_contig_free(&drv.com.prph_info_dma);
        drv.iwx_dma_contig_free(&drv.com.prph_scratch_dma);

        g_csr.clear(); g_prph.clear();
        drv.com.sc_device_family = IWX_DEVICE_FAMILY_BZ;
        drv.com.sc_hw_rev = 0x4601;
        g_csr[IWX_CSR_HW_REV] = 0x3999;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == 0);
        auto *sc_bz = reinterpret_cast<const struct iwx_prph_scratch *>(drv.com.prph_scratch_dma.vaddr);
        assert(le16toh(sc_bz->ctrl_cfg.version.mac_id) == 0x4601);
        assert(g_csr[IWX_CSR_FUNC_SCRATCH] == IWX_CSR_FUNC_SCRATCH_INIT_VALUE);
        assert((g_csr[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_ROM_START) != 0);
        assert(g_prph.find(IWX_UREG_CPU_INIT_RUN) == g_prph.end());
        drv.iwx_dma_contig_free(&drv.com.prph_info_dma);
        drv.iwx_dma_contig_free(&drv.com.prph_scratch_dma);
        assert(g_active_dma.empty());
    }

    // 5. End-to-end real FwBinary.cpp iwlwifi-ty-a0-gf-a0.pnvm parsing + segmented DMA for AX210
    {
        ItlIwx drv;
        drv.com.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        drv.com.sc_hw_rev = 0x420;
        drv.com.sc_hw_rf_id = 0x10d000;
        drv.com.sku_id[0] = 0x0510d0;
        drv.com.sku_id[1] = 0;
        drv.com.sku_id[2] = 0;
        setbit(drv.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG);
        g_dma_alloc_count = 0;
        g_dma_alloc_fail_at = -1;
        assert(drv.iwx_dma_contig_alloc(nullptr, &drv.com.prph_scratch_dma, sizeof(struct iwx_prph_scratch), 0) == 0);

        // Direct iwx_pnvm_parse() -> iwx_pnvm_handle_section() on real decompressed FwBinary blob
        assert(drv.iwx_pnvm_parse(&drv.com, g_real_ty_pnvm, sizeof(g_real_ty_pnvm)) == 0);
        assert(drv.com.pnvm_segs > 0 && drv.com.pnvm_segs <= IWX_MAX_DRAM_ENTRY);
        assert(drv.com.pnvm_size > 0);
        assert(drv.com.pnvm_dma.vaddr != nullptr && drv.com.pnvm_dma.paddr != 0);
        const auto *dram = reinterpret_cast<const struct iwx_pnvm_info_dram *>(drv.com.pnvm_dma.vaddr);
        for (int i = 0; i < drv.com.pnvm_segs; ++i) {
            assert(drv.com.pnvm_seg_dma[i].vaddr != nullptr && drv.com.pnvm_seg_dma[i].paddr != 0);
            assert(le64toh(dram->pnvm_img[i]) == drv.com.pnvm_seg_dma[i].paddr);
        }
        const auto *prph = reinterpret_cast<const struct iwx_prph_scratch *>(drv.com.prph_scratch_dma.vaddr);
        assert(le64toh(prph->ctrl_cfg.pnvm_cfg.pnvm_base_addr) == drv.com.pnvm_dma.paddr);
        assert(le32toh(prph->ctrl_cfg.pnvm_cfg.pnvm_size) == static_cast<uint32_t>(drv.com.pnvm_size));
        drv.iwx_pnvm_free_dma(&drv.com);

        // Full iwx_read_pnvm() path from iwlwifi-ty-a0-gf-a0-77.ucode -> iwlwifi-ty-a0-gf-a0.pnvm
        OSData real_pnvm;
        real_pnvm.bytes.assign(g_real_ty_pnvm, g_real_ty_pnvm + sizeof(g_real_ty_pnvm));
        g_fw_map.clear();
        g_fw_lookups.clear();
        g_fw_map["iwlwifi-ty-a0-gf-a0.pnvm"] = &real_pnvm;
        drv.com.sc_fwname = "iwlwifi-ty-a0-gf-a0-77.ucode";
        drv.com.sc_pnvm_name = nullptr;
        assert(drv.iwx_read_pnvm(&drv.com) == 0);
        assert(g_fw_lookups.size() == 1 && g_fw_lookups[0] == "iwlwifi-ty-a0-gf-a0.pnvm");
        assert(drv.com.pnvm_segs > 0 && drv.com.pnvm_size > 0);
        drv.iwx_pnvm_free(&drv.com.sc_fw);
        drv.iwx_pnvm_free_dma(&drv.com);
        drv.iwx_dma_contig_free(&drv.com.prph_scratch_dma);
        assert(g_active_dma.empty());
    }

    // 6. iwx_preinit() -77 -> -68 single fallback (clears parsed FW/CAPA/DMA state and sets sc_force_api68=true)
    {
        ItlIwx drv;
        iwl_cfg cfg{"iwlwifi-ty-a0-gf-a0-77.ucode", nullptr};
        drv.com.sc_cfg = &cfg;
        drv.com.sc_fwname = cfg.fwname;
        drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
        OSData d77, d68;
        d77.bytes = make_fw_blob(true, true);
        d68.bytes = make_fw_blob(false, false);
        g_fw_map.clear();
        g_fw_map["iwlwifi-ty-a0-gf-a0-77.ucode"] = &d77;
        g_fw_map["iwlwifi-ty-a0-gf-a0-68.ucode"] = &d68;
        itlwmIwxApi68 = 0;
        drv.preinit_fail_on_77 = EIO;

        assert(drv.iwx_preinit(&drv.com) == 0);
        assert(drv.com.sc_force_api68 == true);
        assert(drv.preinit_start_hw_calls == 2);
        assert(drv.preinit_run_ucode_calls == 2);
        assert(std::string(drv.com.sc_fwname) == "iwlwifi-ty-a0-gf-a0-68.ucode");
        assert(drv.com.attached == 1);
        assert(drv.com.sc_fw.iml == nullptr && drv.com.sc_fw.pnvm == nullptr);
        assert(g_active_dma.empty());
        drv.iwx_fw_info_free(&drv.com.sc_fw);

        // If -68.ucode blob is NOT bundled, iwx_preinit() returns the original error without retrying
        ItlIwx drvNo68;
        drvNo68.com.sc_cfg = &cfg;
        drvNo68.com.sc_fwname = cfg.fwname;
        drvNo68.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
        g_fw_map.clear();
        g_fw_map["iwlwifi-ty-a0-gf-a0-77.ucode"] = &d77;
        drvNo68.preinit_fail_on_77 = EIO;
        assert(drvNo68.iwx_preinit(&drvNo68.com) == EIO);
        assert(drvNo68.com.sc_force_api68 == false);
        assert(drvNo68.preinit_start_hw_calls == 1);
        assert(drvNo68.preinit_run_ucode_calls == 1);
        drvNo68.iwx_dma_contig_free(&drvNo68.com.iml_dma);
        drvNo68.iwx_dma_contig_free(&drvNo68.com.pnvm_dma);
        drvNo68.iwx_fw_info_free(&drvNo68.com.sc_fw);
        assert(g_active_dma.empty());
    }

    puts("iwx_u2_pnvm_fw: passed (ASan/UBSan)");
    return 0;
}
""".replace("// IWX_FNS_HERE", iwx_fns).replace("// REVERSE_STRCHR_HERE", reverse_strchr_fn).replace("// REAL_TY_PNVM_HERE", pnvm_c_bytes)

with tempfile.TemporaryDirectory(prefix="iwx-u2-pnvm-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
        str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
