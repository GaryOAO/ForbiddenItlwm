#!/usr/bin/env python3
"""Verify Stage U1-M4 HW/PRPH error propagation, FW parsing/paging cleanup, scan bounds, and MSIX/wake."""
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


iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "int ItlIwx::\niwx_ctxt_info_init("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_ctxt_info_gen3_init("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_force_power_gating("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_clear_persistence_bit("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_read_firmware("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_bits_mask_prph("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_bits_prph("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_clear_bits_prph("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_conf_msix_hw("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_start_hw("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_nic_init("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_load_firmware("),
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_umac_scan_fill_channels_bounded("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_intr_msix("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_resume("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_activate("),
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
#include <string>
#include <vector>

using u_int = unsigned int;
using u_char = unsigned char;
using uint = unsigned int;
using bus_size_t = size_t;
using pcireg_t = uint32_t;
using OSObject = void;
using IOReturn = int;
using IOInterruptEventSource = void;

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
#define DELAY(x) ((void)(x))
#define OSSafeReleaseNULL(x) ((x) = nullptr)
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define htole64(x) ((uint64_t)(x))
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define malloc(len, t, f) calloc(1, (len))

enum {
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_DEVICE_FAMILY_BZ = 3,
    IWX_UCODE_API_MAX = 77,
    IWX_UCODE_API_MIN = 68,
    IWX_FW_STATUS_NONE = 0,
    IWX_FW_STATUS_INPROGRESS = 1,
    IWX_FW_STATUS_DONE = 2,
    IWX_DEFAULT_SCAN_CHANNELS = 40,
    IWX_SCAN_MAX_NUM_CHANS_V3 = 67,
    IWX_MAX_SCAN_CHANNELS = 67,
    IWX_IML_MAX_LEN = 64,
    IWX_CMD_QUEUE_SIZE_GEN3 = 32,
    PAGE_SIZE = 4096,
    IWX_PRPH_SCRATCH_RB_SIZE_4K = 0,
    IWX_PRPH_SCRATCH_MTR_MODE = 1,
    IWX_PRPH_MTR_FORMAT_256B = 0,
    IWX_PRPH_SCRATCH_MTR_FORMAT = 0,
    IWX_CSR_CTXT_INFO_ADDR = 0x110,
    IWX_CSR_IML_DATA_ADDR = 0x118,
    IWX_CSR_IML_SIZE_ADDR = 0x120,
    IWX_CSR_CTXT_INFO_BOOT_CTRL = 0x124,
    IWX_CSR_AUTO_FUNC_BOOT_ENA = 1,
    IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE = 512,
    IWX_TLV_UCODE_MAGIC = 0x0a4c5749,
    IWX_NUM_UCODE_TLV_API = 128,
    IWX_NUM_UCODE_TLV_CAPA = 128,
    IWX_STATION_COUNT_MAX = 16,
    IWX_UCODE_TYPE_REGULAR = 0,
    IWX_UCODE_TYPE_INIT = 1,
    IWX_UCODE_TYPE_WOW = 2,
    IWX_UCODE_TYPE_REGULAR_USNIFFER = 3,
    IWX_UCODE_TYPE_MAX = 4,
    IWX_UCODE_TLV_PROBE_MAX_LEN = 5,
    IWX_UCODE_TLV_PAN = 6,
    IWX_UCODE_TLV_FLAGS = 18,
    IWX_UCODE_TLV_CSCHEME = 24,
    IWX_UCODE_TLV_NUM_OF_CPU = 25,
    IWX_UCODE_TLV_SEC_RT = 26,
    IWX_UCODE_TLV_SEC_INIT = 27,
    IWX_UCODE_TLV_SEC_WOWLAN = 28,
    IWX_UCODE_TLV_DEF_CALIB = 29,
    IWX_UCODE_TLV_PHY_SKU = 30,
    IWX_UCODE_TLV_API_CHANGES_SET = 35,
    IWX_UCODE_TLV_ENABLED_CAPABILITIES = 36,
    IWX_UCODE_TLV_SDIO_ADMA_ADDR = 37,
    IWX_UCODE_TLV_FW_GSCAN_CAPA = 50,
    IWX_UCODE_TLV_SEC_RT_USNIFFER = 40,
    IWX_UCODE_TLV_PAGING = 42,
    IWX_UCODE_TLV_N_SCAN_CHANNELS = 43,
    IWX_UCODE_TLV_FW_VERSION = 44,
    IWX_UCODE_TLV_FW_DBG_DEST = 38,
    IWX_UCODE_TLV_FW_DBG_CONF = 39,
    IWX_UCODE_TLV_UMAC_DEBUG_ADDRS = 54,
    IWX_UCODE_TLV_LMAC_DEBUG_ADDRS = 55,
    IWX_UCODE_TLV_FW_MEM_SEG = 51,
    IWX_UCODE_TLV_IML = 52,
    IWX_UCODE_TLV_CMD_VERSIONS = 48,
    IWX_UCODE_TLV_FW_RECOVERY_INFO = 57,
    IWX_UCODE_TLV_FW_FSEQ_VERSION = 60,
    IWX_UCODE_PHY_INTEGRATION_VERSION = 61,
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
    IWX_UCODE_TLV_FLAGS_PAN = 1 << 0,
    IWX_FW_ADDR_CACHE_CONTROL = 0xC0000000,
    IWX_ERROR_EVENT_TABLE_UMAC = 1 << 0,
    IWX_ERROR_EVENT_TABLE_LMAC1 = 1 << 1,
    IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER = 5,
    IWX_HPM_HIPM_GEN_CFG = 0x100,
    IWX_HPM_HIPM_GEN_CFG_CR_FORCE_ACTIVE = 1 << 0,
    IWX_HPM_HIPM_GEN_CFG_CR_PG_EN = 1 << 1,
    IWX_HPM_HIPM_GEN_CFG_CR_SLP_EN = 1 << 2,
    IWX_PREG_PRPH_WPROT_22000 = 0x104,
    IWX_HPM_DEBUG = 0x108,
    IWX_PERSISTENCE_BIT = 1 << 0,
    IWX_PREG_WFPM_ACCESS = 1 << 1,
    IWX_CSR_RESET = 0x020,
    IWX_CSR_RESET_REG_FLAG_SW_RESET = 1 << 7,
    IWX_CSR_GP_CNTRL = 0x024,
    IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE = 1 << 2,
    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY = 1 << 0,
    IWX_CSR_GP_CNTRL_REG_FLAG_ROM_START = 1 << 7,
    IWX_CSR_HW_REV = 0x028,
    IWX_CSR_FUNC_SCRATCH = 0x02c,
    IWX_CSR_FUNC_SCRATCH_INIT_VALUE = 0x01010101,
    IWX_CSR_MAC_SHADOW_REG_CTRL = 0x0a8,
    IWX_CSR_CTXT_INFO_BA = 0x100,
    IWX_CTXT_INFO_RB_SIZE_4K = 0,
    IWX_CTXT_INFO_TFD_FORMAT_LONG = 0,
    IWX_MQ_RX_TABLE_SIZE = 512,
    IWX_CTXT_INFO_RB_CB_SIZE_POS = 4,
    IWX_CTXT_INFO_RB_SIZE_POS = 8,
    IWX_DQA_CMD_QUEUE = 0,
    IWX_CMD_QUEUE_SIZE = 32,
    IWX_RX_MQ_RING_COUNT = 512,
    IWX_RFH_Q0_FRBDCB_WIDX_TRG = 0x100,
    IWX_UMAG_SB_CPU_1_STATUS = 0x200,
    IWX_UMAG_SB_CPU_2_STATUS = 0x204,
    IWX_UREG_UMAC_CURRENT_PC = 0x208,
    IWX_UREG_LMAC1_CURRENT_PC = 0x20c,
    IWX_UREG_CHICK = 0x210,
    IWX_UREG_CHICK_MSI_ENABLE = 1 << 24,
    IWX_UREG_CHICK_MSIX_ENABLE = 1 << 25,
    IWX_UREG_CPU_INIT_RUN = 0x214,
    IWX_CSR_MSIX_FH_INT_CAUSES_AD = 0x800,
    IWX_CSR_MSIX_FH_INT_MASK_AD = 0x804,
    IWX_CSR_MSIX_HW_INT_CAUSES_AD = 0x808,
    IWX_CSR_MSIX_HW_INT_MASK_AD = 0x80c,
    IWX_CSR_MSIX_AUTOMASK_ST_AD = 0x810,
    IWX_MSIX_NON_AUTO_CLEAR_CAUSE = 1 << 7,
    IWX_MSIX_FH_INT_CAUSES_Q0 = 1 << 0,
    IWX_MSIX_FH_INT_CAUSES_Q1 = 1 << 1,
    IWX_MSIX_FH_INT_CAUSES_D2S_CH0_NUM = 1 << 16,
    IWX_MSIX_FH_INT_CAUSES_D2S_CH1_NUM = 1 << 17,
    IWX_MSIX_FH_INT_CAUSES_S2D = 1 << 19,
    IWX_MSIX_FH_INT_CAUSES_FH_ERR = 1 << 21,
    IWX_MSIX_HW_INT_CAUSES_REG_ALIVE = 1 << 0,
    IWX_MSIX_HW_INT_CAUSES_REG_WAKEUP = 1 << 1,
    IWX_MSIX_HW_INT_CAUSES_REG_IML = 1 << 2,
    IWX_MSIX_HW_INT_CAUSES_REG_RESET_DONE = 1 << 2,
    IWX_MSIX_HW_INT_CAUSES_REG_TOP_FATAL_ERR = 1 << 3,
    IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR_V2 = 1 << 5,
    IWX_MSIX_HW_INT_CAUSES_REG_CT_KILL = 1 << 6,
    IWX_MSIX_HW_INT_CAUSES_REG_RF_KILL = 1 << 7,
    IWX_MSIX_HW_INT_CAUSES_REG_PERIODIC = 1 << 8,
    IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR = 1 << 25,
    IWX_MSIX_HW_INT_CAUSES_REG_SCD = 1 << 26,
    IWX_MSIX_HW_INT_CAUSES_REG_FH_TX = 1 << 27,
    IWX_MSIX_HW_INT_CAUSES_REG_HW_ERR = 1 << 29,
    IWX_MSIX_HW_INT_CAUSES_REG_HAP = 1 << 30,
    IWX_MSIX_IVAR_CAUSE_D2S_CH0_NUM = 0x0,
    IWX_MSIX_IVAR_CAUSE_D2S_CH1_NUM = 0x1,
    IWX_MSIX_IVAR_CAUSE_S2D = 0x3,
    IWX_MSIX_IVAR_CAUSE_FH_ERR = 0x5,
    IWX_MSIX_IVAR_CAUSE_REG_ALIVE = 0x10,
    IWX_MSIX_IVAR_CAUSE_REG_WAKEUP = 0x11,
    IWX_MSIX_IVAR_CAUSE_REG_IML = 0x12,
    IWX_MSIX_IVAR_CAUSE_REG_RESET_DONE = 0x12,
    IWX_MSIX_IVAR_CAUSE_REG_SW_ERR_V2 = 0x15,
    IWX_MSIX_IVAR_CAUSE_REG_CT_KILL = 0x16,
    IWX_MSIX_IVAR_CAUSE_REG_RF_KILL = 0x17,
    IWX_MSIX_IVAR_CAUSE_REG_PERIODIC = 0x18,
    IWX_MSIX_IVAR_CAUSE_REG_SW_ERR = 0x29,
    IWX_MSIX_IVAR_CAUSE_REG_SCD = 0x2a,
    IWX_MSIX_IVAR_CAUSE_REG_FH_TX = 0x2b,
    IWX_MSIX_IVAR_CAUSE_REG_HW_ERR = 0x2d,
    IWX_MSIX_IVAR_CAUSE_REG_HAP = 0x2e,
    IWX_MAX_QUEUES = 16,
    IWX_FLAG_SHUTDOWN = 0x100,
    IWX_FLAG_HW_ERR = 0x80,
    IWX_FLAG_FW_ERR = 0x2000,
    IWX_TXDATA_FLAG_CMD_WAITING = 1 << 1,
    IFF_UP = 0x1,
    IFF_RUNNING = 0x40,
    DVACT_QUIESCE = 1,
    DVACT_RESUME = 2,
    DVACT_WAKEUP = 3,
    PCI_COMMAND_STATUS_REG = 4,
    PCI_COMMAND_INTERRUPT_DISABLE = 1 << 10,
    IEEE80211_CHAN_MAX = 255,
    IEEE80211_CHAN_2GHZ = 0x80,
    IEEE80211_CHAN_5GHZ = 0x100,
    IWX_PHY_BAND_24 = 1,
    IWX_PHY_BAND_5 = 0,
    IWX_MAX_NUM_CMD_VERSIONS = 800,
};

#define IWX_RX_QUEUE_CB_SIZE(x) (9)
#define IWX_TFD_QUEUE_CB_SIZE(x) (5)
#define IWX_CSR_MSIX_RX_IVAR(x) (0x900 + (x))
#define IWX_CSR_MSIX_IVAR(x) (0x920 + (x))
#define IWX_UCODE_MAJOR(v) (((v) >> 24) & 0xff)
#define IWX_UCODE_MINOR(v) (((v) >> 16) & 0xff)
#define IWX_UCODE_API(v) (((v) >> 8) & 0xff)

static const char *ieee80211_state_name[] = {"INIT", "SCAN", "AUTH", "ASSOC", "RUN"};

struct task { const char *name = "t"; };
struct taskq {};
static taskq g_systq;
static taskq *systq = &g_systq;
static int g_init_task_adds = 0;
static void task_add(taskq *, task *) { ++g_init_task_adds; }
static void itlFwNoteRestart(int) {}
static void rfkillPollArm(void *) {}

struct ieee80211_channel { uint16_t ic_freq = 0; uint32_t ic_flags = 0; };
#define IEEE80211_IS_CHAN_2GHZ(c) (((c)->ic_flags & IEEE80211_CHAN_2GHZ) != 0)
static u_int ieee80211_chan2ieee(struct ieee80211com *, const struct ieee80211_channel *c) {
    if (!c) return 0;
    if (c->ic_freq >= 5000) return (c->ic_freq - 5000) / 5;
    if (c->ic_freq >= 2412) return (c->ic_freq - 2407) / 5;
    return 0;
}
static uint8_t ieee80211_mhz2ieee(uint16_t f, u_int) {
    if (f >= 5000) return static_cast<uint8_t>((f - 5000) / 5);
    if (f >= 2412) return static_cast<uint8_t>((f - 2407) / 5);
    return 0;
}

struct _ifnet { int if_flags = 0; };
struct ieee80211com {
    struct _ifnet ic_if;
    int ic_state = 0;
    struct ieee80211_channel ic_channels[IEEE80211_CHAN_MAX + 1] = {};
};

struct iwx_scan_channel_cfg_umac {
    uint32_t flags;
    union {
        struct { uint8_t channel_num; uint8_t iter_count; uint16_t iter_interval; } v1;
        struct { uint8_t channel_num; uint8_t band; uint8_t iter_count; uint8_t iter_interval; } v2;
    };
};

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

struct iwx_fw_sects { int dummy = 0; };
struct iwx_fw_info {
    int fw_status = IWX_FW_STATUS_NONE;
    void *fw_rawdata = nullptr;
    size_t fw_rawsize = 0;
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
struct iwx_context_info_rbd_cfg { uint64_t free_rbd_addr; uint64_t used_rbd_addr; uint64_t status_wr_ptr; };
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
struct iwx_prph_scratch_ctrl_cfg {
    struct { uint16_t version; uint16_t mac_id; uint16_t size; uint16_t res; } version;
    struct { uint64_t free_rbd_addr; } rbd_cfg;
    struct { uint32_t control_flags; } control;
};
struct iwx_prph_scratch {
    struct iwx_prph_scratch_ctrl_cfg ctrl_cfg;
    uint8_t dram[64];
};
struct iwx_context_info {
    struct { uint16_t version; uint16_t mac_id; uint16_t size; uint16_t res; } version;
    struct { uint32_t control_flags; uint32_t res[3]; } control;
    struct iwx_context_info_rbd_cfg rbd_cfg;
    struct { uint64_t cmd_queue_addr; uint8_t cmd_queue_size; uint8_t res[7]; } hcmd_cfg;
    uint8_t dram[64];
};
struct iwx_prph_scratch_dummy_anchor {};

struct iwx_tx_data { int flags = 0; };
struct iwx_tx_ring { int qid = 0; int cur = 0; int queued = 0; int ring_count = 0; uint8_t *desc = nullptr; struct iwx_tx_data data[4] = {}; struct iwx_dma_info desc_dma; };
struct iwx_rx_ring { int cur = 0; struct iwx_dma_info free_desc_dma; struct iwx_dma_info used_desc_dma; struct iwx_dma_info stat_dma; };

struct iwx_softc {
    struct ieee80211com sc_ic;
    struct task init_task;
    const struct { const char *fwname; } *sc_cfg = nullptr;
    const char *sc_fwname = "test.ucode";
    char sc_fwname_buf[64] = {};
    char sc_fwver[64] = {};
    char sc_fw_mcc[3] = {};
    uint16_t sc_fw_mcc_int = 0;
    bool sc_force_api68 = false;
    uint32_t sc_pnvm_status = 0;
    int sc_hw_rev = 0;
    int sc_device_family = IWX_DEVICE_FAMILY_22000;
    int sc_integrated = 1;
    int sc_msix = 1;
    int sc_flags = 0;
    int attached = 0;
    int sc_fw_chunk_done = 0;
    uint32_t sc_fh_mask = 0xffffffff;
    uint32_t sc_hw_mask = 0xffffffff;
    uint32_t sc_capaflags = 0;
    uint32_t sc_capa_max_probe_len = 0;
    uint32_t sc_capa_n_scan_channels = IWX_DEFAULT_SCAN_CHANNELS;
    uint32_t sc_capa_num_stations = 0;
    int sc_fw_phy_config = 0;
    uint8_t sc_enabled_capa[16] = {};
    uint8_t sc_ucode_api[16] = {};
    struct iwx_fw_cmd_version cmd_versions[IWX_MAX_NUM_CMD_VERSIONS] = {};
    int n_cmd_versions = 0;
    uint8_t sc_iml[64] = {};
    uint32_t sc_iml_len = 0;
    struct iwx_fw_info sc_fw;
    struct iwx_dma_info ctxt_info_dma;
    struct iwx_dma_info prph_scratch_dma;
    struct iwx_dma_info prph_info_dma;
    struct iwx_dma_info iml_dma;
    void *sc_dmat = nullptr;
    struct {
        int uc_intr = 0;
        int uc_ok = 0;
        uint32_t uc_umac_error_event_table = 0;
        uint32_t uc_lmac_error_event_table[1] = {};
        uint32_t error_event_table_tlv_status = 0;
    } sc_uc;
    struct iwx_tx_ring txq[IWX_MAX_QUEUES];
    struct iwx_rx_ring rxq;
    void *sc_pct = nullptr;
    void *sc_pcitag = nullptr;
};

struct OSData {
    std::vector<uint8_t> bytes;
    size_t getLength() const { return bytes.size(); }
    const void *getBytesNoCopy() const { return bytes.data(); }
};
static OSData *g_fw_data = nullptr;
static OSData *getFWDescByName(const char *) { return g_fw_data; }
static bool uncompressFirmware(u_char *dst, uint *dstlen, u_char *src, uint srclen) {
    memcpy(dst, src, srclen);
    *dstlen = srclen;
    return true;
}
static int itlwmIwxApi68 = 0;
static unsigned awdlFirmwareStations = 0;

static std::map<uint32_t, uint32_t> g_csr, g_prph;
static std::vector<uint8_t> g_msix_ivar(256, 0);
static std::map<uint32_t, uint32_t> g_pci;
static bool g_nic_lock_ok = true;
static int g_nic_locks = 0;
static int g_nic_config_calls = 0;
static int g_free_paging_calls = 0;
static int g_free_fw_img_calls = 0;
static int g_disable_intr_calls = 0;
static int g_hw_ready_ret = 1;
static int g_wait_notif_ret = 0;
static int g_uc_ok_on_wait = 1;
static int g_init_fw_sec_ret = 0;
static std::vector<struct iwx_dma_info *> g_dma_frees;

static uint32_t IWX_READ(struct iwx_softc *, uint32_t reg) { return g_csr[reg]; }
static void IWX_WRITE(struct iwx_softc *, uint32_t reg, uint32_t val) { g_csr[reg] = val; }
static void IWX_WRITE_1(struct iwx_softc *, uint32_t reg, uint8_t val) { g_msix_ivar[reg - 0x900] = val; }
static void IWX_WRITE64(struct iwx_softc *, uint32_t, uint64_t) {}
static void IWX_SETBITS(struct iwx_softc *s, uint32_t r, uint32_t b) { g_csr[r] |= b; }
static void IWX_CLRBITS(struct iwx_softc *s, uint32_t r, uint32_t b) { g_csr[r] &= ~b; }
static uint32_t pci_conf_read(void *, void *, uint32_t reg) { return g_pci[reg]; }
static void pci_conf_write(void *, void *, uint32_t reg, uint32_t v) { g_pci[reg] = v; }

static struct {
    bool pending = false;
    struct { int dummy = 0; } request;
} nativeScan;
namespace ItlNativeScan {
static bool selected(const decltype(nativeScan.request) &, u_int) { return true; }
static uint32_t ssidMask(const decltype(nativeScan.request) &) { return 0; }
}

class ItlIwx {
public:
    struct iwx_softc com;
    struct iwx_context_info ctxt_buf;
    struct iwx_prph_scratch scratch_buf;
    struct iwx_context_info_gen3 ctxt_gen3_buf;
    ItlIwx() {
        com.ctxt_info_dma.vaddr = &ctxt_buf;
        com.ctxt_info_dma.size = sizeof(ctxt_buf);
    }

    struct Gate {
        int wakeups = 0;
        void commandWakeup(void *) { ++wakeups; }
    } gate;
    Gate *getMainCommandGate() { return &gate; }
    int iwx_nic_lock(struct iwx_softc *) { if (!g_nic_lock_ok) return 0; ++g_nic_locks; return 1; }
    void iwx_nic_unlock(struct iwx_softc *) { --g_nic_locks; }
    uint32_t iwx_read_prph(struct iwx_softc *, uint32_t r) { return g_prph[r]; }
    void iwx_write_prph(struct iwx_softc *, uint32_t r, uint32_t v) { g_prph[r] = v; }
    uint32_t iwx_read_prph_unlocked(struct iwx_softc *, uint32_t r) { return g_prph[r]; }
    void iwx_write_prph_unlocked(struct iwx_softc *, uint32_t r, uint32_t v) { g_prph[r] = v; }
    uint32_t iwx_read_umac_prph(struct iwx_softc *, uint32_t r) { return g_prph[r]; }
    void iwx_write_umac_prph(struct iwx_softc *, uint32_t r, uint32_t v) { g_prph[r] = v; }
    int iwx_poll_bit(struct iwx_softc *, int, uint32_t, uint32_t, int) { return 1; }
    int iwx_init_fw_sec(struct iwx_softc *, const struct iwx_fw_sects *, void *) { return g_init_fw_sec_ret; }
    void iwx_ctxt_info_free_fw_img(struct iwx_softc *) { ++g_free_fw_img_calls; }
    void iwx_ctxt_info_free_paging(struct iwx_softc *) { ++g_free_paging_calls; }
    int iwx_dma_contig_alloc(void *, struct iwx_dma_info *d, size_t sz, size_t) {
        d->size = sz;
        if (sz == sizeof(struct iwx_prph_scratch))
            d->vaddr = &scratch_buf;
        else
            d->vaddr = &ctxt_gen3_buf;
        return 0;
    }
    void iwx_dma_contig_free(struct iwx_dma_info *d) { g_dma_frees.push_back(d); }
    void iwx_enable_fwload_interrupt(struct iwx_softc *) {}
    void iwx_set_ltr(struct iwx_softc *) {}
    void iwx_fw_info_free(struct iwx_fw_info *fw) {
        free(fw->fw_rawdata); fw->fw_rawdata = nullptr; fw->fw_rawsize = 0;
        free(fw->iml); fw->iml = nullptr; fw->iml_len = 0;
        free(fw->pnvm); fw->pnvm = nullptr; fw->pnvm_len = 0;
    }
    void iwx_fw_version_str(char *buf, size_t len, uint32_t maj, uint32_t min, uint32_t api) { snprintf(buf, len, "%u.%u.%u", maj, min, api); }
    int iwx_store_cscheme(struct iwx_softc *, uint8_t *, size_t) { return 0; }
    int iwx_firmware_store_section(struct iwx_softc *, int, uint8_t *, size_t) { return 0; }
    int iwx_set_default_calib(struct iwx_softc *, void *) { return 0; }
    void wakeupOn(void *) {}
    int iwx_prepare_card_hw(struct iwx_softc *) { return 0; }
    void iwx_sw_reset(struct iwx_softc *sc) { IWX_SETBITS(sc, IWX_CSR_RESET, IWX_CSR_RESET_REG_FLAG_SW_RESET); }
    int iwx_apm_init(struct iwx_softc *) { return 0; }
    void iwx_init_msix_hw(struct iwx_softc *) {}
    void iwx_enable_rfkill_int(struct iwx_softc *) {}
    int iwx_check_rfkill(struct iwx_softc *) { return 0; }
    void iwx_nic_config(struct iwx_softc *) { ++g_nic_config_calls; }
    int iwx_nic_rx_init(struct iwx_softc *) { return 0; }
    int iwx_ctxt_info_gen3_init(struct iwx_softc *, const struct iwx_fw_sects *);
    int iwx_wait_notification(struct iwx_softc *sc, int *, int, int) { sc->sc_uc.uc_ok = g_uc_ok_on_wait; return g_wait_notif_ret; }
    void iwx_notif_intr(struct iwx_softc *) {}
    void iwx_nic_error(struct iwx_softc *) {}
    void iwx_update_rx_desc(struct iwx_softc *, struct iwx_rx_ring *, int) {}
    void iwx_disable_interrupts(struct iwx_softc *) { ++g_disable_intr_calls; }
    void iwx_stop(struct _ifnet *) {}
    int iwx_set_hw_ready(struct iwx_softc *) { return g_hw_ready_ret; }

    int iwx_ctxt_info_init(struct iwx_softc *, const struct iwx_fw_sects *);
    int iwx_force_power_gating(struct iwx_softc *);
    int iwx_clear_persistence_bit(struct iwx_softc *);
    int iwx_read_firmware(struct iwx_softc *);
    int iwx_set_bits_mask_prph(struct iwx_softc *, uint32_t, uint32_t, uint32_t);
    int iwx_set_bits_prph(struct iwx_softc *, uint32_t, uint32_t);
    int iwx_clear_bits_prph(struct iwx_softc *, uint32_t, uint32_t);
    void iwx_conf_msix_hw(struct iwx_softc *, int);
    int iwx_start_hw(struct iwx_softc *);
    int iwx_nic_init(struct iwx_softc *);
    int iwx_load_firmware(struct iwx_softc *);
    uint8_t iwx_umac_scan_fill_channels_bounded(struct iwx_softc *, struct iwx_scan_channel_cfg_umac *, size_t, int, int);
    static int iwx_intr_msix(OSObject *, IOInterruptEventSource *, int);
    int iwx_resume(struct iwx_softc *);
    int iwx_activate(struct iwx_softc *, int);
};

// IWX_FNS_HERE

int main() {
    // 1. iwx_nic_init skips iwx_nic_config on AX210+ and calls it on < AX210.
    {
        ItlIwx drv;
        g_nic_config_calls = 0;
        drv.com.sc_device_family = IWX_DEVICE_FAMILY_22000;
        assert(drv.iwx_nic_init(&drv.com) == 0);
        assert(g_nic_config_calls == 1);

        drv.com.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        assert(drv.iwx_nic_init(&drv.com) == 0);
        assert(g_nic_config_calls == 1);
    }

    // 2. PRPH / persistence / power_gating error propagation into iwx_start_hw.
    {
        ItlIwx drv;
        g_nic_lock_ok = false;
        assert(drv.iwx_set_bits_mask_prph(&drv.com, IWX_HPM_HIPM_GEN_CFG, 1, ~0U) == EBUSY);
        assert(drv.iwx_force_power_gating(&drv.com) == EBUSY);
        g_nic_lock_ok = true;
        assert(drv.iwx_force_power_gating(&drv.com) == 0);

        drv.com.sc_device_family = IWX_DEVICE_FAMILY_22000;
        drv.com.sc_integrated = 1;
        g_prph[IWX_HPM_DEBUG] = IWX_PERSISTENCE_BIT;
        g_prph[IWX_PREG_PRPH_WPROT_22000] = IWX_PREG_WFPM_ACCESS;
        assert(drv.iwx_clear_persistence_bit(&drv.com) == EPERM);
        assert(drv.iwx_start_hw(&drv.com) == EPERM);

        g_prph[IWX_PREG_PRPH_WPROT_22000] = 0;
        g_nic_lock_ok = false;
        assert(drv.iwx_start_hw(&drv.com) == EBUSY);

        // AX210+ skips persistence clear & 22000 power gating.
        drv.com.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        g_prph[IWX_HPM_DEBUG] = IWX_PERSISTENCE_BIT;
        g_prph[IWX_PREG_PRPH_WPROT_22000] = IWX_PREG_WFPM_ACCESS;
        assert(drv.iwx_start_hw(&drv.com) == 0);
        g_nic_lock_ok = true;
    }

    // 3. iwx_read_firmware bounds, CAPA index overflow, and new TLVs.
    {
        ItlIwx drv;
        OSData d;
        g_fw_data = &d;

        // Short header rejected with EINVAL.
        d.bytes.assign(8, 0);
        drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
        assert(drv.iwx_read_firmware(&drv.com) == EINVAL);

        // CAPA index overflow rejected with EINVAL.
        d.bytes.assign(sizeof(struct iwx_tlv_ucode_header) + sizeof(struct iwx_ucode_tlv) + sizeof(struct iwx_ucode_capa), 0);
        auto *uh = reinterpret_cast<struct iwx_tlv_ucode_header *>(d.bytes.data());
        uh->magic = htole32(IWX_TLV_UCODE_MAGIC);
        auto *tlv = reinterpret_cast<struct iwx_ucode_tlv *>(d.bytes.data() + sizeof(*uh));
        tlv->type = htole32(IWX_UCODE_TLV_ENABLED_CAPABILITIES);
        tlv->length = htole32(sizeof(struct iwx_ucode_capa));
        auto *cap = reinterpret_cast<struct iwx_ucode_capa *>(d.bytes.data() + sizeof(*uh) + sizeof(*tlv));
        cap->api_index = htole32(howmany(IWX_NUM_UCODE_TLV_CAPA, 32));
        drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
        assert(drv.iwx_read_firmware(&drv.com) == EINVAL);

        // N_SCAN_CHANNELS > IWX_MAX_SCAN_CHANNELS (67) rejected with ERANGE.
        d.bytes.assign(sizeof(struct iwx_tlv_ucode_header) + sizeof(struct iwx_ucode_tlv) + sizeof(uint32_t), 0);
        uh = reinterpret_cast<struct iwx_tlv_ucode_header *>(d.bytes.data());
        uh->magic = htole32(IWX_TLV_UCODE_MAGIC);
        tlv = reinterpret_cast<struct iwx_ucode_tlv *>(d.bytes.data() + sizeof(*uh));
        tlv->type = htole32(IWX_UCODE_TLV_N_SCAN_CHANNELS);
        tlv->length = htole32(sizeof(uint32_t));
        *reinterpret_cast<uint32_t *>(d.bytes.data() + sizeof(*uh) + sizeof(*tlv)) = htole32(IWX_SCAN_MAX_NUM_CHANS_V3 + 1);
        drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
        assert(drv.iwx_read_firmware(&drv.com) == ERANGE);

        // Newer TLV placeholder (IWX_UCODE_TLV_PNVM_DATA) passes cleanly.
        d.bytes.assign(sizeof(struct iwx_tlv_ucode_header) + sizeof(struct iwx_ucode_tlv) + 4, 0);
        uh = reinterpret_cast<struct iwx_tlv_ucode_header *>(d.bytes.data());
        uh->magic = htole32(IWX_TLV_UCODE_MAGIC);
        tlv = reinterpret_cast<struct iwx_ucode_tlv *>(d.bytes.data() + sizeof(*uh));
        tlv->type = htole32(IWX_UCODE_TLV_PNVM_DATA);
        tlv->length = htole32(4);
        drv.com.sc_fw.fw_status = IWX_FW_STATUS_NONE;
        assert(drv.iwx_read_firmware(&drv.com) == 0);
        drv.iwx_fw_info_free(&drv.com.sc_fw);
    }

    // 4. iwx_ctxt_info_init memset + fw_img cleanup, and iwx_load_firmware paging cleanup on ENXIO.
    {
        ItlIwx drv;
        memset(&drv.ctxt_buf, 0xaa, sizeof(drv.ctxt_buf));
        g_free_fw_img_calls = 0;
        g_nic_lock_ok = false;
        assert(drv.iwx_ctxt_info_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == EBUSY);
        assert(drv.ctxt_buf.version.res == 0);
        assert(g_free_fw_img_calls == 1);
        g_nic_lock_ok = true;

        g_free_paging_calls = 0;
        g_free_fw_img_calls = 0;
        g_wait_notif_ret = ENXIO;
        g_uc_ok_on_wait = 0;
        assert(drv.iwx_load_firmware(&drv.com) == ENXIO);
        assert(g_free_paging_calls == 1);
        assert(g_free_fw_img_calls == 1);
        assert(drv.com.sc_uc.uc_ok == 0);

        // iwx_ctxt_info_gen3_init frees paging, prph_scratch_dma, and fw_img if iwx_init_fw_sec fails.
        g_free_paging_calls = 0;
        g_free_fw_img_calls = 0;
        g_dma_frees.clear();
        g_init_fw_sec_ret = ENOMEM;
        assert(drv.iwx_ctxt_info_gen3_init(&drv.com, &drv.com.sc_fw.fw_sects[0]) == ENOMEM);
        assert(g_free_paging_calls == 1);
        assert(g_free_fw_img_calls == 1);
        assert(g_dma_frees.size() == 1 && g_dma_frees[0] == &drv.com.prph_scratch_dma);
        g_init_fw_sec_ret = 0;
    }

    // 5. iwx_umac_scan_fill_channels_bounded respects chan_nitems & non-WCL bgscan SSID flags.
    {
        ItlIwx drv;
        for (int ch = 1; ch <= 11; ch++) {
            drv.com.sc_ic.ic_channels[ch].ic_freq = static_cast<uint16_t>(2407 + ch * 5);
            drv.com.sc_ic.ic_channels[ch].ic_flags = IEEE80211_CHAN_2GHZ;
        }
        struct iwx_scan_channel_cfg_umac buf[4] = {};
        uint8_t n = drv.iwx_umac_scan_fill_channels_bounded(&drv.com, buf, 4, 1, 1);
        assert(n == 4);
        assert(buf[0].flags == 1 && buf[3].flags == 1);
    }

    // 6. iwx_conf_msix_hw (SW_ERR_V2/RESET_DONE), iwx_intr_msix (TOP_FATAL_ERR), iwx_resume, iwx_activate.
    {
        ItlIwx drv;
        drv.com.sc_device_family = IWX_DEVICE_FAMILY_22000;
        g_csr.clear();
        drv.iwx_conf_msix_hw(&drv.com, 0);
        assert((g_csr[IWX_CSR_MSIX_HW_INT_MASK_AD] &
                (IWX_MSIX_HW_INT_CAUSES_REG_RESET_DONE | IWX_MSIX_HW_INT_CAUSES_REG_SW_ERR_V2)) == 0);

        g_init_task_adds = 0;
        g_csr[IWX_CSR_MSIX_FH_INT_CAUSES_AD] = 0;
        g_csr[IWX_CSR_MSIX_HW_INT_CAUSES_AD] = IWX_MSIX_HW_INT_CAUSES_REG_TOP_FATAL_ERR;
        assert(ItlIwx::iwx_intr_msix(&drv, nullptr, 1) == 1);
        assert(g_init_task_adds == 1);

        g_disable_intr_calls = 0;
        assert(drv.iwx_resume(&drv.com) == 0);
        assert(g_disable_intr_calls == 1);

        g_init_task_adds = 0;
        drv.com.sc_ic.ic_if.if_flags = IFF_UP | IFF_RUNNING;
        drv.iwx_activate(&drv.com, DVACT_WAKEUP);
        assert(g_init_task_adds == 0); // already running, do not race init_task
        drv.com.sc_ic.ic_if.if_flags = IFF_UP;
        drv.iwx_activate(&drv.com, DVACT_WAKEUP);
        assert(g_init_task_adds == 1);
    }

    printf("iwx_u1_m4_init_fw: ok\n");
    return 0;
}
""".replace("// IWX_FNS_HERE", iwx_fns)

with tempfile.TemporaryDirectory(prefix="iwx-u1-m4-") as d:
    src = Path(d) / "test.cpp"
    exe = Path(d) / "test"
    src.write_text(program)
    subprocess.run([
        "xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
        "-fsanitize=address,undefined", str(src), "-o", str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
