#!/usr/bin/env python3
"""End-to-end ASan/UBSan replay simulator for real-hardware iwx boot & init traces.

Exercises the UNMOCKED production boot call chain:
  kernel.h::reverse_strchr (#define strrchr)
  -> iwx_preinit
     -> iwx_run_init_mvm_ucode(sc, 1)
        -> iwx_load_ucode_wait_alive
           -> iwx_read_firmware (parses REAL bundled .ucode binaries compressed with zlib)
           -> iwx_start_fw (simulates ALIVE + real hardware sku_id)
           -> iwx_load_pnvm -> iwx_read_pnvm -> iwx_pnvm_parse -> iwx_pnvm_handle_section
              -> iwx_pnvm_setup / iwx_pnvm_setup_fragmented (REAL FwBinary.cpp .pnvm)
              -> real IWX_PNVM_INIT_COMPLETE_NTFY status delivery (e.g. AX210 0x20001)
           -> iwx_post_alive
        -> INIT_EXTENDED_CFG_CMD -> NVM_ACCESS_COMPLETE -> IWX_INIT_COMPLETE -> iwx_nvm_get
  -> iwx_init_hw
     -> iwx_run_init_mvm_ucode(sc, 0)
     -> TX_ANT -> BT_CONFIG -> SOC_CONF -> DQA -> AUX_STA -> lazy/active PHY_CTXT
        -> LTR/TEMP -> POWER_TABLE -> MCC_UPDATE -> UMAC_SCAN_CFG -> BEACON_FILTER
  -> Post-boot MAC lifecycle (API 77 / API 68 MAC_CONTEXT_CMD v5 ABI validator):
     -> S_AUTH (ADD, assoc=0) -> S_ASSOC/S_RUN pre-beacon (MODIFY, assoc=1, dtimperiod=0)
     -> First Beacon iwx_updatedtim -> iwx_mac_ctxt_task -> iwx_mac_ctxt_cmd (dtim_interval=300,
        verifying STA_MAC_DATA_API_S_VER_2 reserved1==0 & data_policy==0, preventing 0x2010312A)
     -> AWDL Monitor awdlBaMacType (BSS_STA & IBSS) + REMOVE

Replays all scenarios in tests/fixtures/boot_traces/ax210_ty_gf_a0.json across
AX210 (-77 normal 0x20001, missing-PNVM -> -68 fallback, -77 timeout -> -68 fallback),
AX200 (cc-a0), AX201 (QuZ), and AX211 (so-a0).
"""
from pathlib import Path
import json
import re
import subprocess
import tempfile
import zlib

root = Path(__file__).resolve().parents[1]
iwx_src = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
iwx_reg = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()
kernel_h = (root / "itl80211/linux/kernel.h").read_text()
fwbin_src = (root / "include/FwBinary.cpp").read_text()
trace_fixture = json.loads((root / "tests/fixtures/boot_traces/ax210_ty_gf_a0.json").read_text())


def extract_fn(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 1
    i = brace + 1
    while depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    return text[start:i]


reverse_strchr_fn = extract_fn(kernel_h, "static inline const char *reverse_strchr(")

mac_abi_start = iwx_reg.index("struct iwx_mac_data_ap {")
mac_abi_end = iwx_reg.index("/* IWX_MAC_CONTEXT_CMD_API_S_VER_1 */", mac_abi_start)
mac_abi_block = iwx_reg[mac_abi_start : mac_abi_end + len("/* IWX_MAC_CONTEXT_CMD_API_S_VER_1 */")]

# Extract the real compressed iwlwifi_ty_a0_gf_a0_pnvm bytes from include/FwBinary.cpp
m_pnvm = re.search(r"const unsigned char iwlwifi_ty_a0_gf_a0_pnvm\[\] = \{([^}]*)\};", fwbin_src)
assert m_pnvm, "missing iwlwifi_ty_a0_gf_a0_pnvm in FwBinary.cpp"
pnvm_compressed = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m_pnvm.group(1)))

iwx_fns = "\n\n".join([
    extract_fn(iwx_src, "uint8_t ItlIwx::\niwx_lookup_cmd_ver("),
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
    extract_fn(iwx_src, "int ItlIwx::\niwx_load_ucode_wait_alive("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_run_init_mvm_ucode("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_preinit("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_init_hw("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_mac_ctxt_cmd_common("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_mac_ctxt_cmd_fill_sta("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_mac_ctxt_cmd("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_mac_ctxt_task("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_updatedtim("),
])

program = r"""
#include <cassert>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <zlib.h>

using u_int = unsigned int;
using u_char = unsigned char;
using uint = unsigned int;
using bus_size_t = size_t;
using OSObject = void;
using IOReturn = int;
#define kIOReturnSuccess 0
#define __packed __attribute__((packed))
#define panic(...) abort()
#define splnet() 0
#define splx(s) ((void)(s))
#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))

#define XYLog(...) ((void)0)
#define awdlLog(...) ((void)0)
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
#define htole16(x) static_cast<uint16_t>(x)
#define htole32(x) static_cast<uint32_t>(x)
#define htole64(x) ((uint64_t)(x))
#define le16toh(x) static_cast<uint16_t>(x)
#define le32toh(x) static_cast<uint32_t>(x)
#define le64toh(x) ((uint64_t)(x))
#define letoh64(x) ((uint64_t)(x))
#define le16_to_cpup(p) le16toh(*(const uint16_t *)(p))
#define le32_to_cpup(p) le32toh(*(const uint32_t *)(p))
#define malloc(len, t, f) calloc(1, (len))
#define IEEE80211_ADDR_EQ(a, b) (memcmp((a), (b), 6) == 0)
#define IEEE80211_ADDR_COPY(dst, src) memcpy((dst), (src), 6)

// Force kernel.h reverse_strchr instead of host <string.h> strrchr!
// REVERSE_STRCHR_HERE
#undef strrchr
#define strrchr(x, y) reverse_strchr((x), (y))

static const uint8_t etheranyaddr[6] = {0, 0, 0, 0, 0, 0};
static const uint8_t etherbroadcastaddr[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static const uint8_t kAwdlBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};

enum ieee80211_state {
    IEEE80211_S_INIT = 0,
    IEEE80211_S_SCAN = 1,
    IEEE80211_S_AUTH = 2,
    IEEE80211_S_ASSOC = 3,
    IEEE80211_S_RUN = 4,
};
enum ieee80211_opmode {
    IEEE80211_M_STA = 1,
    IEEE80211_M_MONITOR = 8,
};
enum ieee80211_htprot {
    IEEE80211_HTPROT_NONE = 0,
    IEEE80211_HTPROT_NONMEMBER = 1,
    IEEE80211_HTPROT_20MHZ = 2,
    IEEE80211_HTPROT_NONHT_MIXED = 3,
};
enum ieee80211_edca_ac {
    EDCA_AC_BE = 0,
    EDCA_AC_BK = 1,
    EDCA_AC_VI = 2,
    EDCA_AC_VO = 3,
    EDCA_NUM_AC = 4,
};

enum iwx_ucode_type {
    IWX_UCODE_TYPE_REGULAR = 0,
    IWX_UCODE_TYPE_INIT = 1,
    IWX_UCODE_TYPE_WOW = 2,
    IWX_UCODE_TYPE_REGULAR_USNIFFER = 3,
    IWX_UCODE_TYPE_MAX = 4,
};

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
    IWX_INIT_COMPLETE = 0x02,
    IWX_PNVM_COMPLETE = 0x04,
    IWX_FLAG_RFKILL = 1 << 2,
    IWX_FLAG_MAC_ACTIVE = 1 << 3,
    IWX_FLAG_STA_ACTIVE = 1 << 5,
    IWX_FLAG_SHUTDOWN = 1 << 9,
    IWX_FLAG_PHY_ACTIVE = 1 << 14,
    IWX_INIT_NVM = 1 << 2,
    IWX_INIT_PHY = 1 << 3,
    IWX_CMD_SEND_IN_RFKILL = 1 << 2,
    IWX_SYSTEM_GROUP = 0x02,
    IWX_INIT_EXTENDED_CFG_CMD = 0x03,
    IWX_REGULATORY_AND_NVM_GROUP = 0x0c,
    IWX_NVM_ACCESS_COMPLETE = 0x00,
    IWX_LONG_GROUP = 0x01,
    IWX_PHY_CONTEXT_CMD = 0x08,
    IWX_MAC_CONTEXT_CMD = 0x28,
    IWX_FW_CMD_VER_UNKNOWN = 0xff,
    IWX_FW_CTXT_ACTION_ADD = 1,
    IWX_FW_CTXT_ACTION_MODIFY = 2,
    IWX_FW_CTXT_ACTION_REMOVE = 3,
    IWX_FW_MAC_TYPE_LISTENER = 2,
    IWX_FW_MAC_TYPE_PIBSS = 3,
    IWX_FW_MAC_TYPE_IBSS = 4,
    IWX_FW_MAC_TYPE_BSS_STA = 5,
    IWX_FW_MAC_TYPE_P2P_DEVICE = 6,
    IWX_FW_MAC_TYPE_P2P_STA = 7,
    IWX_FW_MAC_TYPE_GO = 8,
    IWX_FW_MAC_TYPE_AP = 9,
    IWX_TSF_ID_A = 0,
    IWX_AC_NUM = 4,
    IWX_MAC_PROT_FLG_TGG_PROTECT = 1 << 3,
    IWX_MAC_PROT_FLG_HT_PROT = 1 << 23,
    IWX_MAC_PROT_FLG_FAT_PROT = 1 << 24,
    IWX_MAC_FLG_SHORT_SLOT = 1 << 4,
    IWX_MAC_FLG_SHORT_PREAMBLE = 1 << 5,
    IWX_UCODE_TLV_CAPA_SESSION_PROT_CMD = 65,
    IWX_NUM_PHY_CTX = 3,
    IWX_DEFAULT_SCAN_CHANNELS = 40,
    IWX_MAX_SCAN_CHANNELS = 67,
    IWX_SCAN_OFFLOAD_PROBE_REQ_SIZE = 512,
    IWX_TLV_UCODE_MAGIC = 0x0a4c5749,
    IWX_NUM_UCODE_TLV_API = 128,
    IWX_NUM_UCODE_TLV_CAPA = 128,
    IWX_MAX_NUM_CMD_VERSIONS = 800,
    IWX_STATION_COUNT_MAX = 32,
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
    IWX_FW_ADDR_CACHE_CONTROL = 0xC0000000,
    IWX_ERROR_EVENT_TABLE_UMAC = 1 << 0,
    IWX_ERROR_EVENT_TABLE_LMAC1 = 1 << 1,
    IWX_UCODE_TLV_API_SCAN_EXT_CHAN_VER = 5,
    IWX_UCODE_TLV_CAPA_DQA_SUPPORT = 12,
    IWX_UCODE_TLV_CAPA_FRAGMENTED_PNVM_IMG = 32,
    IWX_UCODE_TLV_CAPA_SET_LTR_GEN2 = 50,
    IWX_UCODE_TLV_CAPA_CT_KILL_BY_FW = 74,
    IWX_UREG_DOORBELL_TO_ISR6 = 0xa05c04,
    IWX_UREG_DOORBELL_TO_ISR6_PNVM = 1 << 20,
    IWX_CSR_HW_REV_TYPE_MSK = 0x000fff0,
};

#define IEEE80211_MODE_11A 0
#define IEEE80211_AID(b) ((b) & ~0xc000)
#define IEEE80211_DUR_TU 1024
#define IEEE80211_F_SHPREAMBLE 0x00000100
#define IEEE80211_F_SHSLOT     0x00000200
#define IEEE80211_F_USEPROT    0x00001000
#define IEEE80211_NODE_HT      0x0001
#define IEEE80211_NODE_QOS     0x0002
#define IEEE80211_NODE_HE      0x0008
#define IEEE80211_HTOP1_PROT_MASK 0x0003
#define IEEE80211_CHAN_WIDTH_20 1
#define IWX_FW_CMD_ID_AND_COLOR(id, color) (((id) & 0xff) | (((color) & 0xff) << 8))
#define IWX_WIDE_ID(grp, opcode) (((grp) << 8) | (opcode))
#define CSR_HW_REV_TYPE(x) (((x) & 0x000fff0) >> 4)
#define CSR_HW_RFID_TYPE(x) (((x) & 0x0fff000) >> 12)
#define IWX_UCODE_MAJOR(ver) (((ver) & 0xFF000000) >> 24)
#define IWX_UCODE_MINOR(ver) (((ver) & 0x00FF0000) >> 16)
#define IWX_UCODE_API(ver)   (((ver) & 0x0000FF00) >> 8)
#define IWX_UCODE_SERIAL(ver) ((ver) & 0x000000FF)

struct iwx_tlv_ucode_header {
    uint32_t zero;
    uint32_t magic;
    uint8_t human_readable[64];
    uint32_t ver;
    uint32_t build;
    uint64_t ignore;
    uint8_t data[0];
} __attribute__((packed));

struct iwx_ucode_tlv {
    uint32_t type;
    uint32_t length;
    uint8_t data[0];
} __attribute__((packed));

struct iwx_ucode_api { uint32_t api_index; uint32_t api_flags; } __attribute__((packed));
struct iwx_ucode_capa { uint32_t api_index; uint32_t api_capa; } __attribute__((packed));
struct iwx_tlv_calib_data {
    uint32_t ucode_type;
    struct { uint32_t flow_trigger; uint32_t event_trigger; } calib;
} __attribute__((packed));
struct iwx_fw_dbg_reg_op {
    uint8_t op;
    uint8_t reserved[3];
    uint32_t addr;
    uint32_t val;
} __attribute__((packed));
struct iwx_fw_dbg_dest_tlv_v1 {
    uint8_t version, monitor_mode, size_power, reserved;
    uint32_t base_reg, end_reg, write_ptr_reg, wrap_count;
    uint8_t base_shift, end_shift;
    struct iwx_fw_dbg_reg_op reg_ops[0];
} __attribute__((packed));
struct iwx_fw_dbg_conf_tlv { uint8_t id; };
struct iwx_umac_debug_addrs { uint32_t error_info_addr, dbg_print_buff_addr; } __attribute__((packed));
struct iwx_lmac_debug_addrs {
    uint32_t error_event_table_ptr, log_event_table_ptr, cpu_register_ptr, dbgm_config_ptr;
    uint32_t alive_counter_ptr, scd_base_ptr, st_fwrd_addr, st_fwrd_size;
} __attribute__((packed));
struct iwx_fw_cmd_version {
    uint8_t cmd; uint8_t group; uint8_t cmd_ver; uint8_t notif_ver;
} __attribute__((packed));
struct iwx_sku_id { uint32_t data[3]; } __attribute__((packed));
struct iwx_pnvm_section { uint32_t offset; const uint8_t data[]; } __attribute__((packed));
struct iwx_pnvm_info_dram { uint64_t pnvm_img[IWX_MAX_DRAM_ENTRY]; } __attribute__((packed));
struct iwx_nvm_access_complete_cmd { uint32_t reserved; } __attribute__((packed));
struct iwx_init_extended_cfg_cmd { uint32_t init_flags; } __attribute__((packed));

// MAC_ABI_HERE
static_assert(sizeof(struct iwx_mac_ctx_cmd) == 148,
              "IWX_MAC_CONTEXT_CMD v5 payload must be 148 bytes");
static_assert(offsetof(struct iwx_mac_data_sta, reserved1) == 20,
              "STA_MAC_DATA_API_S_VER_2 reserved1 must be at offset 20");
static_assert(offsetof(struct iwx_mac_data_sta, data_policy) == 28,
              "STA_MAC_DATA_API_S_VER_2 data_policy must be at offset 28");
static_assert(offsetof(struct iwx_mac_ctx_cmd, sta) + offsetof(struct iwx_mac_data_sta, data_policy) == 128,
              "IWX_MAC_CONTEXT_CMD sta.data_policy must be at byte offset 128");

struct iwx_dma_info {
    uint64_t paddr = 0;
    void *vaddr = nullptr;
    size_t size = 0;
};
struct iwx_fw_sects { int fw_count = 0; size_t fw_totlen = 0; };
struct iwx_fw_info {
    void *fw_rawdata = nullptr;
    size_t fw_rawsize = 0;
    int fw_status = IWX_FW_STATUS_NONE;
    struct iwx_fw_sects fw_sects[IWX_UCODE_TYPE_MAX] = {};
    uint8_t *iml = nullptr;
    size_t iml_len = 0;
    void *pnvm_rawdata = nullptr;
    size_t pnvm_rawsize = 0;
    uint8_t *pnvm = nullptr;
    size_t pnvm_len = 0;
    uint8_t *dbg_dest_ver = nullptr;
    bool dbg_dest_tlv_init = false;
    struct iwx_fw_dbg_dest_tlv_v1 *dbg_dest_tlv_v1 = nullptr;
    int n_dest_reg = 0;
    struct iwx_fw_dbg_conf_tlv *dbg_conf_tlv[4] = {};
    size_t dbg_conf_tlv_len[4] = {};
    uint32_t phy_config = 0;
    uint8_t valid_tx_ant = 3;
    uint8_t valid_rx_ant = 3;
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
struct ieee80211_channel { uint16_t ic_freq = 2412; };
struct iwx_phy_ctxt { int id = 0; struct ieee80211_channel *channel = nullptr; };
struct ieee80211_edca_ac_params {
    uint8_t ac_ecwmin = 4;
    uint8_t ac_ecwmax = 10;
    uint8_t ac_aifsn = 3;
    uint16_t ac_txoplimit = 0;
};
struct ieee80211_node {
    uint8_t ni_macaddr[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint8_t ni_tstamp[8] = {};
    uint32_t ni_rstamp = 0;
    uint16_t ni_intval = 100;
    uint8_t ni_dtimcount = 0;
    uint8_t ni_dtimperiod = 0;
    uint16_t ni_associd = 0;
    uint32_t ni_flags = 0;
    uint16_t ni_htop1 = 0;
    uint8_t ni_chw = 0;
    struct ieee80211_channel *ni_chan = nullptr;
};
struct iwx_node {
    struct ieee80211_node in_ni = {};
    struct iwx_phy_ctxt *in_phyctxt = nullptr;
    uint8_t in_macaddr[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    uint16_t in_id = 0;
    uint16_t in_color = 0;
};
#define TASK_ONQUEUE 1
struct task { int t_flags = 0; };
struct taskq {};
static taskq g_systq;
static taskq *const systq = &g_systq;
#define task_pending(t) (((t)->t_flags & TASK_ONQUEUE) != 0)
struct iwl_cfg { const char *fwname = nullptr; const char *pnvm_name = nullptr; };
struct _ifnet { int if_flags = 0; };
struct arpcom { struct _ifnet ac_if; uint8_t ac_enaddr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}; };
struct ieee80211com {
    struct arpcom ic_ac;
    void *ic_softc = nullptr;
    enum ieee80211_opmode ic_opmode = IEEE80211_M_STA;
    enum ieee80211_state ic_state = IEEE80211_S_INIT;
    uint32_t ic_flags = 0;
    struct ieee80211_node *ic_bss = nullptr;
    struct ieee80211_edca_ac_params ic_edca_ac[EDCA_NUM_AC] = {};
    uint8_t ic_myaddr[6] = {0, 0, 0, 0, 0, 0};
    uint8_t ic_sup_rates[4][16] = {};
    struct ieee80211_channel ic_channels[8] = {};
};
struct timeout_t {};
static bool timeout_pending(const timeout_t *) { return false; }
static void timeout_add_sec(timeout_t *, int) {}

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
    int sc_flags = 0;
    int attached = 0;
    int sc_tx_with_siso_diversity = 0;
    uint8_t sc_mgmt_last_antenna_idx = 0;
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
    struct iwx_phy_ctxt sc_phyctxt[IWX_NUM_PHY_CTX];
    struct {
        uint32_t uc_umac_error_event_table = 0;
        uint32_t uc_lmac_error_event_table[1] = {};
        uint32_t error_event_table_tlv_status = 0;
    } sc_uc;
    struct {
        uint8_t hw_addr[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
        bool sku_cap_11n_enable = true;
        bool sku_cap_11ac_enable = true;
        bool sku_cap_11ax_enable = true;
        bool sku_cap_band_52GHz_enable = true;
        bool lar_enabled = true;
    } sc_nvm;
    struct ieee80211com sc_ic;
    struct task mac_ctxt_task;
    struct task newstate_task;
};

#define IC2IFP(ic) (&(ic)->ic_ac.ac_if)
static const char *ether_sprintf(const uint8_t *) { return "02:00:00:00:00:01"; }
static void ieee80211_channel_init(struct _ifnet *) {}
static int if_setlladdr(struct _ifnet *, uint8_t *) { return 0; }
static void ieee80211_media_init(struct _ifnet *) {}

struct OSData {
    std::vector<uint8_t> bytes;
    int refs = 1;
    size_t getLength() const { return bytes.size(); }
    const void *getBytesNoCopy() const { return bytes.data(); }
    void retain() { ++refs; }
    void release() {
        --refs;
        assert(refs >= 0);
    }
};
#define OSSafeReleaseNULL(x) do { if ((x) != nullptr) { (x)->release(); (x) = nullptr; } } while (0)

static std::map<std::string, OSData *> g_fw_store;
static std::set<std::string> g_hidden_resources;
static std::vector<std::string> g_fw_lookups;
static std::vector<std::string> g_boot_events;
static int itlwmIwxApi68 = 0;
static unsigned awdlFirmwareStations = 0;
static bool awdlRx = false;
static char awdlCountry[3] = "ZZ";
static bool mccProbe = false;
static timeout_t mccProbeTimer;
static const int iwx_ac_to_tx_fifo[4] = {1, 0, 2, 3};
static uint8_t iwx_mvm_mac80211_ac_to_ucode_ac(enum ieee80211_edca_ac ac) {
    static const uint8_t map[4] = {1, 0, 2, 3};
    return map[ac & 3];
}
static int awdlBaMacType = 0, awdlBaMacAdds = 0, awdlBaMacFellBack = 0;
static const int kAwdlBaMacAddsMax = 4;
static uint8_t awdlMacOverride[6] = {};
static uint8_t awdlBaBssid[6] = {};
static bool awdlBaProbe = false, awdlBaFilterOff = false;
namespace ItlAWDL {
    static bool knownAddress(const uint8_t *a) {
        return memcmp(a, etheranyaddr, 6) != 0;
    }
}

// Emulates Intel UMAC MAC_CONTEXT_CMD (0x01:0x28, v5) validation.
// Returns 0 if valid, or the UMAC ADVANCED_SYSASSERT code (0x2010312A) if invalid.
static uint32_t validate_umac_mac_context_cmd(uint16_t len, const void *data) {
    if (!data || len != sizeof(struct iwx_mac_ctx_cmd))
        return 0x20103100U;
    const auto *mcmd = static_cast<const struct iwx_mac_ctx_cmd *>(data);
    if (le32toh(mcmd->action) == IWX_FW_CTXT_ACTION_REMOVE)
        return 0;
    switch (le32toh(mcmd->mac_type)) {
        case IWX_FW_MAC_TYPE_BSS_STA:
        case IWX_FW_MAC_TYPE_P2P_STA:
            if (mcmd->sta.reserved1 != 0)
                return 0x20103129U;
            if ((le32toh(mcmd->sta.data_policy) & ~IWX_MAC_DATA_POLICY_VALID_MASK) != 0)
                return 0x2010312AU;
            break;
        case IWX_FW_MAC_TYPE_IBSS:
            if (mcmd->ibss.reserved != 0)
                return 0x2010312BU;
            break;
        case IWX_FW_MAC_TYPE_AP:
        case IWX_FW_MAC_TYPE_GO:
            if (mcmd->ap.reserved1 != 0 || mcmd->ap.reserved2 != 0)
                return 0x2010312CU;
            break;
        default:
            break;
    }
    return 0;
}

static OSData *getFWDescByName(const char *name) {
    g_fw_lookups.push_back(name ? name : "(null)");
    if (!name || g_hidden_resources.count(name))
        return nullptr;
    auto it = g_fw_store.find(name);
    if (it == g_fw_store.end())
        return nullptr;
    it->second->retain();
    return it->second;
}

static bool uncompressFirmware(u_char *dst, uint *dstlen, u_char *src, uint srclen) {
    uLongf out_len = *dstlen;
    if (uncompress(dst, &out_len, src, srclen) != Z_OK)
        return false;
    *dstlen = static_cast<uint>(out_len);
    return true;
}

static std::set<void *> g_active_dma;
static uint64_t g_next_paddr = 0x200000ULL;

struct SimScenario {
    std::string name;
    int device_family;
    int hw_rev;
    int hw_rf_id;
    std::string cfg_fwname;
    std::string expected_loaded_fw;
    uint32_t sku_id[3];
    bool provide_pnvm;
    std::string expected_pnvm_file;
    size_t expected_pnvm_rawsize;
    uint32_t expected_pnvm_version;
    uint32_t pnvm_notif_status;
    bool fail_77_init_complete;
    bool expect_pnvm_doorbell_on_first_try;
    bool expect_lazy_phy0;
    bool lar_enabled;
};

class ItlIwx {
public:
    struct IOWorkLoop { bool inGate() { return true; } } wl;
    struct IOCommandGate {
        template <typename Fn>
        int runAction(Fn fn, void *a0 = nullptr, void *a1 = nullptr,
                      void *a2 = nullptr, void *a3 = nullptr) {
            return fn(nullptr, a0, a1, a2, a3);
        }
    } gate;
    struct iwx_softc com;
    struct iwx_prph_scratch scratch_buf = {};
    SimScenario cur_scen = {};
    int pnvm_doorbells_first_try = 0;
    int total_pnvm_doorbells = 0;
    std::vector<struct iwx_mac_ctx_cmd> sent_mac_cmds;

    ItlIwx() {
        com.prph_scratch_dma.vaddr = &scratch_buf;
        com.prph_scratch_dma.size = sizeof(scratch_buf);
        com.sc_ic.ic_softc = &com;
    }

    IOWorkLoop *getMainWorkLoop() { return &wl; }
    IOCommandGate *getMainCommandGate() { return &gate; }

    int iwx_prepare_card_hw(struct iwx_softc *) { return 0; }
    int iwx_start_hw(struct iwx_softc *) {
        g_boot_events.push_back("start_hw");
        return 0;
    }
    void iwx_stop_device(struct iwx_softc *) {
        g_boot_events.push_back("stop_device");
    }
    int iwx_start_fw(struct iwx_softc *sc) {
        g_boot_events.push_back(std::string("alive:") + (sc->sc_fwname ? sc->sc_fwname : ""));
        sc->sku_id[0] = cur_scen.sku_id[0];
        sc->sku_id[1] = cur_scen.sku_id[1];
        sc->sku_id[2] = cur_scen.sku_id[2];
        return 0;
    }
    void iwx_post_alive(struct iwx_softc *) {
        g_boot_events.push_back("post_alive");
    }
    int iwx_send_cmd_pdu(struct iwx_softc *sc, uint32_t id, uint32_t, uint16_t len, const void *data) {
        char buf[32];
        snprintf(buf, sizeof(buf), "cmd:0x%x", id);
        g_boot_events.push_back(buf);
        if (id == IWX_MAC_CONTEXT_CMD) {
            uint8_t ver = iwx_lookup_cmd_ver(sc, IWX_LONG_GROUP, IWX_MAC_CONTEXT_CMD);
            assert(ver == 5);
            uint32_t sysassert = validate_umac_mac_context_cmd(len, data);
            if (sysassert != 0) {
                const auto *mcmd = static_cast<const struct iwx_mac_ctx_cmd *>(data);
                fprintf(stderr,
                        "UMAC FATAL ADVANCED_SYSASSERT 0x%08X on MAC_CONTEXT_CMD (data_policy=0x%08X reserved1=0x%08X)\n",
                        sysassert,
                        mcmd ? le32toh(mcmd->sta.data_policy) : 0U,
                        mcmd ? le32toh(mcmd->sta.reserved1) : 0U);
                assert(sysassert == 0);
            }
            sent_mac_cmds.push_back(*static_cast<const struct iwx_mac_ctx_cmd *>(data));
        }
        return 0;
    }
    void iwx_ack_rates(struct iwx_softc *, struct iwx_node *, int *cck, int *ofdm) {
        *cck = 0x0f;
        *ofdm = 0x15;
    }
    int iwx_config_he_sta(struct iwx_softc *, struct ieee80211_node *) {
        g_boot_events.push_back("config_he_sta");
        return 0;
    }
    void iwx_unprotect_session(struct iwx_softc *, struct iwx_node *) {
        g_boot_events.push_back("unprotect_session");
    }
    void iwx_add_task(struct iwx_softc *, struct taskq *, struct task *t) {
        t->t_flags |= TASK_ONQUEUE;
    }
    int iwx_nvm_get(struct iwx_softc *sc) {
        g_boot_events.push_back("nvm_get");
        sc->sc_nvm.lar_enabled = cur_scen.lar_enabled;
        return 0;
    }
    uint8_t iwx_fw_valid_tx_ant(struct iwx_softc *sc) { return sc->sc_fw.valid_tx_ant; }
    void iwx_toggle_tx_ant(struct iwx_softc *, uint8_t *ant) { *ant = (*ant + 1) & 1; }
    int iwx_send_tx_ant_cfg(struct iwx_softc *, uint8_t) { g_boot_events.push_back("tx_ant_cfg"); return 0; }
    int iwx_send_phy_cfg_cmd(struct iwx_softc *) { g_boot_events.push_back("phy_cfg"); return 0; }
    int iwx_send_bt_init_conf(struct iwx_softc *) { g_boot_events.push_back("bt_coex"); return 0; }
    int iwx_send_soc_conf(struct iwx_softc *) { g_boot_events.push_back("soc_conf"); return 0; }
    int iwx_send_dqa_cmd(struct iwx_softc *) { g_boot_events.push_back("dqa_enable"); return 0; }
    int iwx_add_aux_sta(struct iwx_softc *) { g_boot_events.push_back("add_aux_sta"); return 0; }
    int iwx_phy_ctxt_cmd(struct iwx_softc *, struct iwx_phy_ctxt *ctxt, uint8_t, uint8_t, uint32_t, uint32_t) {
        char buf[32];
        snprintf(buf, sizeof(buf), "phy_ctxt:%d", ctxt->id);
        g_boot_events.push_back(buf);
        return 0;
    }
    int iwx_config_ltr(struct iwx_softc *) { g_boot_events.push_back("ltr_cfg"); return 0; }
    int iwx_send_temp_report_ths_cmd(struct iwx_softc *) { g_boot_events.push_back("temp_ths"); return 0; }
    int iwx_effective_pslevel(struct iwx_softc *) { return 0; }
    int iwx_set_pslevel(struct iwx_softc *, int, int, int) { g_boot_events.push_back("power_table"); return 0; }
    int iwx_send_update_mcc_cmd(struct iwx_softc *, const char *mcc) {
        g_boot_events.push_back(std::string("mcc:") + mcc);
        return 0;
    }
    int iwx_config_umac_scan(struct iwx_softc *) { g_boot_events.push_back("umac_scan_cfg"); return 0; }
    int iwx_disable_beacon_filter(struct iwx_softc *) { g_boot_events.push_back("disable_bf"); return 0; }

    void iwx_setup_ht_rates(struct iwx_softc *) {}
    void iwx_setup_vht_rates(struct iwx_softc *) {}
    void iwx_setup_he_rates(struct iwx_softc *) {}

    int iwx_nic_lock(struct iwx_softc *) { return 1; }
    void iwx_nic_unlock(struct iwx_softc *) {}
    void iwx_write_umac_prph(struct iwx_softc *sc, uint32_t r, uint32_t v) {
        if (r == IWX_UREG_DOORBELL_TO_ISR6 && v == IWX_UREG_DOORBELL_TO_ISR6_PNVM) {
            ++total_pnvm_doorbells;
            if (!sc->sc_force_api68)
                ++pnvm_doorbells_first_try;
            g_boot_events.push_back("pnvm_doorbell");
        }
    }
    void iwx_ctxt_info_free_paging(struct iwx_softc *) {}
    void wakeupOn(void *) {}
    int iwx_store_cscheme(struct iwx_softc *, uint8_t *, size_t) { return 0; }
    int iwx_firmware_store_section(struct iwx_softc *sc, enum iwx_ucode_type t, uint8_t *, size_t len) {
        if (t < IWX_UCODE_TYPE_MAX) {
            sc->sc_fw.fw_sects[t].fw_count++;
            sc->sc_fw.fw_sects[t].fw_totlen += len;
        }
        return 0;
    }
    int iwx_set_default_calib(struct iwx_softc *, void *) { return 0; }
    void iwx_fw_version_str(char *buf, size_t len, uint32_t maj, uint32_t min, uint32_t api) {
        snprintf(buf, len, "%u.%u.%u", maj, min, api);
    }
    int iwx_wait_notification(struct iwx_softc *sc, int *field, int mask, int) {
        if (mask == IWX_PNVM_COMPLETE) {
            sc->sc_pnvm_status = cur_scen.pnvm_notif_status;
            *field |= IWX_PNVM_COMPLETE;
            char buf[48];
            snprintf(buf, sizeof(buf), "pnvm_notif:0x%x", sc->sc_pnvm_status);
            g_boot_events.push_back(buf);
            return 0;
        }
        if (mask == IWX_INIT_COMPLETE) {
            if (!sc->sc_force_api68 && cur_scen.fail_77_init_complete) {
                g_boot_events.push_back("init_complete:timeout");
                return ETIMEDOUT;
            }
            *field |= IWX_INIT_COMPLETE;
            g_boot_events.push_back("init_complete:ok");
            return 0;
        }
        return 0;
    }

    int iwx_dma_contig_alloc(void *, struct iwx_dma_info *d, size_t sz, size_t) {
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
        assert(g_active_dma.erase(d->vaddr) == 1);
        free(d->vaddr);
        d->vaddr = nullptr;
        d->paddr = 0;
        d->size = 0;
    }

    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t, uint8_t);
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
    int iwx_load_ucode_wait_alive(struct iwx_softc *);
    int iwx_run_init_mvm_ucode(struct iwx_softc *, int);
    int iwx_preinit(struct iwx_softc *);
    int iwx_init_hw(struct iwx_softc *);
    void iwx_mac_ctxt_cmd_common(struct iwx_softc *, struct iwx_node *, struct iwx_mac_ctx_cmd *, uint32_t);
    void iwx_mac_ctxt_cmd_fill_sta(struct iwx_softc *, struct iwx_node *, struct iwx_mac_data_sta *, int);
    int iwx_mac_ctxt_cmd(struct iwx_softc *, struct iwx_node *, uint32_t, int);
    static void iwx_mac_ctxt_task(void *);
    static void iwx_updatedtim(struct ieee80211com *);
};

// IWX_FNS_HERE

static void register_zlib_blob(const std::string &name, const uint8_t *data, size_t len) {
    auto *osd = new OSData();
    osd->bytes.assign(data, data + len);
    g_fw_store[name] = osd;
}

static void register_compressed_file(const std::string &name, const std::string &path) {
    std::ifstream in(path, std::ios::binary);
    assert(in.good());
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    assert(!raw.empty());
    uLongf bound = compressBound(static_cast<uLong>(raw.size()));
    std::vector<uint8_t> comp(bound);
    assert(compress2(comp.data(), &bound, raw.data(), static_cast<uLong>(raw.size()), 1) == Z_OK);
    comp.resize(bound);
    register_zlib_blob(name, comp.data(), comp.size());
}

// PNVM_BLOB_HERE
// SCENARIOS_HERE

int main() {
    // Negative self-check: confirm the UMAC validator catches legacy VER_1 dtim_reciprocal
    // (0xFFFFFFFF / 300 == 0x00DA740D -> ADVANCED_SYSASSERT 0x2010312A)!
    {
        struct iwx_mac_ctx_cmd bad = {};
        bad.action = htole32(IWX_FW_CTXT_ACTION_MODIFY);
        bad.mac_type = htole32(IWX_FW_MAC_TYPE_BSS_STA);
        uint32_t legacy_dtim_recip = 0xFFFFFFFFU / 300U;
        assert(legacy_dtim_recip == 0x00DA740DU);
        memcpy(reinterpret_cast<uint8_t *>(&bad) + 128, &legacy_dtim_recip, sizeof(legacy_dtim_recip));
        assert(validate_umac_mac_context_cmd(sizeof(bad), &bad) == 0x2010312AU);
    }

    register_zlib_blob("iwlwifi-ty-a0-gf-a0.pnvm", kRealTyPnvmZlib, sizeof(kRealTyPnvmZlib));
    for (const char *fw : {
        "iwlwifi-ty-a0-gf-a0-77.ucode",
        "iwlwifi-ty-a0-gf-a0-68.ucode",
        "iwlwifi-cc-a0-77.ucode",
        "iwlwifi-cc-a0-68.ucode",
        "iwlwifi-QuZ-a0-hr-b0-77.ucode",
        "iwlwifi-QuZ-a0-hr-b0-68.ucode",
        "iwlwifi-so-a0-hr-b0-77.ucode",
        "iwlwifi-so-a0-hr-b0-68.ucode",
    }) {
        register_compressed_file(fw, std::string(FW_DIR) + "/" + fw);
    }

    for (const auto &scn : get_scenarios()) {
        g_fw_lookups.clear();
        g_boot_events.clear();
        g_hidden_resources.clear();
        if (!scn.provide_pnvm && !scn.expected_pnvm_file.empty())
            g_hidden_resources.insert(scn.expected_pnvm_file);

        ItlIwx drv;
        drv.cur_scen = scn;
        iwl_cfg cfg{scn.cfg_fwname.c_str(), nullptr};
        drv.com.sc_cfg = &cfg;
        drv.com.sc_fwname = scn.cfg_fwname.c_str();
        drv.com.sc_device_family = scn.device_family;
        drv.com.sc_hw_rev = scn.hw_rev;
        drv.com.sc_hw_rf_id = scn.hw_rf_id;

        // Run the FULL production boot sequence: iwx_init_hw -> iwx_preinit -> runtime ucode + init cmds!
        int err = drv.iwx_init_hw(&drv.com);
        if (err != 0) {
            fprintf(stderr, "Scenario %s failed with err=%d\n", scn.name.c_str(), err);
        }
        assert(err == 0);
        assert(drv.com.attached == 1);
        assert(std::string(drv.com.sc_fwname) == scn.expected_loaded_fw);
        assert((drv.pnvm_doorbells_first_try > 0) == scn.expect_pnvm_doorbell_on_first_try);

        if (scn.provide_pnvm) {
            assert(drv.com.sc_pnvm_ver == scn.expected_pnvm_version);
            assert(drv.com.pnvm_size > 0);
        }
        if (scn.expect_lazy_phy0) {
            assert((drv.com.sc_flags & IWX_FLAG_PHY_ACTIVE) == 0);
        } else {
            assert((drv.com.sc_flags & IWX_FLAG_PHY_ACTIVE) != 0);
        }

        // Verify full post-init command sequence reached UMAC scan & beacon filter configuration
        bool saw_bt = false, saw_dqa = false, saw_aux = false, saw_pm = false, saw_scan = false, saw_bf = false;
        for (const auto &ev : g_boot_events) {
            if (ev == "bt_coex") saw_bt = true;
            if (ev == "dqa_enable") saw_dqa = true;
            if (ev == "add_aux_sta") saw_aux = true;
            if (ev == "power_table") saw_pm = true;
            if (ev == "umac_scan_cfg") saw_scan = true;
            if (ev == "disable_bf") saw_bf = true;
        }
        const bool expect_dqa = isset(drv.com.sc_enabled_capa, IWX_UCODE_TLV_CAPA_DQA_SUPPORT);
        assert(saw_bt && (saw_dqa == expect_dqa) && saw_aux && saw_pm && saw_scan && saw_bf);

        // Replay post-boot association + FIRST BEACON (iwx_updatedtim -> iwx_mac_ctxt_task)
        // against the real loaded firmware TLV table (MAC_CONTEXT_CMD v5 / STA_MAC_DATA_API_S_VER_2):
        {
            struct iwx_node bss = {};
            bss.in_phyctxt = &drv.com.sc_phyctxt[0];
            bss.in_phyctxt->channel = &drv.com.sc_ic.ic_channels[0];
            bss.in_ni.ni_chan = bss.in_phyctxt->channel;
            bss.in_ni.ni_intval = 100;
            bss.in_ni.ni_dtimperiod = 0;
            bss.in_ni.ni_associd = 0;
            bss.in_ni.ni_flags = IEEE80211_NODE_QOS | IEEE80211_NODE_HT | IEEE80211_NODE_HE;
            drv.com.sc_ic.ic_opmode = IEEE80211_M_STA;
            drv.com.sc_ic.ic_bss = &bss.in_ni;

            // 1) S_AUTH: MAC_CONTEXT_CMD ADD (assoc=0)
            drv.com.sc_ic.ic_state = IEEE80211_S_AUTH;
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_ADD, 0) == 0);
            drv.com.sc_flags |= IWX_FLAG_MAC_ACTIVE | IWX_FLAG_STA_ACTIVE;
            assert(drv.sent_mac_cmds.size() == 1);
            assert(le32toh(drv.sent_mac_cmds.back().sta.is_assoc) == 0);
            assert(drv.sent_mac_cmds.back().sta.reserved1 == 0);
            assert(drv.sent_mac_cmds.back().sta.data_policy == 0);
            assert(le32toh(drv.sent_mac_cmds.back().filter_flags) & IWX_MAC_FILTER_IN_BEACON);

            // 2) S_ASSOC -> S_RUN before first beacon (assoc=1, ni_dtimperiod=0)
            drv.com.sc_ic.ic_state = IEEE80211_S_RUN;
            bss.in_ni.ni_associd = 0xc001;
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_MODIFY, 1) == 0);
            assert(drv.sent_mac_cmds.size() == 2);
            assert(le32toh(drv.sent_mac_cmds.back().sta.is_assoc) == 1);
            assert(le32toh(drv.sent_mac_cmds.back().sta.assoc_id) == 1);
            assert(le32toh(drv.sent_mac_cmds.back().sta.dtim_interval) == 0);
            assert(le32toh(drv.sent_mac_cmds.back().filter_flags) & IWX_MAC_FILTER_IN_BEACON);

            // 3) FIRST BEACON arrives in S_RUN: bi=100, dtim_period=3 -> dtim_interval=300
            //    (Exact real-hardware trigger of 0xFFFFFFFF/300 == 0x00DA740D -> 0x2010312A!)
            bss.in_ni.ni_dtimperiod = 3;
            bss.in_ni.ni_dtimcount = 2;
            bss.in_ni.ni_rstamp = 42000;
            uint64_t beacon_tsf = 0x1122334455ULL;
            memcpy(bss.in_ni.ni_tstamp, &beacon_tsf, sizeof(beacon_tsf));
            drv.com.mac_ctxt_task.t_flags = 0;
            drv.com.newstate_task.t_flags = 0;
            ItlIwx::iwx_updatedtim(&drv.com.sc_ic);
            assert(task_pending(&drv.com.mac_ctxt_task));
            drv.com.mac_ctxt_task.t_flags = 0;
            ItlIwx::iwx_mac_ctxt_task(&drv.com);
            assert(drv.sent_mac_cmds.size() == 3);
            const auto &post_bcn = drv.sent_mac_cmds.back();
            assert(le32toh(post_bcn.action) == IWX_FW_CTXT_ACTION_MODIFY);
            assert(le32toh(post_bcn.sta.is_assoc) == 1);
            assert(le32toh(post_bcn.sta.bi) == 100);
            assert(le32toh(post_bcn.sta.dtim_interval) == 300);
            assert(post_bcn.sta.reserved1 == 0);
            assert(post_bcn.sta.data_policy == 0);
            assert((le32toh(post_bcn.filter_flags) & IWX_MAC_FILTER_IN_BEACON) == 0);

            // 4) Remove STA MAC and verify AWDL monitor BA MAC modes (BSS_STA & IBSS)
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_REMOVE, 0) == 0);
            drv.com.sc_flags &= ~(IWX_FLAG_MAC_ACTIVE | IWX_FLAG_STA_ACTIVE);

            drv.com.sc_ic.ic_opmode = IEEE80211_M_MONITOR;
            awdlBaMacAdds = 0;
            awdlBaMacFellBack = 0;
            awdlBaMacType = IWX_FW_MAC_TYPE_BSS_STA;
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_ADD, 0) == 0);
            drv.com.sc_flags |= IWX_FLAG_MAC_ACTIVE;
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_MODIFY, 1) == 0);
            assert(drv.sent_mac_cmds.back().sta.reserved1 == 0);
            assert(drv.sent_mac_cmds.back().sta.data_policy == 0);
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_REMOVE, 0) == 0);
            drv.com.sc_flags &= ~IWX_FLAG_MAC_ACTIVE;

            awdlBaMacAdds = 0;
            awdlBaMacType = IWX_FW_MAC_TYPE_IBSS;
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_ADD, 0) == 0);
            assert(drv.sent_mac_cmds.back().ibss.reserved == 0);
            drv.com.sc_flags |= IWX_FLAG_MAC_ACTIVE;
            assert(drv.iwx_mac_ctxt_cmd(&drv.com, &bss, IWX_FW_CTXT_ACTION_REMOVE, 0) == 0);
            drv.com.sc_flags &= ~IWX_FLAG_MAC_ACTIVE;
            awdlBaMacType = 0;
        }

        // Verify zero OSData reference leaks across preinit/fallback/runtime loads
        for (const auto &kv : g_fw_store)
            assert(kv.second->refs == 1);

        // Clean up DMA allocations as detach() does and verify zero DMA leaks
        drv.iwx_pnvm_free_dma(&drv.com);
        drv.iwx_dma_contig_free(&drv.com.iml_dma);
        drv.iwx_fw_info_free(&drv.com.sc_fw);
        drv.iwx_pnvm_free(&drv.com.sc_fw);
        assert(g_active_dma.empty());
    }

    for (auto &kv : g_fw_store)
        delete kv.second;
    g_fw_store.clear();
    printf("iwx_boot_sequence_sim: %zu real-hardware & multi-NIC boot sequences passed (ASan/UBSan)\n",
           get_scenarios().size());
    return 0;
}
"""

pnvm_c_arr = (
    "static const uint8_t kRealTyPnvmZlib[] = {"
    + ", ".join(f"0x{b:02x}" for b in pnvm_compressed)
    + "};\n"
)

scen_lines = ["static std::vector<SimScenario> get_scenarios() {", "    return {"]
for s in trace_fixture["scenarios"]:
    fam = "IWX_DEVICE_FAMILY_AX210" if s["device_family"] == "AX210" else "IWX_DEVICE_FAMILY_22000"
    sku = s["sku_id"]
    scen_lines.append(
        f'        {{"{s["name"]}", {fam}, {int(s["hw_rev"], 16)}, {int(s["hw_rf_id"], 16)}, '
        f'"{s["cfg_fwname"]}", "{s["expected_loaded_fw"]}", '
        f'{{{int(sku[0], 16)}U, {int(sku[1], 16)}U, {int(sku[2], 16)}U}}, '
        f'{"true" if s["provide_pnvm"] else "false"}, "{s["expected_pnvm_file"]}", '
        f'{int(s["expected_pnvm_rawsize"])}, {int(s["expected_pnvm_version"], 16)}U, '
        f'{int(s["pnvm_notif_status"], 16)}U, '
        f'{"true" if s["fail_77_init_complete"] else "false"}, '
        f'{"true" if s["expect_pnvm_doorbell_on_first_try"] else "false"}, '
        f'{"true" if s["expect_lazy_phy0"] else "false"}, '
        f'{"true" if s["lar_enabled"] else "false"}}},'
    )
scen_lines.extend(["    };", "}"])

src = (
    program.replace("// REVERSE_STRCHR_HERE", reverse_strchr_fn)
    .replace("// MAC_ABI_HERE", mac_abi_block)
    .replace("// IWX_FNS_HERE", iwx_fns)
    .replace("// PNVM_BLOB_HERE", pnvm_c_arr)
    .replace("// SCENARIOS_HERE", "\n".join(scen_lines))
)

with tempfile.TemporaryDirectory(prefix="iwx-boot-sim-") as d:
    cpp = Path(d) / "sim.cpp"
    exe = Path(d) / "sim"
    cpp.write_text(src)
    subprocess.run(
        [
            "xcrun",
            "clang++",
            "-std=c++17",
            "-fsanitize=address,undefined",
            f'-DFW_DIR="{root / "itlwm/firmware"}"',
            str(cpp),
            "-lz",
            "-o",
            str(exe),
        ],
        check=True,
    )
    subprocess.run([str(exe)], check=True)
