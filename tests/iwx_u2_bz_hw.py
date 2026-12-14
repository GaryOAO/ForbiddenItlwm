#!/usr/bin/env python3
"""Verify Stage U2-5E: BZ / SoSnj / Ma hardware, CSR, PRPH, MAC-address, CRF/CNV, and error-log abstractions gated on sc_device_family."""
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


# Include static helpers referenced by 5E functions
umac_offs_fn = extract_fn(iwx_src, "static uint32_t iwx_umac_prph_offs(")
flip_hw_fn = extract_fn(iwx_src, "static void iwx_flip_hw_address(")

iwx_fns = "\n\n".join([
    umac_offs_fn,
    flip_hw_fn,
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_prph_addr_mask("),
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_read_prph_unlocked("),
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_read_prph("),
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_read_umac_prph_unlocked("),
    extract_fn(iwx_src, "uint32_t ItlIwx::\niwx_read_umac_prph("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_write_prph_unlocked("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_write_umac_prph_unlocked("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_write_umac_prph("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_write_prph("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_nic_lock("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_nic_assert_locked("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_nic_unlock("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_apm_init("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_apm_stop("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_sw_reset("),
    extract_fn(iwx_src, "int ItlIwx::\niwx_set_mac_addr_from_csr("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_nic_umac_error("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_nic_error("),
    extract_fn(iwx_src, "void ItlIwx::\niwx_get_crf_id("),
])

program = r"""
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

#define htole32(x) ((uint32_t)(x))
#define nitems(_a) (sizeof((_a)) / sizeof((_a)[0]))
#define XYLog(...) do {} while (0)
#define DPRINTF(x) do {} while (0)
#define DEVNAME(sc) "iwx0"
#define DELAY(us) do {} while (0)
#define IWX_BARRIER_READ_WRITE(sc) do {} while (0)
#define IWX_BARRIER_WRITE(sc) do {} while (0)
#define panic(...) assert(0)
typedef uint8_t u8;

enum {
    IWX_DEVICE_FAMILY_22000 = 1,
    IWX_DEVICE_FAMILY_AX210 = 2,
    IWX_DEVICE_FAMILY_BZ = 3,
    GEN3_UMAC_PRPH_OFFSET = 0x300000,

    IWX_SILICON_A_STEP = 0,
    IWX_SILICON_B_STEP = 1,
    IWX_CFG_MAC_TYPE_BZ = 0x46,
    IWX_CFG_MAC_TYPE_BZ_W = 0x4B,

    IWX_CSR_GP_CNTRL = 0x024,
    IWX_CSR_RESET = 0x020,
    IWX_CSR_GIO_CHICKEN_BITS = 0x100,
    IWX_CSR_DBG_HPET_MEM_REG = 0x240,
    IWX_CSR_HW_IF_CONFIG_REG = 0x000,
    IWX_CSR_DBG_LINK_PWR_MGMT_REG = 0x250,

    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY = 0x00000001,
    IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE = 0x00000004,
    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ = 0x00000008,
    IWX_CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP = 0x00000010,
    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_INIT = 1 << 6,
    IWX_CSR_GP_CNTRL_REG_FLAG_MAC_STATUS = 1 << 20,
    IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ = 1 << 21,
    IWX_CSR_GP_CNTRL_REG_VAL_MAC_ACCESS_EN = 0x00000001,
    IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_STATUS = 1 << 28,
    IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_REQ = 1 << 29,
    IWX_CSR_GP_CNTRL_REG_FLAG_SW_RESET = 1U << 31,

    IWX_CSR_RESET_REG_FLAG_SW_RESET = 1 << 7,
    IWX_CSR_RESET_REG_FLAG_STOP_MASTER = 1 << 9,
    IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED = 1 << 8,
    IWX_CSR_RESET_LINK_PWR_MGMT_DISABLED = 1U << 31,
    IWX_CSR_GIO_CHICKEN_BITS_REG_BIT_L1A_NO_L0S_RX = 1 << 23,
    IWX_CSR_DBG_HPET_MEM_REG_VAL = 0xffff0000,
    IWX_CSR_HW_IF_CONFIG_REG_BIT_HAP_WAKE_L1A = 1 << 19,
    IWX_CSR_HW_IF_CONFIG_REG_PREPARE = 1 << 27,
    IWX_CSR_HW_IF_CONFIG_REG_ENABLE_PME = 1 << 28,

    IWX_HBUS_TARG_PRPH_WADDR = 0x444,
    IWX_HBUS_TARG_PRPH_RADDR = 0x448,
    IWX_HBUS_TARG_PRPH_WDAT = 0x44c,
    IWX_HBUS_TARG_PRPH_RDAT = 0x450,

    IWX_WFPM_CTRL_REG = 0xa03030,
    IWX_WFPM_AUX_CTL_AUX_IF_MAC_OWNER_MSK = 0x08000000,
    IWX_SD_REG_VER = 0x00a29600,
    IWX_SD_REG_VER_GEN2 = 0x00a2b800,
    IWX_CNVI_AUX_MISC_CHIP = 0xa200b0,
    IWX_CNVI_AUX_MISC_CHIP_PROD_TYPE_BZ_U = 0x930,

    IWX_CSR_ADDR_BASE = 0x380,
    IWX_CSR_ADDR_BASE_BZ = 0x30,
    ERROR_START_OFFSET = 1,
    ERROR_ELEM_SIZE = 4,
};

#define CSR_HW_REV_TYPE(v) (((v) & 0x000fff0) >> 4)
#define IWX_CNVI_AUX_MISC_CHIP_MAC_STEP(_val) (((_val) & 0xf000000) >> 24)
#define IWX_CNVI_AUX_MISC_CHIP_PROD_TYPE(_val) ((_val) & 0xfff)
#define IWX_CSR_MAC_ADDR0_OTP_AT(_b) ((_b) + 0x00)
#define IWX_CSR_MAC_ADDR1_OTP_AT(_b) ((_b) + 0x04)
#define IWX_CSR_MAC_ADDR0_STRAP_AT(_b) ((_b) + 0x08)
#define IWX_CSR_MAC_ADDR1_STRAP_AT(_b) ((_b) + 0x0c)

struct iwx_umac_error_event_table { uint32_t valid, error_id, blink1, blink2, ilink1, ilink2, data1, data2, data3, umac_major, umac_minor, frame_pointer, stack_pointer, cmd_header, nic_isr_pref; };
struct iwx_error_event_table { uint32_t valid, error_id, trm_hw_status0, trm_hw_status1, blink2, ilink1, ilink2, data1, data2, data3, bcon_time, tsf_low, tsf_hi, gp1, gp2, fw_rev_type, major, minor, hw_ver, brd_ver, hcmd, isr0, isr1, isr2, isr3, isr4, last_cmd_id, wait_event, l2p_control, l2p_duration, l2p_mhvalid, l2p_addr_match, lmpm_pmg_sel, u_timestamp, flow_handler; };
struct iwx_nvm_data { uint8_t hw_addr[6]; };
struct iwx_softc {
    int sc_device_family = IWX_DEVICE_FAMILY_22000;
    int sc_umac_prph_offset = 0;
    uint32_t mac_addr_from_csr = 0;
    int sc_nic_locks = 0;
    uint32_t sc_hw_rev = 0;
    uint32_t sc_hw_crf_id = 0;
    uint32_t sc_hw_cnv_id = 0;
    uint32_t sc_flags = 0;
    int sc_generation = 1;
    struct {
        uint32_t uc_lmac_error_event_table[2] = {};
        uint32_t uc_umac_error_event_table = 0;
    } sc_uc;
    std::map<uint32_t, uint32_t> regs;
    std::map<uint32_t, uint32_t> prph;
    std::vector<uint32_t> mem_reads;
};

static uint32_t IWX_READ(struct iwx_softc *sc, uint32_t reg) {
    if (reg == IWX_HBUS_TARG_PRPH_RDAT) {
        uint32_t raddr = sc->regs[IWX_HBUS_TARG_PRPH_RADDR] & 0x00ffffff;
        return sc->prph[raddr];
    }
    return sc->regs[reg];
}
static void IWX_WRITE(struct iwx_softc *sc, uint32_t reg, uint32_t val) {
    sc->regs[reg] = val;
    if (reg == IWX_HBUS_TARG_PRPH_WDAT) {
        uint32_t waddr = sc->regs[IWX_HBUS_TARG_PRPH_WADDR] & 0x00ffffff;
        sc->prph[waddr] = val;
    }
}
static void IWX_SETBITS(struct iwx_softc *sc, uint32_t reg, uint32_t val) { sc->regs[reg] |= val; }
static void IWX_CLRBITS(struct iwx_softc *sc, uint32_t reg, uint32_t val) { sc->regs[reg] &= ~val; }

static bool itlFwCrashRec = false;
static unsigned itlFwCrashCount = 0;
struct ItlFwCrashRecord {
    uint64_t upUS;
    int g;
    uint32_t valid, id, trm0, trm1, blink2, ilink1, ilink2, d1, d2, d3, last_cmd, hcmd, gp2;
    uint32_t uvalid, uid, ublink1, ublink2, uilink1, uilink2, ud1, ud2, ud3, ucmd;
    uint8_t histCount;
    uint32_t histCode[1], histMsBefore[1], histLen[1];
};
static ItlFwCrashRecord itlFwCrashRecords[4] = {};
static uint64_t itlFwRawUS = 0;
static uint8_t itlFwRawUmacCount = 0, itlFwRawLmacCount = 0;
static uint32_t itlFwRawUmac[1] = {}, itlFwRawLmac[1] = {};
static const unsigned kItlFwRawUmacWords = 1, kItlFwRawLmacWords = 1, kItlFwCmdHist = 1;
static uint32_t itlFwCmdHistNext = 0, itlFwCmdHistCode[1] = {}, itlFwCmdHistLen[1] = {};
static uint64_t itlFwCmdHistUS[1] = {};
static uint64_t awdlUptimeUS() { return 0; }

struct ItlIwx {
    bool allow_mac_status = true;
    bool valid_mac = true;
    int poll_count = 0;

    int iwx_poll_bit(struct iwx_softc *sc, int reg, uint32_t bits, uint32_t mask, int) {
        ++poll_count;
        if (reg == IWX_CSR_GP_CNTRL) {
            if ((mask & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_STATUS) && allow_mac_status)
                sc->regs[IWX_CSR_GP_CNTRL] |= IWX_CSR_GP_CNTRL_REG_FLAG_MAC_STATUS;
            if (mask & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY)
                sc->regs[IWX_CSR_GP_CNTRL] |= IWX_CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY;
            if (mask & IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_STATUS)
                sc->regs[IWX_CSR_GP_CNTRL] |= IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_STATUS;
        } else if (reg == IWX_CSR_RESET && (mask & IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED)) {
            sc->regs[IWX_CSR_RESET] |= IWX_CSR_RESET_REG_FLAG_MASTER_DISABLED;
        }
        return (sc->regs[reg] & mask) == (bits & mask);
    }
    void iwx_apm_config(struct iwx_softc *) {}
    int iwx_is_valid_mac_addr(const uint8_t *) { return valid_mac ? 1 : 0; }
    int iwx_read_mem(struct iwx_softc *sc, uint32_t addr, void *buf, int dwords) {
        sc->mem_reads.push_back(addr);
        memset(buf, 0, (size_t)dwords * sizeof(uint32_t));
        return 0;
    }
    const char *iwx_desc_lookup(uint32_t) { return "OK"; }

    uint32_t iwx_prph_addr_mask(struct iwx_softc *);
    uint32_t iwx_read_prph_unlocked(struct iwx_softc *, uint32_t);
    uint32_t iwx_read_prph(struct iwx_softc *, uint32_t);
    uint32_t iwx_read_umac_prph_unlocked(struct iwx_softc *, uint32_t);
    uint32_t iwx_read_umac_prph(struct iwx_softc *, uint32_t);
    void iwx_write_prph_unlocked(struct iwx_softc *, uint32_t, uint32_t);
    void iwx_write_umac_prph_unlocked(struct iwx_softc *, uint32_t, uint32_t);
    void iwx_write_umac_prph(struct iwx_softc *, uint32_t, uint32_t);
    void iwx_write_prph(struct iwx_softc *, uint32_t, uint32_t);
    int iwx_nic_lock(struct iwx_softc *);
    void iwx_nic_assert_locked(struct iwx_softc *);
    void iwx_nic_unlock(struct iwx_softc *);
    int iwx_apm_init(struct iwx_softc *);
    void iwx_apm_stop(struct iwx_softc *);
    void iwx_sw_reset(struct iwx_softc *);
    int iwx_set_mac_addr_from_csr(struct iwx_softc *, struct iwx_nvm_data *);
    void iwx_nic_umac_error(struct iwx_softc *);
    void iwx_nic_error(struct iwx_softc *);
    void iwx_get_crf_id(struct iwx_softc *);
};
"""

program += "\n" + iwx_fns + r"""

static void test_pre_bz_preserved() {
    ItlIwx drv;
    struct iwx_softc sc{};
    sc.sc_device_family = IWX_DEVICE_FAMILY_22000;
    assert(drv.iwx_prph_addr_mask(&sc) == 0x000fffff);

    drv.iwx_sw_reset(&sc);
    assert((sc.regs[IWX_CSR_RESET] & IWX_CSR_RESET_REG_FLAG_SW_RESET) != 0);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_SW_RESET) == 0);

    assert(drv.iwx_apm_init(&sc) == 0);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_INIT_DONE) != 0);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_INIT) == 0);

    assert(drv.iwx_nic_lock(&sc) == 1);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ) != 0);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ) == 0);
    drv.iwx_nic_unlock(&sc);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ) == 0);

    drv.iwx_apm_stop(&sc);
    assert((sc.regs[IWX_CSR_RESET] & IWX_CSR_RESET_REG_FLAG_STOP_MASTER) != 0);

    // Pre-BZ MAC CSR base = 0x380
    sc.regs[0x388] = 0x11223344; sc.regs[0x38c] = 0x00005566;
    struct iwx_nvm_data nvm{};
    assert(drv.iwx_set_mac_addr_from_csr(&sc, &nvm) == 0);
    assert(nvm.hw_addr[0] == 0x11 && nvm.hw_addr[4] == 0x55 && nvm.hw_addr[5] == 0x66);

    // Pre-BZ rejects error base < 0x400000
    sc.sc_uc.uc_lmac_error_event_table[0] = 0xD0000;
    sc.sc_uc.uc_umac_error_event_table = 0xD0000;
    drv.iwx_nic_error(&sc);
    drv.iwx_nic_umac_error(&sc);
    assert(sc.mem_reads.empty());
}

static void test_bz_hardware_paths() {
    ItlIwx drv;
    struct iwx_softc sc{};
    sc.sc_device_family = IWX_DEVICE_FAMILY_BZ;
    sc.sc_umac_prph_offset = 0x300000;
    sc.mac_addr_from_csr = IWX_CSR_ADDR_BASE_BZ;
    assert(drv.iwx_prph_addr_mask(&sc) == 0x00ffffff);

    drv.iwx_sw_reset(&sc);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_SW_RESET) != 0);
    assert((sc.regs[IWX_CSR_RESET] & IWX_CSR_RESET_REG_FLAG_SW_RESET) == 0);

    assert(drv.iwx_apm_init(&sc) == 0);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_INIT) != 0);

    assert(drv.iwx_nic_lock(&sc) == 1);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ) != 0);
    drv.iwx_nic_unlock(&sc);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_BZ_MAC_ACCESS_REQ) == 0);

    // UMAC PRPH offset applied unlocked
    drv.iwx_write_umac_prph_unlocked(&sc, 0x1234, 0xdeadbeef);
    assert(sc.prph[0x301234] == 0xdeadbeef);
    assert(drv.iwx_read_umac_prph_unlocked(&sc, 0x1234) == 0xdeadbeef);

    // BZ CRF/CNV probe + BZ-U A-step -> B-step
    sc.sc_hw_rev = (IWX_CFG_MAC_TYPE_BZ << 4);
    sc.prph[IWX_SD_REG_VER_GEN2 & 0x00ffffff] = 0x11112222;
    sc.prph[IWX_CNVI_AUX_MISC_CHIP & 0x00ffffff] = IWX_CNVI_AUX_MISC_CHIP_PROD_TYPE_BZ_U; // step 0 -> promoted to 1
    drv.iwx_get_crf_id(&sc);
    assert(sc.sc_hw_crf_id == 0x11112222);
    assert((sc.sc_hw_rev & 0xf) == IWX_SILICON_B_STEP);

    // BZ MAC CSR base = 0x30 (STRAP invalid -> OTP fallback)
    sc.regs[0x38] = 0xaabbccdd; sc.regs[0x3c] = 0x0000eeff;
    sc.regs[0x30] = 0x02112233; sc.regs[0x34] = 0x00004455;
    drv.valid_mac = false;
    struct iwx_nvm_data nvm{};
    assert(drv.iwx_set_mac_addr_from_csr(&sc, &nvm) == 0);
    assert(nvm.hw_addr[0] == 0x02 && nvm.hw_addr[4] == 0x44 && nvm.hw_addr[5] == 0x55);

    drv.iwx_apm_stop(&sc);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_REQ) != 0);
    assert((sc.regs[IWX_CSR_GP_CNTRL] & IWX_CSR_GP_CNTRL_REG_FLAG_MAC_INIT) == 0);

    // BZ accepts 0xD0000 error pointer base
    sc.sc_uc.uc_lmac_error_event_table[0] = 0xD0000;
    sc.sc_uc.uc_umac_error_event_table = 0xD1000;
    drv.iwx_nic_error(&sc);
    drv.iwx_nic_umac_error(&sc);
    assert(sc.mem_reads.size() == 2 && sc.mem_reads[0] == 0xD0000 && sc.mem_reads[1] == 0xD1000);
}

int main() {
    test_pre_bz_preserved();
    test_bz_hardware_paths();
    printf("iwx_u2_bz_hw: ok\n");
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="iwx-u2-5e-") as tmpdir:
    src = Path(tmpdir) / "test.cpp"
    exe = Path(tmpdir) / "test"
    src.write_text(program)
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra", "-Wno-unused-parameter",
         "-fsanitize=address,undefined", str(src), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe)], check=True)
