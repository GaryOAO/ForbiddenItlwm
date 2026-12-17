#!/usr/bin/env python3
"""Verify discrete AX210 (0x2725) SOC/LTR configuration, integrated ltr_delay bit-shift, and HW TX diag counters."""
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
iwx_src = (ROOT / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
reg_src = (ROOT / "itlwm/hal_iwx/if_iwxreg.h").read_text()


def extract_fn(src: str, sig: str) -> str:
    start = src.index(sig)
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
    raise AssertionError(f"unterminated function {sig}")


# Static source checks for the PCI device table and trans_cfg structs.
assert re.search(
    r"const struct iwl_cfg_trans_params iwl_ty_trans_cfg\s*=\s*\{[^}]*\.device_family\s*=\s*IWX_DEVICE_FAMILY_AX210"
    r"[^}]*\.integrated\s*=\s*0[^}]*\.xtal_latency\s*=\s*500[^}]*\.ltr_delay\s*=\s*IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE",
    iwx_src,
    re.S,
), "iwl_ty_trans_cfg must configure discrete AX210 with integrated=0, xtal_latency=500, ltr_delay=NONE"

assert re.search(
    r"IWL_PCI_DEVICE\(\s*0x2725\s*,\s*PCI_ANY_ID\s*,\s*iwl_ty_trans_cfg\s*\)",
    iwx_src,
), "0x2725 (discrete AX210) must use iwl_ty_trans_cfg"

# The old legacy override matched 0x42 as "SNJ" (0x42 is TY) and forced iwl_so_trans_cfg on every AX210.
assert "sc->sc_cfg_params = &iwl_so_trans_cfg" not in iwx_src
assert "IWL_CFG_MAC_TYPE_SNJ)\n        sc->sc_cfg_params" not in iwx_src

assert re.search(
    r"const struct iwl_cfg_trans_params iwl_so_long_latency_trans_cfg\s*=\s*\{[^}]*\.integrated\s*=\s*1"
    r"[^}]*\.low_latency_xtal\s*=\s*true[^}]*\.xtal_latency\s*=\s*12000"
    r"[^}]*\.ltr_delay\s*=\s*IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500",
    iwx_src,
    re.S,
), "iwl_so_long_latency_trans_cfg must set low_latency_xtal=true"

assert "#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_POS         2" in reg_src

set_ltr_fn = extract_fn(iwx_src, "void ItlIwx::\niwx_set_ltr(")
send_soc_fn = extract_fn(iwx_src, "int ItlIwx::\niwx_send_soc_conf(")

HARNESS = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#define DEVNAME(sc) "iwx0"
#define XYLog(...) do {} while (0)
#define htole32(x) (uint32_t)(x)
#define le32toh(x) (uint32_t)(x)
#define __packed __attribute__((packed))

static inline uint32_t u32_encode_bits(uint32_t v, uint32_t mask) {
    return (v << __builtin_ctz(mask)) & mask;
}

enum {
    IWX_DEVICE_FAMILY_22000 = 4,
    IWX_DEVICE_FAMILY_AX210 = 5,
};

#define IWX_CSR_LTR_LONG_VAL_AD                    0x000000D4
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_REQ       0x80000000U
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_SCALE     0x1c000000U
#define IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_VAL       0x03ff0000U
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_REQ          0x00008000U
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_SCALE        0x00001c00U
#define IWX_CSR_LTR_LONG_VAL_AD_SNOOP_VAL          0x000003ffU
#define IWX_CSR_LTR_LONG_VAL_AD_SCALE_USEC         2

#define IWX_HPM_MAC_LTR_CSR                        0xA0348C
#define IWX_HPM_MAC_LRT_ENABLE_ALL                 0x0F
#define IWX_HPM_UMAC_LTR                           0xA03480

#define IWX_SOC_CONFIG_CMD_FLAGS_DISCRETE          (1U << 0)
#define IWX_SOC_CONFIG_CMD_FLAGS_LOW_LATENCY       (1U << 1)
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_POS          2
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_MASK         0xcU
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE         0
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_200          1
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500         2
#define IWX_SOC_FLAGS_LTR_APPLY_DELAY_1820         3

#define IWX_LONG_GROUP                             0x1
#define IWX_SYSTEM_GROUP                           0x2
#define IWX_SCAN_REQ_UMAC                          0x0d
#define IWX_SOC_CONFIGURATION_CMD                  0x01
#define IWX_FW_CMD_VER_UNKNOWN                     0x99

struct iwx_soc_configuration_cmd {
    uint32_t flags;
    uint32_t latency;
} __packed;

struct iwx_diag_stats {
    uint32_t ltr_csr_writes = 0;
    uint32_t soc_conf_flags = 0;
    uint32_t soc_conf_latency = 0;
};

struct iwx_softc {
    int sc_device_family = IWX_DEVICE_FAMILY_AX210;
    int sc_integrated = 0;
    int sc_ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE;
    bool sc_low_latency_xtal = false;
    int sc_xtal_latency = 0;
    iwx_diag_stats sc_diag;
};

struct RegWrite { uint32_t reg; uint32_t val; };
static std::vector<RegWrite> g_csr_writes;
static std::vector<RegWrite> g_prph_writes;
static uint32_t g_last_cmd_id = 0;
static iwx_soc_configuration_cmd g_last_soc_cmd = {};
static uint8_t g_scan_cmd_ver = 15;

static void IWX_WRITE(struct iwx_softc *, uint32_t reg, uint32_t val) {
    g_csr_writes.push_back({reg, val});
}

static uint32_t iwx_cmd_id(uint8_t opcode, uint8_t groupid, uint8_t version) {
    return (uint32_t)opcode | ((uint32_t)groupid << 8) | ((uint32_t)version << 16);
}

class ItlIwx {
public:
    bool iwx_nic_lock(struct iwx_softc *) { return true; }
    void iwx_nic_unlock(struct iwx_softc *) {}
    void iwx_write_prph(struct iwx_softc *, uint32_t reg, uint32_t val) {
        g_prph_writes.push_back({reg, val});
    }
    uint8_t iwx_lookup_cmd_ver(struct iwx_softc *, uint8_t group, uint8_t cmd) {
        if (group == IWX_LONG_GROUP && cmd == IWX_SCAN_REQ_UMAC)
            return g_scan_cmd_ver;
        return IWX_FW_CMD_VER_UNKNOWN;
    }
    int iwx_send_cmd_pdu(struct iwx_softc *, uint32_t id, uint32_t, uint16_t len, const void *data) {
        g_last_cmd_id = id;
        assert(len == sizeof(iwx_soc_configuration_cmd));
        memcpy(&g_last_soc_cmd, data, sizeof(g_last_soc_cmd));
        return 0;
    }

    void iwx_set_ltr(struct iwx_softc *sc);
    int iwx_send_soc_conf(struct iwx_softc *sc);
};

// FUNCTIONS

int main() {
    ItlIwx drv;

    // 1. Discrete AX210 (0x2725 / iwl_ty_trans_cfg): writes CSR_LTR_LONG_VAL_AD and sends DISCRETE (0x1).
    {
        g_csr_writes.clear();
        g_prph_writes.clear();
        iwx_softc sc{};
        sc.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        sc.sc_integrated = 0;
        sc.sc_xtal_latency = 500;
        sc.sc_ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_NONE;

        drv.iwx_set_ltr(&sc);
        assert(g_csr_writes.size() == 1);
        assert(g_csr_writes[0].reg == IWX_CSR_LTR_LONG_VAL_AD);
        assert((g_csr_writes[0].val & IWX_CSR_LTR_LONG_VAL_AD_SNOOP_VAL) == 250);
        assert((g_csr_writes[0].val & IWX_CSR_LTR_LONG_VAL_AD_SNOOP_REQ) != 0);
        assert((g_csr_writes[0].val & IWX_CSR_LTR_LONG_VAL_AD_NO_SNOOP_REQ) != 0);
        assert(g_prph_writes.empty());
        assert(sc.sc_diag.ltr_csr_writes == 1);

        assert(drv.iwx_send_soc_conf(&sc) == 0);
        assert(g_last_cmd_id == iwx_cmd_id(IWX_SOC_CONFIGURATION_CMD, IWX_SYSTEM_GROUP, 0));
        assert(g_last_soc_cmd.flags == IWX_SOC_CONFIG_CMD_FLAGS_DISCRETE);
        assert(g_last_soc_cmd.latency == 500);
        assert(sc.sc_diag.soc_conf_flags == 0x1 && sc.sc_diag.soc_conf_latency == 500);
    }

    // 2. Integrated AX211 (iwl_so_trans_cfg): skips CSR_LTR_LONG_VAL_AD, encodes DELAY_200 at bits [3:2] -> 0x4.
    {
        g_csr_writes.clear();
        g_prph_writes.clear();
        iwx_softc sc{};
        sc.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        sc.sc_integrated = 1;
        sc.sc_xtal_latency = 500;
        sc.sc_ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_200;

        drv.iwx_set_ltr(&sc);
        assert(g_csr_writes.empty() && g_prph_writes.empty());
        assert(sc.sc_diag.ltr_csr_writes == 0);

        assert(drv.iwx_send_soc_conf(&sc) == 0);
        assert(g_last_soc_cmd.flags == (1U << 2)); // 0x4 (previously broken: 1 & 0xc == 0!)
        assert(g_last_soc_cmd.latency == 500);
    }

    // 3. Integrated So long-latency (0x51F0/0x7A70): DELAY_2500 -> 0x8 + LOW_LATENCY -> 0x2 = 0xa.
    {
        iwx_softc sc{};
        sc.sc_device_family = IWX_DEVICE_FAMILY_AX210;
        sc.sc_integrated = 1;
        sc.sc_low_latency_xtal = true;
        sc.sc_xtal_latency = 12000;
        sc.sc_ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_2500;
        g_scan_cmd_ver = 15;

        assert(drv.iwx_send_soc_conf(&sc) == 0);
        assert(g_last_soc_cmd.flags == ((2U << 2) | IWX_SOC_CONFIG_CMD_FLAGS_LOW_LATENCY)); // 0xa
        assert(g_last_soc_cmd.latency == 12000);
    }

    // 4. Integrated 22000 medium-latency (Qu): writes HPM PRPH LTR regs, encodes DELAY_1820 -> 0xc.
    {
        g_csr_writes.clear();
        g_prph_writes.clear();
        iwx_softc sc{};
        sc.sc_device_family = IWX_DEVICE_FAMILY_22000;
        sc.sc_integrated = 1;
        sc.sc_xtal_latency = 1820;
        sc.sc_ltr_delay = IWX_SOC_FLAGS_LTR_APPLY_DELAY_1820;

        drv.iwx_set_ltr(&sc);
        assert(g_csr_writes.empty());
        assert(g_prph_writes.size() == 2);
        assert(g_prph_writes[0].reg == IWX_HPM_MAC_LTR_CSR && g_prph_writes[0].val == IWX_HPM_MAC_LRT_ENABLE_ALL);
        assert(g_prph_writes[1].reg == IWX_HPM_UMAC_LTR);
        assert(sc.sc_diag.ltr_csr_writes == 1);

        assert(drv.iwx_send_soc_conf(&sc) == 0);
        assert(g_last_soc_cmd.flags == (3U << 2)); // 0xc (previously broken: 3 & 0xc == 0!)
        assert(g_last_soc_cmd.latency == 1820);
    }

    printf("iwx_soc_ltr_diag: passed (discrete AX210 LTR+DISCRETE, integrated ltr_delay bit-shift, 22000 PRPH LTR)\n");
    return 0;
}
"""

code = HARNESS.replace("// FUNCTIONS", set_ltr_fn + "\n\n" + send_soc_fn)

with tempfile.TemporaryDirectory(prefix="iwx-soc-ltr-diag-") as td:
    cpp = Path(td) / "test.cpp"
    exe = Path(td) / "test"
    cpp.write_text(code)
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra",
         "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
         str(cpp), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe)], check=True)
