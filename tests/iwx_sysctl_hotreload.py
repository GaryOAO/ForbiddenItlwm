#!/usr/bin/env python3
"""Verify the debug hot-reload hooks: kern.itlwm_iwx_api68 / kern.itlwm_ps sysctls and the reload cleanup."""
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
iwx_src = (ROOT / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
hpp_src = (ROOT / "itlwm/hal_iwx/ItlIwx.hpp").read_text()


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


# --- static source checks ---------------------------------------------------
assert "SYSCTL_PROC(_kern, OID_AUTO, itlwm_iwx_api68" in iwx_src
assert "SYSCTL_PROC(_kern, OID_AUTO, itlwm_ps" in iwx_src
assert "itlwmIwxApi68SysctlHandler" in iwx_src and "itlwmPsSysctlHandler" in iwx_src
assert "SYSCTL_INT(_kern, OID_AUTO, itlwm_iwx_api68" not in iwx_src

api_h = extract_fn(iwx_src, "itlwmIwxApi68SysctlHandler(")
ps_h = extract_fn(iwx_src, "itlwmPsSysctlHandler(")
for fn in (api_h, ps_h):
    assert "sysctl_handle_int(oidp, &val, 0, req)" in fn
    assert "req->newptr == 0" in fn
    assert "return EINVAL" in fn
assert "val != 0 && val != 1" in api_h
assert "that->itlSysctlReloadFirmware();" in api_h
assert "val < -1 || val > 3" in ps_h
assert "itlPsBootMode = val;" in ps_h and "itlPsLevel = val < 0 ? 3 : val;" in ps_h
assert "that->setPowerSaveMode(val != 0);" in ps_h

attach_fn = extract_fn(iwx_src, "ItlIwx::attach(IOPCIDevice *device)")
assert "itlIwxSysctlInstance = this;" in attach_fn
assert "itlwmPsSysctlRegister(&psSysctlHeld);" in attach_fn
detach_fn = extract_fn(iwx_src, "void ItlIwx::\ndetach(IOPCIDevice *device)")
assert "itlIwxSysctlInstance = nullptr;" in detach_fn
assert "itlFwReloadPending = false;" in detach_fn
assert "itlwmPsSysctlUnregister(&psSysctlHeld);" in detach_fn
assert "bool psSysctlHeld = false;" in hpp_src

gated = extract_fn(iwx_src, "void ItlIwx::\nitlSysctlReloadFirmwareGated()")
assert "if (!sc->attached)" in gated
assert "IWX_UCODE_TLV_CAPA_MLD_API_SUPPORT" in gated
assert "if (loaded77 == !want68)" in gated
assert "sc->sc_force_api68 = false;" in gated
assert "itlFwReloadPending = true;" in gated
assert "task_add(systq, &sc->init_task);" in gated

init_task = extract_fn(iwx_src, "void ItlIwx::\niwx_init_task(")
assert "if (itlFwReloadPending)" in init_task
assert "that->itlFwReloadApply();" in init_task
# The reload cleanup runs after the fault was accounted and before the halt check.
assert init_task.index("itlFwReloadApply();") < init_task.index("if (itlFwDegrade.halted && (ifp->if_flags & IFF_UP))")

apply_fn = extract_fn(iwx_src, "void ItlIwx::\nitlFwReloadApply()")
assert "sc->sc_fw.fw_status = IWX_FW_STATUS_NONE;" in apply_fn
assert "itlFwDegrade = ItlAWDL::FwDegradePolicy{};" in apply_fn
assert "itlTxStalls = 0;" in apply_fn and "itlTxAggPolicyRefusals = 0;" in apply_fn

# --- compile and run the extracted reload cleanup against a mock -------------
HARNESS = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#define XYLog(...) do { } while (0)
#define DEVNAME(sc) "iwx0"
#define IWX_FW_STATUS_NONE 0
#define IWX_FW_STATUS_DONE 2
#define IWX_MAX_QUEUES 31
#define __packed __attribute__((packed))
#include <ItlFwDegrade.hpp>

int itlwmIwxApi68 = 0;

struct ItlTxStall { uint64_t atUS, pendingSinceUS, lastProgressUS; int qid, tid, queued; uint8_t kind; };
constexpr int kItlTxTracked = IWX_MAX_QUEUES + 1;
static uint64_t itlTxPendingSinceUS[kItlTxTracked];
static uint64_t itlTxLastProgressUS[kItlTxTracked];
static uint32_t itlTxResponses[kItlTxTracked], itlTxBaNotifs[kItlTxTracked], itlTxFreed[kItlTxTracked];
static uint16_t itlTxLastStatus[kItlTxTracked];
static ItlAWDL::FwDegradePolicy itlFwDegrade;
static uint64_t itlTxAggLastStartUS;
static uint32_t itlTxAggReuses, itlTxAggPauseRefusals, itlTxAggPolicyRefusals, itlTxStalls;
static uint32_t itlTxIdleExpiries;
static int itlTxIdleExpiryQueue = -1;
static ItlTxStall itlTxLastStall;

struct iwx_fw_info { int fw_status; };
struct iwx_dma_info { int dummy; };
struct iwx_softc {
    iwx_fw_info sc_fw;
    iwx_dma_info iml_dma;
    char sc_fwver[32];
    uint32_t sc_capaflags, sc_capa_max_probe_len, sc_capa_n_scan_channels, sc_capa_num_stations;
    uint8_t sc_ucode_api[8], sc_enabled_capa[8];
    uint8_t cmd_versions[64];
    int n_cmd_versions;
    int sc_init_complete;
};

static int g_fw_freed, g_pnvm_freed, g_dma_freed, g_paging_freed;

struct ItlIwx {
    iwx_softc com;
    void iwx_fw_info_free(iwx_fw_info *) { ++g_fw_freed; }
    void iwx_pnvm_free_dma(iwx_softc *) { ++g_pnvm_freed; }
    void iwx_dma_contig_free(iwx_dma_info *) { ++g_dma_freed; }
    void iwx_ctxt_info_free_paging(iwx_softc *) { ++g_paging_freed; }
    void itlFwReloadApply();
};

// FUNCTIONS

int main() {
    ItlIwx drv;
    iwx_softc &sc = drv.com;
    sc.sc_fw.fw_status = IWX_FW_STATUS_DONE;
    memset(sc.sc_fwver, 'x', sizeof(sc.sc_fwver));
    sc.sc_capaflags = 7; sc.sc_capa_max_probe_len = 7; sc.sc_capa_n_scan_channels = 7;
    sc.sc_capa_num_stations = 7; sc.n_cmd_versions = 7; sc.sc_init_complete = 7;
    memset(sc.sc_ucode_api, 0xff, sizeof(sc.sc_ucode_api));
    memset(sc.sc_enabled_capa, 0xff, sizeof(sc.sc_enabled_capa));
    memset(sc.cmd_versions, 0xff, sizeof(sc.cmd_versions));
    itlFwDegrade.txAggOff = true;
    itlFwDegrade.halted = true;
    itlFwDegrade.faults = 9;
    itlFwDegrade.txAggStalls = 3;
    itlTxAggLastStartUS = 123;
    itlTxAggReuses = 4; itlTxAggPauseRefusals = 5; itlTxAggPolicyRefusals = 6;
    itlTxStalls = 2;
    itlTxIdleExpiries = 3;
    itlTxIdleExpiryQueue = 2;
    itlTxLastStall.qid = 1; itlTxLastStall.queued = 9;
    for (int i = 0; i < kItlTxTracked; ++i) {
        itlTxPendingSinceUS[i] = 1; itlTxLastProgressUS[i] = 1; itlTxResponses[i] = 1;
        itlTxBaNotifs[i] = 1; itlTxFreed[i] = 1; itlTxLastStatus[i] = 1;
    }
    drv.itlFwReloadApply();
    assert(sc.sc_fw.fw_status == IWX_FW_STATUS_NONE);
    assert(g_fw_freed == 1 && g_pnvm_freed == 1 && g_dma_freed == 1 && g_paging_freed == 1);
    assert(sc.sc_fwver[0] == 0 && sc.sc_fwver[31] == 0);
    assert(sc.sc_capaflags == 0 && sc.sc_capa_max_probe_len == 0 && sc.sc_capa_n_scan_channels == 0 &&
           sc.sc_capa_num_stations == 0 && sc.n_cmd_versions == 0 && sc.sc_init_complete == 0);
    for (unsigned i = 0; i < sizeof(sc.sc_ucode_api); ++i) {
        assert(sc.sc_ucode_api[i] == 0 && sc.sc_enabled_capa[i] == 0);
    }
    for (unsigned i = 0; i < sizeof(sc.cmd_versions); ++i) assert(sc.cmd_versions[i] == 0);
    assert(!itlFwDegrade.txAggOff && !itlFwDegrade.halted && itlFwDegrade.faults == 0 && itlFwDegrade.txAggStalls == 0);
    assert(itlTxAggLastStartUS == 0 && itlTxAggReuses == 0 && itlTxAggPauseRefusals == 0 &&
           itlTxAggPolicyRefusals == 0 && itlTxStalls == 0 && itlTxIdleExpiries == 0 &&
           itlTxIdleExpiryQueue == -1 && itlTxLastStall.queued == 0);
    for (int i = 0; i < kItlTxTracked; ++i) {
        assert(itlTxPendingSinceUS[i] == 0 && itlTxLastProgressUS[i] == 0 && itlTxResponses[i] == 0 &&
               itlTxBaNotifs[i] == 0 && itlTxFreed[i] == 0 && itlTxLastStatus[i] == 0);
    }
    // A second reload is harmless.
    drv.itlFwReloadApply();
    assert(g_fw_freed == 2);
    printf("iwx_sysctl_hotreload: passed (sysctl handlers, reload trigger, cleanup reset)\n");
    return 0;
}
"""

code = HARNESS.replace("// FUNCTIONS", apply_fn)

with tempfile.TemporaryDirectory(prefix="iwx-sysctl-hotreload-") as td:
    cpp = Path(td) / "test.cpp"
    exe = Path(td) / "test"
    cpp.write_text(code)
    subprocess.run(
        ["xcrun", "clang++", "-std=c++14", "-Wall", "-Wextra",
         "-I", str(ROOT / "include"),
         "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
         str(cpp), "-o", str(exe)],
        check=True,
    )
    subprocess.run([str(exe)], check=True)
