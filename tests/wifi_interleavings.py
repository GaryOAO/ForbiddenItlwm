#!/usr/bin/env python3
"""Extra host scenarios. Run all families before returning a failure."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CASES = Path(__file__).with_name("wifi_cases")
FIXTURES = {
    "scan": ("wcl_scan_join_recover", 32),
    "rx": ("iwx_m4_group_sync", 8),
    "key": ("iwx_key_recovery", 24),
    "awdl": ("awdl_shared_phy", 6),
    "link": (None, 100),
}


def source(root, family, fixture):
    cases = (CASES / (family + ".cpp.in")).read_text()
    if family == "link":
        wcl = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()
        start = wcl.index("void AirportItlwmSkywalkInterface::notifyWCLPortAuthorized(")
        notify = wcl[start : wcl.index("\n}", start) + 2]
        driver = (root / "ForbiddenItlwm/AirportItlwmV2.cpp").read_text()
        start = driver.index(
            "ic->ic_curmode == IEEE80211_MODE_11N", driver.index("::resolveLinkSpeed()")
        )
        ht = driver[
            driver.index("{", start) : driver.index("} else if (ni->ni_rates", start)
            + 1
        ]
        rates = (root / "itl80211/openbsd/net80211/ieee80211.c").read_text()
        start = rates.index(
            "const struct ieee80211_ht_rateset ieee80211_std_ratesets_11n[]"
        )
        table = rates[start : rates.index("\n};", start) + 3]
        return (
            cases.replace("@notify@", notify)
            .replace("@ht@", ht)
            .replace("@table@", table)
        )

    # Reuse the same host doubles for both revisions. Only the extracted
    # production sources and included headers come from the selected tree.
    script = ROOT / "tests" / (fixture + ".py")
    prefix, marker, _ = script.read_text().partition(
        "with tempfile.TemporaryDirectory("
    )
    if not marker:
        raise ValueError(f"Cannot locate host fixture in {script}")
    env = {"__file__": str(root / "tests" / script.name)}
    exec(compile(prefix, str(script), "exec"), env)
    body, marker, _ = env["program"].partition("int main()")
    if not marker:
        raise ValueError(f"Missing fixture main in {script}")
    if family == "scan":
        hook = "int iwx_scan(struct iwx_softc *sc) {"
        if body.count(hook) != 1:
            raise ValueError("Scan submission mock changed")
        body = "static int injectedError;\n" + body.replace(
            hook,
            hook + "\nif (injectedError) { ++g_scan_calls; return injectedError; }",
        )
    return body + cases


def collect(root, directory):
    results = []
    for family, (fixture, count) in FIXTURES.items():
        exe = directory / family
        cpp = exe.with_suffix(".cpp")
        cpp.write_text(source(root, family, fixture))
        flags = ["-DITL_AWDL_NATIVE=1"] if family == "awdl" else ["-DAIRPORT_WCL=1"]
        if family == "rx":
            flags.append("-DIWX_TEST_M4_PORT_SYNC=1")
        subprocess.run(
            [
                "xcrun",
                "clang++",
                "-std=c++14",
                *flags,
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-I",
                root / "include",
                "-I",
                root / "ForbiddenItlwm/WCL",
                cpp,
                "-o",
                exe,
            ],
            check=True,
            timeout=90,
        )
        stdout = subprocess.check_output([exe], text=True, timeout=30)
        rows = {}
        for line in stdout.splitlines():
            if line.startswith("CASE "):
                _, key, ok = line.split()
                if key in rows or ok not in ("0", "1"):
                    raise ValueError(line)
                rows[key] = ok == "1"
        if len(rows) != count:
            raise ValueError(f"{family}: expected {count}, got {len(rows)}")
        failed = [key for key, ok in rows.items() if not ok]
        print(f"{family} {count-len(failed)}/{count}", *failed, flush=True)
        results.extend([family, key, ok] for key, ok in rows.items())
    return results


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions required")
    with tempfile.TemporaryDirectory() as temp:
        if sys.argv[1:] == ["--compare"]:
            for name in ("base", "candidate"):
                rows = collect(Path(name).resolve(), Path(temp))
                Path(name + "-cases.json").write_text(json.dumps(rows, indent=1))
        elif not sys.argv[1:]:
            rows = collect(ROOT, Path(temp))
            sys.exit(int(any(not row[2] for row in rows)))
        else:
            sys.exit("Run without arguments for standalone tests")
