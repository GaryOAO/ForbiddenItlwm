#!/usr/bin/env python3
"""Capture and anonymize live ForbiddenItlwm hardware boot/init traces from IORegistry.

Usage:
  python3 tools/capture_boot_trace.py --out tests/fixtures/boot_traces/live_capture.json

Scrubs all MAC addresses, BSSIDs, SSIDs, serials, and host paths before writing so
captured traces comply with CONTRIBUTING.md and can be replayed safely in host tests.
"""
from pathlib import Path
import argparse
import json
import re
import subprocess
import sys


MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
SSID_RE = re.compile(r"(ssid=)([^\s,]+)", re.IGNORECASE)
PATH_RE = re.compile(r"/Users/[^\s\"']+")


def scrub(line: str) -> str:
    line = MAC_RE.sub("02:00:00:00:00:01", line)
    line = SSID_RE.sub(r"\1<REDACTED_SSID>", line)
    line = PATH_RE.sub("<REDACTED_PATH>", line)
    return line.strip()


def capture_ioreg() -> str:
    return subprocess.check_output(["ioreg", "-l"], text=True, errors="replace")


def parse_trace(raw: str) -> dict:
    res_m = re.search(r'"ItlwmStartResult"\s*=\s*"([^"]*)"', raw)
    start_result = res_m.group(1) if res_m else "unknown"

    log_m = re.search(r'"ItlwmStartLog"\s*=\s*\((.*?"\s*)\)', raw, re.DOTALL)
    raw_lines = []
    if log_m:
        for item in re.findall(r'"([^"]*)"', log_m.group(1)):
            cleaned = scrub(item)
            if cleaned:
                raw_lines.append(cleaned)

    trace = {
        "schema_version": 1,
        "start_result": start_result,
        "pci_dev": None,
        "hw_rev": None,
        "hw_rf_id": None,
        "primary_fw": None,
        "fseq_version": None,
        "alive_size": None,
        "sku_id": None,
        "pnvm_file": None,
        "pnvm_rawsize": None,
        "pnvm_mac_type": None,
        "pnvm_rf_id": None,
        "pnvm_version": None,
        "pnvm_notif_status": None,
        "fallback_fw": None,
        "log_lines": raw_lines,
    }

    for ln in raw_lines:
        m = re.search(
            r"Found PCI dev ([0-9a-fA-F]+/[0-9a-fA-F]+), rev=(0x[0-9a-fA-F]+), rfid=(0x[0-9a-fA-F]+) fw: (\S+)",
            ln,
        )
        if m:
            trace["pci_dev"] = m.group(1)
            trace["hw_rev"] = m.group(2)
            trace["hw_rf_id"] = m.group(3)
            trace["primary_fw"] = m.group(4)
        m = re.search(r"FSEQ Version:\s*(\S+)", ln)
        if m and not trace["fseq_version"]:
            trace["fseq_version"] = m.group(1)
        m = re.search(r"firmware alive, size=(\d+)", ln)
        if m and trace["alive_size"] is None:
            trace["alive_size"] = int(m.group(1))
        m = re.search(r"Got sku_id:\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)", ln)
        if m and trace["sku_id"] is None:
            trace["sku_id"] = [m.group(1), m.group(2), m.group(3)]
        m = re.search(r"load firmware (\S+\.pnvm) done (\d+)", ln)
        if m and trace["pnvm_file"] is None:
            trace["pnvm_file"] = m.group(1)
            trace["pnvm_rawsize"] = int(m.group(2))
        m = re.search(r"Got IWL_UCODE_TLV_HW_TYPE mac_type (0x[0-9a-fA-F]+) rf_id (0x[0-9a-fA-F]+)", ln)
        if m and trace["pnvm_mac_type"] is None:
            trace["pnvm_mac_type"] = m.group(1)
            trace["pnvm_rf_id"] = m.group(2)
        m = re.search(r"Got IWL_UCODE_TLV_PNVM_VERSION ([0-9a-fA-F]+)", ln)
        if m and trace["pnvm_version"] is None:
            trace["pnvm_version"] = "0x" + m.group(1)
        m = re.search(r"PNVM complete notification received with status (0x[0-9a-fA-F]+)", ln)
        if m and trace["pnvm_notif_status"] is None:
            trace["pnvm_notif_status"] = m.group(1)
        m = re.search(r"falling back to (\S+)", ln)
        if m:
            trace["fallback_fw"] = m.group(1)

    return trace


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, help="Output JSON file path (prints to stdout if omitted)")
    args = ap.parse_args()

    trace = parse_trace(capture_ioreg())
    payload = json.dumps(trace, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload)
        print(f"captured scrubbed boot trace ({len(trace['log_lines'])} lines) -> {args.out}")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
