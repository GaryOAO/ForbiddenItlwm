#!/usr/bin/env python3
"""Read aggregate AWDL pump diagnostics, without packets, identifiers or changes."""
import argparse
from datetime import datetime, timezone
import json
import re
import struct
import subprocess
import sys
import time

KEY = "ITLAWDLCoexLlwPumpWindow"
F = struct.Struct("<5Q28I")
CUTS = (250, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000)


def range_at(bins, percent):
    if not sum(bins):
        return None
    rank = (sum(bins) * percent + 99) // 100
    for i, n in enumerate(bins):
        rank -= n
        if rank <= 0:
            return [CUTS[i - 1] if i else 0, CUTS[i] if i < len(CUTS) else None]


def decode(raw):
    if len(raw) != F.size:
        raise ValueError("Unexpected pump-window length")
    begin, end, bracket, run, gap, v, seq, n, backlog, full, stops, wide, reserved, *h = F.unpack(raw)
    gaps, waits = h[:10], h[10:]
    span = end - begin
    if (v != 1 or reserved != 0 or span < 1000000 or not 0 <= run <= bracket <= span
            or gap > span or not 0 <= wide <= full <= backlog <= n
            or stops > n + 1 or n != sum(gaps)):
        raise ValueError("Unsupported or inconsistent pump-window record")
    return {
        "sequence": seq, "kernel_observation_uptime_us": [begin, end],
        "observed_span_us": span, "pump_samples": n, "backlogged_samples": backlog,
        "backlogged_and_full_samples": full, "cap_stops_with_backlog": stops,
        "short_gap_bracket_full_us_estimate": bracket, "longest_short_gap_full_run_us_estimate": run,
        "ambiguous_full_bookends_long_gap_count": wide, "max_pump_interval_us": gap,
        "pump_interval_bins": gaps, "pump_interval_p95_us_range": range_at(gaps, 95),
        "newly_dequeued_llw_packets": sum(waits), "llw_host_wait_bins": waits,
        "llw_host_wait_p95_us_range": range_at(waits, 95),
        "llw_host_wait_p99_us_range": range_at(waits, 99),
        "llw_host_wait_ge_20ms_packets": sum(waits[7:])}


def live():
    out = subprocess.check_output(
        ["/usr/sbin/ioreg", "-r", "-d", "1", "-l", "-w", "0", "-k", KEY],
        text=True, timeout=6)
    m = re.findall(r'^\s*"'+KEY+r'"\s*=\s*<([0-9a-fA-F]+)>$', out, re.M)
    if not m:
        return None
    if len(m) != 1:
        raise ValueError("Multiple pump records; refusing to mix them")
    return decode(bytes.fromhex(m[0]))


def emit(d):
    d["read_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    print(json.dumps(d, separators=(",", ":")), flush=True)


def self_test():
    h = (0, 0, 0, 2, 3, 0, 0, 1, 0, 1, 30, 9, 20, 8, 3, 0, 5, 3, 2, 1)
    args = (100000, 1100000, 9000, 5000, 962000, 1, 7, 7, 6, 5, 3, 1, 0, *h)
    row = decode(F.pack(*args))
    assert F.size == 152 and row["cap_stops_with_backlog"] == 3
    assert row["pump_interval_p95_us_range"] == [100000, None]
    assert row["newly_dequeued_llw_packets"] == 81 and row["llw_host_wait_ge_20ms_packets"] == 6
    assert row["llw_host_wait_p95_us_range"] == [20000, 50000]
    for raw in (b"\0"*151, F.pack(*args[:5],3,*args[6:]), F.pack(*args[:7],9,*args[8:]),
                F.pack(*args[:2],0,*args[3:])):
        try:
            decode(raw)
        except ValueError:
            continue
        raise AssertionError("invalid sample accepted")
    print("sidecar_pump_report: PASS (wire size/version and invariants, sparse bins, percentile bounds)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--self-test", action="store_true")
    modes.add_argument("--watch", type=int, metavar="SECONDS",
                       help="emit each new published window as JSON; 1-60 seconds")
    opts = ap.parse_args()
    if opts.self_test:
        self_test()
        return
    if opts.watch is None:
        sample = live()
        if sample is None:
            raise ValueError("No published pump window; need the diagnostic driver and active LLW traffic")
        emit(sample)
        return
    if not 1 <= opts.watch <= 60:
        raise ValueError("Watch duration must be 1-60 seconds")
    initial = live()
    prev = None if initial is None else (initial["sequence"], initial["kernel_observation_uptime_us"][1])
    deadline = time.monotonic() + opts.watch
    seen = 0
    while time.monotonic() < deadline:
        time.sleep(min(0.75, max(0, deadline - time.monotonic())))
        row = live()
        if row is not None:
            marker = (row["sequence"], row["kernel_observation_uptime_us"][1])
            if marker != prev:
                prev = marker
                seen += 1
                emit(row)
    if not seen:
        raise ValueError("No new pump window during observation; do not interpret it as zero delay")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print("sidecar_pump_report: "+str(exc), file=sys.stderr)
        sys.exit(2)
