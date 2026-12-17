#!/usr/bin/env python3
"""Sidecar host-queue latency from a pair of sanitized AWDL counter snapshots.
The buckets count dequeued LLW packets, not frames or wireless acknowledgements.
Printing a latency summary is offline. Only --snapshot reads IORegistry.
"""
import argparse
import json
import plistlib
from pathlib import Path
import struct
import subprocess
import sys

LIMITS = (250, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000)
BINS = "ItlwmLLWHostWaitBins"
COUNT = "ItlwmLLWHostWaitSamples"
PEAK = "ItlwmLLWHostWaitPeakUS"
UC = "ItlwmAWDLPeerTrafficRequests"
U32 = (1 << 32) - 1


def valid(value):
    return type(value) is int and 0 <= value <= U32


def sanitize(obj):
    if not isinstance(obj, dict):
        raise ValueError("Expected a single numeric snapshot")
    bins = obj.get(BINS)
    if isinstance(bins, bytes) and len(bins) == 40:
        bins = list(struct.unpack("<10I", bins))
    if not isinstance(bins, list) or len(bins) != 10 or not all(map(valid, bins)):
        raise ValueError("Expected ten uint32 latency buckets")
    if not valid(obj.get(COUNT)) or not valid(obj.get(PEAK)):
        raise ValueError("Missing or malformed wait sample/peak")
    if sum(bins) & U32 != obj[COUNT]:
        raise ValueError("Counters changed during read; take the snapshot again")
    result = {BINS: bins, COUNT: obj[COUNT], PEAK: obj[PEAK]}
    if valid(obj.get(UC)):
        result[UC] = obj[UC]
    return result


def live():
    # Only the service exposing these counters. Never serialize raw registry or packet data.
    raw = subprocess.check_output(
        ["/usr/sbin/ioreg", "-a", "-r", "-d", "1", "-k", BINS], timeout=8)
    services = plistlib.loads(raw) if raw.strip() else []
    rows = [s for s in (services or []) if isinstance(s, dict) and BINS in s]
    if len(rows) != 1:
        raise ValueError("Need exactly one driver with published LLW wait counters; "
                         "none or multiple found. No latency can be inferred.")
    return sanitize(rows[0])


def bound(delta, percentile):
    rank = (sum(delta) * percentile + 99) // 100
    running = 0
    for i, count in enumerate(delta):
        running += count
        if running >= rank:
            return [LIMITS[i - 1] if i else 0, LIMITS[i] if i < len(LIMITS) else None]


def summary(before, after):
    a, b = sanitize(before), sanitize(after)
    delta = [y - x for x, y in zip(a[BINS], b[BINS])]
    n = b[COUNT] - a[COUNT]
    if n < 0 or any(d < 0 for d in delta) or b[PEAK] < a[PEAK] or sum(delta) != n:
        raise ValueError("Counter reset, wrap or mismatched snapshots; collect a new pair")
    if n == 0:
        raise ValueError("No new published samples; wait for more traffic")
    result = {"dequeued_packets": n, "p50_us_range": bound(delta, 50),
              "p95_us_range": bound(delta, 95), "p99_us_range": bound(delta, 99),
              "ge_20ms_packets": sum(delta[7:]),
              "ge_20ms_percent": round(100 * sum(delta[7:]) / n, 4),
              "lifetime_peak_us": b[PEAK],
              "note": "Host queue only. Bounds [inclusive, exclusive); null = unbounded. "
                      "Peak is lifetime, not interval. Not airtime, FPS or delivery."}
    if UC in a and UC in b and b[UC] >= a[UC]:
        result["registration_request_delta_not_sessions"] = b[UC] - a[UC]
    return result


def self_test():
    a = {BINS: bytes(40), COUNT: 0, PEAK: 0, "unrelated": "redacted", UC: 4}
    b = {BINS: [50, 1, 40, 0, 0, 0, 4, 1, 1, 3], COUNT: 100, PEAK: 100100, UC: 7}
    assert "unrelated" not in sanitize(a)
    assert sanitize(a)[BINS] == [0] * 10
    s = summary(a, b)
    assert s["p50_us_range"] == [0, 250] and s["p95_us_range"] == [10000, 20000]
    assert s["p99_us_range"] == [100000, None] and s["ge_20ms_percent"] == 5
    assert s["registration_request_delta_not_sessions"] == 3
    assert summary({**a, BINS: [49] + [0]*9, COUNT: 49, PEAK: 5}, b)["dequeued_packets"] == 51
    for x, y in ((b, a), (a, a), (a, {**b, COUNT: 99}), (a, {**b, BINS: bytes(44)}),
                 (a, {**b, BINS: [-1, 101] + [0]*8}), (a, {**b, PEAK: False})):
        try:
            summary(x, y)
        except ValueError:
            continue
        raise AssertionError("Invalid pair was accepted")
    print("sidecar_wait_report: PASS (sanitization, bounds, deltas, stale/reset/malformed data)")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--snapshot", action="store_true", help="print only current numeric counters as JSON")
    mode.add_argument("--compare", nargs=2, type=Path, metavar=("BEFORE", "AFTER"))
    mode.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        self_test()
    else:
        result = live() if args.snapshot else summary(*(json.loads(f.read_text()) for f in args.compare))
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError, plistlib.InvalidFileException) as exc:
        print("sidecar_wait_report: " + str(exc), file=sys.stderr)
        sys.exit(2)
