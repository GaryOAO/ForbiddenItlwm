"""Read current macOS DHCP state and exercise only interface-scoped local gateways."""

import argparse
import ipaddress
import json
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor


def read(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=15).stdout


def traffic(interface):
    lines = read("netstat", "-ibn", "-I", interface).splitlines()
    for line in lines[1:]:
        fields = line.split()
        if len(fields) >= 10 and fields[2].startswith("<Link"):
            return int(fields[6]), int(fields[9])
    return None


def probe(cmd, count):
    try:
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=count + 12)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout"}
    match = re.search(r"(\d+) packets transmitted, (\d+) packets received", proc.stdout)
    return {
        "ok": proc.returncode == 0
        and bool(match)
        and tuple(map(int, match.groups())) == (count, count),
        "summary": proc.stdout.splitlines()[-2:],
        "error": proc.stderr.strip(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface", help="Wi-Fi device, for example en2")
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument(
        "--require-awdl",
        action="store_true",
        help="require bidirectional awdl0 traffic during an active session",
    )
    args = parser.parse_args()
    dev = args.interface
    if not re.fullmatch("en[0-9]+", dev) or not 1 <= args.count <= 600:
        parser.error("expected enN and a packet count from 1 to 600")
    addr = read("ipconfig", "getifaddr", dev).strip()
    lease = read("ipconfig", "getpacket", dev)
    router = read("ipconfig", "getoption", dev, "router").strip()
    v6 = next(
        (
            cols[1]
            for line in read("netstat", "-rn", "-f", "inet6").splitlines()
            if len(cols := line.split()) >= 4
            and cols[0] == "default"
            and cols[1].endswith("%" + dev)
            and cols[3] == dev
        ),
        None,
    )
    report = {
        "device": dev,
        "driver": [
            line.strip()
            for line in read("kmutil", "showloaded").splitlines()
            if "ForbiddenItlwm" in line
        ],
        "dhcp_ack": bool(
            addr
            and re.search(r"dhcp_message_type.*\bACK\b", lease)
            and re.search(r"(?m)^yiaddr = " + re.escape(addr) + "$", lease)
        ),
    }
    jobs = {}
    if addr and router and ipaddress.IPv4Address(router).is_private:
        jobs["ipv4"] = ["ping", "-b", dev, "-S", addr, "-c", str(args.count), router]
    if v6 and ipaddress.IPv6Address(v6.split("%")[0]).is_link_local:
        jobs["ipv6"] = ["ping6", "-c", str(args.count), v6]
    before = traffic("awdl0")
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = {k: pool.submit(probe, cmd, args.count) for k, cmd in jobs.items()}
        for family in ("ipv4", "ipv6"):
            report[family] = (
                pending[family].result()
                if family in pending
                else {"ok": False, "error": "no scoped gateway"}
            )
    after = traffic("awdl0")
    delta = [b - a for a, b in zip(before, after)] if before and after else None
    report["awdl0_rx_tx_bytes"] = delta
    print(json.dumps(report, indent=2))
    return int(
        not (
            report["dhcp_ack"]
            and report["ipv4"]["ok"]
            and report["ipv6"]["ok"]
            and (not args.require_awdl or (delta and min(delta) > 0))
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
