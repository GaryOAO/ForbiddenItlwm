#!/usr/bin/env python3
"""Read-only AWDL BA evidence. Does not trigger a connection, load a driver, or inject traffic."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

KEY = "ITLAWDLNativeTxBaProof"
FIELDS = ("schema","state","generation","queue","listener","peer_epoch","station","tid","slot",
          "notices","ambiguous","proved","sent","acked","freed","wrong_identity","stale","no_advance","not_aggregate")
FORMAT = "<IIii15I"
STATES = {0:"waiting",1:"armed",2:"retired"}
UUID = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$", re.I)

def decode(text):
    hits = re.findall(r'"'+KEY+r'"\s*=\s*<([0-9a-fA-F]+)>', text)
    if not hits:
        return {"status":"no_property"}
    if len(hits) != 1:
        raise ValueError("ambiguous duplicate proof property")
    raw = bytes.fromhex(hits[0])
    if len(raw) != struct.calcsize(FORMAT):
        raise ValueError("unexpected property width")
    d = dict(zip(FIELDS, struct.unpack(FORMAT, raw)))
    if d["schema"] != 1 or d["state"] not in STATES:
        raise ValueError("unexpected proof schema/status")
    if d["state"] and not (d["generation"] >= 0 and 0 <= d["queue"] < 512 and d["station"] < 32
                               and d["tid"] < 8 and d["slot"] < 16):
        raise ValueError("invalid owner")
    if d["acked"] > d["sent"] or d["acked"] > d["freed"] or d["proved"] > d["notices"]:
        raise ValueError("inconsistent positive counters")
    d["status"] = STATES[d["state"]]
    return d

def fixture(**u):
    base=dict(schema=1,state=1,generation=37,queue=8,listener=99,peer_epoch=43,station=7,tid=0,slot=1,
              notices=1,ambiguous=0,proved=1,sent=3,acked=3,freed=3,wrong_identity=0,stale=0,no_advance=0,not_aggregate=0)
    base.update(u)
    return '"'+KEY+'" = <'+struct.pack(FORMAT, *(base[k] for k in FIELDS)).hex()+'>'

def test():
    assert decode("ordinary test has no proof property")=={"status":"no_property"}
    assert decode(fixture())["proved"]==1 and decode(fixture(state=2))["status"]=="retired"
    assert decode(fixture(proved=0,sent=0,acked=0,freed=0,ambiguous=1))["proved"]==0
    for bad in (fixture(acked=4),fixture(schema=2),fixture(tid=99),fixture()+fixture(),'"'+KEY+'" = <11>'):
        try:
            decode(bad)
        except ValueError:
            continue
        raise RuntimeError("unexpected accepted sample")
    print("PASS: stable schema, hardware-owner validity, positive, retired, missing, invalid and duplicate evidence")

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--input",type=Path,help="Read saved diagnostic lines, not live I/O Registry")
    a.add_argument("--expect-uuid",help="Require this already-loaded ForbiddenItlwm build before observing live")
    a.add_argument("--seconds",type=int,default=0,choices=range(0,31),metavar="0..30")
    a.add_argument("--self-test",action="store_true")
    args=a.parse_args()
    if args.self_test:
        test()
        return 0
    if args.input and (args.expect_uuid or args.seconds):
        a.error("offline input does not take a live UUID or duration")
    if args.expect_uuid:
        if not UUID.fullmatch(args.expect_uuid): a.error("invalid UUID")
        status=subprocess.check_output(["/usr/bin/kmutil","showloaded","--list-only"],text=True,timeout=10)
        matching=[row for row in status.splitlines() if "com.retropineaple.ForbiddenItlwm (" in row]
        if len(matching)!=1 or args.expect_uuid.upper() not in matching[0].upper():
            print(json.dumps({"status":"unexpected_loaded_driver"})); return 3
    end=time.monotonic()+args.seconds
    prior=None
    while True:
        text=args.input.read_text() if args.input else subprocess.check_output(
            ["/usr/sbin/ioreg","-d1","-l","-w0"],text=True,timeout=8)
        d=decode(text)
        if d!=prior:
            print(json.dumps(d,separators=(",",":")),flush=True)
            prior=d
        if time.monotonic()>=end: break
        time.sleep(1)
    return 0

if __name__=="__main__":
    try:
        sys.exit(main())
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print("BA observation failed:", type(exc).__name__, str(exc),file=sys.stderr)
        sys.exit(2)
