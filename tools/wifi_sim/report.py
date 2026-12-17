"""Per-case comparisons. Keep candidate gaps separate from new failures."""

import json
from replay import reference, consume


def evaluate(out, name):
    def read(s=""):
        return json.loads((out / (name + s + ".json")).read_text())

    checks = {}

    def check(group, key, ok):
        group = checks.setdefault(group, {})
        assert str(key) not in group
        group[str(key)] = bool(ok)

    d = read()
    assert len(d["awdl"]) == 56 and len(d["ba"]) == 80
    assert d["wcl"] and "repeat" in d["wcl"] and "down" in d["wcl"]
    keys = [x[2] for x in d["wcl"] if isinstance(x, list) and x[2]]
    # Link-up alone is not authorization. A6 posts from the explicit key callback.
    check("WCL no premature KeyDone on link alone", 0, not keys)
    if json.loads((out / "manifest.json").read_text()).get("interleavings"):
        cases = read("-cases")
        assert len(cases) == 170
        for family, key, ok in cases:
            check("callbacks " + family, key, ok)
    traces = read("-links")
    assert len(traces) == 256
    for mask, trace in enumerate(traces):
        assert len(trace) == 8
        ids = [x[0] for step in trace for x in step]
        check("WCL single join completion", mask, ids.count(213) == int(mask != 0))
        for i in range(1, 8):
            if ((mask >> i) ^ (mask >> (i - 1))) & 1 == 0:
                check(
                    "WCL repeat callback",
                    f"{mask}/{i}",
                    not any(x[0] in (212, 213, 216, 76) for x in trace[i]),
                )
    for e, m, ch, h, ref, offsets in d["awdl"]:
        k = f"{e}/{m}/{ch}"
        check("AW start role", k, h[8:16] == ref[8:16])
        check("AW start other prefix", k, h[:8] + h[16:48] == ref[:8] + ref[16:])
    for i, h, ref, _ in read("-end"):
        check("AW end", i, h == ref)
    for line in d["ba"]:
        tid, mode, mask, after, qid, pending, *events = line.split()
        mode = int(mode)
        free = any(s.startswith("ring-free:") for s in events)
        disable = any(s.startswith("scd-disable:") for s in events)
        if mode == 0:
            check("BA enabled", tid, int(mask, 16) == 65535 ^ (1 << int(tid)))
            check(
                "BA clean stop",
                tid,
                disable and free and int(qid) == 65535 and int(after, 16) == 65535,
            )
        elif mode == 1:
            check("BA lock retry", tid, int(pending) & (1 << int(tid)))
        elif mode == 6:
            check("BA generation guard", tid, not free and not disable)
        else:
            check(
                {
                    2: "BA flush timeout",
                    3: "BA disable timeout",
                    4: "BA station rejection",
                    5: "BA hardware error",
                    7: "BA refused",
                    8: "BA missing response",
                    9: "BA short response",
                }[mode]
                + " hold probe",
                tid,
                not free and "quarantine=1" in events and int(qid) == 3,
            )
    tx = read("-tx")
    assert [x[0] for x in tx] == list(range(256))
    check("TX direct done", 2, tx[2][1:4] == [1, 0, 0])
    for i in range(64, 69):
        check("TX postpone", i, tx[i][3:5] == [0, 1])
    for status, ok, fail, errors, postponed, unknown in tx:
        check("TX one category", status, ok + fail + postponed + unknown == 1)
    scans = read("-scan")
    assert [s["mode"] for s in scans] == list(range(8))
    for s, label in zip(
        scans,
        [
            "late",
            "during",
            "timeout",
            "generation",
            "cancel",
            "shutdown",
            "io error",
            "replacement completes once",
        ],
    ):
        if s["mode"] < 2:
            ok = (
                s["submitted"] == 1
                and s["flagsAfterLate"] & 1
                and not s["completed"]
                and s["channel"] == 149
            )
        elif s["mode"] == 7:
            ok = s["submitted"] == 1 and s["completed"] == 1 and not s["flagsAfterLate"]
        else:
            ok = not s["submitted"]
        check("scan " + label, 0, ok)
    if (out / "manifest.json").exists() and (
        count := json.loads((out / "manifest.json").read_text())["cases"]
    ):
        rows = read("-dynamic")
        assert len(rows) == count
        for i, r in enumerate(rows):
            a, b = r["start"], r["nativeStart"]
            check("live role", i, a[8:16] == b[8:16])
            check("live prefix except role", i, a[:8] + a[16:48] == b[:8] + b[16:])
            check("live end", i, r["end"] == r["nativeEnd"])
            check("model plan", i, a[48:] == r["plan"])
            check(
                "model timer",
                i,
                r["state"] == "10010" and r["wait"] == 65536 - r["input"][3],
            )
    return checks


def compare(out, strict, fail_change=False):
    for row in reference["psk"]:
        import struct

        assert (
            consume(76, struct.pack("<IIII", *row["fields"]) + bytes(24)) == row["key"]
        )
    a, b = [evaluate(out, n) for n in ("base", "candidate")]
    assert a.keys() == b.keys()
    result = {}
    lines = []
    for group, values in b.items():
        assert values.keys() == a[group].keys()
        bad = [k for k, v in values.items() if not v]
        new = [k for k in bad if a[group][k]]
        fixed = [k for k, v in values.items() if v and not a[group][k]]
        result[group] = dict(total=len(values), failed=bad, new=new, fixed=fixed)
        lines.append(
            f"{group}: {len(values)-len(bad)}/{len(values)}  new={len(new)} fixed={len(fixed)}"
        )
    changes = {}
    for suffix, key in [
        ("", "wcl"),
        ("", "ba"),
        ("", "awdl"),
        ("-tx", "tx"),
        ("-scan", "scan"),
        ("-end", "end"),
        ("-dynamic", "dynamic"),
        ("-cases", "cases"),
    ]:
        if not (out / ("base" + suffix + ".json")).exists():
            continue

        def data(n):
            rows = json.loads((out / (n + suffix + ".json")).read_text())
            return rows if suffix else rows[key]

        x, y = data("base"), data("candidate")
        if key == "dynamic":
            assert [r["input"] for r in x] == [r["input"] for r in y]
        changes[key] = [
            i for i in range(max(len(x), len(y))) if x[i : i + 1] != y[i : i + 1]
        ]
    (out / "report.json").write_text(
        json.dumps(dict(checks=result, changedRows=changes), indent=1)
    )
    lines.append("Changed rows " + str({k: len(v) for k, v in changes.items()}))
    print(*lines, sep="\n")
    (out / "summary.txt").write_text("\n".join(lines) + "\n")
    return int(
        (fail_change and any(changes.values()))
        or any(r["failed" if strict else "new"] for r in result.values())
    )
