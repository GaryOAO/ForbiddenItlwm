"""Drive real AW open/close code with a virtual clock. Compare to live x86 encoders."""

import random, sys, json, struct
from pathlib import Path
import native
from diff import start_code, extract, cc
from replay import consume


def generate(seed, count):
    rng = random.Random(seed)
    e = 65530
    for i in range(count):
        e += rng.choice([1, 1, 1, 2, 4])
        if i and e == prev + 1:
            lower = last_delay
        else:
            lower = 0
        prev = e
        row = [
            e,
            rng.randrange(2),
            rng.choice([0, 1, 6, 11, 44, 149, 157]),
            rng.randrange(lower, 65536),
            rng.choice([0, 1, 19999, 20000, 20001, 32000]),
            rng.randrange(256),
        ]
        last_delay = row[4]
        yield row


def run(name, inputs):
    root = Path(name)
    f = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
    code = (
        start_code(f)
        + """
unsigned awdlSchedAwEndLate,awdlSchedAwEndClockMoved,awdlSchedAwEndServed;
uint64_t awdlSchedAwEndBcnSince;
"""
        + extract(f, "bool itlAWDLAwEnd(")
        + """
int main(){
 unsigned e,m,ch,delay,late,id;
 while(scanf("%u%u%u%u%u%u",&e,&m,&ch,&delay,&late,&id)==6){
  awdlSchedElectionNow.following=m;
  awdlSchedElectionNow.sync[5]=id;awdlCoexAddr[5]=id;
  awdlSchedPlanLast[e%16]=ch;
  ticks=uint64_t(e)*65536+delay;
  uint8_t a[36]={},b[40]={},scratch[40]={};uint64_t next;
  int opened=itlAWDLAwStart(a,&next);
  int duplicate=itlAWDLAwStart(scratch,&next);
  int early=itlAWDLAwEnd(scratch,40);
  ticks=uint64_t(e+1)*65536+late;
  int closed=itlAWDLAwEnd(b,40);
  int again=itlAWDLAwEnd(scratch,40);
  printf("%d%d%d%d%d %llu ",opened,duplicate,early,closed,again,(unsigned long long)next);
  for(auto x:a)printf("%02x",x);printf(" ");
  for(auto x:b)printf("%02x",x);puts("");
 }
}
"""
    )
    lines = cc(
        root,
        "dynamic",
        code,
        "".join(" ".join(map(str, x)) + "\n" for x in inputs).encode(),
    )
    assert len(lines) == len(inputs)
    result = []
    first = None
    for row, line in zip(inputs, lines):
        e, m, ch, delay, late, id = row
        seq, wait, a, b = line.split()
        own = bytes([2, 1, 2, 3, 4, id])
        mid, start = native.window(
            e * 4 & 65535,
            e * 65536 & 0xFFFFFFFF,
            0 if m else 2,
            bytes([2, 2, 3, 4, 5, id]) if m else own,
            bytes([2, 3, 4, 5, 6, 7]) if m else own,
        )
        now = (e + 1) * 65536 + late
        if first is None:
            first = now
        last, end = native.aw_end((now - late) & 0xFFFFFFFF, 0, (now - first) // 102400)
        assert (mid, last, len(start), len(end)) == (41, 43, 36, 40)
        want = struct.pack("<III", 1, ch, 0 if not ch else 10 if ch <= 14 else 18)
        result.append(
            dict(
                input=row,
                state=seq,
                wait=int(wait),
                start=a,
                end=b,
                nativeStart=start[:24].hex(),
                nativeEnd=end.hex(),
                plan=want.hex(),
            )
        )
    Path(name + "-dynamic.json").write_text(json.dumps(result, indent=1))
    events = json.loads(Path(name + ".json").read_text())["wcl"]
    for trace in json.loads(Path(name + "-links.json").read_text()):
        for step in trace:
            events.extend(step)
    for event in events:
        if isinstance(event, list):
            mid, n, key, h = event
            assert native.consume(mid, bytes.fromhex(h)) == key


if __name__ == "__main__":
    seed, count = map(int, sys.argv[1:])
    inputs = list(generate(seed, count))
    Path("inputs.json").write_text(json.dumps(inputs))
    for name in ["base", "candidate"]:
        run(name, inputs)
    rng = random.Random(seed)
    for _ in inputs:
        mid, p = native.psk(rng.randrange(9), rng.randrange(26))
        assert native.consume(mid, p) == consume(mid, p)
