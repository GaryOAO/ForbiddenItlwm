from diff import extract, cc, reference, Path, json
import sys

for name in sys.argv[1:] or ["base", "candidate"]:
    root = Path(name)
    code = (
        """
#include <cstdio>
#include <cstring>
#include "AWDLElection.hpp"
bool awdlSchedAwEnd=true,awdlSchedAwOpen=true;
unsigned awdlSchedSpStation=149,awdlSchedAwOpenEaw,awdlSchedAwEndLate,awdlSchedAwEndClockMoved,awdlSchedAwEndServed;
ItlAWDL::Clock awdlSchedPlanClockNow={65536,0,65536},awdlSchedAwOpenClock=awdlSchedPlanClockNow;
uint64_t ticks,awdlSchedAwEndBcnSince=0;uint64_t awdlUptimeUS(){return ticks;}
"""
        + extract((root / "itlwm/hal_iwx/ItlIwx.cpp").read_text(), "bool itlAWDLAwEnd(")
        + """
int main(){
 for(unsigned i=0;i<64;i++){
  awdlSchedAwOpen=true;awdlSchedAwOpenEaw=65504+i;
  ticks=uint64_t(awdlSchedAwOpenEaw+1)*65536-1;
  uint8_t out[40];
  if(itlAWDLAwEnd(out,40))return 2;
  ticks++;
  if(itlAWDLAwEnd(out,39)||!itlAWDLAwEnd(out,40)||itlAWDLAwEnd(out,40))return 3;
  for(auto v:out)printf("%02x",v);puts("");
 }
}
"""
    )
    rows = []
    for i, h in enumerate(cc(root, "end", code)):
        b = bytes.fromhex(reference["ends"][i])
        rows.append((i, h, b.hex(), h == b.hex()))
    assert len(rows) == 64
    print(
        name,
        "end 40-byte matches with identical synthetic beacon input",
        sum(r[-1] for r in rows),
        "of",
        len(rows),
    )
    Path(name + "-end.json").write_text(json.dumps(rows, indent=2))
