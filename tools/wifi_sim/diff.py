from replay import consume, reference
from pathlib import Path
import subprocess, json
import sys, tempfile
from collections import Counter


def extract(s, marker):
    a = s.index(marker)
    return s[a : s.index("\n}", a) + 2]


def fixture(p):
    env = {"__file__": str(p.resolve())}
    prefix, marker, _ = p.read_text().partition("with tempfile.TemporaryDirectory(")
    assert marker, p
    exec(prefix, env)
    return env["program"]


def cc(root, name, code, data=b""):
    with tempfile.TemporaryDirectory() as d:
        exe = Path(d) / name
        subprocess.run(
            [
                "clang++",
                "-std=c++14",
                "-DAIRPORT_WCL=1",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-I" + str(root / "include"),
                "-I" + str(root / "ForbiddenItlwm/WCL"),
                "-x",
                "c++",
                "-",
                "-o",
                str(exe),
            ],
            input=code.encode(),
            check=True,
        )
        return (
            subprocess.check_output([str(exe)], input=data, timeout=90)
            .decode()
            .splitlines()
        )


def wcl(root):
    s = fixture(root / "tests/wcl_deauth_disassoc.py").split("int main()")[0]
    code = (root / "ForbiddenItlwm/WCL/WCL.cpp").read_text()
    s = (
        s[: s.index("namespace AirportWCL {")]
        + '#include "WCL.hpp"\n'
        + s[s.index("class IOSkywalkNetworkInterface") :]
    )
    s = (
        s[: s.index("    void finishWCLJoin(")]
        + """
    struct Timer { void cancelTimeout(){} } timer, *joinTimer=&timer;
    bool joinDeferred=false; unsigned deferredJoin=0;
    void finishWCLJoin(uint16_t,uint16_t,IOReturn);
"""
        + s[s.index("    void resetWCLAssociation();") :]
    )
    s = s.replace(
        "const void *buf, size_t, bool) {",
        'const void *buf, size_t len, bool) { printf("%u ",id);for(size_t i=0;i<len;i++)printf("%02x",((const unsigned char*)buf)[i]);puts("");',
    )
    s += (
        extract(code, "void AirportItlwmSkywalkInterface::finishWCLJoin(")
        + """
int main(){
 ieee80211com ic{}; HalService hal{&ic}; AirportItlwmSkywalkInterface w{};
 w.fHalService=&hal; w.wclFirstBeaconHeld=w.joinPending=w.assocNotified=true;
 w.handleWCLLink(true); puts("repeat"); w.handleWCLLink(true); puts("down"); w.handleWCLLink(false);
 for(unsigned mask=0;mask<256;mask++){
  ieee80211com c{};HalService h{&c};AirportItlwmSkywalkInterface x{};
  x.fHalService=&h;x.wclFirstBeaconHeld=x.joinPending=x.assocNotified=true;
  for(unsigned i=0;i<8;i++){
   puts("step");
   x.handleWCLLink((mask>>i)&1);
  }
 }
}
"""
    )
    trace = cc(root, "wcl", s)
    result = []
    for l in trace:
        if " " not in l:
            result.append(l)
            continue
        n, p = l.split()
        p = bytes.fromhex(p)
        result.append((int(n), len(p), consume(int(n), p), p.hex()))
    first = result.index("step")
    steps = []
    for event in result[first:]:
        if event == "step":
            steps.append([])
        else:
            steps[-1].append(event)
    assert len(steps) == 2048
    Path(str(root) + "-links.json").write_text(
        json.dumps([steps[i : i + 8] for i in range(0, len(steps), 8)])
    )
    return result[:first]


def start_code(f):
    code = """
#include <cstdio>
#include <cstring>
#include "AWDLElection.hpp"
bool awdlSchedHandle=true,awdlSchedHandleOff=false,awdlSchedHandleAdded=true,awdlSchedSp=true,awdlSchedSpOff=false,awdlSchedAwStart=true,itlAWDLSyncOn=true,awdlCoexMultiActive=true,awdlCoexAddrKnown=true,awdlSchedAwStartHaveLast=false,awdlSchedClock=true,awdlSchedAwEnd=true,awdlSchedAwOpen=false;
unsigned awdlSchedHandleGen=1,awdlCoexGeneration=1,awdlSchedSpStation=149,awdlCoexChannel=149,awdlSchedAwStartRefused,awdlSchedAwStartLastEaw,awdlSchedAwStartRepeat,itlAWDLAwStartFollowing,awdlSchedAwStartServed,awdlSchedAwOpenEaw;
uint8_t awdlCoexAddr[]={2,1,2,3,4,5},awdlSchedPlanLast[16];
struct {bool following;uint8_t sync[6],master[6];}awdlSchedElectionNow={false,{2,2,3,4,5,6},{2,3,4,5,6,7}};
ItlAWDL::Clock awdlSchedPlanClockNow={65536,0,65536},awdlSchedAwOpenClock;
uint64_t ticks;uint64_t awdlUptimeUS(){return ticks;}
""" + extract(
        f, "bool itlAWDLAwStart("
    )
    return code


def awdl(root, f):
    code = (
        start_code(f)
        + """
int main(){
 for(unsigned e:{0U,1U,16383U,16384U,65535U,65536U,65537U})
 for(unsigned follow:{0U,1U}) for(unsigned ch:{0U,6U,44U,149U}){
  ticks=uint64_t(e)*65536; awdlSchedAwStartHaveLast=false;
  awdlSchedElectionNow.following=follow;awdlSchedPlanLast[e%16]=ch;
  uint8_t data[36];uint64_t next;
  if(!itlAWDLAwStart(data,&next)||next!=65536)return 2;
  printf("%u %u %u ",e,follow,ch);for(auto v:data)printf("%02x",v);puts("");
  if(itlAWDLAwStart(data,&next))return 3;
 }
}
"""
    )
    rows = []
    for l in cc(root, "awdl", "#include <initializer_list>\n" + code):
        e, m, ch, h = l.split()
        e = int(e)
        m = int(m)
        p = bytes.fromhex(h)
        assert len(p) == 36
        b = bytes.fromhex(reference["starts"][f"{e}/{m}"])
        rows.append(
            [
                e,
                m,
                int(ch),
                p.hex(),
                b[:24].hex(),
                [i for i in range(24) if b[i] != p[i]],
            ]
        )
    return rows


def ba(root, f):
    code = Path(__file__).with_name("ba.cpp.in").read_text()
    for fn in ("ba_task", "ampdu_tx_stop", "tvqm_disable_txq", "add_sta_cmd"):
        sig = ("int" if fn == "add_sta_cmd" else "void") + " ItlIwx::\niwx_" + fn + "("
        marker = "@" + fn + "@"
        assert code.count(marker) == 1
        code = code.replace(marker, extract(f, sig))
    code += """
int main(){
 ItlIwx drv; iwx_node node;
 for(int tid=0;tid<8;tid++)for(int mode=0;mode<=9;mode++){
  initTest(drv,node); fault=0;
  drv.com.ba_tx.start_tidmask=1U<<tid;
  node.in_ni.ni_tx_ba[tid].ba_state=IEEE80211_BA_REQUESTED;
  ItlIwx::iwx_ba_task(&drv.com);
  auto mask=drv.com.sc_tid_disable_tx;
  events.clear(); fault=mode;
  if(mode==4)add_sta_status=4;
  if(mode==5)drv.com.sc_flags|=IWX_FLAG_HW_ERR;
  if(mode==6)bump_gen_in_add_sta=true;
  ItlIwx::iwx_ampdu_tx_stop(&drv.com.sc_ic,&node.in_ni,tid);
  if(drv.com.ba_tx.stop_tidmask)ItlIwx::iwx_ba_task(&drv.com);
  printf("%d %d %x %x %d %u",tid,mode,mask,drv.com.sc_tid_disable_tx,drv.com.txq[3].qid,drv.com.ba_tx.stop_tidmask);
  printf(" quarantine=%d",drv.com.sc_tvqm_q_state[3]==IWX_TXQ_QUARANTINED);
  for(auto &s:events)printf(" %s",s.c_str());puts("");
 }
}
"""
    return cc(root, "ba", code)


if __name__ == "__main__":
    for name in sys.argv[1:] or ["base", "candidate"]:
        root = Path(name)
        f = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
        w = wcl(root)
        print(name, w)
        a = awdl(root, f)
        print("AWDL", len(a), Counter(tuple(x[-1]) for x in a))
        b = ba(root, f)
        print(*b[:7], sep="\n")
        Path(name + ".json").write_text(json.dumps(dict(wcl=w, awdl=a, ba=b), indent=2))
