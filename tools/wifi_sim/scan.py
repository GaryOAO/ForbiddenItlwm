from diff import *

for name in sys.argv[1:] or ["base", "candidate"]:
    root = Path(name)
    f = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
    scan = f[f.index("iwx_newstate_task(void *psc)") :]
    branch = scan[
        scan.index("    if (ostate == IEEE80211_S_SCAN) {") : scan.index(
            "    if (nstate <= ostate)"
        )
    ]
    assert "IWX_FLAG_SCANNING" in branch
    nxt = scan[
        scan.index("        next_scan:") : scan.index(
            "        case IEEE80211_S_AUTH:", scan.index("        next_scan:")
        )
    ]
    rx = f[f.index("case IWX_SCAN_COMPLETE_UMAC: {") :]
    rx = rx[: rx.index("case IWX_SCAN_ITERATION_COMPLETE_UMAC:")]
    rx = rx[rx.index("SYNC_RESP_STRUCT") : rx.rindex("break;")]
    code = (
        """
#include <cstdio>
#include <cerrno>
#include "WCL.hpp"
#define IWX_WIDE_ID(a,b) 0
#define XYLog(...)
#define htole32(x) (x)
#define le32toh(x) (x)
#define IWX_NOTIF_FITS(...) true
#define SYNC_RESP_STRUCT(...)
enum {IWX_FLAG_SCANNING=1,IWX_FLAG_BGSCAN=2,IWX_FLAG_SHUTDOWN=4,IEEE80211_S_SCAN=1};
struct iwx_umac_scan_abort{int uid;};
struct ieee80211_node {};
struct ieee80211com {int ic_if=0,ic_wcl_scan_preempt=1,ic_wcl_join_requested=1,ic_wcl_scan_requested=0,ic_wcl_join_channel=149;};
struct iwx_softc{ieee80211com sc_ic;int sc_flags=1,sc_generation=1;unsigned sc_scan_uid=1,sc_scan_abort_uid=0,sc_scan_aborting=0;};
void splx(int){}
void ieee80211_end_scan(int *completed){++*completed;}
struct ItlIwx{
 bool awdlBackgroundScanActive=false,awdlCountryDiscovery=false,awdlCountryScanDone=false;
 ItlIwx* getMainCommandGate(){return this;}
 void commandWakeup(void*){}
 void complete(iwx_softc*sc,unsigned value){
 struct {unsigned uid;} n{value};auto *notif=&n;
 do {
 """
        + rx
        + """
 }while(false);
 }
 int mode=0,submitted=0;
 int iwx_scan(iwx_softc *sc){submitted++;sc->sc_scan_uid=2;sc->sc_flags|=1;return 0;}
 int iwx_send_cmd_pdu(iwx_softc* sc,int,int,int,void*){
  if(mode==1)complete(sc,1);
  if(mode==2)return ETIMEDOUT;
  if(mode==3){sc->sc_generation++;sc->sc_flags=0;}
  if(mode==5)sc->sc_flags|=IWX_FLAG_SHUTDOWN;
  if(mode==6)return EIO;
  if(mode==4)sc->sc_ic.ic_wcl_join_requested=0;
  return 0;
 }
 int iwx_scan_abort(iwx_softc*);int iwx_umac_scan_abort(iwx_softc*);void iwx_endscan(iwx_softc*);
 void task(iwx_softc*sc){
 auto *that=this;auto *ic=&sc->sc_ic;
 int arg=-1,s=0,err=0,generation=1,ostate=1,nstate=1;
 """
        + branch
        + """
 switch(nstate){case 1:
 """
        + nxt
        + """
 }
 out:return;
 }
};
"""
        + "".join(
            extract(f, t + " ItlIwx::\n" + n + "(")
            for t, n in [
                ("int", "iwx_umac_scan_abort"),
                ("int", "iwx_scan_abort"),
                ("void", "iwx_endscan"),
            ]
        )
        + """
int main(){
 for(int i=0;i<8;i++){
  ItlIwx d; d.mode=i; iwx_softc sc;d.task(&sc);
  int before=sc.sc_flags;
  if(i==7){d.complete(&sc,1);d.complete(&sc,2);d.complete(&sc,2);}
  if(i==0)d.complete(&sc,1); // old completion delivered after replacement submission
  printf("mode=%d submitted=%d flagsBeforeLate=%d flagsAfterLate=%d completed=%d channel=%d\\n",i,d.submitted,before,sc.sc_flags,sc.sc_ic.ic_if,sc.sc_ic.ic_wcl_join_channel);
 }
"""
    )
    if (
        "inline unsigned channelFromSpec"
        in (root / "ForbiddenItlwm/WCL/WCL.hpp").read_text()
    ):
        code += """
  int accepted=0;
  for(unsigned s=0;s<65536;s++){
   unsigned ch=AirportWCL::channelFromSpec(s);
   if(ch>196)return 4;
   if(ch)accepted++;
  }
  printf("channel samples %d %d %d %d %d %d, nonzero=%d\\n",AirportWCL::channelFromSpec(0xd095),AirportWCL::channelFromSpec(0xe09b),AirportWCL::channelFromSpec(0x1006),AirportWCL::channelFromSpec(0xd795),AirportWCL::channelFromSpec(0x1106),AirportWCL::channelFromSpec(0x5095),accepted);
"""
    rows = cc(root, "scan", code + "}")
    print(name, *rows, sep="\n")
    Path(name + "-scan.json").write_text(
        json.dumps(
            [
                dict((k, int(v)) for k, v in (x.split("=") for x in line.split()))
                for line in rows[:8]
            ],
            indent=2,
        )
    )
