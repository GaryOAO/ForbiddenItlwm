from diff import *
import re

for name in sys.argv[1:] or ["base", "candidate"]:
    root = Path(name)
    f = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
    h = (root / "itlwm/hal_iwx/if_iwxreg.h").read_text()
    code = extract(f, "iwx_rx_tx_cmd_single(struct")
    code = code[code.index("txfail = (status") :]
    defines = "\n".join(
        re.findall(r"^#define IWX_TX_STATUS_\w+\s+0x[0-9a-fA-F]+", h, re.M)
    )
    test = (
        """
#include<cstdio>
#define XYLog(...) ((void)0)
#define IEEE80211_FC0_TYPE_MGT 0
namespace ItlAWDL {enum class AckProbe {None};}
ItlAWDL::AckProbe awdlAckPending=ItlAWDL::AckProbe::None;
bool awdlDataInFlight=false,burstFrame=false,coexFrame=false;
struct Stats {int tx_completed_ok,tx_completed_fail,outputErrors,tx_postponed,tx_unknown_status;};
struct Softc {Stats sc_diag; int sc_mgmt_last_antenna_idx;};
struct Ifp {Stats* netStat;};struct Data {int type;};
void iwx_toggle_tx_ant(Softc*,int*){}
void process(int status,Softc* sc,Ifp* ifp,Data* txd){
 bool txfail;
"""
        + code
        + """
int main(){
 for(int i=0;i<256;i++){
 Softc sc{};Ifp ifp{&sc.sc_diag}; Data txd{8}; process(i,&sc,&ifp,&txd);
 printf("%d %d %d %d %d %d\\n",i,sc.sc_diag.tx_completed_ok,sc.sc_diag.tx_completed_fail,sc.sc_diag.outputErrors,sc.sc_diag.tx_postponed,sc.sc_diag.tx_unknown_status);
 }
}
"""
    )
    rows = [
        list(map(int, l.split())) for l in cc(root, "telemetry", defines + "\n" + test)
    ]
    print(
        name, "status, ok, fail, outputErrors", rows[1:3] + rows[64:69] + rows[129:130]
    )
    Path(name + "-tx.json").write_text(json.dumps(rows))
