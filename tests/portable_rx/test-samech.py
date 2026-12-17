from pathlib import Path
import subprocess,sys,tempfile
T=Path(__file__).resolve().parent;R=T.parents[1];sys.path.insert(0,str(R/'tests'))
from peer_slot_names import SLOT,rename,unrename
s=(R/'itlwm/hal_iwx/ItlIwx.cpp').read_text();base=(T/'fixtures/same-channel-before.cpp').read_text()
def body(text,name,end):
 a=text.index(name);b=text.index(end,a);return text[a:b]
a=s.index('static bool awdlCoexSameChannelProbeWanted(');b=s.index('{',a)+1;depth=1
while depth:
 depth+=(s[b]=='{')-(s[b]=='}');b+=1
helper=s[a:b]+'\n'
method='int ItlIwx::\n'+body(s,'awdlCoexMacSend(struct iwx_softc','\n// The listener')
oldmethod='int ItlIwx::\n'+body(base,'awdlCoexMacSend(struct iwx_softc','\n// The listener').replace('awdlCoexMacSend(', 'baselineMacSend(',1)
a=s.index('    if (filterChange) {',s.index('awdlCoexBaHandle(struct'));b=a+len('    if (filterChange) {');depth=1
while depth:
 depth+=(s[b]=='{')-(s[b]=='}');b+=1
restoreBody='    // Restore expired windows even if opening failed with an uncertain firmware state.\n    const bool probeWanted = awdlCoexSameChannelProbeWanted(sc, awdlUptimeUS());\n    if ((awdlCoexSameChannelProbe.applied && !probeWanted) ||\n        (awdlCoexSameChannelProbe.restorePending && !probeWanted))\n        filterChange = true;\n'+s[a:b]
caller='struct { bool off=false; } awdlCoexBaFilter; static unsigned awdlCoexBaFilterChanges;\nvoid ItlIwx::runFilterChange(iwx_softc *sc,bool wanted,bool force){const bool filterWasOff=awdlCoexBaFilterOff;bool filterChange=force||wanted!=filterWasOff;awdlCoexBaFilter.off=wanted;const int gen=sc->sc_generation;auto stillOurs=[&](){return gen==sc->sc_generation;};\n'+restoreBody+'\n}\n'
p=r'''
#include <AWDLSameChannelProbe.hpp>
'''+SLOT+r'''
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <initializer_list>
static uint32_t htole32(uint32_t x){return x;}
#define IEEE80211_ADDR_COPY(a,b) memcpy(a,b,6)
#define IWX_FW_CMD_ID_AND_COLOR(a,b) ((a)|((b)<<8))
#define IEEE80211_IS_CHAN_2GHZ(p) ((p)->number<15)
struct ieee80211_channel { unsigned number=149; };
struct Phy { ieee80211_channel *channel=nullptr; };
struct ieee80211_node { Phy *in_phyctxt=nullptr; };
struct iwx_node { Phy *in_phyctxt=nullptr; };
struct ieee80211com { ieee80211_node *ic_bss=nullptr; uint8_t ic_myaddr[6]={0,1,2,3,4,5}; };
struct iwx_softc { ieee80211com sc_ic; int sc_generation=1; };
static unsigned ieee80211_chan2ieee(ieee80211com*,const ieee80211_channel *p){return p->number;}
struct iwx_mac_ctx_cmd { uint32_t id_and_color,action,mac_type,tsf_id; uint8_t node_addr[6],bssid_addr[6];uint32_t cck_rates,ofdm_rates,filter_flags; struct { uint32_t is_assoc,bi,reserved1,dtim_interval,data_policy,listen_interval,assoc_id; } sta; };
enum { IWX_FW_CTXT_ACTION_ADD=1,IWX_FW_CTXT_ACTION_MODIFY=2,IWX_FW_CTXT_ACTION_REMOVE=3,IWX_FW_MAC_TYPE_LISTENER=4,IWX_FW_MAC_TYPE_P2P_DEVICE=6,IWX_FW_MAC_TYPE_P2P_STA=7,IWX_TSF_ID_B=1,IWX_MAC_CONTEXT_CMD=77,kAwdlCoexMacId=1,kCoexBaTxAsking=1,kCoexBaTxAgreed=2 };
enum { IWX_MAC_FILTER_IN_PROMISC=1,IWX_MAC_FILTER_IN_CONTROL_AND_MGMT=2,IWX_MAC_FILTER_ACCEPT_GRP=4,IWX_MAC_FILTER_IN_BEACON=64,IWX_MAC_FILTER_IN_PROBE_REQUEST=4096 };
static bool awdlCoexAddrKnown=true,awdlCoexBaFilterOff=false,awdlCoexBaTxEnabled=true,awdlCoexPromiscLive=false,awdlCoexPromiscUncertain=false;
// -itlslotdiag is off in this harness; the MAC command only notes filter changes when it is on.
static bool awdlSlotDiag=false; static struct { void noteEvent(uint64_t,char,uint8_t){} } awdlSlotDiagState;
static uint32_t awdlCoexToken=1;static unsigned awdlCoexFilter=3;
static uint8_t awdlCoexAddr[6]={2,1,2,3,4,6},etherbroadcastaddr[6]={255,255,255,255,255,255};
static ieee80211_channel own;static ieee80211_channel *awdlCoexOwnChan=&own;
static ItlAWDL::SameChannelProbe awdlCoexSameChannelProbe;
static uint64_t nowUS=1000000;
static uint64_t awdlUptimeUS(){return nowUS;}
static void iwx_ack_rates(iwx_softc*,iwx_node*,int *cck,int *ofdm){*cck=15;*ofdm=21;}
static int injected; static iwx_mac_ctx_cmd submitted;
static bool awdlSchedP2pDev=false,awdlSchedP2pDevFellBack=false; static int awdlSchedP2pDevStatus;
static uint32_t awdlSchedListenerType=IWX_FW_MAC_TYPE_P2P_DEVICE;
static bool controlWantedFlag=false,awdlCoexControlRxRestorePending=false;
static uint64_t controlDeadline=0;
static bool awdlControlReceiveProbeWanted(iwx_softc*,uint64_t now){return controlWantedFlag&&now<controlDeadline;}
class ItlIwx {public:int awdlCoexMacSend(iwx_softc*,uint32_t);int baselineMacSend(iwx_softc*,uint32_t);void runFilterChange(iwx_softc*,bool,bool);int iwx_send_cmd_pdu(iwx_softc *s,int id,int flags,unsigned size,void *cmd){assert(id==IWX_MAC_CONTEXT_CMD && !flags && size==sizeof(iwx_mac_ctx_cmd));submitted=*static_cast<iwx_mac_ctx_cmd*>(cmd);if(injected==2)++s->sc_generation;if(injected==3)++awdlCoexToken;return injected==1?5:0;}};
'''+helper+method+oldmethod+caller+r'''
int main(){
 awdlCoexBaPeerAdded=true;awdlCoexBaTids=1;awdlCoexBaTxState=kCoexBaTxAsking;awdlCoexBaProbeUntilUS=1250000;
 unsigned cases=0;iwx_softc sc;ItlIwx driver;Phy phy;ieee80211_node node;ieee80211_channel station;phy.channel=&station;node.in_phyctxt=&phy;sc.sc_ic.ic_bss=&node;
 // The actual baseline and candidate command builders must emit identical bytes
 // with the flag off, on every combination of original inputs.
 for(unsigned action:{1U,2U,3U})for(unsigned filter=0;filter<4;++filter)for(bool rxoff:{false,true})for(bool same:{false,true})for(bool ba:{false,true})for(bool session:{false,true})for(bool asking:{false,true})for(bool liveWindow:{false,true}){
  injected=0;awdlCoexFilter=filter;awdlCoexBaFilterOff=rxoff;station.number=same?149:48;awdlCoexBaTxEnabled=ba;awdlCoexBaPeerAdded=session;awdlCoexBaTids=session?1:0;awdlCoexBaTxState=asking?1:2;awdlCoexBaProbeUntilUS=liveWindow?nowUS+250000:nowUS;
  awdlCoexSameChannelProbe={};assert(!driver.baselineMacSend(&sc,action));auto old=submitted;assert(!driver.awdlCoexMacSend(&sc,action));assert(!memcmp(&old,&submitted,sizeof(old)));assert(!awdlCoexSameChannelProbe.applied);
  // Enabling the flag may add only the two receive bits, during an active
  // same-channel window, with an established receive session and asking TX.
  awdlCoexSameChannelProbe.enabled=true;assert(!driver.awdlCoexMacSend(&sc,action));bool eligible=action!=3&&filter==3&&!rxoff&&same&&ba&&session&&asking&&liveWindow;
  auto expected=old;if(eligible)expected.filter_flags|=3;assert(!memcmp(&expected,&submitted,sizeof(expected)));assert(awdlCoexSameChannelProbe.applied==eligible);++cases;
 }
 auto reset=[&](){injected=0;awdlCoexFilter=3;awdlCoexBaFilterOff=false;awdlCoexBaTxEnabled=true;awdlCoexBaPeerAdded=true;awdlCoexBaTids=1;awdlCoexBaTxState=1;station.number=149;awdlCoexOwnChan=&own;awdlCoexBaProbeUntilUS=nowUS+250000;awdlCoexSameChannelProbe={};awdlCoexSameChannelProbe.enabled=true;};
 // Country/channel independent: use the actual equal current channels, no149 exception.
 for(unsigned ch:{6U,36U,44U,48U,149U,165U}){reset();own.number=station.number=ch;assert(awdlCoexSameChannelProbeWanted(&sc,nowUS));assert(!driver.awdlCoexMacSend(&sc,2));assert(submitted.filter_flags==7&&awdlCoexSameChannelProbe.applied);++cases;}own.number=149;
 // Every independent closing condition must restore even with FilterOff=false.
 for(unsigned mode=0;mode<7;++mode){reset();assert(!driver.awdlCoexMacSend(&sc,2));assert(awdlCoexSameChannelProbe.applied&&awdlCoexSameChannelProbe.opens==1);
  if(mode==0)nowUS=awdlCoexBaProbeUntilUS;
  if(mode==1)awdlCoexBaTxState=2;
  if(mode==2)awdlCoexBaPeerAdded=false;
  if(mode==3)awdlCoexBaTids=0;
  if(mode==4)awdlCoexSameChannelProbe.enabled=false;
  if(mode==5)awdlCoexBaProbeUntilUS=0;
  if(mode==6)station.number=48;
  assert(!awdlCoexSameChannelProbeWanted(&sc,nowUS));assert(!driver.awdlCoexMacSend(&sc,2));assert(!awdlCoexSameChannelProbe.applied&&awdlCoexSameChannelProbe.closes==1);assert(submitted.filter_flags==(mode==6?7U:4U));++cases;
 }
 reset();injected=1;assert(driver.awdlCoexMacSend(&sc,2)==5);assert(awdlCoexSameChannelProbe.restorePending);nowUS=awdlCoexBaProbeUntilUS;injected=0;driver.runFilterChange(&sc,false,false);assert(!awdlCoexSameChannelProbe.restorePending);
 reset();assert(!driver.awdlCoexMacSend(&sc,2));nowUS+=2000;awdlCoexBaTxState=2;injected=1;assert(driver.awdlCoexMacSend(&sc,2)==5);assert(awdlCoexSameChannelProbe.applied&&awdlCoexSameChannelProbe.restoreFailures==1&&!awdlCoexSameChannelProbe.closes);assert(!awdlCoexSameChannelProbeWanted(&sc,nowUS));injected=0;assert(!driver.awdlCoexMacSend(&sc,2));assert(!awdlCoexSameChannelProbe.applied&&awdlCoexSameChannelProbe.lastUS==2000);
 for(int failure:{1,2,3}){reset();injected=failure;int err=driver.awdlCoexMacSend(&sc,2);assert(err==(failure==1?5:0));assert(!awdlCoexSameChannelProbe.applied&&!awdlCoexSameChannelProbe.opens);++cases;}
 reset();assert(!driver.awdlCoexMacSend(&sc,2));assert(!driver.awdlCoexMacSend(&sc,3));assert(!awdlCoexSameChannelProbe.applied&&!submitted.filter_flags);
 // Boundary checks on the production lease, including wrap/absent channels.
 ItlAWDL::SameChannelProbe lease;lease.enabled=true;
 assert(!lease.wants(0,0,true,true,false,1,0));assert(!lease.wants(149,149,true,true,false,250001,0));assert(lease.wants(149,149,true,true,false,250000,0));assert(!lease.wants(149,149,true,true,false,100,100));assert(lease.wants(149,149,true,true,false,UINT64_MAX,UINT64_MAX-1));assert(!lease.wants(149,149,true,true,false,0,UINT64_MAX-1));
 for(bool oldOff:{false,true})for(bool wanted:{false,true})for(bool force:{false,true})for(bool fail:{false,true}){reset();awdlCoexBaFilterOff=oldOff;injected=fail?1:0;driver.runFilterChange(&sc,wanted,force);assert(awdlCoexBaFilterOff==(fail?oldOff:wanted));assert(awdlCoexBaFilter.off==awdlCoexBaFilterOff);++cases;}
 printf("PASS %u actual baseline/candidate command comparisons, country-independent channels, bounded windows, all restore paths, real restore-caller rollback, restore retry and generation/token failures\n",cases);
}
'''
(T/'test-samech.cpp').write_text(rename(p))
with tempfile.TemporaryDirectory(prefix='forbidden-samech-') as d:
 exe=Path(d)/'test';subprocess.run(['xcrun','clang++','-std=c++14','-fsanitize=address,undefined','-I'+str(R/'include'),str(T/'test-samech.cpp'),'-o',str(exe)],check=True);subprocess.run([str(exe)],check=True)

# Normalize only #50's separately tested immediate-ADDBA dispatch before the
# unchanged RX guard pins below. Keep this adaptation outside those pins so
# upstream can update its own RX baselines without replacing our normalization.
rx_start=s.index('iwx_rx_frame(struct')
start=s.index('                        if (request.immediate) {',s.index('ItlAWDL::parseAddbaRequest(cf, coexLen',rx_start))
end=s.index('                    } else if (ItlAWDL::parseDelba',start)
fixture=(T/'fixtures/handoff-before.cpp').read_text()
oldstart=fixture.index('                        if (request.immediate) {')
oldend=fixture.index('                    } else if (ItlAWDL::parseDelba',oldstart)
s=s[:start]+fixture[oldstart:oldend]+s[end:]

# RX parsing/address/reorder guards must be byte-identical to beta.2. The per-peer state's move into
# awdlPeer (peer_slot_names.py) is a rename only, so it's undone before hashing.
s=unrename(s)
import hashlib
# iwx_rx_pkt: the security fixes add only length checks to fixed-size notifications (audit HL05). The AWDL scheduler
# adds a session-protection tap for the follower's own sessions (-itlschedsp): their starts and ends, a failed start
# (status 0) opening no window, each start timed against its plan run (ITLAWDLSchedStartVsRun); and restart counts
# at the init_task sites only with -itlfwcrashrec. The next release adds only the generation of the last successful
# listener session start (awdlSchedStartedGen), which the overlap exceptions wait for. Then a frame-release
# notification for a cleared or unused reorder entry is dropped instead of released (added lines only). -itlschedsecond's
# itlsecondvar 1 notes when the follower's last session ended (awdlSchedSpEndedUS, one added line).
# -itlslotdiag: the session-protection handler also records each plan run's planned and confirmed window and the
# receive filter/station state at its start and end (added lines only; the session bookkeeping is unchanged).
# Sonoma's native scan dispatch now owns terminal notifications by UID. It is tested
# by native_scan_notifications.py. Removing just those non-WCL blocks must leave
# the WCL receive dispatcher exactly unchanged.
import re
a=s.index('iwx_rx_pkt(struct');b=s.index("\nvoid ItlIwx::",a)
wcl_dispatch=re.sub(r'#ifndef AIRPORT_WCL\n.*?#endif\n','',s[a:b],flags=re.S)
# Undo only the queue rejection routing covered by awdl_tvqm_teardown.py.
route = '''        const bool scdRejected = qid == IWX_DQA_CMD_QUEUE && idx < sc->txq[qid].ring_count &&
            iwxScdRejected(code, sc->txq[qid].data[idx].flags);
        if (scdRejected)
            code = IWX_SCD_QUEUE_CFG;
'''
guard = '((pkt->hdr.group_id & IWX_CMD_FAILED_MSK) && !scdRejected)'
assert wcl_dispatch.count(route) == wcl_dispatch.count(guard) == 1
wcl_dispatch = wcl_dispatch.replace(route, '').replace(guard, '(pkt->hdr.group_id & IWX_CMD_FAILED_MSK)')
# Undo only the WCL scan UID ownership guards covered by wcl_scan_join_recover.py.
wcl_scan_complete_guard = '''#ifdef AIRPORT_WCL
                if (!IWX_NOTIF_FITS(pkt, struct iwx_umac_scan_complete)) break;
                const uint32_t uid = le32toh(notif->uid);
                if (sc->sc_scan_abort_uid != 0 && uid == sc->sc_scan_abort_uid) {
                    sc->sc_scan_abort_uid = 0;
                    getMainCommandGate()->commandWakeup(&sc->sc_scan_abort_uid);
                    break;
                }
                if (sc->sc_scan_uid == 0 || uid != sc->sc_scan_uid)
                    break;
#if defined(_ITLWMX_H) || defined(IWX_TEST_WCL_SCAN_UID)
                const bool wcl_waiting_for_other_uid =
                    (sc->sc_ic.ic_wcl_scan_requested && uid != 0 && uid != sc->sc_wcl_scan_uid);
#endif
#endif
'''
wcl_scan_complete_clear = '''#ifdef AIRPORT_WCL
                if (sc->sc_scan_uid == uid)
                    sc->sc_scan_uid = 0;
#if defined(_ITLWMX_H) || defined(IWX_TEST_WCL_SCAN_UID)
                if (sc->sc_wcl_scan_uid == uid)
                    sc->sc_wcl_scan_uid = 0;
                if (wcl_waiting_for_other_uid && sc->sc_ic.ic_state == IEEE80211_S_SCAN) {
                    sc->ns_nstate = IEEE80211_S_SCAN;
                    sc->ns_arg = -1;
                    iwx_add_task(sc, sc->sc_nswq, &sc->newstate_task);
                }
#endif
#endif
'''
wcl_scan_iter_guard = '''#ifdef AIRPORT_WCL
                if (!IWX_NOTIF_FITS(pkt, struct iwx_umac_scan_iter_complete_notif)) break;
                const uint32_t uid = le32toh(notif->uid);
                if (sc->sc_scan_abort_uid != 0 && uid == sc->sc_scan_abort_uid)
                    break;
                if (sc->sc_scan_uid == 0 || uid != sc->sc_scan_uid)
                    break;
#endif
'''
assert wcl_dispatch.count(wcl_scan_complete_guard) == 1
assert wcl_dispatch.count(wcl_scan_complete_clear) == 1
assert wcl_dispatch.count(wcl_scan_iter_guard) == 1
wcl_dispatch = (
    wcl_dispatch.replace(wcl_scan_complete_guard, '')
    .replace(wcl_scan_complete_clear, '')
    .replace(wcl_scan_iter_guard, '')
)
# Undo only the U1-M2 additions to iwx_rx_pkt (new notification cases and iwx_rx_bar_frame_release delegation).
u1_m2_rx_pkt_hunks = [
    (
        '''            case IWX_MISSED_BEACONS_NOTIFICATION:
            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP, IWX_MISSED_BEACONS_NOTIF):''',
        '''            case IWX_MISSED_BEACONS_NOTIFICATION:''',
    ),
    (
        '''            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP,
                             IWX_SCD_QUEUE_CONFIG_CMD):
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP,
                             IWX_RX_BAID_ALLOCATION_CONFIG_CMD):
            case IWX_MGMT_MCAST_KEY:
            case IWX_TXPATH_FLUSH:''',
        '''            case IWX_TXPATH_FLUSH:''',
    ),
    (
        '''
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP,
                             IWX_THERMAL_DUAL_CHAIN_REQUEST):
                DPRINTF(("%s: thermal dual-chain request received\\n",
                         DEVNAME(sc)));
                break;

            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_MONITOR_NOTIF): {
                struct iwx_datapath_monitor_notif *notif;
                if (!IWX_NOTIF_FITS(pkt, struct iwx_datapath_monitor_notif))
                    break;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_datapath_monitor_notif *);
                const uint32_t monType = le32toh(notif->type);
                if (monType == IWX_DP_MON_NOTIF_TYPE_EXT_CCA) {
                    const uint64_t ccaNow = awdlUptimeUS();
                    sc->sc_diag.ext_cca_count++;
                    sc->sc_diag.ext_cca_last_ms = ccaNow / 1000;
                    itlCcaWidthOnNotif(sc, ccaNow);
                }
                DPRINTF(("%s: datapath monitor notif type=%u link=%u\\n",
                         DEVNAME(sc), monType, notif->link_id));
                break;
            }

            case IWX_BT_PROFILE_NOTIFICATION: {
                const size_t payload = iwx_rx_packet_payload_len(pkt);
                sc->sc_diag.bt_notif_count++;
                if (payload >= offsetof(struct iwx_bt_coex_prof_old_notif, wifi_loss_low_rssi)) {
                    struct iwx_bt_coex_prof_old_notif *notif;
                    SYNC_RESP_STRUCT(notif, pkt, struct iwx_bt_coex_prof_old_notif *);
                    sc->sc_diag.bt_ci_compliance = le32toh(notif->bt_ci_compliance);
                    sc->sc_diag.bt_primary_lut = uint8_t(le32toh(notif->primary_ch_lut));
                    sc->sc_diag.bt_secondary_lut = uint8_t(le32toh(notif->secondary_ch_lut));
                    sc->sc_diag.bt_activity_grading = le32toh(notif->bt_activity_grading);
                    if (payload >= sizeof(*notif)) {
                        sc->sc_diag.bt_wifi_loss_low = notif->wifi_loss_low_rssi;
                        sc->sc_diag.bt_wifi_loss_hi = notif->wifi_loss_mid_high_rssi;
                    }
                }
                break;
            }
            case IWX_WIDE_ID(IWX_BT_COEX_GROUP, IWX_BT_COEX_PROFILE_NOTIF): {
                sc->sc_diag.bt_notif_count++;
                if (IWX_NOTIF_FITS(pkt, struct iwx_bt_coex_profile_notif)) {
                    struct iwx_bt_coex_profile_notif *notif;
                    SYNC_RESP_STRUCT(notif, pkt, struct iwx_bt_coex_profile_notif *);
                    sc->sc_diag.bt_wifi_loss_low = MAX(notif->wifi_loss_low_rssi[1][0],
                                                       notif->wifi_loss_low_rssi[1][1]);
                    sc->sc_diag.bt_wifi_loss_hi = MAX(notif->wifi_loss_mid_high_rssi[1][0],
                                                      notif->wifi_loss_mid_high_rssi[1][1]);
                }
                break;
            }

            /* undocumented notification from iwx-ty-a0-gf-a0-77 image */
            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, 0xf8):
                break;

            /* undocumented notification from iwx-bz-b0-gf-a0-92 image */
            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, 0xfc):
                break;

            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_END_NOTIF):
                sc->sc_system_stats_cleared = 1;
                getMainCommandGate()->commandWakeup(&sc->sc_system_stats_cleared);
                break;

            case IWX_WIDE_ID(IWX_STATISTICS_GROUP, IWX_STATISTICS_OPER_NOTIF): {
                struct iwx_system_statistics_notif_oper *notif;
                if (!IWX_NOTIF_FITS(pkt, struct iwx_system_statistics_notif_oper))
                    break;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_system_statistics_notif_oper *);
                (void)notif;
                break;
            }

            case IWX_WIDE_ID(IWX_STATISTICS_GROUP, IWX_STATISTICS_OPER_PART1_NOTIF): {
                struct iwx_system_statistics_part1_notif_oper *notif;
                if (!IWX_NOTIF_FITS(pkt, struct iwx_system_statistics_part1_notif_oper))
                    break;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_system_statistics_part1_notif_oper *);
                (void)notif;
                break;
            }

            case IWX_PSM_UAPSD_AP_MISBEHAVING_NOTIFICATION: {
                struct ieee80211com *ic = &sc->sc_ic;
                struct ieee80211_node *ni = ic->ic_bss;
                struct iwx_uapsd_misbehaving_ap_notif *notif;
                if (!IWX_NOTIF_FITS(pkt, struct iwx_uapsd_misbehaving_ap_notif))
                    break;
                SYNC_RESP_STRUCT(notif, pkt, struct iwx_uapsd_misbehaving_ap_notif *);
#ifdef IEEE80211_NODE_UAPSD
                if (ni == NULL || (ni->ni_flags & IEEE80211_NODE_UAPSD) == 0)
                    break;
                if (ifp->if_flags & IFF_DEBUG)
                    XYLog("%s: firmware reported uAPSD misbehaving AP on sta %u, disabling uAPSD\\n",
                          DEVNAME(sc), le32toh(notif->sta_id));
                ni->ni_flags &= ~IEEE80211_NODE_UAPSD;
                ni->ni_uapsd_ac = 0;
                ni->ni_uapsd_maxsp = 0;
                if (ic->ic_flags & IEEE80211_F_PMGTON)
                    (void)iwx_set_pslevel(sc, 0, 3, 1);
#else
                if (ni != NULL && (ifp->if_flags & IFF_DEBUG))
                    XYLog("%s: firmware reported uAPSD misbehaving AP on sta %u\\n",
                          DEVNAME(sc), le32toh(notif->sta_id));
#endif
                break;
            }

            case IWX_WIDE_ID(IWX_MAC_CONF_GROUP,
                             IWX_CHANNEL_SWITCH_START_NOTIF): {
                if (sc->sc_ic.ic_opmode != IEEE80211_M_STA ||
                    sc->sc_ic.ic_state != IEEE80211_S_RUN)
                    break;
                if (ifp->if_flags & IFF_DEBUG)
                    XYLog("%s: firmware channel switch notification 0x%x\\n",
                          DEVNAME(sc), code);
                if ((sc->sc_flags & IWX_FLAG_SHUTDOWN) == 0)
                    task_add(systq, &sc->init_task);
                break;
            }
''',
        '',
    ),
    (
        '''            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SHARED_MEM_CFG_CMD):
                break;

            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SYSTEM_STATISTICS_CMD):
                break;

            case IWX_WIDE_ID(IWX_DATA_PATH_GROUP, IWX_RLC_CONFIG_CMD):
                break;''',
        '''            case IWX_WIDE_ID(IWX_SYSTEM_GROUP, IWX_SHARED_MEM_CFG_CMD):
                break;''',
    ),
    (
        '''            case IWX_WIDE_ID(IWX_LEGACY_GROUP, IWX_BAR_FRAME_RELEASE):
                iwx_rx_bar_frame_release(sc, pkt, ml);
                break;''',
        '''            case IWX_WIDE_ID(IWX_LEGACY_GROUP, IWX_BAR_FRAME_RELEASE): {
                struct iwx_bar_frame_release *release;
                if (!IWX_NOTIF_FITS(pkt, struct iwx_bar_frame_release))     // before any field is read
                    break;
                SYNC_RESP_STRUCT(release, pkt, struct iwx_bar_frame_release *);
                unsigned int baid = le32_get_bits(release->ba_info,
                                  IWX_BAR_FRAME_RELEASE_BAID_MASK);
                unsigned int nssn = le32_get_bits(release->ba_info,
                                  IWX_BAR_FRAME_RELEASE_NSSN_MASK);
                unsigned int sta_id = le32_get_bits(release->sta_tid,
                                    IWX_BAR_FRAME_RELEASE_STA_MASK);
                unsigned int tid = le32_get_bits(release->sta_tid,
                                 IWX_BAR_FRAME_RELEASE_TID_MASK);
                struct iwx_rxba_data *baid_data;
                
                if (iwx_rx_packet_payload_len(pkt) < sizeof(*release))
                    break;
                
                if (baid == IWX_RX_REORDER_DATA_INVALID_BAID || baid >= IWX_MAX_BAID)
                    break;
                
                baid_data = &sc->sc_rxba_data[baid];
                
                if (!baid_data) {
                    DPRINTFN(1, ("Got valid BAID %d but not allocated, invalid BAR release!\\n",
                     baid));
                    break;
                }
                
                if (sta_id == kAwdlBaStationId)
                    ++awdlBaBarReleases;
                // a cleared or never used entry has no buffer to release (and buf_size 0 would divide by zero).
                if (!baid_data->reorder_buf.buf_size || baid_data->reorder_buf.removed ||
                    baid_data->baid != baid) {
                    ++awdlRxBaReleaseStale;
                    break;
                }
                if (tid != baid_data->tid || sta_id != baid_data->sta_id) {
                    DPRINTFN(1, ("baid 0x%x is mapped to sta:%d tid:%d, but BAR release received for sta:%d tid:%d\\n",
                                 baid, baid_data->sta_id, baid_data->tid, sta_id,
                                 tid));
                    break;
                }
                
                iwx_release_frames(sc, sc->sc_ic.ic_bss, baid_data, &baid_data->reorder_buf, nssn, ml);
                
                break;
            }''',
    ),
    (
        '''            case IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP, IWX_PNVM_INIT_COMPLETE_NTFY): {
                struct iwl_pnvm_init_complete_ntfy *pnvm_ntf;
                SYNC_RESP_STRUCT(pnvm_ntf, pkt, struct iwl_pnvm_init_complete_ntfy *);
                sc->sc_pnvm_status = IWX_NOTIF_FITS(pkt, struct iwl_pnvm_init_complete_ntfy)
                    ? le32toh(pnvm_ntf->status) : 0;
                if (IWX_NOTIF_FITS(pkt, struct iwl_pnvm_init_complete_ntfy))
                    XYLog("PNVM complete notification received with status 0x%0x\\n", sc->sc_pnvm_status);
                sc->sc_init_complete |= IWX_PNVM_COMPLETE;
                getMainCommandGate()->commandWakeup(&sc->sc_init_complete);
                break;
            }''',
        '''            case IWX_WIDE_ID(IWX_REGULATORY_AND_NVM_GROUP, IWX_PNVM_INIT_COMPLETE_NTFY):
                sc->sc_init_complete |= IWX_PNVM_COMPLETE;
                getMainCommandGate()->commandWakeup(&sc->sc_init_complete);
                struct iwl_pnvm_init_complete_ntfy *pnvm_ntf;
                SYNC_RESP_STRUCT(pnvm_ntf, pkt, struct iwl_pnvm_init_complete_ntfy *);
                if (IWX_NOTIF_FITS(pkt, struct iwl_pnvm_init_complete_ntfy))
                    XYLog("PNVM complete notification received with status 0x%0x\\n", le32toh(pnvm_ntf->status));
                break;''',
    ),
]
for old_hunk, new_hunk in u1_m2_rx_pkt_hunks:
    assert wcl_dispatch.count(old_hunk) == 1
    wcl_dispatch = wcl_dispatch.replace(old_hunk, new_hunk)
assert hashlib.sha256(wcl_dispatch.encode()).hexdigest()=='6413a7f4d3d4d89b364bdbf0b3f51bcb429c399311c0b2ffa00078a18c977589'
# iwx_rx_mpdu_mq: the next release adds only a read-only per-antenna signal tap (ITLAWDLChainRssi) after the RSSI,
# and a read-only count of A-MSDU subframes with AWDL's BSSID inside the existing A-MSDU branch (ITLAWDLAmsduRx).
# -itlrxdiag adds read-only counts of the frames already dropped as too short or failing hardware decryption.
# The promiscuous listener's encrypted and too-short frames are dropped before those checks count them, with the
# same rule as iwx_rx_frame's receive isolation (awdlCoexListenerFrame, tests/awdl_scan_visibility.py).
a=s.index('iwx_rx_mpdu_mq(struct');b=s.index("\nvoid ItlIwx::",a)
mpdu_mq = s[a:b]
# Undo the non-monitor RADA trailing FCS/MIC trim (2026-12-16: Linux iwl_mvm_create_skb / iwl_mld_build_rx_skb
# IWL_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK, and upfront mpdu_len <= maxlen - desc_size check).
new_mq_hunk = """    len = le16toh(desc->mpdu_len);
    if (len > maxlen - desc_size) {
        IC2IFP(ic)->netStat->inputErrors++;
        mbuf_freem(m);
        return;
    }
    if (ic->ic_opmode != IEEE80211_M_MONITOR) {
        // Strip trailing FCS/MIC bytes that RADA did not remove (e.g. management frames or promiscuous listener
        // frames; Linux iwl_mvm_create_skb / iwl_mld_build_rx_skb: IWL_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK).
        const uint32_t mic_crc_len =
            (desc->mac_flags1 & IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK) >> IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT;
        if (mic_crc_len != 0) {
            len = len > mic_crc_len ? len - mic_crc_len : 0;
            ++awdlCoexRxMicCrcTrimmed;
        }
    }
    const bool rxDescAx = sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210;
    const uint8_t rxDescChan = rxDescAx ? desc->v3.channel : desc->v1.channel;
    const uint32_t rxDescRate = le32toh(rxDescAx ? desc->v3.rate_n_flags : desc->v1.rate_n_flags);
    const uint8_t rxDescMask = rxDescAx ? desc->v3.mac_context : 0;
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        /* Allow control frames in monitor mode. */
        if (len < sizeof(struct ieee80211_frame_cts)) {
            ic->ic_stats.is_rx_tooshort++;
            itlRxDiagNote(2, ic, (const uint8_t *)pktdata + desc_size, len, rxDescAx, rxDescMask, rxDescChan, rxDescRate);
            IC2IFP(ic)->netStat->inputErrors++;
            mbuf_freem(m);
            return;
        }
    } else if (len < sizeof(struct ieee80211_frame)) {
        if (awdlCoexListenerFrame(ic, rxDescChan > 0 && rxDescChan < nitems(ic->ic_channels), rxDescChan, rxDescAx,
                                  rxDescMask)) {
            ++awdlCoexPromiscEarlyShort;
            mbuf_freem(m);
            return;
        }
        ic->ic_stats.is_rx_tooshort++;
        itlRxDiagNote(2, ic, (const uint8_t *)pktdata + desc_size, len, rxDescAx, rxDescMask, rxDescChan, rxDescRate);
        IC2IFP(ic)->netStat->inputErrors++;
        mbuf_freem(m);
        return;
    }"""
old_mq_hunk = """    len = le16toh(desc->mpdu_len);
    const bool rxDescAx = sc->sc_device_family >= IWX_DEVICE_FAMILY_AX210;
    const uint8_t rxDescChan = rxDescAx ? desc->v3.channel : desc->v1.channel;
    const uint32_t rxDescRate = le32toh(rxDescAx ? desc->v3.rate_n_flags : desc->v1.rate_n_flags);
    const uint8_t rxDescMask = rxDescAx ? desc->v3.mac_context : 0;
    if (ic->ic_opmode == IEEE80211_M_MONITOR) {
        /* Allow control frames in monitor mode. */
        if (len < sizeof(struct ieee80211_frame_cts)) {
            ic->ic_stats.is_rx_tooshort++;
            if (len <= maxlen - desc_size)
                itlRxDiagNote(2, ic, (const uint8_t *)pktdata + desc_size, len, rxDescAx, rxDescMask, rxDescChan, rxDescRate);
            IC2IFP(ic)->netStat->inputErrors++;
            mbuf_freem(m);
            return;
        }
    } else if (len < sizeof(struct ieee80211_frame)) {
        if (awdlCoexListenerFrame(ic, rxDescChan > 0 && rxDescChan < nitems(ic->ic_channels), rxDescChan, rxDescAx,
                                  rxDescMask)) {
            ++awdlCoexPromiscEarlyShort;
            mbuf_freem(m);
            return;
        }
        ic->ic_stats.is_rx_tooshort++;
        if (len <= maxlen - desc_size)
            itlRxDiagNote(2, ic, (const uint8_t *)pktdata + desc_size, len, rxDescAx, rxDescMask, rxDescChan, rxDescRate);
        IC2IFP(ic)->netStat->inputErrors++;
        mbuf_freem(m);
        return;
    }
    if (len > maxlen - desc_size) {
        IC2IFP(ic)->netStat->inputErrors++;
        mbuf_freem(m);
        return;
    }"""
assert mpdu_mq.count(new_mq_hunk) == 1
mpdu_mq = mpdu_mq.replace(new_mq_hunk, old_mq_hunk)
# Undo the receive timestamp's clock (2026-12-15: GP2, as Linux and OpenBSD, instead of the AP's TSF), checked in
# tests/iwx_u1_m1_power_assoc.py.
gp2_note = mpdu_mq.index("    // The device's clock (GP2), not the AP's TSF:")
gp2_end = mpdu_mq.index("    rxi.rxi_tstamp = device_timestamp;\n", gp2_note) + len("    rxi.rxi_tstamp = device_timestamp;\n")
mpdu_mq = mpdu_mq[:gp2_note] + mpdu_mq[gp2_end:]
for ver in ("v3", "v1"):
    line = "        device_timestamp = le32toh(desc->%s.gp2_on_air_rise);\n" % ver
    assert mpdu_mq.count(line) == 1
    mpdu_mq = mpdu_mq.replace(line, line + "        rxi.rxi_tstamp = (uint32_t)le64toh(desc->%s.tsf_on_air_rise);\n" % ver)
# Undo only U1-M2 32-bit status/gp2 endianness alignment.
for old_hunk, new_hunk in [
    ('htole32(IWX_RX_MPDU_RES_STATUS_CRC_OK)', 'htole16(IWX_RX_MPDU_RES_STATUS_CRC_OK)'),
    ('htole32(IWX_RX_MPDU_RES_STATUS_OVERRUN_OK)', 'htole16(IWX_RX_MPDU_RES_STATUS_OVERRUN_OK)'),
    ('le32toh(desc->status)', 'le16toh(desc->status)'),
    ('le32toh(desc->v3.gp2_on_air_rise)', 'desc->v3.gp2_on_air_rise'),
    ('le32toh(desc->v1.gp2_on_air_rise)', 'desc->v1.gp2_on_air_rise'),
]:
    mpdu_mq = mpdu_mq.replace(old_hunk, new_hunk)
assert hashlib.sha256(mpdu_mq.encode()).hexdigest()=='72cba63050902e8156a4d30627a06972e2173b1b619795488176572efa358c05'
# iwx_rx_frame: 0.6.0 adds only the phone's 5 GHz channel tracking from its TLV 18 sequence (PR #21). The AWDL
# scheduler adds, each behind its own flag: frame counts while the follower runs (-itlschedsp); each peer's election v2
# and sync TLV for the election (-itlschedclock), with the frame's RSSI, band and version (-itlschedelecrssi,
# -itlschedelecapple) at its on-air time (-itlschedonair); a count of AWDL frames heard on 6 and a drop of channel 6's
# promiscuous frames after the AWDL hand-off unless the station is on 6 (-itlschedch6); group AWDL data heard on 6
# passed to the hand-off (-itlawdlch6group), without the schedule-peer timing note; group data per slot
# (-itlschedch6peer); measurements only with -itlsvctiming, -itlschedskew and -itlrxloss. The next release adds only a
# count of received frames by reported channel while the listener is added (ITLAWDLListenerRxChan), read-only. Then
# a peer's DELBA and data are matched to that peer's slot (ItlAWDL::addedSlotFor) instead of the one BA peer: the same
# peer with one slot, the only change without -itlawdlmultipeer. Then an ADDBA answer to our request and a DELBA of our
# send session are matched to the sending peer's slot and its own request count (slot 0's as before). Then a further
# slot's peer's sync frames and data feed that slot's own schedule (added lines only). Then every device's 5 GHz
# AirDrop channel is noted for ITLAWDLPeerChannels (#45, diagnostics only; added lines only). Then a DELBA also finds
# a slot whose station is being added (ownedSlotFor), and only unicast QoS data to us with TID 0-7 keeps a receive
# session alive.
# Mixed-channel listen experiment: confirmed second-channel RX learns peers and delivers data; home-channel
# timing calibration and BA setup remain unchanged. Receive address and length checks are unchanged.
# Step 2b (-itlschedsecondtx only): sync frames heard during an executed second-channel visit also keep the peers'
# schedules (still home presence; timing checked against the second channel's entries, never calibrated there).
# Step 2d (-itlschedsecondsync only): Block Ack requests, teardowns and answers are also accepted when heard during
# an executed second-channel visit (the frame's own channel); the home-channel condition is unchanged.
# -itlawdlamsdutx (A-MSDU send, step A2): our send agreement keeps the answer's A-MSDU bit per slot and clears it on
# a DELBA of that session (added lines only; the answer's matching and every receive check are unchanged).
# Both merged for 0.7.0-alpha.4 (second-channel steps 2b-2d and the A-MSDU send agreement).
# After 0.7.0-alpha.4: while a scan runs, beacons and probe responses are no longer dropped by channel 6's handle
# or the listener's promiscuous receive, so networks on 6 and on the listener's channel reach macOS's scan
# (added condition only; AWDL's hand-off and every receive check are unchanged).
# -itlslotdiag: AWDL action frames and data to us or to a group are counted by plan entry, and unicast to us by the
# receive filter's state (added lines only; every receive check and the hand-off are unchanged).
# ITLAWDLPeerTraffic: a further count, channel and width per slot for bulk data from a known peer (added lines
# only; every receive check and the hand-off are unchanged).
# #119: the scan exception reads macOS's in-progress scan (ic_wcl_scan_requested) instead of the request's type
# (one condition swapped; every receive check and the hand-off are unchanged).
# -itlawdlframedump: a copy of each heard AWDL sync frame is kept for the registry (added lines only; every receive
# check and the hand-off are unchanged).
# -itlscandiag: each beacon and probe response heard while macOS's scan runs is counted by channel and by the
# name asked for (added lines only; every receive check and the hand-off are unchanged).
# -itlpeercache: unicast data from a known peer to the Mac's own address also records its time on the peer slot
# (dataRxUS), for IO80211's per-peer activity time (one added statement; every receive check and the hand-off are
# unchanged).
# -itlpeercache, first contact: the same unicast data also records its time on the peer's heard entry
# (awdlCoexPeerData), so a peer without a station is cached too (two added lines; every receive check and the
# hand-off are unchanged).
# -itlawdlframedump: the heard-frame ring is reached through the allocated store (awdlFrameDumpStore->rx), made
# only with the flag (one line changed; every receive check and the hand-off are unchanged).
# The receive isolation's listener test moves into awdlCoexListenerFrame, shared with iwx_rx_mpdu_mq (same rule;
# tests/awdl_scan_visibility.py runs it).
# ITLAWDLTimeline: an AWDL action frame from an added peer is also counted (awdlTimelinePeerAction), for the
# per-second timeline (a loop over the peer slots and one counter; every receive check and the hand-off are unchanged).
# Listener frames from HE peers (2026-12-16): an action frame split over mbufs is copied contiguous, and the 4-byte HT
# Control of a +HTC frame (Order bit) is removed from action and QoS data frames before parsing, so the parser and
# awdl0 see the plain header; a trailing FCS is cut when only then the TLVs parse. Failures are counted with the last
# bad frame's head (ITLAWDLCoexActionForm/ActionBadHead). Plain frames take exactly the old path.
# -itlawdlnativebaproof (read-only BA observation): retires the observation handle on peer DELBA; every receive check and hand-off are unchanged.
a=s.index('iwx_rx_frame(struct');b=s.index("\nvoid ItlIwx::",a)
rx_pin=s[a:b]
ba_proof_delba=unrename("""                            if (awdlNativeBaProofEnabled && awdlNativeBaProof.retirePeer(sc->sc_generation,
                                awdlCoexToken, uint32_t(awdlPeer.epoch), awdlPeerIndex(awdlPeer)))
                                awdlPublishNativeBaTrial();\n""")
assert rx_pin.count(ba_proof_delba)==1
rx_pin=rx_pin.replace(ba_proof_delba,'',1)
assert hashlib.sha256(rx_pin.encode()).hexdigest()=='0bf8fd860e7da969b64f127b5cb1032e56641513dcfab9416f76b8dda23d1ee7'
raw_s=(R/'itlwm/hal_iwx/ItlIwx.cpp').read_text();ra=raw_s.index('iwx_rx_frame(struct');rx_frame_src=raw_s[ra:raw_s.index("\nvoid ItlIwx::",ra)]

# Extracted production ASan/UBSan check for MFLG1_MIC_CRC_LEN FCS trim + AWDL Action/Data RX normalization.
act_norm_a = rx_frame_src.index("            size_t coexLen = mbuf_len(m);")
act_norm_b = rx_frame_src.index("            if (awdlCoexRx && coexContiguous && coexParse == ItlAWDL::ParseResult::Valid)")
act_norm_src = rx_frame_src[act_norm_a:act_norm_b]

data_norm_a = rx_frame_src.index("            size_t dataLen = mbuf_len(m);")
data_norm_b = rx_frame_src.index("                    if (!(cf[4] & 1) && awdlCoexAddrKnown")
data_norm_src = rx_frame_src[data_norm_a:data_norm_b]

norm_prog = r'''
#include <AWDLFrameParser.hpp>
#include <AWDLDataFrame.hpp>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <vector>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define nitems(x) (sizeof(x) / sizeof((x)[0]))
#define IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_MASK 0xf0
#define IWX_RX_MPDU_MFLG1_MIC_CRC_LEN_SHIFT 3
#define IWX_RATE_MCS_MOD_TYPE_POS 8
#define IWX_RATE_MCS_MOD_TYPE_MSK (0x7 << 8)
#define IWX_RATE_MCS_CHAN_WIDTH_POS 11
#define IWX_RATE_MCS_CHAN_WIDTH_MSK (0x7 << 11)
#define IWX_RATE_MCS_CHAN_WIDTH_80 (0x2 << 11)
enum { IEEE80211_M_STA = 1, IEEE80211_M_MONITOR = 8, IWX_DEVICE_FAMILY_AX210 = 7 };
struct ieee80211_frame { uint8_t b[24]; };
struct ieee80211_frame_cts { uint8_t b[10]; };
struct FakeMbuf {
    std::vector<uint8_t> seg;
    FakeMbuf *next = nullptr;
    size_t pkthdr_len = 0;
    bool freed = false;
};
using mbuf_t = FakeMbuf *;
static size_t mbuf_len(mbuf_t m) { return m->seg.size(); }
static FakeMbuf *mbuf_next(mbuf_t m) { return m->next; }
static size_t mbuf_pkthdr_len(mbuf_t m) { return m->pkthdr_len; }
static void mbuf_freem(mbuf_t m) { m->freed = true; }
static int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
    uint8_t *dst = static_cast<uint8_t *>(out);
    size_t cur = 0, copied = 0;
    for (FakeMbuf *p = m; p && copied < len; p = p->next) {
        if (cur + p->seg.size() > off) {
            size_t start = off > cur ? off - cur : 0;
            size_t take = MIN(p->seg.size() - start, len - copied);
            memcpy(dst + copied, p->seg.data() + start, take);
            copied += take;
        }
        cur += p->seg.size();
    }
    return copied == len ? 0 : 1;
}
struct NetStat { uint32_t inputErrors = 0; };
struct Ifp { NetStat ns; NetStat *netStat = &ns; };
struct Stats { uint32_t is_rx_tooshort = 0; };
struct ieee80211com { int ic_opmode = IEEE80211_M_STA; uint8_t ic_channels[200] = {}; Stats ic_stats; Ifp ifp; };
static Ifp *IC2IFP(ieee80211com *ic) { return &ic->ifp; }
struct iwx_softc { int sc_device_family = IWX_DEVICE_FAMILY_AX210; };
struct iwx_rx_mpdu_desc {
    uint16_t mpdu_len = 0;
    uint8_t mac_flags1 = 0;
    struct { uint8_t channel = 149; uint32_t rate_n_flags = 0; uint8_t mac_context = 2; } v3, v1;
};
static uint16_t le16toh(uint16_t x) { return x; }
static uint32_t le32toh(uint32_t x) { return x; }
static bool listenerFrameFlag = true;
static bool awdlCoexListenerFrame(ieee80211com *, bool, unsigned, bool, uint8_t) { return listenerFrameFlag; }
static void itlRxDiagNote(unsigned, ieee80211com *, const uint8_t *, uint32_t, bool, uint8_t, uint8_t, uint32_t) {}

static bool awdlCoexRx = true, awdlCoexData = true, awdlCoexCh6Group = false, awdlSchedCh6 = false;
static unsigned awdlCoexChannel = 149, kAwdlSchedCh6Channel = 6;
static uint32_t awdlCoexActionFix[3], awdlCoexActionFail[3], awdlCoexDataHtcStripped, awdlCoexRxMicCrcTrimmed;
static uint32_t awdlCoexZeroPadTrimmed, awdlCoexActionBadLen, awdlCoexPromiscEarlyShort;
static uint32_t awdlCoexDataRxGroup, awdlCoexDataRxUcast, awdlCoexDataRxRetry, awdlCoexRxModulation[8];
static uint32_t awdlCoexRxWide80, awdlCoexRxVht80TwoStream, awdlCoexDataRxNotCopied, awdlCoexDataRx;
static uint32_t awdlCoexDataRxOffChannel, awdlCoexDataRxUnknownPeer;
static uint8_t awdlCoexActionBuf[2400], awdlCoexActionBadHead[48], awdlCoexDataBuf[2400];
static bool peerKnownFlag = true;
static uint64_t awdlUptimeUS() { return 1000000; }
static bool awdlVht80TwoStream(uint32_t) { return false; }
static bool awdlSchedSecondReceiveChannel(ieee80211com *, unsigned) { return false; }
static bool awdlCoexPeerKnown(const uint8_t *, uint64_t) { return peerKnownFlag; }
static void awdlCoexNoteRejectReason(const uint8_t *, uint64_t) {}

static bool runMqTrim(ieee80211com *ic, iwx_softc *sc, iwx_rx_mpdu_desc *desc, mbuf_t m,
                      const void *pktdata, size_t maxlen, size_t desc_size, uint32_t &len) {
''' + new_mq_hunk.replace('return;', 'return false;') + r'''
    return true;
}

static ItlAWDL::ParseResult runActionNorm(mbuf_t m, const uint8_t *&cf, size_t &outCoexLen) {
''' + act_norm_src + r'''
    outCoexLen = coexLen;
    return coexParse;
}

static bool runDataNorm(ieee80211com *ic, mbuf_t m, const uint8_t *cf, bool chanValid, int chanidx,
                        uint32_t rate_n_flags, size_t &outLen) {
''' + data_norm_src + r'''
                        outLen = dataLen;
                        return true;
                    }
                }
            }
    return false;
}

static std::vector<uint8_t> makeValidAction() {
    std::vector<uint8_t> f(40 + 3 + 27, 0);
    f[0] = 0xd0; f[1] = 0x00;
    const uint8_t dst[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    const uint8_t src[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    memcpy(&f[4], dst, 6); memcpy(&f[10], src, 6); memcpy(&f[16], dst, 6);
    f[24] = 0x7f; f[25] = 0x00; f[26] = 0x17; f[27] = 0xf2; f[28] = 0x08;
    f[29] = 0x10; f[30] = 0x00; // PSF
    f[40] = 4; f[41] = 27; f[42] = 0; // Sync TLV (27 bytes)
    f[43] = 149; f[46] = 149; f[48] = 16; f[50] = 110;
    memcpy(&f[43 + 21], src, 6);
    return f;
}

static std::vector<uint8_t> makeValidQosData() {
    std::vector<uint8_t> f(26 + 16 + 48, 0);
    f[0] = 0x88; f[1] = 0x00;
    const uint8_t dst[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    const uint8_t src[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t bssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    memcpy(&f[4], dst, 6); memcpy(&f[10], src, 6); memcpy(&f[16], bssid, 6);
    const uint8_t llc[16] = {0xaa, 0xaa, 3, 0, 0x17, 0xf2, 8, 0, 3, 4, 1, 0, 0, 0, 0x86, 0xdd};
    memcpy(&f[26], llc, 16);
    f[26 + 16 + 0] = 0x60; // IPv6
    f[26 + 16 + 4] = 0x00; f[26 + 16 + 5] = 8; // 8-byte IPv6 payload
    return f;
}

int main() {
    ieee80211com ic; iwx_softc sc;
    // 1. MFLG1_MIC_CRC_LEN = 4 bytes stripped in STA/coex mode, preserved in monitor mode.
    auto baseAct = makeValidAction();
    auto paddedFcs = baseAct;
    paddedFcs.insert(paddedFcs.end(), 8, 0x00); // 8 zero-pad bytes (issue #6)
    const uint8_t fcs[4] = {0xde, 0xad, 0xbe, 0xef};
    paddedFcs.insert(paddedFcs.end(), fcs, fcs + 4); // 4 non-zero FCS bytes from promisc RADA bypass
    iwx_rx_mpdu_desc desc;
    desc.mpdu_len = uint16_t(paddedFcs.size());
    desc.mac_flags1 = 2U << 4; // 2 * 2 = 4 bytes FCS
    std::vector<uint8_t> pkt(64 + paddedFcs.size(), 0);
    FakeMbuf m0;
    uint32_t trimmedLen = 0;
    assert(runMqTrim(&ic, &sc, &desc, &m0, pkt.data(), pkt.size(), 64, trimmedLen));
    assert(trimmedLen == baseAct.size() + 8 && awdlCoexRxMicCrcTrimmed == 1);
    m0.seg.assign(paddedFcs.begin(), paddedFcs.begin() + trimmedLen);
    m0.pkthdr_len = trimmedLen;
    const uint8_t *cf = m0.seg.data();
    size_t coexLen = 0;
    assert(runActionNorm(&m0, cf, coexLen) == ItlAWDL::ParseResult::Valid);
    assert(coexLen == baseAct.size() && awdlCoexZeroPadTrimmed == 1);

    // Monitor mode keeps FCS intact.
    ic.ic_opmode = IEEE80211_M_MONITOR;
    assert(runMqTrim(&ic, &sc, &desc, &m0, pkt.data(), pkt.size(), 64, trimmedLen));
    assert(trimmedLen == paddedFcs.size() && awdlCoexRxMicCrcTrimmed == 1);
    ic.ic_opmode = IEEE80211_M_STA;

    // 20-byte BAR + 4-byte FCS (mpdu_len = 24) on promiscuous listener drops as awdlCoexPromiscEarlyShort.
    desc.mpdu_len = 24;
    FakeMbuf mBar;
    assert(!runMqTrim(&ic, &sc, &desc, &mBar, pkt.data(), pkt.size(), 64, trimmedLen));
    assert(mBar.freed && awdlCoexPromiscEarlyShort == 1 && ic.ic_stats.is_rx_tooshort == 0);

    // 2. Fallback FCS + zero-padding trim in iwx_rx_frame even if mac_flags1 was 0.
    FakeMbuf mFallback;
    mFallback.seg = paddedFcs;
    mFallback.pkthdr_len = paddedFcs.size();
    cf = mFallback.seg.data();
    assert(runActionNorm(&mFallback, cf, coexLen) == ItlAWDL::ParseResult::Valid);
    assert(coexLen == baseAct.size() && awdlCoexActionFix[2] == 1 && awdlCoexZeroPadTrimmed == 2);

    // 3. +HTC Action frame (4-byte HT Control present AND residual Order bit) + chained mbuf.
    auto htcAct = baseAct;
    htcAct[1] |= 0x80;
    const uint8_t htcField[4] = {0x11, 0x22, 0x33, 0x44};
    htcAct.insert(htcAct.begin() + 24, htcField, htcField + 4);
    FakeMbuf s1, s2;
    s1.seg.assign(htcAct.begin(), htcAct.begin() + 26);
    s2.seg.assign(htcAct.begin() + 26, htcAct.end());
    s1.next = &s2;
    s1.pkthdr_len = htcAct.size();
    cf = s1.seg.data();
    assert(runActionNorm(&s1, cf, coexLen) == ItlAWDL::ParseResult::Valid);
    assert(coexLen == baseAct.size() && !(cf[1] & 0x80) && awdlCoexActionFix[0] == 1 && awdlCoexActionFix[1] == 1);

    auto resOrderAct = baseAct;
    resOrderAct[1] |= 0x80;
    FakeMbuf mRes;
    mRes.seg = resOrderAct;
    mRes.pkthdr_len = resOrderAct.size();
    cf = mRes.seg.data();
    assert(runActionNorm(&mRes, cf, coexLen) == ItlAWDL::ParseResult::Valid);
    assert(coexLen == baseAct.size() && !(cf[1] & 0x80) && awdlCoexActionFix[1] == 2);

    // 4. QoS Data: chained mbuf + +HTC (both 4-byte field and residual Order bit) + trailing 4-byte FCS.
    auto baseData = makeValidQosData();
    auto htcData = baseData;
    htcData[1] |= 0x80;
    htcData.insert(htcData.begin() + 26, htcField, htcField + 4);
    htcData.insert(htcData.end(), fcs, fcs + 4);
    FakeMbuf d1, d2;
    d1.seg.assign(htcData.begin(), htcData.begin() + 31);
    d2.seg.assign(htcData.begin() + 31, htcData.end());
    d1.next = &d2;
    d1.pkthdr_len = htcData.size();
    size_t outDataLen = 0;
    assert(runDataNorm(&ic, &d1, d1.seg.data(), true, 149, IWX_RATE_MCS_CHAN_WIDTH_80, outDataLen));
    assert(outDataLen == baseData.size() && awdlCoexDataHtcStripped == 1 && awdlCoexDataRxNotCopied == 0);

    auto resData = baseData;
    resData[1] |= 0x80;
    FakeMbuf dRes;
    dRes.seg = resData;
    dRes.pkthdr_len = resData.size();
    assert(runDataNorm(&ic, &dRes, dRes.seg.data(), true, 149, 0, outDataLen));
    assert(outDataLen == baseData.size() && awdlCoexDataHtcStripped == 2);

    printf("PASS MFLG1_MIC_CRC_LEN FCS trim, zero-pad+FCS fallback, +HTC (present & residual), and chained-mbuf AWDL Action/Data RX\n");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='forbidden-rxnorm-') as d:
 src_cpp = Path(d) / 'rxnorm.cpp'
 exe_cpp = Path(d) / 'rxnorm'
 src_cpp.write_text(norm_prog)
 subprocess.run(['xcrun', 'clang++', '-std=c++14', '-fsanitize=address,undefined', '-I' + str(R / 'include'),
                 str(src_cpp), '-o', str(exe_cpp)], check=True)
 subprocess.run([str(exe_cpp)], check=True)
