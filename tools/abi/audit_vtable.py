"""Verify every compiled AWDL and LLW subclass virtual slot against the native table of its macOS version.

Usage: python3 tools/abi/audit_vtable.py [--target tahoe|sequoia|sonoma] --build <dir> --lifecycle-overrides
  tahoe:   native-vtables.json, read from the running 26.7.1 (25G241) kernel collection
  sequoia: native-vtables-24H241.json, from the 15.8.3 Kernel Debug Kit (15.8's table is identical)
  sonoma:  native-vtables-23J631.json, from the 14.8.9 Kernel Debug Kit
Slots 0x90 (free) and 0x5c8 (stop) differ by design; --lifecycle-overrides accepts them.
The #13 diagnostics also override handleOpen, handleClose, prepareBSDInterface and finalizeBSDInterface;
a slot is accepted when the driver's method has the native method's exact mangled name and signature.
Also verifies ItlLLWInterface's IO80211InfraInterface vtable slots against AirportItlwmSkywalkInterface."""
import argparse,json,re,struct,subprocess
from pathlib import Path

root=Path(__file__).parent
parser=argparse.ArgumentParser()
parser.add_argument('--build',type=Path,default=root.parents[1]/'build')
parser.add_argument('--out',type=Path,default=root.parents[1]/'build')
parser.add_argument('--lifecycle-overrides',action='store_true')
parser.add_argument('--target',choices=('tahoe','sequoia','sonoma'),default='tahoe')
args=parser.parse_args()

def load_macho(path):
    raw=path.read_bytes()
    sections=[]
    p=32
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        cmd,size=struct.unpack_from('<II',raw,p)
        if cmd==0x19:
            for i in range(struct.unpack_from('<I',raw,p+64)[0]):
                q=p+72+i*80
                addr,length,offset,align,reloff,nreloc=struct.unpack_from('<QQIIII',raw,q+32)
                sections.append(dict(addr=addr,length=length,offset=offset,reloff=reloff,nreloc=nreloc))
        if cmd==2:so,n,st,sz=struct.unpack_from('<IIII',raw,p+8)
        p+=size
    symbols=[]
    for i in range(n):
        si,nt,sec,desc,value=struct.unpack_from('<IBBHQ',raw,so+i*16)
        name=raw[st+si:raw.find(b'\0',st+si,st+sz)].decode()
        symbols.append(dict(name=name,value=value,section=sec))
    reloc_cache={}
    def get_relocations(sec_idx):
        if sec_idx in reloc_cache:
            return reloc_cache[sec_idx]
        section=sections[sec_idx-1]
        rel={}
        for i in range(section['nreloc']):
            addr,info=struct.unpack_from('<II',raw,section['reloff']+i*8)
            assert not addr & 0x80000000
            if (info>>27)&1:
                rel[addr]=symbols[info&0xffffff]['name']
            else:
                value=struct.unpack_from('<Q',raw,section['offset']+addr)[0]
                candidates=[s['name'] for s in symbols if s['section'] and s['value']==value]
                assert candidates,(hex(addr),hex(value))
                rel[addr]=candidates[0]
        reloc_cache[sec_idx]=rel
        return rel
    return sections,symbols,get_relocations

def extract_vtable_slots(sections,symbols,get_relocations,vtable_name):
    symbol=next((x for x in symbols if x['name']==vtable_name),None)
    assert symbol is not None,f'missing vtable symbol {vtable_name}'
    section=sections[symbol['section']-1]
    relocations=get_relocations(symbol['section'])
    next_vals=[s['value'] for s in symbols if s['section']==symbol['section'] and s['value']>symbol['value']]
    end_off=(min(next_vals)-section['addr']) if next_vals else section['length']
    base=symbol['value']-section['addr']+16
    slots={}
    slot=0
    while base+slot<end_off and (base+slot) in relocations:
        slots[slot]=relocations[base+slot]
        slot+=8
    return symbol,section,relocations,slots

def strip_class_sig(name):
    m=re.match(r'^__ZN(K?)(\d+)(.+)$',name)
    if not m:
        return None
    const_flag,n_str,rest=m.group(1),m.group(2),m.group(3)
    cls_len=int(n_str)
    return const_flag,rest[:cls_len],rest[cls_len:]

def demangled_method(name):
    out=subprocess.run(['xcrun','c++filt','-_',name],capture_output=True,text=True,check=True).stdout.strip()
    return re.sub(r'^.*?::(?=[^:]+\()','',out)

object_path=next((args.build/'obj').glob('AirportItlwmV2-*.o'))
sections,symbols,get_relocations=load_macho(object_path)
symbol,section,relocations,_=extract_vtable_slots(sections,symbols,get_relocations,'__ZTV16ItlAWDLInterface')

tables=json.loads((root/{'tahoe':'native-vtables.json','sequoia':'native-vtables-24H241.json','sonoma':'native-vtables-23J631.json'}[args.target]).read_text())
native=tables['IO80211AWDLProtocol']['entries'][:]
while native and int(native[-1]['packed'],16)==0:native.pop()
concrete=tables['AppleBCMWLANProximityInterface']['entries']
results=[]
for i,e in enumerate(native):
    assert e['symbols'],e
    expected=e['symbols'][0]
    if expected=='___cxa_pure_virtual':
        expected=concrete[i]['symbols'][0].replace('__ZN30AppleBCMWLANProximityInterface','__ZN16ItlAWDLInterface')
    elif e['slot'] in (0,8):
        expected=expected.replace('__ZN19IO80211AWDLProtocol','__ZN16ItlAWDLInterface')
    elif e['slot']==0x38:
        expected=expected.replace('__ZNK19IO80211AWDLProtocol','__ZNK16ItlAWDLInterface')
    elif args.lifecycle_overrides and e['slot'] in (0x90,0x5c8):
        expected=expected.replace('__ZN23IO80211VirtualInterface','__ZN16ItlAWDLInterface')
    offset=symbol['value']-section['addr']+16+e['slot']
    actual=relocations.get(offset)
    method=re.match(r'__ZNK?\d+([A-Za-z0-9_]+?)(\d+(?:handleOpen|handleClose|prepareBSDInterface|finalizeBSDInterface)E.*)$',expected)
    if method and actual and actual.startswith('__ZN16ItlAWDLInterface') and actual.endswith(method.group(2)):
        expected=actual
    results.append(dict(slot=hex(e['slot']),expected=expected,actual=actual,match=actual==expected))
failures=[x for x in results if not x['match']]
controller=next(x for x in symbols if x['name']=='__ZTV12AirportItlwm')
assert controller['section']==symbol['section']
# The controller slot macOS calls to create awdl0: 0xdd8 on Tahoe and Sequoia, 0xe00 on Sonoma (23J631).
factory_slot={'tahoe':0xdd8,'sequoia':0xdd8,'sonoma':0xe00}[args.target]
factory=get_relocations(controller['section'])[controller['value']-sections[controller['section']-1]['addr']+16+factory_slot]
assert factory=='__ZN12AirportItlwm22createVirtualInterfaceEP10ether_addrj',factory

# Audit ItlLLWInterface (IO80211InfraInterface subclass) against AirportItlwmSkywalkInterface's inherited IO80211InfraInterface slots.
skywalk_path=next((args.build/'obj').glob('AirportItlwmSkywalkInterface-*.o'))
sky_sections,sky_symbols,sky_get_relocations=load_macho(skywalk_path)
_,_,_,sky_slots=extract_vtable_slots(sky_sections,sky_symbols,sky_get_relocations,'__ZTV28AirportItlwmSkywalkInterface')
_,_,_,llw_slots=extract_vtable_slots(sections,symbols,get_relocations,'__ZTV15ItlLLWInterface')
expected_llw_count={'tahoe':469,'sequoia':465,'sonoma':451}[args.target]
llw_allowed_classes={'ItlLLWInterface','IO80211InfraInterface','IO80211SkywalkInterface','IOSkywalkEthernetInterface','IOSkywalkNetworkInterface','IOSkywalkInterface','IOEthernetController','IONetworkController','IOService','IORegistryEntry','OSObject'}
llw_results=[]
for idx in range(max(expected_llw_count,len(llw_slots))):
    slot=idx*8
    actual=llw_slots.get(slot)
    sky=sky_slots.get(slot)
    match=False
    if idx<expected_llw_count and actual and sky and actual!='___cxa_pure_virtual':
        if actual==sky:
            match=True
        else:
            sa=strip_class_sig(actual)
            ss=strip_class_sig(sky)
            if sa and ss and sa[1] in llw_allowed_classes:
                if sa[0]==ss[0] and sa[2]==ss[2]:
                    match=True
                elif demangled_method(actual)==demangled_method(sky):
                    match=True
    llw_results.append(dict(slot=hex(slot),expected=sky,actual=actual,match=match))
llw_failures=[x for x in llw_results if not x['match']]

report=dict(target=args.target,object=str(object_path),controller_factory_slot=hex(factory_slot),controller_factory=factory,slots=len(results),matches=len(results)-len(failures),failures=failures,entries=results,llw_slots=len(llw_results),llw_matches=len(llw_results)-len(llw_failures),llw_failures=llw_failures,llw_entries=llw_results)
(args.out/'compiled-vtable-audit.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({k:report[k] for k in ('target','slots','matches','failures','llw_slots','llw_matches','llw_failures')},indent=2))
assert len(llw_slots)==expected_llw_count,(len(llw_slots),expected_llw_count)
assert not failures and not llw_failures
