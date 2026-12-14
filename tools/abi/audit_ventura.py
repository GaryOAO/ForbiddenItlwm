"""Check every virtual slot and non-virtual Skywalk/Network import of the Ventura build against 22H730's ABI.

Usage: python3 tools/abi/audit_ventura.py <build>/obj [tools/abi/native-vtables-22H730.json]
  AirportItlwm                  against IO80211Controller        (458 slots)
  AirportItlwmSkywalkInterface  against IO80211InfraInterface    (443 slots)
  ItlAWDLInterface              against IO80211VirtualInterface  (640 slots)
  ItlLLWInterface               against IO80211InfraInterface    (443 slots)
A slot passes when it holds the native function, or the driver's override of the same method and signature
(compared demangled, since the mangled names compress the class name differently). Also verifies every
non-virtual imported symbol of IO80211SkywalkInterface / IO80211VirtualInterface / IO80211InfraInterface /
IOSkywalkNetworkInterface in the built Ventura .o files against 22H730 headers and exports, catching ABI
drift in manual __asm__ externs. Exits 1 on any mismatch.
The Sonoma-and-later targets use audit_vtable.py instead."""
import json, re, struct, subprocess, sys
from pathlib import Path

obj_dir = Path(sys.argv[1])
abi_dir = Path(__file__).parent
tables = json.loads((Path(sys.argv[2]) if len(sys.argv) > 2 else abi_dir / 'native-vtables-22H730.json').read_text())
repo_root = abi_dir.parents[1]
pairs = [('AirportItlwm', 'IO80211Controller', 'AirportItlwmV2-'),
         ('AirportItlwmSkywalkInterface', 'IO80211InfraInterface', 'AirportItlwmSkywalkInterface-'),
         ('ItlAWDLInterface', 'IO80211VirtualInterface', 'AirportItlwmV2-'),
         ('ItlLLWInterface', 'IO80211InfraInterface', 'AirportItlwmV2-')]

# Verified 22H730 non-virtual exports for IO80211SkywalkInterface / IO80211VirtualInterface /
# IOSkywalkNetworkInterface (header declarations + manual __asm__ externs in AirportItlwmV2.cpp).
EXPECTED_NONVIRTUAL_EXPORTS = {
    ('IO80211SkywalkInterface', 'setLowLatencyEnabled'):
        '__ZN23IO80211SkywalkInterface20setLowLatencyEnabledEb',
    ('IO80211SkywalkInterface', 'setParentInterface'):
        '__ZN23IO80211SkywalkInterface18setParentInterfaceEP23IO80211VirtualInterface',
    ('IO80211VirtualInterface', 'setCompanionLowLatencySkywalkInterface'):
        '__ZN23IO80211VirtualInterface38setCompanionLowLatencySkywalkInterfaceEP23IO80211SkywalkInterface',
    ('IO80211SkywalkInterface', 'getInterfaceId'):
        '__ZN23IO80211SkywalkInterface14getInterfaceIdEv',
    ('IO80211SkywalkInterface', 'setInterfaceId'):
        '__ZN23IO80211SkywalkInterface14setInterfaceIdEj',
    ('IO80211SkywalkInterface', 'setCompanionInterfaceId'):
        '__ZN23IO80211SkywalkInterface23setCompanionInterfaceIdEj',
    ('IO80211SkywalkInterface', 'performGatedCommandIOCTL'):
        '__ZN23IO80211SkywalkInterface24performGatedCommandIOCTLEjPv',
    ('IO80211SkywalkInterface', 'setInterfaceRole'):
        '__ZN23IO80211SkywalkInterface16setInterfaceRoleEj',
    ('IO80211SkywalkInterface', 'getInterfaceRole'):
        '__ZN23IO80211SkywalkInterface16getInterfaceRoleEv',
    ('IO80211SkywalkInterface', 'getPeerManager'):
        '__ZN23IO80211SkywalkInterface14getPeerManagerEv',
    ('IO80211SkywalkInterface', 'recordInputPacket'):
        '__ZN23IO80211SkywalkInterface17recordInputPacketEii',
    ('IO80211SkywalkInterface', 'recordOutputPacket'):
        '__ZN23IO80211SkywalkInterface18recordOutputPacketE17apple80211_wme_acii',
    ('IO80211VirtualInterface', 'bpfTapInput'):
        '__ZN23IO80211VirtualInterface11bpfTapInputEP13IO80211BufferjPvm',
    ('IO80211VirtualInterface', 'getMgmtFramePool'):
        '__ZN23IO80211VirtualInterface16getMgmtFramePoolEv',
    ('IOSkywalkNetworkInterface', 'reportLinkStatus'):
        '__ZN25IOSkywalkNetworkInterface16reportLinkStatusEjj',
    ('IOSkywalkNetworkInterface', 'reportLinkQuality'):
        '__ZN25IOSkywalkNetworkInterface17reportLinkQualityEj',
}

def load(path):
    raw = path.read_bytes(); sections = []; p = 32
    for _ in range(struct.unpack_from('<I', raw, 16)[0]):
        cmd, size = struct.unpack_from('<II', raw, p)
        if cmd == 0x19:
            for i in range(struct.unpack_from('<I', raw, p + 64)[0]):
                q = p + 72 + i * 80
                addr, length, offset, align, reloff, nreloc = struct.unpack_from('<QQIIII', raw, q + 32)
                sections.append(dict(addr=addr, offset=offset, reloff=reloff, nreloc=nreloc))
        if cmd == 2: so, n, st, sz = struct.unpack_from('<IIII', raw, p + 8)
        p += size
    syms = []
    for i in range(n):
        si, nt, sec, desc, value = struct.unpack_from('<IBBHQ', raw, so + i * 16)
        syms.append(dict(name=raw[st + si:raw.find(b'\0', st + si)].decode(), value=value, section=sec, ntype=nt))
    return raw, sections, syms

def demangled(name):
    out = subprocess.run(['xcrun', 'c++filt', '-_', name], capture_output=True, text=True).stdout.strip()
    return re.sub(r'^.*?::(?=[^:]+\()', '', out)   # drop the class: "probe(IOService*, int*)"

def strip(name, cls):
    m = re.match(r'__ZN(K?)%d%s(.*)$' % (len(cls), cls), name)
    return (m.group(1), m.group(2)) if m else None

def load_declared_nonvirtuals():
    declared = set()
    extras = abi_dir / 'extras-22H730.txt'
    if extras.exists():
        for line in extras.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith('#') or line.startswith('@'):
                continue
            cls, decl = line.split('|', 1)
            m = re.search(r'\b([A-Za-z_]\w*)\s*\(', decl)
            if m:
                declared.add((cls.strip(), m.group(1)))
    mac13_dir = repo_root / 'include/Airport/macOS13'
    if mac13_dir.exists():
        for hdr in sorted(mac13_dir.glob('*.h')):
            text = hdr.read_text(errors='replace')
            cur_cls = None
            for line in text.splitlines():
                cm = re.match(r'^class\s+([A-Za-z_]\w*)\s*:', line)
                if cm:
                    cur_cls = cm.group(1)
                elif cur_cls and not line.lstrip().startswith(('virtual ', 'private:', '//', 'OSDeclare', 'static_assert')):
                    mm = re.match(r'^\s+(?:[A-Za-z_][\w\s\*&:<>]*?)\b([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?;', line)
                    if mm:
                        declared.add((cur_cls, mm.group(1)))
    return declared

def audit_nonvirtual_imports():
    vt_syms = set()
    for v in tables.values():
        if isinstance(v, dict) and 'entries' in v:
            for e in v['entries']:
                for s in e.get('symbols') or []:
                    vt_syms.add(s)
    declared_hdr_extras = load_declared_nonvirtuals()
    audited_classes = ('IO80211SkywalkInterface', 'IO80211VirtualInterface', 'IO80211InfraInterface', 'IOSkywalkNetworkInterface')
    imported = set()
    for path in sorted(obj_dir.glob('*.o')):
        _, _, syms = load(path)
        for s in syms:
            if s['section'] == 0 and (s['ntype'] & 0x0e) == 0 and (s['ntype'] & 0x01):
                name = s['name']
                for cls in audited_classes:
                    if strip(name, cls) is not None and name not in vt_syms:
                        imported.add((cls, name))
    bad = []
    checked = 0
    for cls, sym in sorted(imported):
        _, rest = strip(sym, cls)
        if re.match(r'^(?:10gMetaClassE|C[12]E|D[012]Ev)', rest):
            continue
        checked += 1
        mm = re.match(r'^(\d+)([A-Za-z0-9_]+)', rest)
        if not mm:
            bad.append((cls, sym, 'unrecognized mangling'))
            continue
        mlen = int(mm.group(1))
        method = mm.group(2)[:mlen]
        expected_sym = EXPECTED_NONVIRTUAL_EXPORTS.get((cls, method))
        if expected_sym is None:
            bad.append((cls, sym, f'not in 22H730 verified export table ({cls}::{method})'))
        elif sym != expected_sym:
            bad.append((cls, sym, f'ABI signature drift: expected {expected_sym}'))
        elif method in ('performGatedCommandIOCTL', 'setInterfaceId', 'setInterfaceRole', 'getInterfaceRole', 'reportLinkStatus'):
            if (cls, method) not in declared_hdr_extras:
                bad.append((cls, sym, f'missing from macOS13 headers / extras-22H730.txt'))
    # Verify extras-22H730.txt covers the LLW & IOCTL additions cleanly for gen_headers.py.
    for cls, method in (('IO80211SkywalkInterface', 'performGatedCommandIOCTL'),
                        ('IO80211SkywalkInterface', 'setLowLatencyEnabled'),
                        ('IO80211SkywalkInterface', 'setParentInterface'),
                        ('IO80211SkywalkInterface', 'getInterfaceId'),
                        ('IO80211SkywalkInterface', 'setCompanionInterfaceId'),
                        ('IO80211VirtualInterface', 'setCompanionLowLatencySkywalkInterface')):
        if (cls, method) not in declared_hdr_extras:
            bad.append((cls, method, 'missing from tools/abi/extras-22H730.txt / macOS13 headers'))
    print(f'Non-virtual Skywalk/Network imports: {checked} checked, {len(bad)} mismatched')
    for b in bad[:40]:
        print('   ', b)
    return len(bad)

bad_total = 0
for cls, parent, prefix in pairs:
    path = next(obj_dir.glob(prefix + '*.o'))
    raw, sections, syms = load(path)
    vt = next(s for s in syms if s['name'] == '__ZTV%d%s' % (len(cls), cls))
    sec = sections[vt['section'] - 1]
    rel = {}
    for i in range(sec['nreloc']):
        addr, info = struct.unpack_from('<II', raw, sec['reloff'] + i * 8)
        if (info >> 27) & 1: rel[addr] = syms[info & 0xffffff]['name']
        else:
            v = struct.unpack_from('<Q', raw, sec['offset'] + addr)[0]
            c = [s['name'] for s in syms if s['section'] and s['value'] == v]
            rel[addr] = c[0] if c else hex(v)
    native = tables[parent]['entries']
    bad = []
    for e in native:
        want = e['symbols'][0] if e['symbols'] else None
        got = rel.get(vt['value'] - sec['addr'] + 16 + e['slot'])
        if got == want: continue
        if want == '___cxa_pure_virtual' and got and strip(got, cls): continue
        w = None
        for s in e['symbols'] or []:
            m = re.match(r'__ZN(K?)\d+(?:IO80211\w+?|IOSkywalk\w+?|IOService|IOEthernetController|IONetworkController|OSObject|IORegistryEntry)(\d.*)$', s)
            if m: w = (m.group(1), m.group(2))
        g = strip(got, cls) if got else None
        if w and g and w == g: continue
        if got and want and demangled(got) == demangled(want): continue
        # destructor slots and getMetaClass name the subclass
        if e['slot'] in (0, 8, 0x38) and g: continue
        bad.append((hex(e['slot']), want, got))
    print(f'{cls} vs {parent}: {len(native)} slots, {len(bad)} mismatched')
    for b in bad[:40]: print('   ', b)
    bad_total += len(bad)
bad_total += audit_nonvirtual_imports()
sys.exit(1 if bad_total else 0)
