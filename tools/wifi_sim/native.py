"""Read-only 25G342 x86_64 contract probes. No kernel code is loaded by the OS."""

from asm import load
import struct as st, subprocess, json, hashlib
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import *
from pathlib import Path

assert subprocess.check_output(["sw_vers", "-buildVersion"]).strip() == b"25G342"
C = 0x100000
O = 0x400000
P = 0x410000
S = 0x420000
Q = lambda n: st.pack("<Q", n)


def cpu(name, addr, size, io=False):
    a, b = load(name, *(["com.apple.iokit.IO80211Family"] if io else []))
    assert (a, len(b)) == (addr, size)
    expected = {
        "handlePSKEvent": "9e32a03b121a7508",
        "21IO80211InfraInterface11postMessage": "3662f07dd7e66e7e",
        "handleAvailabilityWindowStart": "962525be6d3dbf28",
        "handleAvailabilityWindowExtension": "246603b693828208",
        "handleAvailabilityWindowEnd": "b7072e5acc31388b",
    }
    digest = hashlib.sha256(b).hexdigest()
    assert digest.startswith(expected[name]), (name, digest)
    print(name, hex(a), digest)
    u = Uc(UC_ARCH_X86, UC_MODE_64)
    u.mem_map(C, 0x200000)
    u.mem_write(C, b)
    u.mem_map(O, 0x30000)
    return u


def start(u):
    u.reg_write(UC_X86_REG_RBP, S)
    u.reg_write(UC_X86_REG_RSP, S - 0x50)
    u.reg_write(UC_X86_REG_RBX, P)
    u.reg_write(UC_X86_REG_R14, O)
    u.mem_write(S - 0x50, bytes(80))


def run(u, a, b):
    u.emu_start(C + a, C + b, count=300)
    assert u.reg_read(UC_X86_REG_RIP) == C + b


def post(u):
    return u.reg_read(UC_X86_REG_EDX), bytes(
        u.mem_read(u.reg_read(UC_X86_REG_RCX), u.reg_read(UC_X86_REG_R8D))
    )


ps = cpu("handlePSKEvent", 0xFFFFFF8001641A06, 806)
rx = cpu("21IO80211InfraInterface11postMessage", 0xFFFFFF8002366D48, 5284, True)
aw = cpu("handleAvailabilityWindowStart", 0xFFFFFF800171C786, 492)
ex = cpu("handleAvailabilityWindowExtension", 0xFFFFFF800171C972, 162)


def psk(status, reason):
    # No capability-specific extras, no peer metadata. Start at encoder after feature checks.
    u = ps
    start(u)
    for off in (0x128, 0x1548, 0x10, 0x1530, 0x2C40):
        u.mem_write(O + off, Q(O))
    u.reg_write(UC_X86_REG_R12D, 0x80000000)
    u.mem_write(P + 8, st.pack("<II", status, reason))
    run(u, 0x73, 0x10E)
    u.reg_write(UC_X86_REG_EAX, 0)
    run(u, 0x114, 0x22E)
    return post(u)


def consume(mid, payload):
    u = rx
    start(u)
    u.mem_write(P, payload)
    for r, x in [
        (UC_X86_REG_R15D, mid),
        (UC_X86_REG_R14, len(payload)),
        (UC_X86_REG_R12, P),
    ]:
        u.reg_write(r, x)
    u.emu_start(C + 0xED8, C + 0x1086, count=13)
    pc = u.reg_read(UC_X86_REG_RIP) - C
    assert pc in [0xF17, 0x1086], hex(pc)
    return (
        None
        if pc == 0x1086
        else [u.reg_read(UC_X86_REG_ESI), u.reg_read(UC_X86_REG_EDX)]
    )


def window(seq, ts, role, master, top):
    # Compare first 24 bytes only. Skip two system channel translation calls.
    u = aw
    start(u)
    u.reg_write(UC_X86_REG_RDI, O)
    u.reg_write(UC_X86_REG_RSI, P)
    u.reg_write(UC_X86_REG_RDX, 28)
    u.mem_write(
        P, st.pack(">I", ts) + master + st.pack("<HBB", seq, 0, role) + bytes(8) + top
    )
    for off in (0x138, 0x48, 0x128, 0x4610):
        u.mem_write(O + off, Q(O))
    run(u, 0x1B, 0x149)
    run(u, 0x158, 0x17B)
    return post(u)


def extension(length, ts, count):
    u = ex
    start(u)
    u.reg_write(UC_X86_REG_RSI, P)
    u.reg_write(UC_X86_REG_RDX, length)
    u.reg_write(UC_X86_REG_RDI, O)
    u.mem_write(O + 0x138, Q(O))
    u.mem_write(P, st.pack(">I", ts) + bytes(8) + bytes([count]) + bytes(15))
    run(u, 0x16, 0x6F if length < 28 else 0x6A)
    return None if length < 28 else post(u)


if __name__ == "__main__":
    cases = []
    for status in [0, 1, 5, 6, 255, 256]:
        for reason in range(25):
            mid, p = psk(status, reason)
            assert (mid, len(p)) == (76, 40)
            key = consume(mid, p)
            assert (key is not None) == (status == 6 and reason in (0, 21))
            cases.append(
                dict(
                    status=status,
                    reason=reason,
                    fields=st.unpack("<IIII", p[:16]),
                    key=key,
                )
            )
    for n in range(65):
        assert (consume(76, bytes(n)) is not None) == (n == 40)
    for n in range(65):
        assert extension(n, 0x12345678, 3) == (
            None if n < 28 else (42, bytes.fromhex("0300000012345678"))
        )
    print(len(cases), "PSK cases; 65 event lengths; 65 AW extension lengths")
    print([x for x in cases if x["key"]])
    Path("psk.json").write_text(json.dumps(cases, indent=2))
endcpu = cpu("handleAvailabilityWindowEnd", 0xFFFFFF800171C4E6, 672)


def aw_end(ts, extensions=0, beacons=0):
    u = endcpu
    start(u)
    u.reg_write(UC_X86_REG_RSI, P)
    u.reg_write(UC_X86_REG_RDX, 28)
    u.reg_write(UC_X86_REG_RDI, O)
    u.mem_write(O + 0x138, Q(O))
    u.mem_write(
        P,
        st.pack(">I", ts)
        + bytes(8)
        + bytes([extensions])
        + bytes(5)
        + st.pack("<I", beacons)
        + bytes(6),
    )
    run(u, 0x1B, 0x193)
    return post(u)


if __name__ == "__main__":
    # Store observations only. Never redistribute the kernel collection.
    starts = {}
    for e in (0, 1, 16383, 16384, 65535, 65536, 65537):
        for m in (0, 1):
            own = bytes([2, 1, 2, 3, 4, 5])
            mid, p = window(
                e * 4 & 65535,
                e * 65536 & 0xFFFFFFFF,
                0 if m else 2,
                bytes([2, 2, 3, 4, 5, 6]) if m else own,
                bytes([2, 3, 4, 5, 6, 7]) if m else own,
            )
            assert (mid, len(p)) == (41, 36)
            starts[f"{e}/{m}"] = p[:24].hex()
    ends = []
    for i in range(64):
        mid, p = aw_end((65505 + i) * 65536 & 0xFFFFFFFF, 0, i * 65536 // 102400)
        assert (mid, len(p)) == (43, 40)
        ends.append(p.hex())
    Path("reference.json").write_text(
        json.dumps(dict(build="25G342", starts=starts, ends=ends, psk=cases), indent=1)
        + "\n"
    )
