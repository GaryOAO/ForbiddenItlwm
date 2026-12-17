from pathlib import Path
import subprocess as s, sys, os, struct, mmap

kc = Path("/System/Library/KernelCollections/BootKernelExtensions.kc")


def load(pat, bundle="com.apple.driver.AppleBCMWLANCoreMac"):
    with kc.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:

        def cmds(b):
            o = b + 32
            for _ in range(struct.unpack_from("<I", m, b + 16)[0]):
                c, z = struct.unpack_from("<II", m, o)
                yield c, o, z
                o += z

        b = next(
            struct.unpack_from("<Q", m, o + 16)[0]
            for c, o, z in cmds(0)
            if c == 0x80000035 and m[o + 32 : o + z].split(b"\0")[0].decode() == bundle
        )
        so, n, st, _ = next(
            struct.unpack_from("<IIII", m, o + 8) for c, o, z in cmds(b) if c == 2
        )
        syms = []
        for i in range(n):
            p, t, _, _, a = struct.unpack_from("<IBBHQ", m, so + 16 * i)
            if a and t & 14 == 14:
                syms.append((a, m[st + p : m.find(b"\0", st + p)]))
        syms.sort()
        i = next(i for i, (a, name) in enumerate(syms) if pat.encode() in name)
        a, name = syms[i]
        size = syms[i + 1][0] - a
        for c, o, z in cmds(b):
            if c == 25:
                v, l, h, _ = struct.unpack_from("<QQQQ", m, o + 24)
                if v <= a < v + l:
                    return a, m[h + a - v : h + a - v + size]
