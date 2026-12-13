#!/usr/bin/env python3
"""gosym.py BIN list REGEX | dis NAME [maxbytes] | callers NAME | xref STRING
Go pclntab symbol lister + annotated objdump disassembler + call/string xrefs for stripped Go binaries."""
import re, struct, subprocess, sys, pickle, os, hashlib

def load(bin_path):
    st = os.stat(bin_path)
    key = hashlib.md5(f"{bin_path}{st.st_size}{st.st_mtime}".encode()).hexdigest()
    cp = f"/tmp/gosym-{key}.pkl"
    if os.path.exists(cp):
        return pickle.load(open(cp, "rb"))
    data = open(bin_path, "rb").read()
    # sections
    e_shoff, = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    shs = []
    for i in range(e_shnum):
        shs.append(struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize))
    stroff = shs[e_shstrndx][4]
    secs = {}
    for s in shs:
        nm = data[stroff + s[0]: data.index(b"\0", stroff + s[0])].decode()
        secs[nm] = (s[3], s[4], s[5])  # addr, off, size
    magic = b"\xf1\xff\xff\xff\x00\x00\x01\x08"
    pos = 0
    while True:
        pch = data.index(magic, pos)
        nf, nfl = struct.unpack_from("<QQ", data, pch + 8)
        if 1000 < nf < 2000000 and 10 < nfl < 200000:
            break
        pos = pch + 1
    nfunc, nfiles, textStart, fn_off, cu_off, file_off, pc_off, pcln = struct.unpack_from("<QQQQQQQQ", data, pch + 8)
    # textStart from .go.module is safer; use .text start fallback
    text_start = struct.unpack_from("<Q", data, pch + 24)[0]
    if text_start == 0:
        pch_va = None
        for nm_, (sa, so, ss) in secs.items():
            if sa and so <= pch < so + ss:
                pch_va = sa + (pch - so)
        ra, ro, rs = secs[".rela.dyn"]
        rela = data[ro:ro + rs]
        want = struct.pack("<Q", secs[".go.module"][0] + 0xa0)
        i = 0
        while True:
            i = rela.find(want, i)
            assert i != -1
            if i % 24 == 0:
                text_start = struct.unpack_from("<q", rela, i + 16)[0]
                break
            i += 1
    ftab = pch + pcln
    names = pch + fn_off
    funcs = []
    for i in range(nfunc):
        eo, fo = struct.unpack_from("<II", data, ftab + i * 8)
        neo = struct.unpack_from("<I", data, ftab + (i + 1) * 8)[0]
        no = struct.unpack_from("<i", data, ftab + fo + 4)[0]
        nm = data[names + no: data.index(b"\0", names + no)].decode("utf-8", "replace")
        funcs.append((nm, text_start + eo, neo - eo))
    res = {"funcs": funcs, "secs": secs}
    pickle.dump(res, open(cp, "wb"))
    return res

def main():
    b = sys.argv[1]; cmd = sys.argv[2]
    db = load(b)
    if cmd == "list":
        rx = re.compile(sys.argv[3])
        for nm, a, sz in db["funcs"]:
            if rx.search(nm):
                print(f"0x{a:x} {sz:6d} {nm}")
    elif cmd == "dis":
        nm = sys.argv[3]
        mx = int(sys.argv[4], 0) if len(sys.argv) > 4 else 1 << 30
        hits = [f for f in db["funcs"] if f[0] == nm]
        if not hits:
            print("not found"); return
        _, a, sz = hits[0]
        sz = min(sz, mx)
        addr2name = {}
        out = subprocess.run(["objdump", "-d", "--no-show-raw-insn" if os.environ.get("NORAW") else "--show-raw-insn",
                              f"--start-address=0x{a:x}", f"--stop-address=0x{a+sz:x}", b],
                             capture_output=True, text=True).stdout
        fmap = sorted((f[1], f[0]) for f in db["funcs"])
        import bisect
        starts = [x[0] for x in fmap]
        def sym(t):
            i = bisect.bisect_right(starts, t) - 1
            if i >= 0:
                return fmap[i][1] + (f"+0x{t-fmap[i][0]:x}" if t != fmap[i][0] else "")
            return "?"
        for ln in out.splitlines():
            m = re.search(r"\b(call|jmp|j[a-z]+)\s+([0-9a-f]+)\s*(<[^>]*>)?\s*$", ln)
            if m and m.group(1) in ("call", "jmp"):
                ln = re.sub(r"<[^>]*>\s*$", "", ln) + "  ; " + sym(int(m.group(2), 16))
            elif m:
                ln = re.sub(r"<[^>]*>\s*$", "", ln)
            m3 = re.search(r"#\s*([0-9a-f]+)\s*<[^>]*>\s*$", ln)
            if m3:
                ln = re.sub(r"<[^>]*>\s*$", "", ln) + " ; " + sym(int(m3.group(1), 16))
            print(ln)
    elif cmd == "xref":
        # xref STRING : find RIP-relative lea/mov referencing exact string bytes (all occurrences in rodata)
        s = sys.argv[3].encode()
        data = open(b, "rb").read()
        targets = set()
        for sec in (".rodata", ".lrodata", ".noptrdata", ".data"):
            if sec not in db["secs"]:
                continue
            sa, so, ss = db["secs"][sec]
            blob = data[so:so + ss]
            i = blob.find(s)
            while i != -1:
                targets.add(sa + i)
                i = blob.find(s, i + 1)
        ta, to, ts = db["secs"][".text"]
        text = data[to:to + ts]
        import bisect
        fmap = sorted((f[1], f[0]) for f in db["funcs"]); starts = [x[0] for x in fmap]
        # vectorized search over candidate lea opcodes
        import re as _re
        for m in _re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text):
            i = m.start()
            disp = struct.unpack_from("<i", text, i + 3)[0]
            tgt = ta + i + 7 + disp
            if tgt in targets:
                j = bisect.bisect_right(starts, ta + i) - 1
                print(hex(ta + i), fmap[j][1], f"+0x{ta+i-fmap[j][0]:x}")
    elif cmd == "callers":
        nm = sys.argv[3]
        hits = [f for f in db["funcs"] if f[0] == nm]
        tgt = hits[0][1]
        data = open(b, "rb").read()
        ta, to, ts = db["secs"][".text"]
        text = data[to:to + ts]
        import bisect
        fmap = sorted((f[1], f[0]) for f in db["funcs"]); starts = [x[0] for x in fmap]
        seen = set()
        i = text.find(b"\xe8")
        while i != -1:
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if ta + i + 5 + rel == tgt:
                j = bisect.bisect_right(starts, ta + i) - 1
                seen.add((fmap[j][1], hex(ta + i)))
            i = text.find(b"\xe8", i + 1)
        for s in sorted(seen):
            print(s[1], s[0])

if __name__ == "__main__":
    main()
