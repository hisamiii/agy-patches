#!/usr/bin/env python3
"""Post-update health check & symbol-rename finder for libagy_slim.so."""
import json
import os
import re
import select
import struct
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_C = os.path.join(SCRIPT_DIR, "agy_slim.c")
LIB_SO = os.environ.get("AGY_SLIM_SO", os.path.expanduser("~/.local/lib/libagy_slim.so"))
AGY_BIN = os.environ.get("AGY_BIN", os.path.expanduser("~/.local/bin/agy"))


def parse_expected_syms():
    with open(SRC_C) as f:
        src = f.read()
    return re.findall(r'\[SYM_[A-Z0-9_]+\]\s*=\s*"([^"]+)"', src)


def fuzzy_suggest(missing_syms, bin_path):
    with open(bin_path, "rb") as f:
        data = f.read()
    magic = b"\xf1\xff\xff\xff\x00\x00\x01\x08"
    pos = 0
    pcln_off = None
    while True:
        idx = data.find(magic, pos)
        if idx == -1:
            break
        nfunc, nfiles = struct.unpack_from("<QQ", data, idx + 8)
        if 1000 < nfunc < 2000000 and 10 < nfiles < 200000:
            pcln_off = idx
            break
        pos = idx + 1
    if pcln_off is None:
        return
    nfunc, _, _, fn_off, _, _, _, pcln = struct.unpack_from("<QQQQQQQQ", data, pcln_off + 8)
    ftab = pcln_off + pcln
    names_base = pcln_off + fn_off
    all_names = []
    for i in range(nfunc):
        _, func_off = struct.unpack_from("<II", data, ftab + i * 8)
        _, name_off = struct.unpack_from("<Ii", data, ftab + func_off)
        end = data.find(b"\x00", names_base + name_off)
        all_names.append(data[names_base + name_off : end].decode("utf-8", "replace"))

    for sym in missing_syms:
        tail = sym.split(".")[-1]
        pkg = sym.split("/")[-1].split(".")[0]
        cands = [n for n in all_names if tail in n and pkg in n][:5]
        if not cands:
            cands = [n for n in all_names if tail in n][:5]
        print(f"  MISSING: {sym}")
        for c in cands:
            print(f"    candidate: {c}")


def main():
    expected = parse_expected_syms()
    if not os.path.exists(LIB_SO):
        print(f"FAIL: {LIB_SO} not found (run make install)")
        return 1

    ver = subprocess.check_output([AGY_BIN, "--version"], text=True).strip()
    print(f"target: {AGY_BIN} (version {ver})")
    print(f"library: {LIB_SO} ({len(expected)} tracked symbols)")

    # 1. Clear cache & test cache miss + full debug patch check (with opt-in flags enabled)
    cache_dir = os.path.expanduser("~/.cache/agy-slim")
    if os.path.isdir(cache_dir):
        for fn in os.listdir(cache_dir):
            if fn.endswith(".cache"):
                os.unlink(os.path.join(cache_dir, fn))

    env_dbg = os.environ.copy()
    env_dbg.update({
        "LD_PRELOAD": LIB_SO,
        "AGY_SLIM_DEBUG": "1",
        "AGY_SLIM_SKIP_TRANSCRIPT_FULL": "1",
        "AGY_SLIM_DROP_EDIT_DIFFS": "1",
        "AGY_SLIM_FAST_DRIP_MS": "2",
        "AGY_SLIM_DISABLE_TUI_INITS": "1",
        "AGY_SLIM_DISABLE_SEARCH_INDEX": "1",
        "AGY_SLIM_UNLOAD_ON_CLOSE": "1",
        "AGY_SLIM_PIN_WORKSPACE": "1",
        "AGY_SLIM_DISABLE_EPHEMERAL_HINTS": "1",
        "AGY_SLIM_FREEZE_CUSTOMIZATIONS": "1",
        "AGY_SLIM_MEDIA_COMPRESS": "1",
        "AGY_SLIM_DISABLE_REHYDRATION": "1",
        "AGY_SLIM_DISABLE_PROFILERS": "1",
        "AGY_SLIM_FIX_STEPCACHE_THRASH": "1",
        "AGY_SLIM_FAST_MODEL_CATALOG": "1",
        "AGY_SLIM_NOCLONE_STEPS_SLICE": "1",
        "AGY_SLIM_SKIP_CREDIT_SUMMARY": "1",
        "AGY_SLIM_FIX_SSD_BURN": "1",
    })
    r1 = subprocess.run([AGY_BIN, "--version"], capture_output=True, text=True, env=env_dbg)
    assert r1.returncode == 0, f"agy --version failed: rc={r1.returncode}\n{r1.stderr}"
    m = re.search(r"build_id=(\S+)\s+cache=(\S+)\s+resolved=(\d+)/(\d+)", r1.stderr)
    assert m, f"missing summary log:\n{r1.stderr}"
    bid, c1, res_cnt, tot_cnt = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
    bad = [ln for ln in r1.stderr.splitlines() if any(w in ln for w in ("mismatch", "failed", "missing", "not found", "incomplete", "unexpected"))]
    patched_cnt = sum(1 for ln in r1.stderr.splitlines() if "patched " in ln or "zeroed " in ln or "installed " in ln)
    print(f"[1] cold scan: build_id={bid} cache={c1} resolved={res_cnt}/{tot_cnt} patches_applied={patched_cnt} warnings={len(bad)}")
    for b in bad:
        print("   WARN:", b)

    # 2. Verify cache hit on second run
    r2 = subprocess.run([AGY_BIN, "--version"], capture_output=True, text=True, env=env_dbg)
    assert r2.returncode == 0
    m2 = re.search(r"cache=(\S+)", r2.stderr)
    assert m2 and m2.group(1) == "hit", f"expected cache=hit, got:\n{r2.stderr}"
    print("[2] warm cache: cache=hit OK")

    # 3. Silent default check + non-agy isolation + escape hatch
    r_def = subprocess.run([AGY_BIN, "--version"], capture_output=True, text=True, env={**os.environ, "LD_PRELOAD": LIB_SO})
    assert r_def.returncode == 0 and r_def.stderr == "" and r_def.stdout.strip() == ver
    r_non = subprocess.run(["/bin/true"], capture_output=True, text=True, env={**os.environ, "LD_PRELOAD": LIB_SO, "AGY_SLIM_DEBUG": "1"})
    assert r_non.returncode == 0 and r_non.stderr == ""
    r_dis = subprocess.run([AGY_BIN, "--version"], capture_output=True, text=True, env={**os.environ, "LD_PRELOAD": LIB_SO, "AGY_SLIM_DISABLE": "1", "AGY_SLIM_DEBUG": "1"})
    assert r_dis.returncode == 0 and r_dis.stderr == ""
    print("[3] silent default, non-agy isolation, AGY_SLIM_DISABLE=1: OK")

    # 4. Conversations list
    r_conv = subprocess.run([AGY_BIN, "conversations", "list"], capture_output=True, text=True, env={**os.environ, "LD_PRELOAD": LIB_SO})
    assert r_conv.returncode == 0
    print(f"[4] agy conversations list: OK ({len(r_conv.stdout.splitlines())} lines)")

    # 5. ACP JSON-RPC initialize check (silent stderr + valid response)
    p = subprocess.Popen(
        [AGY_BIN, "acp"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "LD_PRELOAD": LIB_SO},
    )
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1, "clientCapabilities": {}}}) + "\n"
    p.stdin.write(req.encode())
    p.stdin.flush()
    line = b""
    end = time.time() + 10.0
    while time.time() < end:
        if select.select([p.stdout], [], [], 0.2)[0]:
            line = p.stdout.readline()
            if line:
                break
    p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    err = p.stderr.read().decode("utf-8", "replace")
    obj = json.loads(line.decode())
    assert obj.get("id") == 1 and "result" in obj and "error" not in obj and err == "", f"acp fail: {obj} err={err!r}"
    print("[5] agy acp initialize JSON-RPC: OK (0 bytes stderr)")

    if res_cnt < tot_cnt or bad:
        print("\nSome symbols did not resolve or had signature mismatches; searching binary for candidates:")
        # closure families end in ".func" (prefix match + content check); show their siblings too
        missing = [s for s in expected if s.split("/")[-1] not in r1.stderr and not s.endswith(".func")]
        fuzzy_suggest(missing, AGY_BIN)
        return 1

    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
