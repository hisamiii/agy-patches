#!/usr/bin/env python3
"""Zero-quota head-to-head benchmark suite: baseline agy vs libagy_slim.so.

Runs entirely against a local mock HTTP LLM gateway in isolated temp HOME dirs.
Never touches ~/.gemini/antigravity-cli or consumes real LLM quota.
"""
import argparse
import base64
import gzip
import http.server
import json
import os
import shutil
import socketserver
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib

AGY_BIN = os.environ.get("AGY_BIN", os.path.expanduser("~/.local/bin/agy"))
LIB_SO = os.environ.get("AGY_SLIM_SO", os.path.expanduser("~/.local/lib/libagy_slim.so"))


def make_noisy_png(w=1800, h=1800):
    """Deterministic noisy RGB PNG (pure stdlib, ~9.5 MiB raw) for media compression bench."""
    raw = bytearray()
    seed = 0x12345678
    base_rows = []
    for r in range(64):
        row = bytearray(w * 3)
        x = (seed ^ (r * 0x9E3779B1)) & 0xFFFFFFFF
        for i in range(0, w * 3, 4):
            x ^= (x << 13) & 0xFFFFFFFF
            x ^= (x >> 17)
            x ^= (x << 5) & 0xFFFFFFFF
            b = x.to_bytes(4, "little")
            rem = min(4, w * 3 - i)
            row[i : i + rem] = b[:rem]
        base_rows.append(bytes(row))
    for y in range(h):
        raw.append(0)
        src = base_rows[y & 63]
        shift = ((y * 17) % w) * 3
        raw.extend(src[shift:])
        raw.extend(src[:shift])
    idat = zlib.compress(bytes(raw), level=1)

    def chunk(tag, data):
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def proc_stats(pid):
    """Read Private_Dirty MiB, VmRSS MiB, total FDs, and open conversation .db FDs."""
    priv_dirty_kb = 0
    rss_kb = 0
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for ln in f:
                if ln.startswith("Private_Dirty:"):
                    priv_dirty_kb = int(ln.split()[1])
                elif ln.startswith("Rss:"):
                    rss_kb = int(ln.split()[1])
    except OSError:
        pass
    fd_count = 0
    db_count = 0
    fd_dir = f"/proc/{pid}/fd"
    try:
        entries = os.listdir(fd_dir)
        fd_count = len(entries)
        for e in entries:
            try:
                target = os.readlink(os.path.join(fd_dir, e))
                if target.endswith(".db") and "conversations" in target:
                    db_count += 1
            except OSError:
                pass
    except OSError:
        pass
    return {
        "priv_dirty_mib": priv_dirty_kb / 1024.0,
        "rss_mib": rss_kb / 1024.0,
        "fds": fd_count,
        "conv_dbs": db_count,
    }


def make_env(tmp_dir, port, use_slim):
    env = os.environ.copy()
    env["HOME"] = os.path.join(tmp_dir, "home")
    env["XDG_CACHE_HOME"] = os.path.join(tmp_dir, "cache")
    env["AGY_LLM_GATEWAY_URL"] = f"http://127.0.0.1:{port}"
    env["AGY_LLM_GATEWAY_API_KEY"] = "bench-key"
    env["AGY_LLM_GATEWAY_MODELS"] = "gemini-2.5-pro"
    env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
    env.pop("AGY_GZIP_REQUEST_MIN_BYTES", None)
    env.pop("GOMEMLIMIT", None)
    if use_slim:
        env["LD_PRELOAD"] = LIB_SO
    else:
        env.pop("LD_PRELOAD", None)
    return env


class MockGateway:
    def __init__(self, tool_target_file):
        self.tool_target_file = tool_target_file
        self.records = []
        self.tool_pending = False
        self.lock = threading.Lock()

        gw = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                cl = int(self.headers.get("Content-Length", "0"))
                wire = self.rfile.read(cl)
                enc = self.headers.get("Content-Encoding", "none").lower()
                raw = gzip.decompress(wire) if enc == "gzip" else wire
                body = json.loads(raw.decode("utf-8", "replace"))
                sys_inst = body.get("systemInstruction") or body.get("request", {}).get("systemInstruction")
                contents = body.get("contents") or body.get("request", {}).get("contents") or []
                is_planner = sys_inst is not None and "Antigravity" in json.dumps(sys_inst)

                imgs = []
                for c in contents:
                    for p in c.get("parts", []):
                        if "inlineData" in p:
                            d = p["inlineData"]
                            imgs.append((d.get("mimeType"), len(base64.b64decode(d.get("data", "")))))

                want_tool = False
                if is_planner:
                    with gw.lock:
                        gw.records.append({
                            "sys": json.dumps(sys_inst, sort_keys=True),
                            "wire_bytes": len(wire),
                            "raw_bytes": len(raw),
                            "encoding": enc,
                            "imgs": imgs,
                        })
                        if gw.tool_pending:
                            gw.tool_pending = False
                            want_tool = True

                if want_tool:
                    part = {"functionCall": {"name": "read_file", "args": {"Path": gw.tool_target_file}}}
                else:
                    part = {"text": "OK"}

                sse_obj = {
                    "candidates": [{
                        "content": {"role": "model", "parts": [part]},
                        "finishReason": "STOP",
                        "index": 0,
                    }],
                    "usageMetadata": {
                        "promptTokenCount": 120,
                        "candidatesTokenCount": 8,
                        "totalTokenCount": 128,
                    },
                }
                if "streamGenerateContent" in self.path or "alt=sse" in self.path:
                    payload = f"data: {json.dumps(sse_obj)}\n\n".encode()
                    ctype = "text/event-stream"
                else:
                    payload = json.dumps(sse_obj).encode()
                    ctype = "application/json"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        socketserver.TCPServer.allow_reuse_address = True
        self.srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def clear(self):
        with self.lock:
            self.records.clear()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class AcpClient:
    def __init__(self, bin_path, env, cwd):
        self.proc = subprocess.Popen(
            [bin_path, "acp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
        )
        self.rid = 0
        self.updates = []

    def rpc(self, method, params, timeout=30.0):
        self.rid += 1
        rid = self.rid
        msg_bytes = (json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n").encode()
        self.proc.stdin.write(msg_bytes)
        self.proc.stdin.flush()
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"EOF during {method}")
            obj = json.loads(line.decode("utf-8", "replace"))
            if obj.get("id") == rid:
                if "error" in obj:
                    raise RuntimeError(f"RPC error in {method}: {obj['error']}")
                return obj["result"]
            if obj.get("method") == "session/update":
                self.updates.append(obj["params"])
        raise TimeoutError(f"timeout in {method}")

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()
            self.proc.wait()


def bench_variant(name, bin_path, use_slim, png_b64, stress_sessions, settle_sec):
    tmp = tempfile.mkdtemp(prefix=f"agy_bench_{name}_")
    home = os.path.join(tmp, "home")
    ws_a = os.path.join(tmp, "ws_a")
    ws_b = os.path.join(tmp, "ws_b")
    os.makedirs(home)
    os.makedirs(os.path.join(ws_a, ".agents", "rules"))
    os.makedirs(ws_b)

    rule_path = os.path.join(ws_a, ".agents", "rules", "bench.md")
    with open(rule_path, "w") as f:
        f.write("---\ntrigger: always_on\n---\nBENCH_RULE_V1\n")
    sample_file = os.path.join(ws_a, "sample.txt")
    with open(sample_file, "w") as f:
        f.write("hello from bench sample file\n" * 10)

    gw = MockGateway(sample_file)
    env = make_env(tmp, gw.port, use_slim)

    # Warm the agy-slim BuildID cache once (fair comparison for steady-state runs)
    subprocess.run([bin_path, "--version"], capture_output=True, env=env, check=True)

    # 1. CLI startup latency (5x agy --version)
    cli_ms = []
    for _ in range(5):
        t0 = time.monotonic()
        subprocess.run([bin_path, "--version"], capture_output=True, env=env, check=True)
        cli_ms.append((time.monotonic() - t0) * 1000.0)

    # 2. ACP startup latency (3x time-to-initialize)
    acp_init_ms = []
    idle_stats = None
    for i in range(3):
        t0 = time.monotonic()
        c = AcpClient(bin_path, env, ws_a)
        c.rpc("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
        acp_init_ms.append((time.monotonic() - t0) * 1000.0)
        if i == 2:
            time.sleep(0.3)
            idle_stats = proc_stats(c.proc.pid)
        c.close()

    # Main ACP instance for prompt cache, bandwidth, tool latency, and multi-session stress
    c = AcpClient(bin_path, env, ws_a)
    c.rpc("initialize", {"protocolVersion": 1, "clientCapabilities": {}})

    # 3a. Cross-cwd workspace cache pin test
    gw.clear()
    sid_a = c.rpc("session/new", {"cwd": ws_a, "mcpServers": []})["sessionId"]
    c.rpc("session/prompt", {"sessionId": sid_a, "prompt": [{"type": "text", "text": "turn 1"}]})
    sys_a1 = gw.records[-1]["sys"]

    sid_b = c.rpc("session/new", {"cwd": ws_b, "mcpServers": []})["sessionId"]
    c.rpc("session/prompt", {"sessionId": sid_a, "prompt": [{"type": "text", "text": "turn 2"}]})
    sys_a2 = gw.records[-1]["sys"]
    cross_cwd_preserved = (sys_a1 == sys_a2) and (ws_b not in sys_a2)

    # 3b. Mid-session rule edit freeze (PromptPins)
    with open(rule_path, "w") as f:
        f.write("---\ntrigger: always_on\n---\nBENCH_RULE_V2_EDITED\n")
    c.rpc("session/prompt", {"sessionId": sid_a, "prompt": [{"type": "text", "text": "turn 3"}]})
    sys_a3 = gw.records[-1]["sys"]
    rule_edit_frozen = (sys_a2 == sys_a3) and ("BENCH_RULE_V1" in sys_a3) and ("BENCH_RULE_V2_EDITED" not in sys_a3)

    # 4a. Image upload compression (1800x1800 noisy PNG)
    gw.clear()
    t0 = time.monotonic()
    c.rpc("session/prompt", {
        "sessionId": sid_a,
        "prompt": [
            {"type": "text", "text": "analyze image"},
            {"type": "image", "data": png_b64, "mimeType": "image/png"},
        ],
    })
    img_turn_ms = (time.monotonic() - t0) * 1000.0
    img_rec = gw.records[-1]
    img_inline_bytes = img_rec["imgs"][0][1] if img_rec["imgs"] else 0
    img_wire_bytes = img_rec["wire_bytes"]

    # 4b. Large compressible text upload (120 KiB) -> gzip wire bytes + latency
    big_text = ("function benchmarkPayloadLine(idx) { return idx * 42 + 'compressible-json-log-entry'; }\n") * 1400
    gw.clear()
    t0 = time.monotonic()
    c.rpc("session/prompt", {"sessionId": sid_a, "prompt": [{"type": "text", "text": big_text}]})
    big_turn_ms = (time.monotonic() - t0) * 1000.0
    big_rec = gw.records[-1]

    # 5. Long-trajectory scaling (40 tool-call turns past the 64-step LRU thrashing cliff)
    tool_lat_ms = []
    upd_before = len(c.updates)
    sid_long = c.rpc("session/new", {"cwd": ws_a, "mcpServers": []})["sessionId"]
    with open(f"/proc/{c.proc.pid}/stat") as f:
        s0 = f.read().rsplit(")", 1)[1].split()
    hz = os.sysconf("SC_CLK_TCK")
    cpu0_ms = (int(s0[11]) + int(s0[12])) / hz * 1000.0
    t_long0 = time.monotonic()
    for k in range(40):
        gw.tool_pending = True
        t0 = time.monotonic()
        c.rpc("session/prompt", {"sessionId": sid_long, "prompt": [{"type": "text", "text": f"tool turn {k}"}]})
        tool_lat_ms.append((time.monotonic() - t0) * 1000.0)
    long_wall_ms = (time.monotonic() - t_long0) * 1000.0
    with open(f"/proc/{c.proc.pid}/stat") as f:
        s1 = f.read().rsplit(")", 1)[1].split()
    long_cpu_ms = (int(s1[11]) + int(s1[12])) / hz * 1000.0 - cpu0_ms
    tool_updates = c.updates[upd_before:]
    tool_upd_counts = {}
    for u in tool_updates:
        kind = u.get("update", {}).get("sessionUpdate", "other")
        tool_upd_counts[kind] = tool_upd_counts.get(kind, 0) + 1

    c.rpc("session/close", {"sessionId": sid_long})
    c.rpc("session/close", {"sessionId": sid_a})
    c.rpc("session/close", {"sessionId": sid_b})

    # 6. Multi-session memory & FD leak stress
    peak_priv = 0.0
    peak_fds = 0
    for i in range(stress_sessions):
        sid = c.rpc("session/new", {"cwd": ws_a, "mcpServers": []})["sessionId"]
        c.rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": f"stress {i} a " + ("x" * 2048)}]})
        c.rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": f"stress {i} b " + ("y" * 2048)}]})
        st = proc_stats(c.proc.pid)
        peak_priv = max(peak_priv, st["priv_dirty_mib"])
        peak_fds = max(peak_fds, st["fds"])
        c.rpc("session/close", {"sessionId": sid})

    after_close_stats = proc_stats(c.proc.pid)
    time.sleep(settle_sec)
    settled_stats = proc_stats(c.proc.pid)

    c.close()
    gw.close()

    crash_dir = os.path.join(home, ".gemini", "antigravity-cli", "crashes")
    crashes = len(os.listdir(crash_dir)) if os.path.isdir(crash_dir) else 0
    shutil.rmtree(tmp, ignore_errors=True)

    return {
        "cli_startup_ms": statistics.median(cli_ms),
        "acp_init_ms": statistics.median(acp_init_ms),
        "idle_priv_mib": idle_stats["priv_dirty_mib"],
        "idle_rss_mib": idle_stats["rss_mib"],
        "idle_fds": idle_stats["fds"],
        "cross_cwd_preserved": cross_cwd_preserved,
        "rule_edit_frozen": rule_edit_frozen,
        "img_inline_bytes": img_inline_bytes,
        "img_wire_bytes": img_wire_bytes,
        "img_turn_ms": img_turn_ms,
        "big_text_encoding": big_rec["encoding"],
        "big_text_raw_bytes": big_rec["raw_bytes"],
        "big_text_wire_bytes": big_rec["wire_bytes"],
        "big_turn_ms": big_turn_ms,
        "tool_p50_ms": statistics.median(tool_lat_ms),
        "tool_late_ms": sum(tool_lat_ms[-10:]) / 10.0,
        "tool_total_ms": long_wall_ms,
        "tool_cpu_ms": long_cpu_ms,
        "tool_updates": tool_upd_counts,
        "stress_peak_priv_mib": peak_priv,
        "stress_peak_fds": peak_fds,
        "post_close_priv_mib": after_close_stats["priv_dirty_mib"],
        "post_close_fds": after_close_stats["fds"],
        "post_close_dbs": after_close_stats["conv_dbs"],
        "settled_priv_mib": settled_stats["priv_dirty_mib"],
        "settled_rss_mib": settled_stats["rss_mib"],
        "settled_fds": settled_stats["fds"],
        "settled_dbs": settled_stats["conv_dbs"],
        "crashes": crashes,
    }


def pct_delta(base, slim):
    if base == 0:
        return "n/a"
    d = (slim - base) / base * 100.0
    return f"{d:+.1f}%"


def ratio_str(base, slim):
    if slim <= 0:
        return "n/a"
    return f"{base / slim:.2f}x"


def main():
    ap = argparse.ArgumentParser(description="Zero-quota benchmark: baseline agy vs libagy_slim.so")
    ap.add_argument("--sessions", type=int, default=15, help="Multi-session stress count (default 15)")
    ap.add_argument("--settle", type=float, default=5.0, help="Idle settle seconds after closes (default 5)")
    ap.add_argument("--slim-bin", default=AGY_BIN, help="Binary path for the slim run (e.g. ~/.local/bin/agy-fixed)")
    ap.add_argument("--json", action="store_true", help="Also emit raw JSON summary")
    args = ap.parse_args()

    if not os.path.exists(LIB_SO):
        print(f"ERROR: {LIB_SO} not found (run make install)", file=sys.stderr)
        return 1

    ver = subprocess.check_output([AGY_BIN, "--version"], text=True).strip()
    print(f"baseline bin: {AGY_BIN} (v{ver})")
    print(f"slim bin:     {args.slim_bin}")
    print(f"patch lib:    {LIB_SO}")
    print(f"workload:     0 real quota, local mock gateway, {args.sessions} stress sessions, {args.settle:.0f}s settle\n")

    png_bytes = make_noisy_png(1800, 1800)
    png_b64 = base64.b64encode(png_bytes).decode("ascii")

    print("running baseline agy...", flush=True)
    b = bench_variant("baseline", AGY_BIN, False, png_b64, args.sessions, args.settle)
    print(f"running {os.path.basename(args.slim_bin)} + libagy_slim.so...", flush=True)
    s = bench_variant("slim", args.slim_bin, True, png_b64, args.sessions, args.settle)

    rows = [
        ("cli --version median", f"{b['cli_startup_ms']:.1f} ms", f"{s['cli_startup_ms']:.1f} ms", pct_delta(b["cli_startup_ms"], s["cli_startup_ms"])),
        ("acp initialize median", f"{b['acp_init_ms']:.1f} ms", f"{s['acp_init_ms']:.1f} ms", pct_delta(b["acp_init_ms"], s["acp_init_ms"])),
        ("idle Private_Dirty", f"{b['idle_priv_mib']:.1f} MiB", f"{s['idle_priv_mib']:.1f} MiB", pct_delta(b["idle_priv_mib"], s["idle_priv_mib"])),
        ("idle VmRSS", f"{b['idle_rss_mib']:.1f} MiB", f"{s['idle_rss_mib']:.1f} MiB", pct_delta(b["idle_rss_mib"], s["idle_rss_mib"])),
        ("cross-cwd cache preserved", str(b["cross_cwd_preserved"]), str(s["cross_cwd_preserved"]), "PASS" if (not b["cross_cwd_preserved"] and s["cross_cwd_preserved"]) else "check"),
        ("rule-edit cache frozen", str(b["rule_edit_frozen"]), str(s["rule_edit_frozen"]), "PASS" if (not b["rule_edit_frozen"] and s["rule_edit_frozen"]) else "check"),
        ("1800px PNG inlineData", f"{b['img_inline_bytes']/1024:.1f} KiB", f"{s['img_inline_bytes']/1024:.1f} KiB", f"{pct_delta(b['img_inline_bytes'], s['img_inline_bytes'])} ({ratio_str(b['img_inline_bytes'], s['img_inline_bytes'])})"),
        ("1800px PNG wire upload", f"{b['img_wire_bytes']/1024:.1f} KiB", f"{s['img_wire_bytes']/1024:.1f} KiB", f"{pct_delta(b['img_wire_bytes'], s['img_wire_bytes'])} ({ratio_str(b['img_wire_bytes'], s['img_wire_bytes'])})"),
        ("1800px PNG turn latency", f"{b['img_turn_ms']:.1f} ms", f"{s['img_turn_ms']:.1f} ms", pct_delta(b["img_turn_ms"], s["img_turn_ms"])),
        ("post-image turn wire upload", f"{b['big_text_wire_bytes']/1024:.1f} KiB", f"{s['big_text_wire_bytes']/1024:.1f} KiB", f"{pct_delta(b['big_text_wire_bytes'], s['big_text_wire_bytes'])} ({ratio_str(b['big_text_wire_bytes'], s['big_text_wire_bytes'])})"),
        ("40x tool-call total wall", f"{b['tool_total_ms']:.0f} ms", f"{s['tool_total_ms']:.0f} ms", f"{pct_delta(b['tool_total_ms'], s['tool_total_ms'])} ({ratio_str(b['tool_total_ms'], s['tool_total_ms'])})"),
        ("40x tool-call total CPU", f"{b['tool_cpu_ms']:.0f} ms", f"{s['tool_cpu_ms']:.0f} ms", f"{pct_delta(b['tool_cpu_ms'], s['tool_cpu_ms'])} ({ratio_str(b['tool_cpu_ms'], s['tool_cpu_ms'])})"),
        ("turns 31-40 avg latency", f"{b['tool_late_ms']:.1f} ms", f"{s['tool_late_ms']:.1f} ms", f"{pct_delta(b['tool_late_ms'], s['tool_late_ms'])} ({ratio_str(b['tool_late_ms'], s['tool_late_ms'])})"),
        (f"{args.sessions}-sess peak Private_Dirty", f"{b['stress_peak_priv_mib']:.1f} MiB", f"{s['stress_peak_priv_mib']:.1f} MiB", pct_delta(b["stress_peak_priv_mib"], s["stress_peak_priv_mib"])),
        (f"{args.sessions}-sess post-close FDs", f"{b['post_close_fds']} ({b['post_close_dbs']} DBs)", f"{s['post_close_fds']} ({s['post_close_dbs']} DBs)", f"{s['post_close_fds'] - b['post_close_fds']:+d} FDs"),
        (f"settled ({args.settle:.0f}s) Private_Dirty", f"{b['settled_priv_mib']:.1f} MiB", f"{s['settled_priv_mib']:.1f} MiB", pct_delta(b["settled_priv_mib"], s["settled_priv_mib"])),
        ("crashes", str(b["crashes"]), str(s["crashes"]), "OK" if s["crashes"] == 0 else "FAIL"),
    ]

    print()
    hdr = f"{'metric':28s} | {'baseline agy':24s} | {'libagy_slim.so':24s} | {'delta'}"
    print(hdr)
    print("-" * len(hdr))
    for metric, bv, sv, dv in rows:
        print(f"{metric:28s} | {bv:24s} | {sv:24s} | {dv}")

    print(f"\ntool updates baseline: {b['tool_updates']}")
    print(f"tool updates slim:     {s['tool_updates']}")

    if args.json:
        print("\n" + json.dumps({"baseline": b, "slim": s}, indent=2))
    return 0 if s["crashes"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
