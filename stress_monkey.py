#!/usr/bin/env python3
"""Zero-quota monkey stress harness for agy acp (baseline vs libagy_slim.so)."""
import base64
import http.server
import json
import os
import queue
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import zlib

LIB_SO = os.environ.get("AGY_SLIM_SO", os.path.expanduser("~/.local/lib/libagy_slim.so"))
PROF_SO = os.environ.get("AGY_PROF_SO", "")
SYMBOLIZE_PY = os.environ.get("AGY_SYMBOLIZE_PY", "")
AGY_BIN = os.environ.get("AGY_BIN", os.path.expanduser("~/.local/bin/agy"))


def make_png(w=512, h=512, seed=0):
    """Generate a valid incompressible-ish noisy PNG (~400-600 KB)."""
    raw = bytearray()
    for y in range(h):
        raw.append(0)  # filter none
        # deterministic pseudo-noise so PNG stays large (~200-400 KB)
        row = bytearray(w * 3)
        x = (y * 2654435761 + seed * 1013904223) & 0xFFFFFFFF
        for i in range(0, w * 3, 4):
            x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
            rem = min(4, w * 3 - i)
            row[i : i + rem] = x.to_bytes(4, "little")[:rem]
        raw.extend(row)

    def chunk(tag, data):
        c = tag + data
        return struct.pack(">I", len(data)) + c + struct.pack(">I", zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 1)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def read_proc_stats(pid):
    rollup = {}
    with open(f"/proc/{pid}/smaps_rollup") as f:
        for l in f:
            for k in ("Rss:", "Pss:", "Private_Dirty:", "Anonymous:"):
                if l.startswith(k):
                    rollup[k[:-1]] = int(l.split()[1]) / 1024.0
    go_heap = c_heap = immortal = 0.0
    with open(f"/proc/{pid}/smaps") as f:
        cur = ""
        for l in f:
            if "-" in l[:20] and l[0] in "0123456789abcdef":
                cur = l
            elif l.startswith("Private_Dirty:"):
                v = int(l.split()[1]) / 1024.0
                if "[anon: Go: heap]" in cur:
                    go_heap += v
                elif "[heap]" in cur:
                    c_heap += v
                elif "[anon: Go: immortal metadata]" in cur:
                    immortal += v
    fds = os.listdir(f"/proc/{pid}/fd")
    conv_dbs = 0
    for fd in fds:
        try:
            tgt = os.readlink(f"/proc/{pid}/fd/{fd}")
            if "/conversations/" in tgt and tgt.endswith(".db"):
                conv_dbs += 1
        except OSError:
            pass
    threads = 0
    with open(f"/proc/{pid}/status") as f:
        for l in f:
            if l.startswith("Threads:"):
                threads = int(l.split()[1])
                break
    return {
        "rss": rollup.get("Rss", 0),
        "pd": rollup.get("Private_Dirty", 0),
        "go": go_heap,
        "c": c_heap,
        "imm": immortal,
        "fds": len(fds),
        "dbs": conv_dbs,
        "thr": threads,
    }


def fmt_stats(tag, st):
    return (
        f"  {tag:24s} | RSS={st['rss']:6.1f}  PD={st['pd']:6.1f}  Go={st['go']:6.1f}  "
        f"C={st['c']:5.1f}  Imm={st['imm']:4.1f} MiB | FDs={st['fds']:3d} DBs={st['dbs']:2d} Thr={st['thr']:2d}"
    )


def run_suite(label, extra_env, profile_out_dir=None):
    shome = f"/tmp/agy_monkey_{label}"
    shutil.rmtree(shome, ignore_errors=True)
    os.makedirs(shome + "/ws", exist_ok=True)

    wire_stats = {"reqs": 0, "total_bytes": 0, "max_bytes": 0, "last_bytes": 0}
    lock = threading.Lock()
    reply_chunks = [
        f"data: {json.dumps({'candidates': [{'content': {'role': 'model', 'parts': [{'text': ('chunk ' + str(i) + ' ' + ('x' * 3800) + chr(10))}]}}]})}\n\n".encode()
        for i in range(6)
    ]
    reply_chunks.append(
        f"data: {json.dumps({'candidates': [{'content': {'role': 'model', 'parts': [{'text': 'done.'}]}, 'finishReason': 'STOP'}], 'usageMetadata': {'promptTokenCount': 500, 'candidatesTokenCount': 400, 'totalTokenCount': 900}})}\n\n".encode()
    )
    reply_payload = b"".join(reply_chunks)

    class MockHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def _read_body_len(self):
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                total = 0
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    sz = int(line.strip().split(b";", 1)[0], 16)
                    if sz == 0:
                        self.rfile.readline()
                        break
                    rem = sz
                    while rem > 0:
                        d = self.rfile.read(min(rem, 65536))
                        if not d:
                            break
                        rem -= len(d)
                        total += len(d)
                    self.rfile.readline()  # trailing CRLF
                return total
            ln = int(self.headers.get("Content-Length", "0"))
            rem = ln
            while rem > 0:
                d = self.rfile.read(min(rem, 65536))
                if not d:
                    break
                rem -= len(d)
            return ln

        def do_POST(self):
            ln = self._read_body_len()
            with lock:
                wire_stats["reqs"] += 1
                wire_stats["total_bytes"] += ln
                wire_stats["last_bytes"] = ln
                if ln > wire_stats["max_bytes"]:
                    wire_stats["max_bytes"] = ln
            if "stream" in self.path.lower() or "generate" in self.path.lower():
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(reply_payload)))
                self.end_headers()
                self.wfile.write(reply_payload)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    env = os.environ.copy()
    env["HOME"] = shome
    env["XDG_CONFIG_HOME"] = shome + "/.config"
    env["XDG_CACHE_HOME"] = shome + "/.cache"
    env["XDG_DATA_HOME"] = shome + "/.local/share"
    env["AGY_LLM_GATEWAY_URL"] = f"http://127.0.0.1:{port}"
    env["AGY_LLM_GATEWAY_API_KEY"] = "dummy-local-key"
    env["AGY_LLM_GATEWAY_MODELS"] = "gemini-2.5-flash"
    env.update(extra_env)
    if profile_out_dir:
        env["AGY_PROF_OUT"] = profile_out_dir

    p = subprocess.Popen(
        [AGY_BIN, "acp", "--disable-telemetry"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=shome + "/ws",
        env=env,
    )

    out_q = queue.Queue()

    def _stdout_reader():
        for raw in p.stdout:
            try:
                out_q.put(json.loads(raw.decode("utf-8", "replace")))
            except Exception:
                pass
        out_q.put(None)

    threading.Thread(target=_stdout_reader, daemon=True).start()

    mid = [0]

    def rpc(method, params, timeout=30.0):
        mid[0] += 1
        cid = mid[0]
        p.stdin.write((json.dumps({"jsonrpc": "2.0", "id": cid, "method": method, "params": params}) + "\n").encode())
        p.stdin.flush()
        end = time.time() + timeout
        while time.time() < end:
            try:
                obj = out_q.get(timeout=0.5)
            except queue.Empty:
                continue
            if obj is None:
                raise RuntimeError(f"EOF waiting for {method}")
            if obj.get("id") == cid:
                if "error" in obj:
                    raise RuntimeError(f"RPC {method} error: {obj['error']}")
                return obj.get("result")
        raise TimeoutError(f"timeout waiting for {method}")

    print(f"\n================ {label} (PID {p.pid}) ================")
    rpc("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
    print(fmt_stats("after initialize", read_proc_stats(p.pid)))

    # --- Stage 1: 20-session churn (each 4 turns x 120KB prompt, then session/close) ---
    big_patch = ("diff --git a/foo.go b/foo.go\n+line " + ("a" * 90) + "\n") * 1000  # ~120 KB
    t0 = time.perf_counter()
    for s_idx in range(20):
        res = rpc("session/new", {"cwd": shome + "/ws", "mcpServers": []})
        sid = res["sessionId"]
        for turn in range(4):
            rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": f"s{s_idx}t{turn}\n" + big_patch}]})
        rpc("session/close", {"sessionId": sid})
        if (s_idx + 1) in (1, 10, 20):
            print(fmt_stats(f"churn {s_idx+1:2d}/20 closed", read_proc_stats(p.pid)))
    t_churn = time.perf_counter() - t0
    time.sleep(8.0)
    print(fmt_stats(f"churn +8s idle ({t_churn:.1f}s)", read_proc_stats(p.pid)))

    # --- Stage 2: 1 ultra-long session (40 turns + 8 x ~400KB inline PNG images) ---
    res = rpc("session/new", {"cwd": shome + "/ws", "mcpServers": []})
    long_sid = res["sessionId"]
    t0 = time.perf_counter()
    for turn in range(40):
        blocks = [{"type": "text", "text": f"long_turn_{turn}\n" + big_patch[:60000]}]
        if turn < 8:
            png_b64 = base64.b64encode(make_png(384, 384, seed=turn)).decode("ascii")
            blocks.append({"type": "image", "data": png_b64, "mimeType": "image/png"})
        rpc("session/prompt", {"sessionId": long_sid, "prompt": blocks})
        if (turn + 1) in (8, 20, 40):
            print(fmt_stats(f"long turn {turn+1:2d}/40 (req={wire_stats['last_bytes']/1048576:.1f}MB)", read_proc_stats(p.pid)))
    t_long = time.perf_counter() - t0

    # --- Stage 3: Fork storm (10 forks of the huge 40-turn session + 1 prompt + close) ---
    for f_idx in range(10):
        fres = rpc("session/fork", {"sessionId": long_sid, "cwd": shome + "/ws"})
        fsid = fres["sessionId"]
        rpc("session/prompt", {"sessionId": fsid, "prompt": [{"type": "text", "text": f"fork {f_idx} follow-up"}]})
        rpc("session/close", {"sessionId": fsid})
    rpc("session/close", {"sessionId": long_sid})
    print(fmt_stats("after 10x fork+close", read_proc_stats(p.pid)))

    time.sleep(10.0)
    st_final = read_proc_stats(p.pid)
    print(fmt_stats(f"FINAL +10s idle ({t_long:.1f}s)", st_final))

    # Measure total conversations/ disk size
    conv_dir = shome + "/.gemini/antigravity-cli/conversations"
    disk_bytes = 0
    if os.path.isdir(conv_dir):
        for fn in os.listdir(conv_dir):
            try:
                disk_bytes += os.path.getsize(os.path.join(conv_dir, fn))
            except OSError:
                pass
    print(
        f"  SUMMARY: reqs={wire_stats['reqs']} total_upload={wire_stats['total_bytes']/1048576:.1f} MiB "
        f"max_single_req={wire_stats['max_bytes']/1048576:.1f} MiB conv_disk={disk_bytes/1048576:.1f} MiB"
    )

    if profile_out_dir:
        os.kill(p.pid, signal.SIGUSR2)
        time.sleep(0.6)

    pid = p.pid
    p.terminate()
    try:
        p.wait(timeout=4)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
    srv.shutdown()
    err = p.stderr.read().decode("utf-8", "replace")
    if err.strip():
        print("  STDERR:", err[:300])
    shutil.rmtree(shome, ignore_errors=True)
    return pid, st_final


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "both"
    if mode in ("both", "baseline"):
        run_suite("BASELINE", {})
    if mode in ("both", "slim"):
        prof_dir = "/tmp/agy_monkey_prof"
        shutil.rmtree(prof_dir, ignore_errors=True)
        os.makedirs(prof_dir, exist_ok=True)
        preload = f"{LIB_SO}:{PROF_SO}" if PROF_SO and os.path.exists(PROF_SO) else LIB_SO
        pid, _ = run_suite(
            "SLIM_V3_TTL5",
            {
                "LD_PRELOAD": preload,
                "AGY_SLIM_CACHE_TTL_SEC": "5",
                "AGY_SLIM_TRIM_SEC": "5",
                "AGY_SLIM_DISABLE_MEMPROF": "0",
            },
            profile_out_dir=prof_dir,
        )
        sig_file = f"{prof_dir}/agy_prof_{pid}_sig.txt"
        if os.path.exists(sig_file) and SYMBOLIZE_PY and os.path.exists(SYMBOLIZE_PY):
            print("\n=== SURVIVING LIVE GO HEAP PROFILE AFTER MONKEY STRESS + 10s IDLE ===")
            subprocess.run(
                ["python3", SYMBOLIZE_PY, sig_file],
                check=False,
            )
        shutil.rmtree(prof_dir, ignore_errors=True)
