#!/usr/bin/env python3
"""ssd_bench.py: zero-quota write-amplification benchmark for agy background task logs.

Spins up a local mock LLM gateway in an isolated temp HOME, makes the mock model
issue one `run_command` tool call that runs a chatty background shell loop, then
measures /proc/<pid>/io (wchar, write_bytes) of the `agy acp` process while the
task streams output and while the session sits idle.

usage: ssd_bench.py [--bin PATH] [--lib PATH] [--fix 0|1|both] [--secs N] [--idle N]
                    [--strace OUT] [--keep]
"""
import argparse
import gzip
import http.server
import json
import os
import select
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))


class MockGateway:
    def __init__(self, command, wait_ms):
        self.command = command
        self.wait_ms = wait_ms
        self.lock = threading.Lock()
        self.tool_pending = False
        self.planner_calls = 0
        gw = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                cl = int(self.headers.get("Content-Length", "0"))
                wire = self.rfile.read(cl)
                enc = self.headers.get("Content-Encoding", "none").lower()
                raw = gzip.decompress(wire) if enc == "gzip" else wire
                try:
                    body = json.loads(raw.decode("utf-8", "replace"))
                except Exception:
                    body = {}
                sys_inst = body.get("systemInstruction") or body.get("request", {}).get("systemInstruction")
                is_planner = sys_inst is not None and "Antigravity" in json.dumps(sys_inst)
                want_tool = False
                if is_planner:
                    with gw.lock:
                        gw.planner_calls += 1
                        if gw.tool_pending:
                            gw.tool_pending = False
                            want_tool = True
                if want_tool:
                    part = {"functionCall": {"name": "run_command", "args": {
                        "CommandLine": gw.command,
                        "toolSummary": "chatty bench task",
                        "WaitMsBeforeAsync": gw.wait_ms,
                    }}}
                else:
                    part = {"text": "OK"}
                obj = {
                    "candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP", "index": 0}],
                    "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 5, "totalTokenCount": 105},
                }
                if "streamGenerateContent" in self.path or "alt=sse" in self.path:
                    payload = f"data: {json.dumps(obj)}\n\n".encode()
                    ctype = "text/event-stream"
                else:
                    payload = json.dumps(obj).encode()
                    ctype = "application/json"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        socketserver.TCPServer.allow_reuse_address = True
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Acp:
    def __init__(self, argv, env, cwd):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, env=env, cwd=cwd)
        self.rid = 0
        self.buf = b""
        self.updates = []

    def _lines(self, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if b"\n" in self.buf:
                ln, self.buf = self.buf.split(b"\n", 1)
                yield ln
                continue
            r, _, _ = select.select([self.p.stdout], [], [], 0.2)
            if r:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError("acp EOF")
                self.buf += chunk

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def handle_server_msg(self, obj):
        m = obj.get("method")
        if m == "session/update":
            self.updates.append(obj["params"])
        elif m == "session/request_permission" and "id" in obj:
            opts = obj.get("params", {}).get("options", [])
            pick = None
            for o in opts:
                if o.get("kind", "").startswith("allow"):
                    pick = o.get("optionId")
                    break
            if pick is None and opts:
                pick = opts[0].get("optionId")
            self.send({"jsonrpc": "2.0", "id": obj["id"], "result": {"outcome": {"outcome": "selected", "optionId": pick}}})
        elif "id" in obj and m:
            self.send({"jsonrpc": "2.0", "id": obj["id"], "result": None})

    def rpc(self, method, params, timeout=60.0):
        self.rid += 1
        rid = self.rid
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        for ln in self._lines(timeout):
            try:
                obj = json.loads(ln.decode("utf-8", "replace"))
            except Exception:
                continue
            if obj.get("id") == rid and "method" not in obj:
                if "error" in obj:
                    raise RuntimeError(f"{method}: {obj['error']}")
                return obj.get("result")
            self.handle_server_msg(obj)
        raise TimeoutError(method)

    def pump(self, secs):
        try:
            for ln in self._lines(secs):
                try:
                    self.handle_server_msg(json.loads(ln.decode("utf-8", "replace")))
                except Exception:
                    pass
        except RuntimeError:
            pass

    def close(self):
        try:
            self.p.terminate()
            self.p.wait(timeout=5)
        except Exception:
            self.p.kill()
            self.p.wait()


def io(pid):
    d = {}
    with open(f"/proc/{pid}/io") as f:
        for ln in f:
            k, v = ln.split(":")
            d[k.strip()] = int(v)
    return d


def agy_pid(root_pid):
    """Return pid of the agy process (root itself, or its child when wrapped by strace)."""
    try:
        exe = os.readlink(f"/proc/{root_pid}/exe")
        if "strace" not in exe:
            return root_pid
    except OSError:
        return root_pid
    for _ in range(50):
        try:
            kids = open(f"/proc/{root_pid}/task/{root_pid}/children").read().split()
            if kids:
                return int(kids[0])
        except OSError:
            pass
        time.sleep(0.1)
    return root_pid


def run_variant(args, fix):
    tmp = tempfile.mkdtemp(prefix=f"agy_ssd_{fix}_", dir=args.tmpdir)
    home = os.path.join(tmp, "home")
    ws = os.path.join(tmp, "ws")
    os.makedirs(home)
    os.makedirs(ws)
    # chatty: N lines/sec of ~120 bytes for args.secs seconds (deterministic content so logs can be
    # compared byte-for-byte across variants; every 7th line ends with a split multibyte UTF-8 tail)
    n = int(args.secs * args.rate)
    sleep = 1.0 / args.rate
    pad = "x" * 80
    cmd = (f"for i in $(seq 1 {n}); do if [ $((i % 7)) -eq 0 ]; then printf 'bench line %d {pad} \\342\\202' $i; "
           f"sleep {sleep:.4f}; printf '\\254 \\303\\274\\n'; else echo \"bench line $i {pad}\"; fi; sleep {sleep:.4f}; done; echo DONE")
    gw = MockGateway(cmd, 500)
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("AGY_SLIM_") or k in ("GOMEMLIMIT", "AGY_GZIP_REQUEST_MIN_BYTES"):
            env.pop(k)
    env.update({
        "HOME": home,
        "XDG_CACHE_HOME": os.path.join(tmp, "cache"),
        "AGY_LLM_GATEWAY_URL": f"http://127.0.0.1:{gw.port}",
        "AGY_LLM_GATEWAY_API_KEY": "bench-key",
        "AGY_LLM_GATEWAY_MODELS": "gemini-2.5-pro",
        "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
    })
    if args.lib:
        env["LD_PRELOAD"] = args.lib
        env["AGY_SLIM_FIX_SSD_BURN"] = str(fix)
    else:
        env.pop("LD_PRELOAD", None)
    if args.debug:
        env["AGY_SLIM_DEBUG"] = "1"
    argv = [args.bin, "acp"]
    if args.strace:
        argv = ["strace", "-f", "-qq", "-tt", "-e", "trace=" + args.strace_calls,
                "-o", f"{args.strace}.{fix}"] + (["-k"] if args.stack else []) + argv
    c = Acp(argv, env, ws)
    res = {"fix": fix}
    try:
        c.rpc("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
        pid = agy_pid(c.p.pid)
        sid = c.rpc("session/new", {"cwd": ws, "mcpServers": []})["sessionId"]
        c.rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "warmup"}]})
        c.pump(1.0)
        # idle baseline window
        i0 = io(pid)
        c.pump(args.idle)
        i1 = io(pid)
        res["idle_wchar"] = i1["wchar"] - i0["wchar"]
        res["idle_write_bytes"] = i1["write_bytes"] - i0["write_bytes"]
        # chatty background task window
        gw.tool_pending = True
        t0 = time.monotonic()
        c.rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "run the chatty task"}]}, timeout=120)
        c.pump(max(0.0, args.secs + 3 - (time.monotonic() - t0)))
        i2 = io(pid)
        res["task_wchar"] = i2["wchar"] - i1["wchar"]
        res["task_write_bytes"] = i2["write_bytes"] - i1["write_bytes"]
        res["task_syscw"] = i2["syscw"] - i1["syscw"]
        # post-task idle window
        c.pump(args.idle)
        i3 = io(pid)
        res["post_idle_wchar"] = i3["wchar"] - i2["wchar"]
        res["post_idle_write_bytes"] = i3["write_bytes"] - i2["write_bytes"]
        logs = []
        for root, _, files in os.walk(os.path.join(home, ".gemini")):
            for fn in files:
                if fn.startswith("task-") and fn.endswith(".log"):
                    p = os.path.join(root, fn)
                    logs.append((p, os.path.getsize(p)))
        res["task_logs"] = [(os.path.relpath(p, home), s) for p, s in logs]
        lines = 0
        done = False
        seq_ok = True
        digest = None
        import hashlib
        import re as _re
        for p, _ in logs:
            with open(p, "rb") as f:
                data = f.read()
            lines += data.count(b"bench line ")
            done = done or (b"DONE" in data)
            nums = [int(x) for x in _re.findall(rb"bench line (\d+) ", data)]
            seq_ok = seq_ok and nums == list(range(1, len(nums) + 1))
            digest = hashlib.sha256(data).hexdigest()[:16]
        res["log_lines"] = lines
        res["log_has_done"] = done
        res["log_seq_ok"] = seq_ok
        res["log_sha"] = digest
        res["expected_lines"] = n
        crash_dir = os.path.join(home, ".gemini", "antigravity-cli", "crashes")
        res["crashes"] = len([f for f in os.listdir(crash_dir)
                              if os.path.getsize(os.path.join(crash_dir, f)) > 0]) if os.path.isdir(crash_dir) else 0
    finally:
        c.close()
        gw.close()
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            res["tmp"] = tmp
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.expanduser("~/.local/bin/agy"))
    ap.add_argument("--lib", default=os.path.join(HERE, "libagy_slim.so"))
    ap.add_argument("--fix", default="both")
    ap.add_argument("--secs", type=float, default=20.0)
    ap.add_argument("--rate", type=float, default=20.0, help="lines per second")
    ap.add_argument("--idle", type=float, default=10.0)
    ap.add_argument("--strace", default="")
    ap.add_argument("--strace-calls", default="openat,write,pwrite64,ftruncate,rename,renameat,fsync,fdatasync")
    ap.add_argument("--stack", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--tmpdir", default=None, help="parent dir for temp HOME (default $TMPDIR; use a disk-backed dir to see write_bytes)")
    args = ap.parse_args()
    if args.lib == "none":
        args.lib = ""
    fixes = [0, 1] if args.fix == "both" else [int(args.fix)]
    out = []
    for fx in fixes:
        r = run_variant(args, fx)
        out.append(r)
        print(json.dumps(r) if args.json else
              f"fix={fx}: task wchar={r['task_wchar']/1e6:.2f} MB write_bytes={r['task_write_bytes']/1e6:.2f} MB "
              f"syscw={r['task_syscw']} | idle wchar={r['idle_wchar']/1e3:.1f} KB write_bytes={r['idle_write_bytes']/1e3:.1f} KB | "
              f"post-idle wchar={r['post_idle_wchar']/1e3:.1f} KB | log lines {r['log_lines']}/{r['expected_lines']} done={r['log_has_done']} "
              f"seq_ok={r['log_seq_ok']} sha={r['log_sha']} logs={r['task_logs']}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
