#!/usr/bin/env python3
"""unload_test.py: verify unload-on-close releases the conversation DB and that session/load
transparently reloads it afterwards (zero quota, mock gateway, isolated temp HOME).

usage: unload_test.py [--bin PATH] [--lib PATH] [--rounds N]
"""
import argparse
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from ssd_bench import Acp, MockGateway  # noqa: E402


def conv_db_fds(pid):
    n = 0
    for e in os.listdir(f"/proc/{pid}/fd"):
        try:
            t = os.readlink(f"/proc/{pid}/fd/{e}")
        except OSError:
            continue
        if "/conversations/" in t and (t.endswith(".db") or t.endswith(".db-wal") or t.endswith(".db-shm")):
            n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.expanduser("~/.local/bin/agy"))
    ap.add_argument("--lib", default=os.path.join(HERE, "libagy_slim.so"))
    ap.add_argument("--rounds", type=int, default=5)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="agy_unload_")
    home = os.path.join(tmp, "home")
    ws = os.path.join(tmp, "ws")
    os.makedirs(home)
    os.makedirs(ws)
    gw = MockGateway("echo hi", 500)
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("AGY_SLIM_") or k == "GOMEMLIMIT":
            env.pop(k)
    env.update({
        "HOME": home,
        "XDG_CACHE_HOME": os.path.join(tmp, "cache"),
        "AGY_LLM_GATEWAY_URL": f"http://127.0.0.1:{gw.port}",
        "AGY_LLM_GATEWAY_API_KEY": "bench-key",
        "AGY_LLM_GATEWAY_MODELS": "gemini-2.5-pro",
        "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
        "LD_PRELOAD": args.lib,
    })
    c = Acp([args.bin, "acp"], env, ws)
    ok = True
    try:
        c.rpc("initialize", {"protocolVersion": 1, "clientCapabilities": {"fs": {}}})
        pid = c.p.pid
        sids = []
        for r in range(args.rounds):
            sid = c.rpc("session/new", {"cwd": ws, "mcpServers": []})["sessionId"]
            c.rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": f"round {r}"}]})
            open_fds = conv_db_fds(pid)
            c.rpc("session/close", {"sessionId": sid})
            time.sleep(0.5)
            closed_fds = conv_db_fds(pid)
            print(f"round {r}: conv db fds open={open_fds} after-close={closed_fds}")
            ok = ok and closed_fds == 0
            sids.append(sid)
        # reload every closed session and run another turn on it
        for sid in sids:
            c.rpc("session/load", {"sessionId": sid, "cwd": ws, "mcpServers": []}, timeout=60)
            res = c.rpc("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "after reload"}]})
            stop = (res or {}).get("stopReason")
            print(f"reload {sid[:8]}: prompt stopReason={stop} fds={conv_db_fds(pid)}")
            ok = ok and stop == "end_turn"
            c.rpc("session/close", {"sessionId": sid})
        time.sleep(0.5)
        final_fds = conv_db_fds(pid)
        alive = c.p.poll() is None
        print(f"final conv db fds={final_fds} process_alive={alive}")
        ok = ok and final_fds == 0 and alive
    finally:
        c.close()
        gw.close()
        crash_dir = os.path.join(home, ".gemini", "antigravity-cli", "crashes")
        crashes = []
        if os.path.isdir(crash_dir):
            crashes = [f for f in os.listdir(crash_dir) if os.path.getsize(os.path.join(crash_dir, f)) > 0]
        print(f"non-empty crash logs: {len(crashes)}")
        ok = ok and not crashes
        shutil.rmtree(tmp, ignore_errors=True)
    print("UNLOAD TEST", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
