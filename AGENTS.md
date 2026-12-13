# AGENTS.md - agy-patches

`LD_PRELOAD` runtime patcher (`libagy_slim.so`), update verifier, and PIE->`ET_EXEC` pre-relocator for reducing `agy` / `agy acp` memory, startup latency, and SSD write amplification.

## Directory Map
- `agy_slim.c`: main C source compiling to `libagy_slim.so` (ELF BuildID cache, x86-64 signature checks, W^X trampolines, SQLite `.rodata` PRAGMAs, SSD-burn fixes).
- `Makefile`: build, atomic install, check, benchmark, and pre-relocate targets.
- `check.py`: post-update verifier (all 88/88 Go symbols, 0 warnings, ACP smoke test).
- `bench.py`, `ssd_bench.py`: zero-quota mock-gateway memory/latency and `/proc/<pid>/io` write-I/O benchmarks.
- `unload_test.py`, `stress_monkey.py`: session-close FD/executor unload and stress harnesses.
- `pre_relocate.py`: optional PIE -> `ET_EXEC` pre-relocator (`~/.local/bin/agy-fixed`).
- `tools/`: strace aggregation and analysis helpers.
- `DOCS.md`, `NOTES.md`, `MINMAX_ANALYSIS.md`: architecture, patch drift history, and SSD-burn root-cause analysis.

## Build & Verify Commands
```bash
make            # build ./libagy_slim.so
make install    # atomic install to ~/.local/lib/libagy_slim.so (temp + mv -f)
make check      # install + verify 88/88 symbols, 0 warnings, ACP smoke test
make bench      # zero-quota head-to-head benchmark vs baseline agy
make ssd-bench  # zero-quota write-I/O benchmark (AGY_SLIM_FIX_SSD_BURN=0 vs 1)
make pre-relocate
```

## Core Invariants & Safety Traps
- **Atomic install only**: always install via temp file + `mv -f` (`make install`). Overwriting `~/.local/lib/libagy_slim.so` in place causes `SIGBUS` in running `agy` processes.
- **Self-gating**: only activate when `/proc/self/exe` is `agy` / `agy-*`, and strip `libagy_slim.so` from `LD_PRELOAD` so child processes stay untouched.
- **Update-safe symbol matching**: always verify x86-64 byte signatures before patching; match unstable Go closures (`funcN`) by prefix + code content. Bump the `~/.cache/agy-slim/*.v12.cache` version if cache format changes.
- **Go stack & ctx safety**: W^X near-`.text` trampolines must leave zero foreign PCs on Go stacks; pass a valid `context.Background()` sentinel (never `nil`) to `ReloadTrajectoryIfLoaded`.
- **SQLite DB safety**: `.rodata` `PRAGMA page_size = 4096 ` applies only to newly created DBs; never rewrite or `VACUUM` existing WAL conversation DBs.
- **Zero-quota tests**: `check.py`, `bench.py`, and `ssd_bench.py` must run strictly against the local mock gateway.
