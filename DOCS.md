# agy-slim (`libagy_slim.so` v4)

`LD_PRELOAD` library + update verifier + optional PIE->`ET_EXEC` pre-relocator for reducing `agy` and `agy acp` memory, startup latency, and network noise.

## What it does

- **Self-gating:** Only activates when `/proc/self/exe` is `agy` (or `agy-*`) and strips itself from `LD_PRELOAD` so child processes (`bash`, `git`, `python3`, MCP servers) are untouched.
- **Update-safe + fast BuildID cache:** Resolves all 88 tracked Go symbols (incl. 2 "closure families" matched by name prefix + code content, because Go renumbers `funcN` closures between releases) + `.rodata` SQLite PRAGMAs via a temporary `mmap` of `.lrodata`/`.gopclntab` and `.rodata` (then unmaps + `POSIX_FADV_DONTNEED`), caches the ELF vaddrs in `~/.cache/agy-slim/<buildid>_<text_vaddr>.v12.cache` (<0.2 ms on subsequent runs), and verifies x86-64 byte signatures before every patch. Verified on agy `1.5.28` and `1.5.30`.
- **SSD write-amplification fixes (`AGY_SLIM_FIX_SSD_BURN=1`, default on):** see [SSD burn](#ssd-burn-write-amplification-agy-1528--1530) below. A chatty 15 s background command drops from ~46 MB to ~1 MB written.
- **Core engine algorithmic fixes (2x faster long sessions):**
  - **Fix `stepCache` 64-step LRU thrashing cliff (`AGY_SLIM_FIX_STEPCACHE_THRASH=1`):** Stubs `(*stepCache).trackFullStepLocked` so active conversations past 64 steps (~16 turns) keep 100% cache hit rate (and O(1) `stepCache.Get` without double linear-scanning `lru`) instead of thrashing SQLite `proto.Unmarshal` on every LLM call; `StepCacheTTL=15s` + `unload-on-close` keep memory bounded.
  - **Zero-clone `StepsSlice` read fast path (`AGY_SLIM_NOCLONE_STEPS_SLICE=1`):** W^X trampoline on `loadStepRangeLocked` checks `8(%rbp) == StepsSlice_ret_addr` to return cached (write-cloned/immutable) `*CortexStep` pointers without calling `proto.Clone` on steps `0..N-1` during `DefaultSerializer.serialize`, while preserving full defensive cloning for `toProtoLocked` and `Steps()`.
  - **Skip full-catalog model cloning (`AGY_SLIM_FAST_MODEL_CATALOG=1`):** Skips redundant `cloneModelInfos` (~50 `proto.Clone`s) + in-place MIME scan inside `globalCatalog.GetModelInfos`.
- **Prompt cache stability:**
  - Auto-enabled in `agy acp`: pins `utils.BuildWorkspacePrompt` `Active Workspaces:` to the session's primary workspace (`workspaceInfos[:1]`) so opening a session in another `cwd` inside a shared `agy acp` process never mutates `<user_information>` at token #0.
  - Forces `customizations.(*PromptPins).lookupOrPin` (`freeze-customization-prompt`) ON per conversation so `<user_rules>`, `<skills>`, `<workflows>`, and `<subagents>` stay frozen (1h idle / 4h max age) instead of busting KV cache on mid-session disk edits.
- **Tighter image compression (`media.DefaultCompressConfig`):** Patches the 4 writable `.noptrdata` defaults resolved via `media.CompressConfigFromProto` from `5 MiB / 2000px / q85 / 128 KiB` to `1.5 MiB / 1280px / q75 / 32 KiB` (~3-6x smaller ingested screenshots/images).
- **Skip redundant step rehydration:** Forces `cli-disable-stream-conversation-updates-rehydration` in `ServerBackend.StreamConversationUpdates` and `CascadeManager.shouldDisableRehydration` ON to skip legacy IDE per-update step rehydration work.
- **Disable server-gated background profilers:** Forces `profiling.(*Profiler).IsEnabled`, `Server.isConversationMemoryMonitorEnabled`, and `enable-primes-tracing` in the `CreateLanguageServerAndServe.funcN` closure (`func10` on <=1.5.25, `func11` on 1.5.28/1.5.30; resolved by content) to `false`.
- **Fast upload gzip:** Patches `gziphttp.init.func1` from `DefaultCompression` (level 6) to `BestSpeed` (level 1, ~4-5x faster on large payloads) and enables a 4 KiB default threshold in `GzipRequestMinBytes` when `AGY_GZIP_REQUEST_MIN_BYTES` is unset.
- **Session close leak fix (ACP):** Auto-enabled in `agy acp`; captures `*CascadeManager` and tail-calls `ReloadTrajectoryIfLoaded(cm, ctx, sessionID)` at the exit of `handleSessionClose` via a W^X near-`.text` trampoline (zero foreign PCs on Go stack). The `ctx` is a real `context.Background()` value (itab resolved from `context.Background`) whose data pointer is a unique sentinel in the trampoline data page; a guard placed right before `call LoadTrajectory` recognises the sentinel (or a nil ctx) and returns `nil` from the function's own `leave; ret`, so the trajectory is unloaded but never reloaded. Passing a valid ctx (instead of the old `nil`) keeps the `ReportErrorContext`/`ctxlogf` calls in `ReloadTrajectoryIfLoaded.func1` safe if `AgentExecutor.Close()` returns an error. Immediately runs `popExecutorForClose` + `RemoveAgentState` + `AgentExecutor.Close()` -> `sqlite3_close()`, releasing all 3 FDs (`.db`/`-wal`/`-shm`) and C SQLite memory per closed session while still transparently reloading from disk on `session/load`.
- **GC anti-thrashing + bounded memory:** Keeps normal `GOGC=100` (no thrashing), sets a default soft `GOMEMLIMIT` (`256 MiB` in `acp`, `384 MiB` in TUI, unless `GOMEMLIMIT` env var is already set), and shortens `runtime.forcegcperiod` from `120s` to `25s` so idle heap spikes after TTL eviction return to OS promptly.
- **Session growth fix:** Patches `(*SqliteStore).StepCacheTTL`, `GenMetadataCacheTTL`, their inlined `-fm` wrappers, and both `*CacheTTLFromFeatureProvider` getters to default to `15s` instead of `0` (infinite), plus patches the hardcoded 30s eviction timers in `(*stepCache).touchLocked`, `(*stepCache).checkEviction`, and `(*genMetadataCache).cleanupLoop` whenever `AGY_SLIM_CACHE_TTL_SEC < 30`.
- **SQLite `.rodata` PRAGMA patches:** Shrinks `PRAGMA cache_size = -4000` (4 MiB/DB) to `-512 ` (512 KiB/DB) and `PRAGMA journal_size_limit = 67108864` (64 MiB) to `4194304 ` (4 MiB).
- **Startup spike & network chatter fixes:** Stubs `reconcileSummaries`, `startFeaturedWarmup`, `startPluginUpgradeCheck`, `startTitleHintsWarmup`, `ShadowCallAICode*` / `maybeRunOrSnapshotModelsShadowDiff`, `McpManager.uploadServerInitAnalytics`, and `telemetryDecorator.maybeUploadTelemetryForIdx`.
- **Idle floor trimmers:**
  - Stubs `enry/data.init` + `enry.GetLanguages`/`GetLanguage` (~14.3 MiB).
  - Stubs `registerAgentBrowserHandlers` + `actuatorserver.init` (~8.5 MiB).
  - Stubs zero-caller dead inits (`devtools/search/lang`, `bluemonday/css`, `ebml`, ~3.5+ MiB) and `UserImplicitTrajectoryManager.asyncLoadTrajectoryKeyToIdMapFromDisk`.
  - Auto-detects headless `agy acp` mode to also stub TUI-only rendering inits (`chroma/styles`, `chroma/formatters`, `chroma/lexers`, `glamour/styles`, `winter.init.0`, `mtex`, `termtex`, `cli/render`) and `conversationsearch.(*Index).maintain`.
  - Zeroes `runtime.MemProfileRate` via `runtime.profilealloc`.
  - Tunes glibc `mallopt` + runs periodic `malloc_trim(0)`.

## Build, Install & Post-Update Check

```bash
cd agy-patches
make install  # atomic: temp file + mv -f (running agy processes keep their old inode)
make check   # run after any `agy update` to verify all 88/88 symbols, 0 warnings & ACP smoke test
make bench   # zero-quota head-to-head benchmark vs baseline agy (local mock gateway)
make ssd-bench  # zero-quota write-I/O benchmark: AGY_SLIM_FIX_SSD_BURN=0 vs 1
```

## Recommended Usage

```bash
# Built-in zero-patch performance env vars + libagy_slim.so
export AGY_GZIP_REQUEST_MIN_BYTES=1024
export AGY_CLI_DISABLE_AUTO_UPDATE=1
export AGY_CLI_FAST_PROMPT_EDITOR=1
export AGY_CLI_DISABLE_LATEX=1
export AGY_CLI_DISABLE_INLINE_MERMAID=1
export AGY_CLI_DISABLE_MERMAID_ASCII=1
# Optional for multi-terminal CLI: export AGY_ENABLE_SHARED_SERVER=1
LD_PRELOAD="$HOME/.local/lib/libagy_slim.so" agy
```

## Optional PIE -> `ET_EXEC` Pre-Relocator (`pre_relocate.py`)

Eliminates the ~24.5 MiB per-process `.data.rel.ro` PIE COW floor and cuts `ld-linux.so` relocations from 1.23M to 78 (disables ASLR for the main executable image only; heap/Go heap/stacks/libc stay randomized):

```bash
python3 pre_relocate.py ~/.local/bin/agy ~/.local/bin/agy-fixed.new && mv -f ~/.local/bin/agy-fixed.new ~/.local/bin/agy-fixed
LD_PRELOAD="$HOME/.local/lib/libagy_slim.so" ~/.local/bin/agy-fixed
```

`agy update` itself is safe for running processes: it downloads to `~/.local/bin/.new`, renames the old binary to `agy.<n>.old` and renames `.new` over `agy` (never touches `agy-fixed`).

## SSD burn (write amplification, agy 1.5.28 / 1.5.30)

Measured live on 1.5.28: a long-running `agy acp` worker reached `wchar = 1.19 TB` / `write_bytes = 30.8 GB` in ~3.5 h; `seimei` reached 8.3 GB. Reproduced zero-quota with `ssd_bench.py` (mock gateway, one `run_command` background task streaming deterministic output) and traced with `strace -e openat,write,pwrite64` + `tools/strace_agg.py`. Root causes found in the binary (1.5.30 addresses; identical code in 1.5.28):

| # | Source | Mechanism (evidence) | Fix |
|---|---|---|---|
| 1 | `oneharness/internal/tools.(*runningCommand).waitInBackground.func1` | `time.NewTicker(1s)` in `waitInBackground`; every tick calls `task.LogProgress(ctx, ToValidUTF8(fullOutput), replace=true)` (`mov $0x1,%r8d; call *%rdx` at `+0xe1`). `LogProgress` -> `fs.Path.WriteFile` -> `local.(*FS).WriteFile` -> `os.OpenFile(O_WRONLY\|O_CREAT\|O_TRUNC=0x241)`: the whole `task-N.log` is truncated and rewritten every second (strace: 1 `O_TRUNC` open + 1 full-size write per second, sizes 7.9 KB, 25 KB, 42 KB ... 694 KB). O(n^2) bytes: a 9 MB log costs 9 MB/s. This is the `wchar` TB burner. | Call-site stub: if the new string strictly extends the last successfully written output (byte-exact compare, last byte ASCII so no split UTF-8 sequence), pass only the delta with `replace=false`; otherwise unchanged full rewrite. Error-path stub zeroes the remembered length so the next tick self-heals with a full rewrite. |
| 2 | `gemini_coder/framework/task.(*taskImpl).LogProgress` | Append mode (`replace=false`) does `fs.Path.ReadFile` (whole log) + `append` + `fs.Path.WriteFile` (`O_TRUNC`). | `je append` NOP'd so data = `[]byte(msg)`; `call fs.Path.WriteFile` -> stub: `replace ? WriteFile : fs.Path.AppendFile` (same Go ABI; `local.(*FS).AppendFile` = `os.OpenFile(O_WRONLY\|O_CREAT\|O_APPEND=0x441)`). |
| 3 | `oneharness/internal/tools.(*commandOutputStreamer).update/onTimerTick` | Leading-edge throttle with interval `movq $0x8f0d180,0x38(%rax)` (150 ms) set in `(*RunCommandTool).Execute`; every publish re-saves the running step (`step_payload` carries the output, ~30-70 KB) via `dbTrajectory.SetStep` -> `saveStepToDB` = SQLite `UPDATE steps` + `idx_steps_status` + `idx_steps_step_type` pages. strace: ~6-24 WAL commits/s, 2.4 MB/s of `-wal` writes while a command prints. This is the `write_bytes` burner (30.8 GB / 3.5 h = 2.4 MB/s). | Interval patched to `AGY_SLIM_STEP_STREAM_MS` (default 1000 ms). Final result step is unaffected (built from the full output by `buildResult`). |
| 4 | `dbtrajectory.setPageSizeAndWAL` | `PRAGMA page_size = 32768` (`.rodata`) before `PRAGMA page_count`; `auto_vacuum = INCREMENTAL` only when `page_count == 0`; no `VACUUM`. Each small row update dirties >= 3 x 32 KiB WAL frames (strace: `pwrite64(..., 24)` header + `pwrite64(..., 32768)` page, pages 5/6/7 per commit). | `.rodata` patched to `PRAGMA page_size = 4096 ` for **new** DBs only. SQLite ignores `page_size` on existing DBs (and cannot change it in WAL mode), so existing DBs are never rewritten or at risk. |
| - | `summarystore.(*StoreClient).runSyncLoop` | Event driven (`ScheduleSync` -> channel -> `flush`), no periodic timer in 1.5.30; ~60 KB per 15 s test. | None needed. |
| - | "1 s protobuf summary flush loop" | Not found in 1.5.30: no ticker in the summary path; the only 1 s ticker on the write path is #1. Idle sandbox sessions wrote 32-88 B per 10 s idle window. Live `seimei` (old 1.5.28 binary): 136 B in one 5 s idle window, ~38 KB/s averaged over 10 min while serving active sessions (consistent with #3/#4 step re-saves, not an idle loop). | None needed. |

The legacy jetski path `handlers.(*RunCommandHandler).runTaskListeners.func7` (2 s flush, `truncateTaskLogOutput`) has the same full-rewrite shape but is not used by `agy`/`agy acp` sessions (oneharness path); it is left untouched.

### Write-I/O benchmark (`ssd_bench.py`, 1.5.30, disk-backed temp HOME)

One `run_command` background task printing deterministic lines (every 7th line split mid UTF-8 character across two writes) inside an `agy acp` session; `/proc/<pid>/io` of the agy process; `write_bytes` = bytes dirtied for storage.

| Workload | stock agy | lib, `AGY_SLIM_FIX_SSD_BURN=0` | lib, `AGY_SLIM_FIX_SSD_BURN=1` |
|---|---:|---:|---:|
| 20 s @ 200 lines/s (395 KB log): `wchar` | 43.9 MB | 42.5 MB | **4.90 MB** (-89%) |
| same: `write_bytes` | 43.5 MB | 42.1 MB | **4.40 MB** (-90%) |
| 10 s idle ACP session: `wchar` | 40 B | 88 B | 32 B |
| final `task-4.log` sha256 / lines | `66041f81...` 4000/4000 | identical | identical |
| 60 s @ 400 lines/s (2.39 MB log): `wchar` / `write_bytes` | (not run) | 284.1 MB / 281.8 MB | **31.8 MB / 29.4 MB** (-89%) |
| same: final `task-4.log` sha256 / lines | | `25df5cc0...` 24000/24000 | identical |

The remainder in the fixed column is the 1 Hz running-step re-save (its payload grows with the output) plus deliberate full rewrites on ticks that land inside a split UTF-8 character (this benchmark splits every 7th line on purpose; real logs rarely end mid-character at a 1 s snapshot).

Per second while a command prints: stock = 1 full `O_TRUNC` rewrite of the whole task log + ~6-24 conversation-DB WAL commits of 3+ x 32 KiB; fixed = 1 append of the new bytes + 1 WAL commit of ~15-19 x 4 KiB pages (new DBs; existing 32 KiB-page DBs: 1 commit of ~3-4 x 32 KiB).


## Environment Toggles

| Variable | Default | Description |
|---|---:|---|
| `AGY_SLIM_DISABLE` | `0` | Set `1` to disable everything |
| `AGY_SLIM_DEBUG` | `0` | Set `1` to log BuildID/cache/patches to stderr |
| `AGY_SLIM_NO_CACHE` | `0` | Set `1` to bypass `~/.cache/agy-slim/` |
| `AGY_SLIM_CACHE_TTL_SEC` | `15` | Trajectory step & gen-metadata cache TTL (`0` disables) |
| `AGY_SLIM_SKIP_CREDIT_SUMMARY` | auto (`1` in `acp`) | Skip `ComputeCreditUsageSummary` full `gen_metadata` scan on `session/load` & turns |
| `AGY_SLIM_FIX_STEPCACHE_THRASH` | `1` | Disable 64-step LRU thrashing & double linear scan in `stepCache` |
| `AGY_SLIM_NOCLONE_STEPS_SLICE` | `1` | Skip cache-hit `proto.Clone` in `loadStepRangeLocked` when called from `StepsSlice` |
| `AGY_SLIM_FAST_MODEL_CATALOG` | `1` | Skip redundant 50-model `cloneModelInfos` in `globalCatalog.GetModelInfos` |
| `AGY_SLIM_UNLOAD_ON_CLOSE` | auto (`1` in `acp`) | Unload executor & close SQLite DB/FDs on `session/close` |
| `AGY_SLIM_PIN_WORKSPACE` | auto (`1` in `acp`) | Pin `Active Workspaces:` in `<user_information>` to session's primary workspace |
| `AGY_SLIM_FREEZE_CUSTOMIZATIONS` | `1` | Force `PromptPins.lookupOrPin` (`freeze-customization-prompt`) ON per conversation |
| `AGY_SLIM_MEDIA_COMPRESS` | `1` | Patch `media.DefaultCompressConfig` (`MAX_BYTES`/`MAX_SIDE`/`JPEG_QUALITY`/`MIN_BYTES`) |
| `AGY_SLIM_DISABLE_REHYDRATION` | `1` | Skip legacy IDE step rehydration on `StreamConversationUpdates` & `CascadeManager` |
| `AGY_SLIM_DISABLE_PROFILERS` | `1` | Force-disable continuous pprof, conversation memory monitor, and primes tracing |
| `AGY_SLIM_FAST_GZIP` | `1` | Switch pooled request `gzip.Writer` from level 6 to `BestSpeed` (level 1) |
| `AGY_SLIM_GZIP_MIN_BYTES` | `4096` | Default request gzip min bytes when `AGY_GZIP_REQUEST_MIN_BYTES` unset (`0` disables) |
| `AGY_SLIM_DISABLE_EPHEMERAL_HINTS` | `0` | Opt-in: suppress heuristic bash/browser `<EPHEMERAL_MESSAGE>` reminders |
| `AGY_SLIM_FORCEGC_SEC` | `25` | Idle `runtime.forcegcperiod` in seconds (`0` keeps Go's 120s) |
| `AGY_SLIM_GOMEMLIMIT_MB` | `256` (`acp`) / `384` | Default Go `GOMEMLIMIT` MiB when `GOMEMLIMIT` unset (`0` disables) |
| `AGY_SLIM_PRAGMA_PATCH` | `1` | Patch `.rodata` SQLite `cache_size` & `journal_size_limit` |
| `AGY_SLIM_SKIP_RECONCILE` | `1` | Skip startup `reconcileSummaries` scan |
| `AGY_SLIM_DISABLE_ENRY` | `1` | Skip `enry` language-detector tables |
| `AGY_SLIM_DISABLE_BROWSER` | `1` | Skip browser/computer actuator handlers & init |
| `AGY_SLIM_DISABLE_DEAD_INITS` | `1` | Skip `devtools/search/lang`, `bluemonday/css`, `ebml` inits |
| `AGY_SLIM_DISABLE_WARMUPS` | `1` | Skip marketplace/plugin/title-hints warmups |
| `AGY_SLIM_DISABLE_SHADOW` | `1` | Disable shadow-eval duplicate RPCs |
| `AGY_SLIM_DISABLE_TELEMETRY` | `1` | Skip MCP init analytics & trajectory telemetry upload |
| `AGY_SLIM_DISABLE_IMPLICIT` | `1` | Skip loading IDE implicit trajectories |
| `AGY_SLIM_DISABLE_SEARCH_INDEX` | auto (`1` in `acp`) | Skip background conversation search index loop |
| `AGY_SLIM_DISABLE_TUI_INITS` | auto (`1` in `acp`) | Skip TUI-only `chroma`/`glamour`/`mtex`/`termtex`/`render` inits |
| `AGY_SLIM_DISABLE_MEMPROF` | `1` | Set `runtime.MemProfileRate = 0` |
| `AGY_SLIM_SKIP_TRANSCRIPT_FULL` | `0` | Set `1` to skip `WriteFullTranscript` (`transcript_full.jsonl`) |
| `AGY_SLIM_DROP_EDIT_DIFFS` | `0` | Set `1` to skip caching edit diffs in `acp/session.State` |
| `AGY_SLIM_FAST_DRIP_MS` | `0` | Override TUI `textDrip` 16 ms ticker (e.g. `2` for 2 ms) |
| `AGY_SLIM_ARENAS` | `2` | glibc `M_ARENA_MAX` |
| `AGY_SLIM_TRIM_SEC` | `15` | Background `malloc_trim(0)` interval (`0` disables) |
| `AGY_SLIM_KEEP_PRELOAD` | `0` | Set `1` to keep `libagy_slim.so` in `LD_PRELOAD` for children |
| `AGY_SLIM_FORCE` | `0` | Set `1` to bypass `/proc/self/exe` basename check |
| `AGY_SLIM_FIX_SSD_BURN` | `1` | Master switch for the SSD write-amplification fixes below |
| `AGY_SLIM_TASKLOG_APPEND` | `1` | Task logs: append deltas (`O_APPEND`) instead of rewriting the whole `task-N.log` every second |
| `AGY_SLIM_STEP_STREAM_MS` | `1000` | Running-command step republish interval (stock `150` ms; each publish is a SQLite `UPDATE`; max ~2147) |
| `AGY_SLIM_SQLITE_PAGE_SIZE` | `4096` | `page_size` for newly created conversation DBs (stock `32768`; `0` keeps stock; existing DBs untouched) |
| `AGY_SLIM_DUMP_TRAMP` | unset | Debug: write the generated trampoline bytes to this path (`objdump -D -b binary -mi386:x86-64`) |
