# agy / agy acp Unbounded Memory Growth Notes (audited on agy 1.5.25)

## Primary 5.3 GB Growth Causes (in long-lived `seimei` `agy acp` processes)

1. **`CascadeManager` never evicts or unloads executors / trajectories**
   - `cortex/cortex.(*CascadeManager).popExecutorForClose` has only 3 callers in the entire binary:
     - `ReloadTrajectoryIfLoaded`
     - `Shutdown.func2`
     - `deleteTrajectory`
   - `cli/acp/server/server.(*Server).handleSessionClose` only deletes the session from `acp`'s session map and calls `closeSessionState` (canceling streams/turns). It never notifies `CascadeManager` to close or drop the executor.
   - Every session created, resumed, forked, or spawned as a subagent stays pinned in `CascadeManager` for the lifetime of the process, retaining:
     - `*AgentExecutor` (`oneharness/internal/agentexecutor`)
     - `*CascadeRunState` + `*AgentState` (accumulated sections, diffs, pubsubs)
     - `*dbTrajectory`
     - Open `*sql.DB` (WAL/SHM fds + SQLite C page cache; observed 9 open conversation DBs at 27s uptime on PID 47243)
     - Per-conversation `mcp.(*ConversationManager)` (only closed in `(*AgentExecutor).Close`)
   - Note: `(*ordinaryExecutor).Close` tail-calls `(*AgentExecutor).Close`, which already knows how to cleanly tear down `detach.Task`, `idleNudger`, `Scheduler`, `CascadeRunState`, and `mcp.ConversationManager`. No idle reaper calls it.

2. **`dbTrajectory` step & gen-metadata caches default to infinite TTL**
   - `dbtrajectory-step-cache-ttl-seconds` and `dbtrajectory-gen-metadata-cache-ttl-seconds` default to `0` (eviction disabled).
   - Every pinned `*dbTrajectory` retains all loaded steps and huge `GenMetadata` rows (up to ~30 MB per row; conversation DBs observed at 50-314 MB each).
   - **Mitigated in `libagy_slim.so`** by patching `(*SqliteStore).StepCacheTTL`, `GenMetadataCacheTTL`, both `-fm` wrappers, and both `*CacheTTLFromFeatureProvider` getters to default to `15s`.

3. **Un-evicted structures inside `dbTrajectory` (persist even with 15s step/gen-metadata TTL)**
   - `loadAllExecMetadatasLocked` loads and `proto.Clone`s all `ExecutorMetadata` rows into an in-memory slice with no TTL or eviction.
   - `stepHeaders` (`warmStepHeadersLocked` / `cacheStepHeadersLocked`) grow linearly with step count and are never evicted until `*dbTrajectory` is dropped.
   - Each resident `*dbTrajectory` keeps its `*sql.DB` open until `(*dbTrajectory).Close()`.

4. **Unbounded per-session maps in `acp/session.(*State)`**
   - `SetEditDiff`: inserts full edit diffs via `mapassign` and never deletes them while the session remains open.
   - `RecordToolCall`: inserts every tool call via `mapassign_faststr`; `SweepPendingToolCalls` only iterates and sorts without deleting completed entries (only freed when `session/close` drops `*session.State`).

5. **Minor monotonic maps**
   - `CascadeManager.cachedSummaryLockFor`: `sync.Map` `LoadOrStore` per conversation ID, never deleted.
   - `code_edit/utils.(*FileStateTracker)`: tracks file mtime/state entries per edited path.

## Verified Bounded (Not Unbounded Leaks)
- `cortex/command.(*Manager)`: `markFinished` calls `compactFinishedCommand`; `recordLocked` evicts via `mapdelete_faststr`.
- `cli/acp/server.(*Server).handleSummariesUpdate`: prunes stale entries via `mapdelete_faststr`.
- `vcs.(*VcsCache)`: LRU-backed.
- `terminal.(*ShellCommandTracker)`: capacity-capped (`evictOldestTerminalIfAtCapacity`).

## Static Binary Stripping vs Runtime `init()` Stubbing

- **Why static on-disk ELF stripping does not save RSS:**
  - `.text` (~84 MB) and `.lrodata` (~99 MB) are clean file-backed `MAP_PRIVATE` pages; uncalled functions are never demand-paged into RAM.
  - `.data.rel.ro` (~24.5 MiB `Private_Dirty`) is dirtied eagerly by `ld-linux.so` during PIE relocation, but cannot be safely trimmed post-link because Go's runtime (`moduledata`, `typelinks`, `itabs`, `pclntab`, GC bitmaps) uses fixed PC-relative offsets and sorted tables.
- **What IS cuttable at runtime (implemented in `libagy_slim.so`):**
  - Zero-caller dead `init()`s: `devtools/search/lang.init.0` (~2.0 MiB), `bluemonday/css.init` (~1.0 MiB).
  - Unused feature subsystems: `enry/data.init` (~14.3 MiB), `registerAgentBrowserHandlers` + `actuatorserver.init` (~8.5 MiB), `UserImplicitTrajectoryManager.asyncLoadTrajectoryKeyToIdMapFromDisk` (~0.5+ MiB), `runtime.MemProfileRate=0` (~0.7-1.4 MiB).
  - Headless `agy acp`-only cuts (auto-detected via `/proc/self/cmdline`): `chroma/styles.init` (~1.5 MiB), `mtex.init` (~0.5 MiB), `termtex.init` (~0.55 MiB), `cli/render.init.0` (~0.5 MiB), `conversationsearch.(*Index).maintain` (~0.5+ MiB).
  - Not stubbed by default: `setUpHTTPServeMux` / `NewLanguageServerServiceHandler` (~7.6 MiB) because the localhost HTTP API is used by tools like the `conversations` skill and remote-control/IDE bridges (though `agy acp` and CLI talk to `language_server` in-process via `acpLanguageServer` / `sharedServerLanguageServer`).

## 1.5.28 -> 1.5.30 patch drift (audited 2026-12-13)

- `enable-primes-tracing` moved from `CreateLanguageServerAndServe.func10` to `.func11` (1.5.28 already). Closure indices are unstable, so the symbol is now a *closure family*: prefix `...CreateLanguageServerAndServe.func` + all-digit suffix + the `lea "enable-primes-tracing"; mov $0x15,%ecx; call *%rdx` pattern must match.
- `ReloadTrajectoryIfLoaded` (1.5.28): the old guard expected `test %rax,%rax; je; mov %rax,disp8(%rsp)` after `call LoadTrajectory`, but 1.5.28 emits `mov %rbx,0x78(%rsp)` first, so the guard (and with it the whole unload-on-close chain) failed. The new guard targets the `je` destination instead (verified `leave; ret` = nil-error return) and works on both 1.5.28 and 1.5.30.
- The old guard jumped into the load-error cleanup, which also calls `cm+0x3d8.LoadAndDelete(id)` (the pending creation-upload map used by `flushCreationUpload`/`New`/`deleteTrajectory`/`Shutdown`); returning nil directly no longer drops a pending creation upload on session close.
- The old session-close stub passed `ctx = nil`; `ReloadTrajectoryIfLoaded.func1` forwards ctx to `errorreport.ReportErrorContext` and `log.ctxlogf` when `AgentExecutor.Close()` fails, which could nil-deref. The stub now passes `context.Background()`'s itab with a unique sentinel data pointer (trampoline data page), and the guard recognises that sentinel.
- See DOCS.md "SSD burn" for the write-amplification analysis (task-log O(n^2) rewrites, 150 ms running-step republish, 32 KiB conversation DB pages).

