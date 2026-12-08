# agy 1.5.25 Complete Memory + Latency Minmax Analysis

Every measurement, symbol, and pragma below was verified directly against `~/.local/bin/agy` (v1.5.25, 318 MB PIE ELF, 230,897 Go functions, 1,235,082 relative relocations) and live `/proc/<pid>/smaps` + Go `runtime.mbuckets` profiles.

---

## 1. Where Every Megabyte & Millisecond Goes

### A. Cold Startup Latency (~87-91 ms to `agy --version` / `agy acp initialize`)
| Phase | Cost | Why |
|---|---:|---|
| `ld-linux.so` dynamic loader | ~1.5-2 ms | 1,235,082 `R_X86_64_RELATIVE` relocations into `.data.rel.ro` (97.2% of loader cycles); dirties **24.5 MiB** private COW pages per process |
| Go `schedinit` + `itabsinit` | ~5-8 ms | Registers itabs across 230,897 functions (~0.64 MiB live heap) |
| Go `doInit1` (all package `init()`s) | ~55-60 ms | Compiles regexes (`enry`, `search/lang`, `bluemonday`, `policyguardian`), builds ~200+ protobuf descriptors, initializes `chroma`/`glamour`/`termtex`/`mtex`/`ebml` tables |
| `CreateLanguageServerAndServe` (on first session / CLI boot) | 100s ms - seconds | Boots 136 subsystems: 150-RPC HTTP mux, `reconcileSummaries` (scans 1.2 GB of SQLite DBs), `MendelStateCache`, marketplace/plugin/title-hints warmups, file watchers, voice, browser/computer actuators |

*(Note: `libagy_slim.so` currently spends ~15-20 ms scanning 230,897 symbols in `.lrodata`, canceling out the ~15-20 ms saved by skipping `enry/data.init`. Adding a BuildID-keyed offset cache in `~/.cache/agy-slim/` drops preload overhead to <0.2 ms and turns the net startup into a ~15-25 ms speedup.)*

### B. Memory Layers (Private Dirty RAM per Process)
1. **Unbounded Multi-Hour / Multi-Day Growth (up to 5.3 GB in `seimei` `agy acp`):**
   - `CascadeManager` never unloads executors/trajectories (`popExecutorForClose` has only 3 callers: `ReloadTrajectoryIfLoaded`, `Shutdown.func2`, `deleteTrajectory`; `acp` `handleSessionClose` never notifies it).
   - `dbTrajectory` defaults to `StepCacheTTL = 0` & `GenMetadataCacheTTL = 0` (infinite retention of 50-314 MB trajectories and ~30 MB `GenMetadata` rows).
   - Each retained `*dbTrajectory` also keeps `ExecutorMetadatas` (never evicted), `stepHeaders` (never evicted), `*AgentState` (accumulated sections & file diffs), per-conversation `mcp.(*ConversationManager)`, and an open `*sql.DB` with `PRAGMA cache_size = -4000` (4 MiB C page cache per open DB) + `PRAGMA journal_size_limit = 67108864` (64 MiB WAL cap) + `PRAGMA temp_store = MEMORY`.
   - `acp/session.(*State)` never deletes entries from `editDiffs` (`SetEditDiff`) or `toolCalls` (`RecordToolCall`) until `session/close`.
2. **Startup Spike (+180-280 MiB Go heap + 167 MiB C SQLite churn):**
   - `(*Server).reconcileSummaries` scans saved conversation DBs on boot via `SqliteStore.Snapshot` -> `dbTrajectory.ToProto` -> `proto.Clone`.
3. **Idle Runtime Floor (~139-147 MiB baseline CLI -> ~101 MiB with current `libagy_slim.so`; ~69 MiB baseline `acp` pre-session -> ~53 MiB with `libagy_slim.so`):**
   - `24.5 MiB` `.data.rel.ro` PIE relocations (hard floor per process)
   - `~15-20 MiB` core `protobuf/v2` descriptors (`cortex_pb`, `language_server_pb`, `codeium_common_pb`, `api_server_pb`, `interactions_pb`)
   - `~10-13 MiB` `setUpHTTPServeMux` + `NewLanguageServerServiceHandler` (including lazy `filedesc.unmarshalFull`)
   - `~4.5 MiB` `cli/store.(*Manager).reloadSlashCommands`
   - `~2.5-3.6 MiB` `clearcut.(*Client).loop` + `cli/analytics.init` + `baictelemetry.init` (`compress/flate` + `gzip.Writer` buffers)
   - `~4.2 MiB` `[anon: Go: immortal metadata]` + `0.3 MiB` `gc bits` + `~8 MiB` runtime/TLS/C heap/stacks
   - `~2.5 MiB` `policyguardian` (`vetting`, `profiles`, `toolclassify` — security layer, keep intact)

---

## 2. Full Minmax Cut Matrix (Ranked by Impact)

### Tier 0: Zero-Feature-Loss & Already Shipped in `libagy_slim.so`
| Target | Memory Saved | Latency / CPU Impact | Status |
|---|---:|---|---|
| `dbTrajectory` `StepCacheTTL` + `GenMetadataCacheTTL` (0 -> 15s) | **100s MB - multiple GB** (long sessions) | Cuts GC mark scans drastically; rare ~5-20 ms SQLite reload on old step access | **Shipped** |
| `reconcileSummaries` stub | **180-280 MiB spike** + 167 MiB SQLite churn | Eliminates seconds of startup disk I/O & GC thrash | **Shipped** |
| `enry/data.init` + `GetLanguage(s)` | **~14.3 MiB** | Saves ~15-20 ms init CPU (once BuildID cache avoids pclntab rescan) | **Shipped** |
| `devtools/search/lang.init`/`.0` + `bluemonday/css.init` | **~3.0 MiB** | Zero callers in binary; pure init speedup | **Shipped** |
| `runtime.MemProfileRate = 0` | **~0.7-1.4 MiB** | Removes allocation-sampling branch overhead in `mallocgc` | **Shipped** |
| `mallopt` + periodic `malloc_trim(0)` | **5-30 MiB** C heap | Reclaims fragmented glibc arenas after SQLite queries | **Shipped** |
| Auto `acp`-only TUI init strip (`chroma/styles`, `winter.init.0`, `mtex`, `termtex`, `cli/render`) + `conversationsearch.maintain` | **~3.6+ MiB** in `acp` | Faster `acp` boot; zero feature loss in headless `acp` | **Shipped** |
| **NEW: BuildID symbol-offset cache (`~/.cache/agy-slim/`)** | 0 MiB | **-15 to -20 ms startup latency** (avoids scanning 230k symbols on every exec) | Ready to build |

### Tier 1: Stopping the 5.3 GB Growth in Long-Lived `seimei` `agy acp`
| Target | Memory Saved | Latency Impact | Feature Cost | Difficulty |
|---|---:|---|---|---|
| **Evict executors on ACP `session/close`** (hook `handleSessionClose` -> `CascadeManager.popExecutorForClose` + `(*AgentExecutor).Close` + `(*dbTrajectory).Close`) | **1-4+ GB** over days + 100s of FDs | Huge GC speedup (fewer live pointers to scan); +20-50 ms if a closed session is later resumed | Closed sessions drop warm RAM state & per-session MCP instances | Hard (Go register-ABI trampoline + internal struct offsets) |
| **Idle executor reaper** (reap executors idle > N min via `AgentExecutor.GetExecutorLoopStatusAndLastIdleTime` + `popExecutorForClose`) | **1-4+ GB** (catches finished subagents too!) | Same as above; frees killed/done subagents even while parent session stays open | Idle subagents/sessions reload from SQLite if revisited | Hard (same Go ABI bridge) |
| **Patch SQLite PRAGMA literals in `.rodata`** (`cache_size = -4000` -> `-512 `, `journal_size_limit = 67108864` -> `4194304 `) | **~3.5 MiB per open DB** (175 MiB across 50 DBs) + smaller WALs | Slightly more SQLite cache misses on huge trajectories (minimal on NVMe) | None | **Easy** (in-place same-length `.rodata` string patch) |
| **Clear `acp/session.State` `editDiffs` & completed `toolCalls` on `FinishTurn`** (or stub `SetEditDiff`) | **10s-100s MB** in 100+ turn single sessions | Less map bloat & GC scanning | No cached historical edit diffs in ACP state | Medium (stubbing `SetEditDiff` is easy `ret`; verify callers handle `("", false)`) |

### Tier 2: Aggressive Feature-Stripping Cuts (Idle Floor & Boot Latency)
| Target | Memory Saved | Latency / CPU Impact | Feature Cost | Difficulty |
|---|---:|---|---|---|
| **Kill localhost HTTP ConnectRPC server** (`setUpHTTPServeMux` returning empty mux or skipping `NewLanguageServerServiceHandler` + `NewRemotingServiceHandler` + `promhttp.Handler` + `mockdata`) | **~10-13 MiB** (~7.6 MiB handlers + ~5.1 MiB `filedesc.unmarshalFull`) | Saves ~30-50 ms boot CPU + TCP socket + goroutines | Breaks localhost HTTP APIs (`conversations` skill over HTTP, IDE extension bridge, `remote-control` HTTP, `/metrics`). CLI & `acp` still work in-process | Medium (must return non-nil dummy `*http.ServeMux` matching Go ABI) |
| **Kill remaining TUI & media `init()`s in `acp` / plain CLI** (`chroma/formatters.init`, `chroma.init`, `chroma/lexers.init`, `glamour/styles.init`, `regexp2/syntax.map.init.4`, `ebml.map.init.1`, `winter.init`) | **~3-6 MiB** | Faster `doInit1` startup (~5-10 ms) | Breaks TUI syntax highlighting, glamour markdown styling, WebM/EBML parsing | Easy (must stub companion `init.*` & verify no nil-map writes) |
| **Kill telemetry / Clearcut / OTel tracing** (`clearcut.(*Client).loop`, `cli/analytics.init`, `baictelemetry.init`, `setUpTracing`, `otel.newExporter`, `tracing.Install`, `NewBAICTelemetryClient`, `setUpTelemetryErrorReporter`) | **~3-4.5 MiB** (`flate`/`gzip` buffers + OTel SDK) | Removes background flush loops, gzip CPU, and per-RPC tracing spans | Disables all telemetry, analytics, and OTel tracing (already disabled via `--disable-telemetry` on `seimei`) | Easy-Medium (verify callers handle nil telemetry/tracer safely) |
| **Kill background network warmups & IDE subsystems in `CreateLanguageServerAndServe`** (`startFeaturedWarmup`, `startPluginUpgradeCheck`, `startTitleHintsWarmup`, `voice.New`, `newLiveBrowserHandler`, `agentbrowser.NewStreamBroker`, `newComputerRuntime`, `maybeStartSidecarManager`, `completion_provider.NewSessionRouter`, `jetbox_summaries_store.(*Store).Start`, `jetbox_state_store.(*Store).Init`) | **~4-8 MiB** + fewer goroutines & HTTP calls | Eliminates startup network chatter, background timers, and plugin-cache scans | Breaks marketplace UI, auto plugin upgrade checks, voice/mic, live browser/computer use, sidecars, IDE tab completion, Jetbox desktop sync | Easy-Medium (void background starters are 1-byte `ret`; constructors returning pointers need care) |
| **Kill workspace/artifact file watchers** (`setUpLspOrFileWatcher`, `artifacts.NewOSWatcher`, `projects.(*Store).StartWatcher`) | **~2-10 MiB** (depends on repo size; avoids `radix.Tree` + inotify watches) | Eliminates recursive workspace crawl on startup & constant inotify event churn on large repos | No live file-change push notifications / auto-invalidation; tools still read files on demand | Medium (verify callers tolerate nil watcher) |
| **Skip `cli/store.(*Manager).reloadSlashCommands`** | **~4.5 MiB** | Faster CLI/ACP session setup | Disables slash commands and skill expansion | Easy (only if you don't use skills/slash commands) |
| **Stub unused `*_go_proto.init` descriptors** (`browser_pb`, `browserviewerpb`, `playlog/log_source_enum`, `collection_basis_annotations`, `opensearch_clients_pb`, `logged_enums_go_proto`, `netbox_config_go_proto`, `seat_management_pb`, `cider/lsp`) | **~4-7 MiB** | Faster `doInit1` | Panics if anything ever reflects/marshals any of those protos | Easy to patch, medium risk across updates |
| **Skip `AgentExecutor.recomputeAccumulatorsAndDiffs`** (per-turn) | **5-50+ MiB** on long sessions | Cuts O(steps) per-turn CPU & allocation spike | Disables live accumulated trajectory file-diff summaries on `*AgentState` | Easy (`ret`), needs testing on UI/ACP diff updates |

### Tier 3: Per-Turn Latency & SQLite / Allocator / OS Knobs
| Knob | Memory Impact | Latency Impact | Trade-off |
|---|---:|---|---|
| **Replace glibc `malloc` with `mimalloc` (`LD_PRELOAD=libmimalloc.so:libagy_slim.so`)** | **-5 to -20 MiB** C heap fragmentation (SQLite) | Faster SQLite alloc/free during large queries | Install `mimalloc` package on Arch (`pacman -S mimalloc`) |
| **SQLite `PRAGMA synchronous = OFF`** (if currently `NORMAL`/`FULL`) | 0 MiB | Eliminates `fsync`/`fdatasync` stalls on every `AppendStep`/`SetStep` | Risk of conversation DB corruption on sudden power loss / kernel panic |
| **Tune `GOMEMLIMIT` + `GOGC` AFTER cutting live heap** | Lower steady-state Go heap | Once live heap is ~50-80 MiB (with eviction), `GOGC=100 GOMEMLIMIT=200MiB` gives **fewer GC cycles and lower CPU latency** than `GOGC=50`! (Only lower `GOGC` when fighting huge live heaps.) | Higher `GOGC` trades ~20-30 MiB slack for 2x less GC CPU |
| **`GOMAXPROCS=2` vs `4`** | **-2 to -4 MiB** (fewer P caches) | Slight GC mark slowdown on huge heaps; negligible on <100 MiB heaps | Less parallel CPU if running heavy Go work |
| **Process recycling on `seimei` side** | **Resets 100% of Go immortal metadata, `.noptrbss`, leaked `CascadeManager` executors, and SQLite FDs** | ~90 ms cold start (or ~70 ms with BuildID cache) | Simplest zero-risk backstop if `agy acp` RSS crosses a threshold (e.g. 500 MiB) while idle |
| **Out-of-bounds (do not cut)** | `~2.5 MiB` `policyguardian` (`vetting`, `profiles`, `toolclassify`), auth, sandbox | Safety & security boundary | Never stub |
| **Hard Physical Floor (cannot cut without upstream rebuild)** | **~24.5 MiB** `.data.rel.ro` PIE COW + **~15-20 MiB** core `protobuf/v2` + Go runtime/TLS + **~4 MiB** immortal metadata = **~45-55 MiB private dirty** | 1,235,082 PIE relocations (~1.5 ms) | Requires upstream non-PIE or smaller CLI-only binary (without IDE/voice/browser/Jetbox compiled in) |

---

## 3. Recommended Minmax Configurations

### Profile A: `seimei` Headless `agy acp` Max-Efficiency (Best ROI)
1. Keep everything currently in `libagy_slim.so` (15s TTL, `reconcileSummaries` skip, `enry`, `browser`/`actuator`, dead inits, `acp` TUI strip, `MemProfileRate=0`, `malloc_trim`).
2. Add **BuildID symbol-offset cache** (-15-20 ms startup latency).
3. Patch **`PRAGMA cache_size = -512`** and **`PRAGMA journal_size_limit = 4194304`** in `.rodata` (8x less SQLite C cache per open DB).
4. Add **`SetEditDiff` stub** + **background warmup / telemetry / voice / implicit / search-index stubs** (`startFeaturedWarmup`, `startPluginUpgradeCheck`, `startTitleHintsWarmup`, `clearcut.(*Client).loop`, `setUpTracing`, `ebml.map.init.1`, remaining `chroma`/`glamour` inits).
5. **Kill the 5.3 GB leak properly:** either build the `handleSessionClose` / idle-reaper `CascadeManager.popExecutorForClose` bridge, OR have `seimei` recycle `agy acp` when idle & RSS > 400 MiB (zero ABI fragility!).
6. Use `GOGC=80-100` (less GC CPU than `GOGC=50` once heap is small) + optionally `mimalloc`.
- **Expected result:** ~45-50 MiB Go heap / ~75-85 MiB private dirty idle, ~100-180 MiB steady state under heavy multi-day load instead of 5.3 GB, and ~70 ms startup.

### Profile B: Extreme Bare-Metal Minimal (`acp` or plain CLI, sacrificing HTTP/watchers/skills)
Everything in Profile A **plus**:
- Stub `setUpHTTPServeMux` (return empty mux: -10-13 MiB; loses localhost HTTP APIs).
- Stub `setUpLspOrFileWatcher` + `artifacts.NewOSWatcher` (-2-10 MiB + zero inotify churn).
- Stub `reloadSlashCommands` (-4.5 MiB; loses slash commands/skills) and `recomputeAccumulatorsAndDiffs` (faster turns, no live trajectory diff summary).
- **Expected result:** pushes right up against the **~50-60 MiB private dirty hard floor** (24.5 MiB `.data.rel.ro` + ~25-35 MiB core Go heap/runtime).

---

## 4. Network, Upload, ACP, and Terminal Responsiveness Audit

### A. Built-in Environment Knobs (Zero Patching Required)
Verified directly in `~/.local/bin/agy` (1.5.25):
- **`AGY_GZIP_REQUEST_MIN_BYTES=1024`** *(biggest network win)*: `codeassistclient.(*CodeAssistClient).GzipRequestMinBytes` (`0xafc1340`) reads this env var; otherwise it falls back to `c.gzipRequestMinBytes` (Mendel flag `gzip-request-min-bytes`, default `0` = **uncompressed**). Since stateless LLM turns re-upload the full conversation history (every file read, patch diff, and tool output) every turn, enabling gzip shrinks 2-10 MB JSON uploads **5x-10x** with automatic `noteGzipUnsupported` fallback.
- **`AGY_ENABLE_SHARED_SERVER=1`**: lets multiple `agy` CLI terminals share one `language_server` process (`sharedServerLanguageServer`) instead of spawning a separate ~100-250 MiB backend per terminal.
- **`AGY_CLI_FAST_PROMPT_EDITOR=1`**: enables the fast TUI prompt editor path.
- **`AGY_CLI_EXPERIMENTAL_RENDERING=1`**: enables the experimental TUI rendering path.
- **`AGY_CLI_DISABLE_LATEX=1`**, **`AGY_CLI_DISABLE_INLINE_MERMAID=1`**, **`AGY_CLI_DISABLE_MERMAID_ASCII=1`**: skips LaTeX/Mermaid parsing & rendering on every streamed message frame.
- **`AGY_CLI_DISABLE_AUTO_UPDATE=1`**: skips startup auto-update check.
- **`AGY_CLI_AUTO_COMPACT_OVERRIDE`**: overrides auto-compaction threshold so giant files/patches stop getting re-uploaded across dozens of turns.

### B. Network & Upload Waste (Patchable Targets)
- **Stateless full-history re-uploads of large files/patches:** `ViewFileStringConverter` and `CodeActionStringConverter` (`diff_action.FormatDiffBlockAsString`) serialize prior file views and diffs into every subsequent turn until compaction. `AGY_GZIP_REQUEST_MIN_BYTES=1024` + earlier compaction (`AGY_CLI_AUTO_COMPACT_OVERRIDE`) immediately cut wire bytes 5x-10x.
- **Shadow-eval duplicate RPCs (`codeassistclient`):** `ShadowCallAICodeFetchLicenses`, `ShadowCallAICodeModels`, `ShadowCallAICodeUserSettings`, `maybeRunOrSnapshotModelsShadowDiff`, `emitShadowParityEvent` fire shadow parity requests in the background. Stubbing them removes redundant network traffic.
- **Background startup/periodic chatter:** `startFeaturedWarmup`, `startPluginUpgradeCheck`, `startTitleHintsWarmup`, `McpManager.uploadServerInitAnalytics`, `telemetryDecorator.maybeUploadTelemetryForIdx`, `clearcut.(*Client).loop`, `otel.newExporter`.

### C. ACP (`agy acp`) Responsiveness & Streaming Latency
- **Streaming pipeline (`AgentState.OnStepsChanged` -> `pubSub.Publish` -> `acp/session.(*Stream).deliver` -> `sendStepUpdatesForGen`):** event-driven with no artificial drip timer (unlike the TUI).
- **Real ACP bottlenecks:**
  1. **Per-step persistence stall on the hot path:** every `dbTrajectory.AppendStep` and `SetStep` runs `proto.Clone` + `decomposeStep` + GORM `saveStepToDB` before `OnStepsChanged` emits updates. On 100-300 MB SQLite DBs, WAL writes/checkpoints stall streaming. Patching `PRAGMA synchronous = OFF` (in-place `.rodata` if durability on power loss is acceptable) + smaller `journal_size_limit` eliminates fsync stalls.
  2. **Per-turn O(steps) diff recomputation:** `AgentExecutor.recomputeAccumulatorsAndDiffs` runs `AccumulateAll` + `ComputeTrajectoryFileDiffs`, and `acp` `genericEditDiff` computes and caches full diffs in `session.State.editDiffs` (never evicted).
  3. **JSON-RPC write overhead:** `jsonrpc.(*Stream).WriteMessage` runs `bytes.TrimSpace` + `bytes.IndexAny` + `encoding/json.Compact` + `fmt.Fprintf` on every outgoing notification (double-scans every chunk).
  4. **GC mark-assist stalls:** on multi-GB leaked `CascadeManager` heaps with `GOGC=50`, Go GC mark-assist steals 25-50% of mutator CPU during streaming. Fixing executor eviction + raising `GOGC=80-100` removes GC jitter.

### D. Terminal (TUI) & Shell Command Responsiveness
- **Artificial TUI streaming throttle (`cli/store.(*textDrip)`):** `(*textDrip).start` (`0xcfd461f`) runs a hardcoded **16 ms (`0xf42400` ns, ~60 FPS)** `time.NewTicker` to drip streamed tokens, and `(*textDrip).enqueue` runs `proto.Equal` on every update. Bypassing `textDrip` (or making `holds` return `false` / flushing immediately) removes artificial streaming lag and `proto.Equal` CPU burn.
- **Shell commands (`cortex/command.(*goCommand).waitOutput`):** event-driven (`OutputWaitCh` + `selectgo`, no polling loop) with `limitedBuffer` + `TruncateOutputWithSaver`.

---

## 5. Inline Media / Video / 400 MB Transcript & Every-Turn Re-Upload Root Cause

Verified directly in `~/.local/bin/agy` (1.5.25):

### Why watching a video or attaching large media makes a 400 MB transcript + re-uploads every turn
1. **No Files API (`fileData` URI) or server-side `CachedContent`:** `agy` sends all media **inline** inside stateless `contents[]` requests.
2. **Videos/audio/PDFs are never compressed:** `media.CompressMedia` only calls `image.DecodeConfig` (raster images only). Raw videos/audio/PDFs pass straight through `ReadFileTool.executeBinary`.
3. **Every subsequent turn re-reads and re-uploads the entire binary blob:**
   - `oneharness/core/serializers/serializers.DefaultSerializer.Serialize` -> `populateMediaData` (and `chatconverters.(*TrajectoryChatConverter).loadSupportedMedia` -> `processMedia`) calls `proto.Clone` + `media.ResolveMedia` -> `fs.Path.ReadFile` on every media item in conversation history on **every single LLM request**.
   - A 30 MB video gets base64-encoded into ~40 MB of JSON (gzip barely helps already-compressed MP4/WebM/JPEG) and re-uploaded over the network on every turn until full conversation compaction.
   - `populateMediaData` already has a clean graceful fallback (`media.DroppedMediaNote`), **but only invokes it when `ResolveMedia` errors (e.g. missing file) or bytes are empty**, never based on turn age.
4. **Why the SQLite `.db` and transcript hit 300-400 MB:**
   - `dbTrajectory.AppendStep` / `SetStep` marshals full steps (including inline media/huge diffs) into SQLite.
   - `dbTrajectory.AppendGeneratorMetadata` stores the **new** turn's unpruned `GeneratorMetadata` (we observed single rows up to **28.23 MiB**) into SQLite + RAM, and only calls `internal.PruneGeneratorMetadata` on the *previous* turn (`count - 1`). Because SQLite uses `auto_vacuum = INCREMENTAL`, freed pages stay allocated inside the `.db` file (plus up to 64 MiB WAL per DB).
   - `trajectorylog.(*ArtifactConverter).WriteFullTranscript` / `AppendStepToTranscript` + `SaveTranscriptMedia` duplicate full steps and media to `transcript_full.jsonl` and `brain/<conv>/` on disk (~960 MB observed in `brain/`).

### Targeted Fixes & Trade-offs
1. **"Watch once" / turn-age media dropping in `populateMediaData` / `media.ResolveMedia`:** only resolve heavy media (`video/*`, `audio/*`, or `> N MiB`) on the turn it was introduced (or last K steps); on older steps return an error so `populateMediaData` cleanly emits `media.DroppedMediaNote` instead of re-uploading 40 MB every turn. *(Trade-off: model relies on its earlier notes for old media unless it re-reads the file.)*
2. **Prune `GeneratorMetadata` *before* writing in `AppendGeneratorMetadata`:** run `internal.PruneGeneratorMetadata` on the incoming row before `sqliteStore.SetGenMetadata` / `Append`, stopping 28+ MiB rows from ever hitting SQLite or RAM.
3. **Skip `trajectorylog.(*ArtifactConverter).WriteFullTranscript` (or `SaveTranscriptMedia`):** stops duplicating huge steps/media into `transcript_full.jsonl` and `brain/` (~960 MB disk + JSON serialization spikes).
4. **For large text patches/files:** `AGY_GZIP_REQUEST_MIN_BYTES=1024` (5x-10x wire compression with zero quality loss) + `AGY_CLI_AUTO_COMPACT_OVERRIDE` (earlier compaction).
