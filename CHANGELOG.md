# Changelog

All notable changes to `jadx-go` are documented in this file.

## [0.9.0-preview] - 2026-12-28

First preview release of **`jadx-go`** — a standalone, zero-dependency, streaming DEX/APK/AAB/APKM/JVM/Smali-to-Java decompiler and Android resource decoder written in Go.

### Audit & Reliability Fixes
- **Fail-Safe Corrupt Archive Diagnostics (`pkg/dex`, `pkg/jvm`, `cmd/jadx-go`, `pkg/mcp`)**:
  - Replaced silent skipping of corrupt DEX, nested split APK, JAR, and AAR entries with structured `BundleReport` / `jvm.Stats` diagnostics and nonzero exit codes.
  - Added `--best-effort` for partial extraction (still exiting nonzero with explicit per-entry error diagnostics) and propagated `partial` / `failed_entries` / `resource_warnings` metadata through MCP responses.
  - Streamed nested AAR `classes.jar` / `libs/*.jar` via temporary files instead of buffering up to 512 MiB in Go heap.
- **Checked Resource Decoding & Bounded Memory Caps (`cmd/jadx-go/resources.go`, `pkg/security`, `pkg/axml`)**:
  - Added `ReadBoundedZipEntry` (declared-size + `limit+1` enforcement) and 12-byte ARSC header peeking before reading `resources.arsc`, plus `--max-resource-mb` (auto-bounded from `--mem-limit`).
  - Eliminated silent `io.LimitReader` truncations and ignored `WriteValuesXML` / file-write errors; `--export-gradle` now fails cleanly when decoded `AndroidManifest.xml` is unavailable.
- **Mandatory DEX Roundtrip CI & Hardened Memory Gates (`.github/workflows/jadx-go.yml`, `internal/testutil`, `bench/`)**:
  - Replaced hardcoded `d8` paths with dynamic resolution (`JADX_GO_D8`, `D8_PATH`, `PATH`, Android SDK `build-tools`) and `JADX_GO_REQUIRE_D8=1` mandatory CI mode.
  - Hardened `bench/bench_test.go` to fail on missing Linux/Darwin RSS metrics or mismatched class/file counts, and added workload gates for APK resources, crafted 30 MiB ARSC rejection (`11.30 MiB VmHWM`), AAR, and MCP stdio.
  - Added archive packaging (`tar.gz`/`zip`), `SHA256SUMS` verification, native `linux/amd64` smoke testing, and tag-triggered GitHub Release publishing (`jadx-go/v*`, auto-marking prereleases).
- **MCP Correctness, Method-Level Codegen & Target Support Matrix (`pkg/ir/codegen_single.go`, `pkg/mcp/`)**:
  - Replaced whole-class text slicing in `decompile_method` with true method-level IR/codegen (`EmitSingleDexMethod` / `EmitSingleExternalMethod`) supporting exact overload `signature` selection across DEX, JVM, and Smali.
  - Upgraded `get_call_graph` to prototype-keyed nodes (`Class.method(Params):Ret`), `match_mode` (`auto`/`exact`/`substring`), and explicit `truncated` / `known_omissions` metadata.
  - Added `offset`/`next_offset` pagination to `list_resources`, bounded top-K selection to `list_classes`, explicit `analysis_scope`/`heuristic`/`evidence_location`/`confidence`/`rationale` metadata to `security_scan` & `get_app_intel`, JVM/Smali support for navigation/decompilation tools, and consistent `unsupported_for_target` errors.

### Benchmarking
- **jadx vs jadx-go Huge-APK Benchmark (`bench/cmd/jadxbench`, `bench/results/`)**: Added a head-to-head comparison harness that generates multi-DEX synthetic APKs (10k/50k/100k classes, 4 methods each), warm-caches both decompilers, alternates measured runs, verifies one `.java` file per class, and reports median wall time + peak OS RSS. jadx-go `0.9.0-preview` measured 0.21s / 0.96s / 1.86s at 10k/50k/100k classes (22/25/33 MiB RSS) vs Java JADX `dev` 2.41s / 4.79s / 7.55s (1010/2153/2998 MiB RSS) on the same machine. See `README.md` and `bench/results/jadx-vs-jadxgo.md`.
- **Spec-compliant Synthetic DEX (`bench/synthdex.go`)**: Extracted the synthetic DEX/APK builder out of the test file and added the required `map_list` section so Java JADX can parse the generated fixtures, not just jadx-go.

### Core Capabilities
- **Cross-Platform Zero-Copy `mmap` (`linux`, `darwin`, `windows` × `amd64`, `arm64`)** and embedded Android API 37 `core.jcst.gz` (`//go:embed`, ~494 KiB).
- **Malicious-Archive & Binary-Parser Security Hardening (`pkg/security`)**: Zip-Slip `SafeJoin`, Windows reserved-name `SanitizeRelPath`, zip-bomb caps, case-insensitive `_cN` collision protection, and 5 native Go fuzz targets.
- **Deterministic, Hierarchy-Aware Deobfuscation & `.jobf` Persistence (`pkg/deobf`)** + ProGuard mappings.
- **Bundled AI MCP Server (`--mcp`)**: 18 zero-dependency stdio JSON-RPC 2.0 reverse-engineering, CFG, call-graph, intel, and static heuristic triage tools.
