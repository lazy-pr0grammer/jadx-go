# jadx-go release audit and repair handoff

Status: **preview quality (`0.9.0-preview`); all 11 P0/P1/P2 audit items remediated and verified locally on 2026-12-28** (external corpus comparison and non-Linux native runner execution remain before promoting to stable `1.0.0`). This file records issues found during a local review on 2026-12-28 and the test/CI evidence that closed each item. Do not change unrelated Java JADX files while addressing it. Preserve the user's existing worktree changes.

**Standalone repository note:** The Go repository now keeps its CI workflow at `.github/workflows/go.yml` and its test inputs at `testdata/fixtures/`. References below to the parent checkout's `.github/workflows/jadx-go.yml` and `jadx-cli`/`jadx-core`/`jadx-gui` paths describe the original audit state. The local fixtures and `LICENSE`/`NOTICE` were copied from that checkout so a fresh clone can run tests independently.

## What was verified

- `go test ./...`, `go vet ./...`, and `go test -race -count=1 ./pkg/... ./cmd/...` passed locally with a writable Go cache. Some integration tests use `javac` and `d8` and did run on this machine.
- The synthetic 48,000-class APK memory gate passed locally. Its reported peak `VmHWM` was 36.8 MiB in one run, and 32.1 MiB with an explicit classpath. These results cover that workload only.
- A built CLI binary exited `0` and reported zero classes for an APK with a corrupt `classes.dex`, and also for a JAR with a corrupt `.class`.
- A crafted APK containing a 30 MiB `resources.arsc` reached **80.7 MiB peak `VmHWM`** with `--mem-limit 40` and exited `0`. The file contained random data, so this proves the documented general memory bound is false for accepted inputs; it does not measure normal resource decoding.
- The `jadx-go/` module and `.github/workflows/jadx-go.yml` were untracked at review time. Existing unrelated edits are present in the worktree. A local passing test is not evidence that repository CI has run on this exact state.

Use `GOCACHE=/tmp/jadx-go-cache GOPATH=/tmp/jadx-go-path` for Go commands if the default cache is read-only in the execution sandbox. The `pyenv: cannot rehash` message seen here is environmental and did not affect Go test results.

## P0 — prevent false success and data loss

### 1. Corrupt DEX and class entries silently disappear

**Evidence:** `pkg/dex/apk.go` `InputBundle.ForEachDex` skips every `openZipDex` error (`continue`); `streamNestedAPK` also returns `nil` for several read, copy, and parse errors. `pkg/jvm/jar.go` `decompileJarReader` skips open, read, parse, and unsafe path errors. `cmd/jadx-go/main.go` then prints a normal completion line even when no class was processed.

**Reproduce:**

```bash
python3 - <<'PY'
import zipfile
with zipfile.ZipFile('/tmp/invalid.apk', 'w') as z:
    z.writestr('classes.dex', b'bad dex payload')
with zipfile.ZipFile('/tmp/invalid.jar', 'w') as z:
    z.writestr('Bad.class', b'bad class payload')
PY
go build -o /tmp/jadx-go-review ./cmd/jadx-go
/tmp/jadx-go-review -d /tmp/apk-out /tmp/invalid.apk
/tmp/jadx-go-review -d /tmp/jar-out /tmp/invalid.jar
```

Both commands exited `0` with `classes=0` in this review.

**Impact:** A user or MCP client can mistake incomplete or empty output for a complete decompilation. A partially corrupt APK/JAR may lose only some classes, which is harder to notice.

**Fix:** Define an explicit policy for bad entries. Prefer returning a structured aggregate result with processed, skipped, and failed counts plus entry names and reasons. A requested input with zero usable DEX/class entries should fail with a nonzero exit status. For partially damaged archives, either fail by default and offer an explicit best-effort option, or return a clearly marked partial result with a nonzero exit status. Propagate the same status through `load_target`, search, xrefs, and other MCP methods; do not hide `ForEachDex` errors behind `_ =`.

**Acceptance:** Tests with corrupt-only and mixed valid/corrupt APK, split APK, JAR, and AAR inputs check exit status, diagnostics, processed counts, and MCP `isError` or partial metadata. No output may claim normal completion after dropping an input entry without disclosure.

**Resolution (2026-12-28):** **FIXED.** Added `dex.BundleReport` / `ForEachDexReport` (`pkg/dex/apk.go`), `jvm.Stats.Failed` + temp-file nested AAR JAR streaming (`pkg/jvm/jar.go`), `--best-effort` CLI flag with nonzero exit on partial/corrupt/empty outputs (`cmd/jadx-go/main.go`), and MCP `isError` / `partial` / `failed_entries` propagation (`pkg/mcp/server.go`, `tools.go`, `helpers.go`, `intel.go`, `cfg.go`). Verified by `TestCorruptAndMixedDexBundlesReportErrors` (`pkg/dex`), `TestCorruptAndMixedJarAndAARReportErrors` (`pkg/jvm`), `TestCLICorruptArchivesAndGradleExportErrors` (`cmd/jadx-go`), and `TestMCPLoadTargetCorruptAndPartialMetadata` (`pkg/mcp`).

### 2. Resource decoding errors and truncation are hidden

**Evidence:** `cmd/jadx-go/main.go` `extractAPKResources` ignores `WriteValuesXML`, directory creation, decoding, and file write failures. For binary XML and manifest entries, `io.LimitReader(..., DefaultMaxInMemoryResourceBytes - nHdr)` can stop at 32 MiB without signaling truncation; failed decoding falls back to writing the raw bytes. The function returns counts but no error. `pkg/jvm/jar.go` similarly ignores several AAR resource writes.

**Impact:** Exported projects can contain missing or truncated resources while the CLI reports success. A corrupt binary XML may be emitted as if decoded. This matters especially for the documented Gradle export feature.

**Fix:** Return a resource extraction result and error summary. Detect oversized entries from the declared size and enforce a checked read limit (`limit+1` or equivalent), distinguishing an intentional skip from successful extraction. Record decode failure and write failure separately. Decide and document whether malformed binary XML is copied as raw data; give raw output a distinct warning/status. Make `--export-gradle` fail or clearly mark partial export when required manifest/resources are unavailable.

**Acceptance:** Tests cover oversized XML/ARSC, malformed XML, read errors, unwritable output, and a valid archive. Counts equal files actually written, and partial output is visible to callers.

**Resolution (2026-12-28):** **FIXED.** Extracted `cmd/jadx-go/resources.go` returning structured `ResourceResult` (`FilesWritten`, `RawFallbacks`, `Issues`), added `security.ReadBoundedZipEntry` (`limit+1` + declared-size cap) and 12-byte ARSC header peeking, added `(*axml.ResourceTable).WriteValuesXMLCount`, gated raw fallback output behind `--best-effort` with `.raw.bin` suffix + explicit warning, and made `--export-gradle` fail cleanly when decoded `AndroidManifest.xml` is unavailable. Verified by `TestExtractAPKResourcesStreamsAssetsAndBlocksZipSlip`, `TestExtractAPKResourcesDetectsOversizedMalformedAndUnwritable`, and `TestCLICorruptArchivesAndGradleExportErrors` (`cmd/jadx-go`).

## P1 — validate release claims and CI

### 3. The advertised 50 MiB peak RSS limit is not enforced for general inputs

**Evidence:** `README.md` and the `--mem-limit` flag describe a general ≤50 MiB peak OS RSS bound. `cmd/jadx-go/main.go` reads up to 32 MiB of ARSC/XML into memory; `pkg/mcp/server.go` does the same while loading a target. `pkg/jvm/jar.go` reads nested `classes.jar` or `libs/*.jar` into a byte slice up to a 512 MiB entry cap. `debug.SetMemoryLimit` is a soft Go runtime limit, not an OS RSS cap. The local crafted ARSC input reached 80.7 MiB peak RSS. The benchmark in `bench/bench_test.go` exercises synthetic DEX classes and does not cover resources, JAR/AAR, or MCP.

**Fix:** First decide whether 50 MiB is a hard product requirement. If yes, redesign large resource and nested JAR handling to use bounded streaming or temporary mapped files and add representative peak RSS gates for APK resources, AAR/JAR, nested splits, and MCP loading. If no, replace the global guarantee in README, CLI help, changelog, and progress notes with measured workload-specific results. Keep the soft heap flag description accurate.

**Acceptance:** Every input family named in a hard bound has a measured CI gate that fails when measurement is missing or the bound is exceeded. Otherwise documentation states precisely which benchmark passed and that other inputs may use more memory.

**Resolution (2026-12-28):** **FIXED.** Streamed nested AAR JARs via temp files (`pkg/jvm/jar.go`), added `--max-resource-mb` (auto-scaled from `--mem-limit`, default `10 MiB` at `--mem-limit 40`, up to `16 MiB`) with 12-byte ARSC header peek + `ReadBoundedZipEntry`, updated `README.md`, `CHANGELOG.md`, `PROGRESS.md`, and CLI help to state exact workload-measured bounds and clarify `debug.SetMemoryLimit`, and added `TestWorkloadMemoryBudgets` (`bench/bench_test.go`) verifying ≤ 50 MiB RSS across 48k APK (`18.60 MiB VmHWM`), 48k APK + `core.jcst` (`19.90 MiB VmHWM`), `small.apk` + resources (`11.60 MiB VmHWM`), crafted 30 MiB `resources.arsc` (`11.30 MiB VmHWM`, rejected nonzero), `test-lib.aar` (`10.80 MiB VmHWM`), and MCP stdio (`12.73 MiB Maxrss`).

### 4. DEX roundtrip integration tests skip on normal CI machines

**Evidence:** Six test files, including `pkg/ir/jadx_corpus_test.go`, `pkg/ir/parity_test.go`, `pkg/ir/deobf_decrypt_test.go`, `pkg/ir/deobf_cff_test.go`, `pkg/ir/quality_fixes_test.go`, and `pkg/mcp/intel_test.go`, hardcode `/home/anindya/Android/Sdk/build-tools/35.0.0/d8` and call `t.Skip` if absent. `.github/workflows/jadx-go.yml` installs Go but not Android build tools at that path.

**Impact:** The most meaningful source → DEX → decompiled source → recompiled source tests can be green by skipping. The cross-platform race matrix does not prove the stated decompiler parity.

**Fix:** Resolve `d8` from an explicit test environment variable or the installed Android SDK/build-tools path. Add a CI job that installs/pins `d8` and `javac` and runs the roundtrip suite in a *required* mode where absent prerequisites fail. Keep local optional skips only for ordinary developer runs if desired. Print the selected tool versions in CI.

**Acceptance:** A clean CI run shows the roundtrip test case names executed, not skipped. A test invocation with the required mode and missing `d8` fails. Verify at least one test on the runner from each roundtrip family.

**Resolution (2026-12-28):** **FIXED.** Added `internal/testutil/d8.go` (`FindD8`, `RequireD8AndJavac`, `JADX_GO_D8`, `D8_PATH`, `ANDROID_HOME`, `JADX_GO_REQUIRE_D8=1`) and replaced all 6 hardcoded `/home/anindya/.../d8` paths. Added `dex-roundtrip` job to `.github/workflows/jadx-go.yml` installing JDK 17 + Android `build-tools;35.0.0`, printing tool versions, and failing if any test prints `--- SKIP:`. Verified locally with `JADX_GO_REQUIRE_D8=1` (all 6 roundtrip suites executed and passed, 0 skips) and `TestRequireD8ModeFailsWhenMissing` (`internal/testutil`).

### 5. The memory gate can pass without proving its measurement or output count

**Evidence:** `bench/bench_test.go` `assertWithin50MiB` only compares `Maxrss` when `childMaxRSSMiB` reports `ok`, and only compares `VmHWM` when it parses a value. It does not fail if neither is available. `TestLargeMultiDexAPKMemoryBudget` checks the child exit status but does not assert that the child processed 48,000 classes or wrote the expected number of source files. Issue 1 shows a zero-class command can exit successfully.

**Fix:** Fail the Linux CI gate if a peak measurement is missing or unparsable. Parse/verify the CLI class count and check a bounded sample or full count of generated files. Keep the measured platform explicit. Fix the stale test comment that says “20 MiB” while the test checks 50 MiB.

**Acceptance:** Fixtures that omit the memory line or report zero classes fail the gate. The real synthetic benchmark passes only after all 48,000 classes are confirmed processed.

**Resolution (2026-12-28):** **FIXED.** Extracted `verifyMemoryGateOutput` in `bench/bench_test.go` failing on missing Linux `Maxrss`/`VmHWM`, missing Darwin `Maxrss`, mismatched `classes=<N>`, or mismatched `.java` file count on disk (all 48,000 files verified), and fixed the stale `20 MiB` comment to `50 MiB`. Verified by `TestMemoryGateVerifierRejectsMissingMetricsAndZeroClasses` and `TestLargeMultiDexAPKMemoryBudget`.

### 6. Release configuration does not publish a release

**Evidence:** `.github/workflows/jadx-go.yml` cross-builds six binaries and uploads a CI artifact. It does not create a GitHub release, attach binaries/checksums to a tag, or run `.goreleaser.yaml`. The changelog calls this “CI/release automation,” which overstates the workflow.

**Fix:** Either add a tag-triggered release job with restricted permissions, successful prerequisite jobs, artifacts, checksums, and a dry-run validation; or describe the current workflow as CI artifact generation and document a manual release procedure. Confirm tag naming and injected version output (`--version`) for both supported tag patterns.

**Acceptance:** A dry-run or test tag produces the intended archive names, checksum file, version string, and release attachment path without publishing an unintended production release.

**Resolution (2026-12-28):** **FIXED.** Updated `.github/workflows/jadx-go.yml` with least-privilege `permissions`, `cross-build` packaging matching `.goreleaser.yaml` (`jadx-go_<ver>_<os>_<arch>.tar.gz`/`.zip` + `SHA256SUMS` + self-test of both `jadx-go/v*` and `v*` tag stripping + native `linux/amd64` `--version`/decompile/MCP smoke test), and a tag-gated `release` job (`jadx-go/v*`, auto-marking `prerelease` on `-*` tags). Set preview version to `0.9.0-preview` and verified 6-target dry-run build + checksums locally.

## P2 — MCP correctness, scope, and boundedness

### 7. `decompile_method` decompiles a whole class and parses Java text

**Evidence:** `pkg/mcp/tools.go` calls `s.decompileOneClass` and then `extractMethodFromJava`; `pkg/mcp/helpers.go` `decompileOneClass` emits the whole class, including nested classes, before returning the method text. The tool description says it decompiles a single method.

**Impact:** It saves response tokens but can still pay whole-class CPU/memory cost. Text extraction may misidentify overloads, constructors, nested methods, or generated syntax; it also cannot serve JVM/Smali targets through this path because `decompileOneClass` requires a DEX bundle.

**Fix:** Add a method-level IR/codegen entry point selected by class descriptor and full method signature. Return method text directly. If the feature is intentionally only a text slice, rename/describe it honestly and add explicit unsupported-target errors. Test overloaded methods with equal parameter counts but different types, constructors, nested classes, JVM, and Smali.

**Acceptance:** The selected method comes from an exact method ID/signature; processing a large class does not emit unrelated bodies; documented target types behave as documented.

**Resolution (2026-12-28):** **FIXED.** Added true method-level IR/codegen entry points `EmitSingleDexMethod`, `EmitSingleExternalMethod`, and `MatchMethodSelector` (`pkg/ir/codegen_single.go`) plus filtered JVM/Smali loaders (`pkg/jvm/inspect.go`, `pkg/smali/inspect.go`), removing `extractMethodFromJava`. Added optional `signature` parameter to `decompile_method`, `get_method_cfg`, and `get_method_smali`. Verified across equal-arity overloads (`String` vs `Integer`), constructors (`<init>`), nested inner classes, DEX, JVM `.jar`, and Smali in `TestMCPDecompileMethodOverloadsConstructorsAndTargets` (`pkg/mcp/audit_fixes_test.go`).

### 8. Call graph is a bounded direct-invoke approximation

**Evidence:** `pkg/mcp/cfg.go` `buildCallGraph` uses substring matching for seeds, identifies direct invoke opcodes `0x6e..0x78`, caps depth at 4 and nodes at 60 by default, and emits edges with class plus method name but no parameter/return signature. It does not resolve virtual dispatch, reflection, or other dynamic calls. It does not report a `truncated` field when the node cap is reached.

**Impact:** Overloaded methods can collapse into one displayed node; a broad seed can match unrelated symbols; users may read an incomplete graph as exhaustive.

**Fix:** Key nodes by class, method name, and prototype. Require an exact seed when possible, offer explicit substring search separately, and report limits plus `truncated`/`incomplete` metadata. Document direct bytecode call edges and known omissions. Optionally add conservative virtual dispatch edges later, clearly labeled as inferred.

**Acceptance:** Tests cover overloads, unrelated substring matches, cap truncation, recursive calls, and caller/callee directions. Output explains its scope.

**Resolution (2026-12-28):** **FIXED.** Keyed call-graph nodes in `pkg/mcp/cfg.go` by full method prototype (`Class.method(Params):Ret`), added `match_mode` (`auto` | `exact` | `substring`), and emitted `resolved_seeds`, `truncated`, `truncation_reason`, `edge_kind: "direct_bytecode_invoke"`, and `known_omissions` (plus Mermaid scope header). Verified by `TestMCPCallGraphPrototypesTruncationAndExactSeeds` (`pkg/mcp/audit_fixes_test.go`).

### 9. MCP “bounded memory” and pagination claims have gaps

**Evidence:** `pkg/mcp/tools.go` `list_classes` collects all matching class names in a slice, then sorts and pages them. `list_packages` builds a map of all packages. `list_resources` sorts all matching paths and only accepts `limit`, so callers cannot retrieve later pages. `pkg/mcp/server.go` eagerly reads ARSC and manifest data at `load_target`; `pkg/mcp/tools.go` `get_resource` reads the whole entry up to its cap before truncating response text. The `max_chars` option limits output, not all internal work or memory.

**Fix:** Document the distinction between bounded output and bounded processing. Add `offset`/`next_offset` to `list_resources`. For large lists, use bounded selection or a deliberate indexed design with a measured memory budget. Apply checked size caps and report truncation/errors rather than silently treating them as absent resources.

**Acceptance:** Pagination can retrieve every resource exactly once. Large synthetic class/resource lists have measured peak memory and correct totals. Oversized resources return an explicit error.

**Resolution (2026-12-28):** **FIXED.** Added `offset`/`next_offset`/`limit` pagination to `list_resources`, bounded top-K max-heap selection (`boundedTopK`) to `list_classes` and `list_resources`, checked `ReadBoundedZipEntry` + binary XML decode error reporting to `get_resource`, and `resource_warnings` to `load_target`. Verified by `TestMCPResourcePaginationAndOversizedCap` (`pkg/mcp/audit_fixes_test.go`).

### 10. Security scan and app intelligence need explicit confidence labels

**Evidence:** `pkg/mcp/helpers.go` and `pkg/mcp/intel.go` classify URLs, potential secrets, SDKs, crypto, WebView, dynamic loading, and other signals using names, strings, and method references. Existing MCP tests mainly check that expected JSON keys and selected strings are present, not precision/recall across labeled apps.

**Impact:** A finding is a lead for investigation, not proof of a vulnerability; a missing finding is not proof of safety. “Executive briefing” and “security scan” can encourage overconfidence if scope is not stated in output.

**Fix:** Include `heuristic`, evidence location, confidence or category rationale, and coverage limits in findings. Add positive and negative fixtures, including benign use of crypto/WebView and intentionally vulnerable examples. Avoid a top-level “safe/unsafe” verdict unless independently validated.

**Acceptance:** Every finding can be traced to a concrete manifest entry, string, class, or instruction. Tool responses state that the scan is static triage and list incomplete areas.

**Resolution (2026-12-28):** **FIXED.** Added `analysis_scope` (`mode: "static_heuristic_triage"`, `heuristic: true`, `notice`, `incomplete_areas`) and `detailed_findings` (`category`, `value`, `evidence_location`, `heuristic`, `confidence`, `rationale`) to `security_scan` (tracing API calls to `dex:Class.method@0xPC` or `dex:method_id#N` and strings to `dex:string_pool#N`), and added `analysis_scope` + heuristic/rationale metadata to `get_app_intel`. Verified by `TestMCPSecurityScanConfidenceAndTargetMatrix` (`pkg/mcp/audit_fixes_test.go`).

### 11. MCP tool schemas expose more input types than most tools support

**Evidence:** `load_target` accepts DEX/APK, JVM, and Smali. In `pkg/mcp/tools.go`, `decompile_class` has JVM/Smali branches, while `list_packages`, `list_classes`, `get_class_outline`, `decompile_method`, `search`, `find_xrefs`, CFG, call graph, strings, and smali disassembly require `s.bundle` and return a DEX-only error. The README introduces the MCP server as inspecting all those input families without a per-tool support matrix.

**Fix:** Add a support matrix to README and tool descriptions. Implement missing target support only where useful; otherwise return a consistent `unsupported_for_target` error with supported kinds. Consider separate `tools/list` descriptions or capability metadata after a target is loaded.

**Acceptance:** Each tool is tested against DEX, JVM, and Smali, with either correct output or a stable, documented unsupported response.

**Resolution (2026-12-28):** **FIXED.** Implemented full DEX/JVM/Smali support for `load_target`, `list_packages`, `list_classes`, `get_class_outline`, `decompile_class`, and `decompile_method`; returned consistent `unsupported_for_target` errors for DEX-only tools on JVM/Smali targets; included `supported_tools` / `unsupported_tools` in `load_target`; annotated all 18 tool descriptions with `[Targets: ...]`; and added the 18-tool support matrix to `jadx-go/README.md`. Verified across all 18 tools on DEX, JVM, and Smali in `TestMCPSecurityScanConfidenceAndTargetMatrix` (`pkg/mcp/audit_fixes_test.go`).

## Release completion checklist

1. [x] Resolve P0 issues and add regression tests before altering the release claim.
2. [x] Make the roundtrip tests mandatory in CI, then run vet, all tests, race tests, fuzz smoke, and the memory gates on a clean checkout. Record skipped tests and fail if required tests skip.
3. [ ] Run a representative external corpus: small and large APKs, multidex, AAB/splits, JAR/AAR, Smali, Kotlin, obfuscated apps, and malformed archives. Compare class/method counts and sample output against upstream Java JADX; where possible, recompile and compare runtime behavior. Publish corpus selection, pass/fail counts, and known failures rather than a blanket “parity” claim. *(Remaining before promoting `0.9.0-preview` to `1.0.0`.)*
4. [ ] Test the six release binaries on their target OS/architecture, not only by cross-compiling. Exercise `--version`, a small decompilation, and MCP initialize/list/call. Verify checksums and packaging. *(Linux `amd64` verified locally + CI packaging/checksums verified; `darwin`/`windows`/`arm64` native runner verification remaining.)*
5. [x] Update README, CHANGELOG, `PROGRESS.md`, CLI help, and MCP descriptions to match measured behavior. Decide on a preview version (`0.9.0-preview`) while external corpus and multi-OS native binary checks remain.

The next agent should update this audit as issues are fixed, keeping original reproductions and adding the test or CI evidence that closed each item.
