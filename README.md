# jadx-go

`jadx-go` is a headless Android and JVM bytecode decompiler written in Go with zero external dependencies. It reads DEX, APK, AAB, split APK bundles (APKM/APKS/XAPK), JVM `.class`/`.jar`/`.aar`, and Smali; emits Java source; decodes Android resources (`resources.arsc`, binary XML, assets); and ships a stdio MCP server for interactive inspection.

**Status: `0.9.0-preview`.** The test suite and representative memory gates pass locally. Output quality has not yet been measured against a broad external app corpus, and release binaries have not been run natively on every target OS and architecture. See [RELEASE_AUDIT.md](RELEASE_AUDIT.md) for the completed audit and the remaining stable-release checks.

## Build

Requires Go 1.24 or newer.

```bash
go build -o jadx-go ./cmd/jadx-go
./jadx-go --version
./jadx-go --help
```

The module declares `github.com/skylot/jadx/jadx-go`. If this standalone repository is published at a different location, update the module path and internal imports together before publishing.

## Use the CLI

```bash
# Decompile DEX or APK into out/sources and out/resources.
./jadx-go -d out app.apk

# Other supported inputs include .aab, .apkm, .apks, .xapk, .class, .jar, .aar, and .smali.
./jadx-go -d jar-out library.jar
./jadx-go -d smali-out path/to/smali-dir

# Inspect one class or method without writing a full output tree.
./jadx-go --single-class com.example.App app.apk
./jadx-go --single-method com.example.App.main app.apk

# Search or trace a DEX/APK target.
./jadx-go --search 'https://' app.apk
./jadx-go --xref 'Base64' app.apk
./jadx-go --cfg com.example.App.main --cfg-format mermaid app.apk
./jadx-go --call-graph com.example.App --cfg-format mermaid app.apk

# Export an Android Gradle project when a decodable manifest is available.
./jadx-go --export-gradle -d gradle-out app.apk
```

Defaults and safety:

- The embedded Android classpath (API 37 `core.jcst`) and bounded string decryption are enabled by default. Use `--deobf` for identifier renaming and `--mappings` for a ProGuard or JADX mapping file.
- Malformed or partially unreadable inputs produce diagnostics and a nonzero exit status. `--best-effort` continues processing valid entries and still exits nonzero if any entry failed.
- Large in-memory resources are subject to `--max-resource-mb`; the default is derived from `--mem-limit` (10 MiB at the default `--mem-limit 40`).
- `--mem-limit` is a soft Go heap limit (`debug.SetMemoryLimit`), **not** an OS RSS cap.
- `--fs-case-sensitive` disables the `_cN` collision suffixes for case-sensitive filesystems; `--no-res` / `--no-src` skip resource or source output. Run `./jadx-go --help` for every flag.

## Use the MCP server

Start a stdio server with an optional target preload:

```bash
./jadx-go --mcp
./jadx-go --mcp app.apk
```

Example client configuration:

```json
{
  "mcpServers": {
    "jadx-go": {
      "command": "/absolute/path/to/jadx-go",
      "args": ["--mcp"]
    }
  }
}
```

Behavior notes:

- `load_target` reports `supported_tools` / `unsupported_tools` for the selected input; unsupported calls return a stable `unsupported_for_target` error.
- `decompile_method` emits only the selected method and accepts an exact `signature` to choose an overload. `get_call_graph` reports depth/node truncation and known omissions.
- `security_scan` and `get_app_intel` provide static heuristic triage with evidence locations, confidence labels, and scope metadata; they do not certify that an app is safe or vulnerable.
- `max_chars` limits response text, per-entry resource caps govern reads, and list tools paginate via `offset`/`next_offset`.

Tool support matrix:

| Tools | DEX/APK | JVM | Smali |
| --- | :-: | :-: | :-: |
| `load_target`, `list_packages`, `list_classes`, `get_class_outline`, `decompile_class`, `decompile_method` | Yes | Yes | Yes |
| `search`, `find_xrefs`, `get_method_cfg`, `get_call_graph`, `find_strings_in_class`, `get_method_smali`, `list_native_libs`, `security_scan`, `get_app_intel` | Yes | – | – |
| `get_manifest`, `list_resources`, `get_resource` | Yes (APK/AAB) | – | – |

## Test

The repository includes its own test fixtures in `testdata/fixtures`, so tests do not require a neighboring Java JADX checkout.

```bash
go vet ./...
go test ./...
go test -race -count=1 ./internal/... ./pkg/... ./cmd/...
go test -v -count=1 ./bench/...
```

Java-to-DEX roundtrip tests need `javac`, `java`, and Android `d8`. They skip when the tools are absent during a normal local run. To require them, set `JADX_GO_REQUIRE_D8=1`; set `JADX_GO_D8=/path/to/d8` if discovery does not find your SDK. The standalone [CI workflow](.github/workflows/go.yml) installs the toolchain and requires these tests.

Fuzz targets are available in `pkg/axml`, `pkg/dex`, `pkg/jvm`, and `pkg/ir`. For example:

```bash
go test -fuzz=FuzzParseDEX -fuzztime=30s ./pkg/dex
```

The Linux CI memory gates measure peak OS RSS on a synthetic 48,000-class APK and selected resource, AAR, and MCP workloads. Those measurements describe the measured workloads, not a universal memory ceiling for every input or flag combination.

## Benchmarks

### Huge synthetic APK: jadx-go vs Java JADX

`bench/cmd/jadxbench` generates multi-DEX APKs of tiny synthetic classes (4 methods per class: `<init>`, a branchy loop, arithmetic, and field access), runs both decompilers head-to-head, and verifies that every measured run emits exactly one `.java` file per class. Each run reports process wall-clock time and peak OS RSS (`rusage.Maxrss`).

Java JADX is auto-detected: the `dev` build from a neighboring upstream checkout (`../jadx-cli/build/install/jadx/bin/jadx`), prebuilt releases under `~/.apklab`, `$JADX_JAVA_BIN`, or `jadx` on `$PATH`. The harness starts the JVM directly so the measured RSS belongs to the decompiler process.

```bash
go run ./bench/cmd/jadxbench          # 10k / 50k / 100k classes, 3 measured runs each
go run ./bench/cmd/jadxbench -sizes 5000,50000 -runs 5
JADX_JAVA_BIN=~/jadx/bin/jadx go run ./bench/cmd/jadxbench
```

Latest measured result (2026-12-28; AMD Ryzen 5 7500F, 32 GiB RAM, Fedora Linux; `-j 8` for both tools; jadx-go with default `--mem-limit 40`, Java JADX `dev` on OpenJDK 17 with `-Xmx4g`; median of 3 runs after one unmeasured warm-up run each):

| Classes | Methods | jadx-go | Java JADX (dev) | jadx-go speedup |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 40,000 | **0.21 s**, 22 MiB RSS | 2.41 s, 1010 MiB RSS | 11.5x |
| 50,000 | 200,000 | **0.96 s**, 25 MiB RSS | 4.79 s, 2153 MiB RSS | 5.0x |
| 100,000 | 400,000 | **1.86 s**, 33 MiB RSS | 7.55 s, 2998 MiB RSS | 4.1x |

The full machine/flag metadata, per-run breakdown, and reproduction notes are in [bench/results/jadx-vs-jadxgo.md](bench/results/jadx-vs-jadxgo.md) with the machine-readable data in [bench/results/jadx-vs-jadxgo.json](bench/results/jadx-vs-jadxgo.json).

Caveats: the corpus is synthetic code-shaped bytecode (throughput, not output-quality comparison); wall time includes JVM startup, which is more visible at the 10k size; and the APK stays in the OS page cache after the first run, which the unmeasured warm-up equalizes for both tools.

### Memory gates

`bench/bench_test.go` enforces the ≤ 50 MiB peak OS RSS gates: a 12-DEX / 48,000-class APK (`TestLargeMultiDexAPKMemoryBudget`, measured 27.8 MiB VmHWM locally) and APK-resource, AAR, and MCP workloads (`TestWorkloadMemoryBudgets`). These run in CI on Linux and fail if the RSS measurement is missing, the class/file counts mismatch, or the budget is exceeded.

## Repository layout

| Path | Purpose |
| --- | --- |
| `cmd/jadx-go` | CLI, input routing, resource export |
| `pkg/dex`, `pkg/jvm`, `pkg/smali` | Input readers and lowering |
| `pkg/ir` | Control flow, SSA, type inference, deobfuscation, Java generation |
| `pkg/axml`, `pkg/clsp`, `pkg/export` | Android resources, classpath, project export |
| `pkg/mcp`, `pkg/xref` | MCP tools, search, cross-references |
| `pkg/security` | Archive limits and output-path validation |
| `bench`, `bench/cmd/jadxbench`, `testdata/fixtures` | Memory gates, jadx vs jadx-go benchmark, local test inputs |

## Release and license

The CI workflow builds archives for Linux, macOS, and Windows on `amd64` and `arm64`. A `jadx-go/v<version>` tag triggers a GitHub release after the required jobs pass (`-*` versions are marked prerelease). Cross-compilation alone does not validate native behavior on every platform.

This project is distributed under Apache 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The local fixtures were copied from the Apache-licensed upstream Java JADX tree; their source paths are recorded in [testdata/README.md](testdata/README.md).
