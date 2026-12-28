# jadx-go

`jadx-go` is a headless Android and JVM bytecode decompiler written in Go. It reads DEX, APK, AAB, split APK bundles, JVM `.class`/`.jar`/`.aar`, and Smali; emits Java source; decodes Android resources; and includes a stdio MCP server for interactive inspection.

**Current status: `0.9.0-preview`.** The test suite and representative memory gates pass locally. Output quality has not yet been measured against a broad external app corpus, and release binaries have not been run natively on every target OS and architecture. See [RELEASE_AUDIT.md](RELEASE_AUDIT.md) for the completed audit and remaining stable-release checks.

## Build

Requires Go 1.24 or newer. The Go module has no external dependencies.

```bash
go build -o jadx-go ./cmd/jadx-go
./jadx-go --version
./jadx-go --help
```

The module currently declares `github.com/skylot/jadx/jadx-go`. If this standalone repository is published at a different location, update the module path and internal imports together before publishing it as a Go module.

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

The embedded Android classpath and bounded string decryption are enabled by default. Use `--deobf` for identifier renaming and `--mappings` for a ProGuard or JADX mapping file.

Malformed or partially unreadable inputs produce diagnostics and a nonzero exit status. `--best-effort` continues processing valid entries and still exits nonzero if any entry failed. Large in-memory resources are subject to `--max-resource-mb`; the default is derived from `--mem-limit` and is 10 MiB at the default 40 MiB soft Go memory limit. `--mem-limit` is **not** an OS RSS cap. See `./jadx-go --help` for all flags.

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

`load_target`, package and class listing, class outlines, and class/method decompilation work with DEX, JVM, and Smali targets. DEX/APK targets also support manifest and resource inspection, search, cross-references, CFGs, direct-invoke call graphs, disassembly, string lookup, native-library listing, and heuristic app/security triage. `load_target` reports supported tools for the selected input; unsupported calls return `unsupported_for_target`.

`decompile_method` emits the selected method directly and accepts an exact `signature` to choose an overload. `get_call_graph` reports depth/node truncation and known omissions. `security_scan` and `get_app_intel` provide static leads with evidence and scope metadata; they do not certify that an app is safe or vulnerable. `max_chars` limits response size, while per-entry resource limits govern reads.

## Test

The repository includes its own test fixtures in `testdata/fixtures`, so tests do not require a neighboring Java JADX checkout.

```bash
go vet ./...
go test ./...
go test -race -count=1 ./internal/... ./pkg/... ./cmd/...
go test -v -count=1 ./bench/...
```

Java-to-DEX roundtrip tests need `javac`, `java`, and Android `d8`. They skip when tools are absent during a normal local run. To require them, set `JADX_GO_REQUIRE_D8=1`; set `JADX_GO_D8=/path/to/d8` if discovery does not find your SDK. The standalone [CI workflow](.github/workflows/go.yml) installs the toolchain and requires these tests.

Fuzz targets are available in `pkg/axml`, `pkg/dex`, `pkg/jvm`, and `pkg/ir`. For example:

```bash
go test -fuzz=FuzzParseDEX -fuzztime=30s ./pkg/dex
```

The Linux CI memory gates measure peak OS RSS on a synthetic 48,000-class APK and selected resource, AAR, and MCP workloads. These measurements describe those workloads, not a universal memory ceiling for every input or flag combination.

## Repository layout

| Path | Purpose |
| --- | --- |
| `cmd/jadx-go` | CLI, input routing, resource export |
| `pkg/dex`, `pkg/jvm`, `pkg/smali` | Input readers and lowering |
| `pkg/ir` | Control flow, SSA, type inference, deobfuscation, Java generation |
| `pkg/axml`, `pkg/clsp`, `pkg/export` | Android resources, classpath, project export |
| `pkg/mcp`, `pkg/xref` | MCP tools, search, cross-references |
| `pkg/security` | Archive limits and output-path validation |
| `bench`, `testdata/fixtures` | Memory gates and local test inputs |

## Release and license

The CI workflow builds archives for Linux, macOS, and Windows on `amd64` and `arm64`. A `jadx-go/v<version>` tag triggers a GitHub release after the required jobs pass. Cross-compilation alone does not validate native behavior on every platform.

This project is distributed under Apache 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). The local fixtures were copied from the Apache-licensed upstream Java JADX tree; their source paths are recorded in [testdata/README.md](testdata/README.md).
