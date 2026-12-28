# jadx-go vs Java JADX — synthetic huge-APK benchmark

Generated 2026-12-28 on linux/amd64.

| Field | Value |
|---|---|
| Machine | AMD Ryzen 5 7500F 6-Core Processor (12 threads) |
| RAM | 31735 MiB |
| Kernel | 7.3.11-300.fc45.x86_64 |
| Go | go version go1.27.5-X:nodwarf5 linux/amd64 |
| Java | openjdk version "17.0.21" 2026-10-20 |
| jadx-go | 0.9.0-preview |
| Java JADX | dev |
| Threads | -j 8 (both tools) |
| jadx-go memory | --mem-limit 40 (soft Go heap cap, product default 40) |
| Java JADX heap | -Xms256M -Xmx4g (shipped launcher defaults, bounded heap) |
| Protocol | 3 measured runs per tool per size after one unmeasured warm-up, alternating tool order; median/best reported |

Input is a generated multi-DEX APK of tiny classes (each class has `<init>`, one branchy loop method, one arithmetic method, and one field-touching method — 4 methods per class). This measures decompiler and emitter throughput on code-shaped bytecode, not a real-app distribution.

| Classes | Methods | APK | Tool | Median | Best | classes/sec | Peak RSS | Output |
|---:|---:|---:|---|---|---:|---:|---:|---:|---|
| 10000 | 40000 | 0.4 MiB (2 dex) | jadx-go 0.9.0-preview | 0.21s | 0.21s | 48163 | 22 MiB | 10000 files |
| 10000 | 40000 | 0.4 MiB (2 dex) | jadx-java dev | 2.41s | 2.40s | 4148 | 1010 MiB | 10000 files |
| 50000 | 200000 | 1.9 MiB (10 dex) | jadx-go 0.9.0-preview | 0.96s | 0.94s | 52354 | 25 MiB | 50000 files |
| 50000 | 200000 | 1.9 MiB (10 dex) | jadx-java dev | 4.79s | 4.75s | 10438 | 2153 MiB | 50000 files |
| 100000 | 400000 | 3.9 MiB (20 dex) | jadx-go 0.9.0-preview | 1.86s | 1.85s | 53804 | 33 MiB | 100000 files |
| 100000 | 400000 | 3.9 MiB (20 dex) | jadx-java dev | 7.55s | 7.02s | 13245 | 2998 MiB | 100000 files |

- **Wall clock** = process start→exit, median of measured runs; **classes/sec** uses the median wall time.
- **Peak RSS** = median of per-run `rusage.Maxrss` (the JVM process for Java JADX, the Go binary for jadx-go).
- **Output** = `.java` files emitted under `<out>/sources`; every measured run must emit exactly one file per class or the harness fails.
- The APK stays in the OS page cache after the first run; the unmeasured warm-up run equalizes this for both tools.

Reproduce with:

```bash
go run ./bench/cmd/jadxbench
# or: JADX_JAVA_BIN=/path/to/jadx-1.5.6/bin/jadx go run ./bench/cmd/jadxbench -sizes 5000,50000
```
