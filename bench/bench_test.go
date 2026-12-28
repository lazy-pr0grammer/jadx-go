package bench

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"
	"time"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

var (
	reVmHWM   = regexp.MustCompile(`Peak\(VmHWM\)=([0-9.]+)\s+MiB`)
	reClasses = regexp.MustCompile(`classes=([0-9]+)`)
)

func verifyMemoryGateOutput(goos string, hasMaxRSS bool, maxRSSMiB float64, out []byte, wantClasses int, outSrcDir string, wantFiles int, limitMiB float64) (float64, error) {
	if limitMiB <= 0 {
		limitMiB = 50.0
	}
	var vmHWMMiB float64
	hasVmHWM := false
	if m := reVmHWM.FindSubmatch(out); len(m) == 2 {
		if v, err := strconv.ParseFloat(string(m[1]), 64); err == nil && v > 0 {
			vmHWMMiB = v
			hasVmHWM = true
		}
	}

	switch goos {
	case "linux":
		if !hasMaxRSS || maxRSSMiB <= 0 {
			return vmHWMMiB, fmt.Errorf("missing/invalid Linux Maxrss measurement (ok=%v, val=%.2f)", hasMaxRSS, maxRSSMiB)
		}
		if !hasVmHWM {
			return vmHWMMiB, fmt.Errorf("missing/unparsable Peak(VmHWM) in CLI output:\n%s", string(out))
		}
	case "darwin":
		if !hasMaxRSS || maxRSSMiB <= 0 {
			return vmHWMMiB, fmt.Errorf("missing/invalid Darwin Maxrss measurement (ok=%v, val=%.2f)", hasMaxRSS, maxRSSMiB)
		}
	}

	if hasMaxRSS && maxRSSMiB > limitMiB {
		return vmHWMMiB, fmt.Errorf("Peak OS RSS (Maxrss) %.2f MiB exceeded %.1f MiB CI gate", maxRSSMiB, limitMiB)
	}
	if hasVmHWM && vmHWMMiB > limitMiB {
		return vmHWMMiB, fmt.Errorf("Peak OS VmHWM %.2f MiB exceeded %.1f MiB CI gate", vmHWMMiB, limitMiB)
	}

	if wantClasses >= 0 {
		m := reClasses.FindSubmatch(out)
		if len(m) != 2 {
			return vmHWMMiB, fmt.Errorf("missing classes=<N> count in CLI output:\n%s", string(out))
		}
		gotClasses, err := strconv.Atoi(string(m[1]))
		if err != nil || gotClasses != wantClasses {
			return vmHWMMiB, fmt.Errorf("reported classes=%d, want %d", gotClasses, wantClasses)
		}
	}

	if wantFiles > 0 && outSrcDir != "" {
		javaFiles := 0
		nonEmpty := 0
		walkErr := filepath.WalkDir(outSrcDir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && filepath.Ext(p) == ".java" {
				javaFiles++
				if nonEmpty < 5 {
					if fi, serr := d.Info(); serr == nil && fi.Size() > 20 {
						nonEmpty++
					}
				}
			}
			return nil
		})
		if walkErr != nil {
			return vmHWMMiB, fmt.Errorf("walking %s: %w", outSrcDir, walkErr)
		}
		if javaFiles != wantFiles {
			return vmHWMMiB, fmt.Errorf("generated .java files = %d, want %d", javaFiles, wantFiles)
		}
		if nonEmpty == 0 {
			return vmHWMMiB, fmt.Errorf("generated .java files appear empty in %s", outSrcDir)
		}
	}
	return vmHWMMiB, nil
}

func assertWithin50MiB(t *testing.T, label string, runCmd *exec.Cmd, out []byte, wantClasses int, outSrcDir string, wantFiles int) (maxRSSMiB, vmHWMMiB float64) {
	t.Helper()
	var ok bool
	maxRSSMiB, ok = childMaxRSSMiB(runCmd.ProcessState)
	vmHWMMiB, err := verifyMemoryGateOutput(runtime.GOOS, ok, maxRSSMiB, out, wantClasses, outSrcDir, wantFiles, 50.0)
	if err != nil {
		t.Errorf("%s: %v", label, err)
	}
	return maxRSSMiB, vmHWMMiB
}

// TestMemoryGateVerifierRejectsMissingMetricsAndZeroClasses ensures the memory gate
// cannot silently pass when RSS/VmHWM metrics are missing or 0 classes were processed.
func TestMemoryGateVerifierRejectsMissingMetricsAndZeroClasses(t *testing.T) {
	// Missing VmHWM on Linux must fail
	if _, err := verifyMemoryGateOutput("linux", true, 25.0, []byte("jadx-go done | classes=48000\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when Peak(VmHWM) is missing on linux")
	}
	// Missing Maxrss on Linux must fail
	if _, err := verifyMemoryGateOutput("linux", false, 0, []byte("classes=48000\nPeak(VmHWM)=25.0 MiB\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when Maxrss is missing on linux")
	}
	// Zero classes when 48000 expected must fail
	if _, err := verifyMemoryGateOutput("linux", true, 25.0, []byte("classes=0\nPeak(VmHWM)=25.0 MiB\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when classes=0 instead of 48000")
	}
	// Over-budget VmHWM must fail
	if _, err := verifyMemoryGateOutput("linux", true, 25.0, []byte("classes=48000\nPeak(VmHWM)=55.2 MiB\n"), 48000, "", 0, 50.0); err == nil {
		t.Errorf("expected error when Peak(VmHWM)=55.2 MiB exceeds 50 MiB")
	}
	// Valid metrics + matching class count must pass
	if _, err := verifyMemoryGateOutput("linux", true, 30.0, []byte("classes=10\nPeak(VmHWM)=31.2 MiB\n"), 10, "", 0, 50.0); err != nil {
		t.Errorf("expected valid gate output to pass, got: %v", err)
	}
}

// TestLargeMultiDexAPKMemoryBudget verifies that decompiling a large 12-DEX APK
// with 48,000 classes (192,000 methods!) stays strictly under the 50 MiB OS Peak RSS budget
// and actually produces all 48,000 Java source files.
func TestLargeMultiDexAPKMemoryBudget(t *testing.T) {
	tmp := t.TempDir()
	apkPath := filepath.Join(tmp, "large-10dex.apk")
	outDir := filepath.Join(tmp, "out")
	binPath := filepath.Join(tmp, "jadx-go-bench")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}

	const (
		numDex        = 12
		classesPerDex = 4000 // 48,000 classes, 192,000 unique methods total (~15+ MiB raw DEX)!
		totalClasses  = numDex * classesPerDex
	)
	rawBytes, err := BuildLargeMultiDexAPK(apkPath, numDex, classesPerDex, true)
	if err != nil {
		t.Fatalf("generate large APK: %v", err)
	}
	t.Logf("Generated synthetic large APK: %d DEX files, %d classes, %d methods (%.1f MiB raw DEX)",
		numDex, totalClasses, totalClasses*4, float64(rawBytes)/(1<<20))

	// Build standalone jadx-go binary so OS Peak RSS (rusage.Maxrss) is isolated from `go test` overhead!
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/jadx-go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	start := time.Now()
	runCmd := exec.Command(binPath, "--mem-limit", "40", "-j", "8", "-d", outDir, apkPath)
	out, err := runCmd.CombinedOutput()
	elapsed := time.Since(start)
	t.Logf("jadx-go output:\n%s", string(out))
	if err != nil {
		t.Fatalf("jadx-go failed: %v", err)
	}

	maxRSSMiB, vmHWMMiB := assertWithin50MiB(t, "48k-APK", runCmd, out, totalClasses, filepath.Join(outDir, "sources"), totalClasses)
	clsPerSec := float64(totalClasses) / elapsed.Seconds()
	t.Logf("BENCHMARK RESULT (48k APK): %d classes (%d methods) in %v (%.0f classes/sec) | Maxrss=%.2f MiB VmHWM=%.2f MiB",
		totalClasses, totalClasses*4, elapsed.Round(time.Millisecond), clsPerSec, maxRSSMiB, vmHWMMiB)

	// CI Gate 2: Re-run the exact same 48,000-class 12-DEX APK WITH full 7,063-class Android API 37 core.jcst loaded!
	clstPath := filepath.Join("..", "testdata", "fixtures", "core.jcst")
	if _, err := os.Stat(clstPath); err == nil {
		outDirClst := filepath.Join(tmp, "out-clst")
		startClst := time.Now()
		cmdClst := exec.Command(binPath, "--mem-limit", "40", "--clst", clstPath, "-j", "8", "-d", outDirClst, apkPath)
		outClst, err := cmdClst.CombinedOutput()
		elapsedClst := time.Since(startClst)
		t.Logf("jadx-go (--clst) output:\n%s", string(outClst))
		if err != nil {
			t.Fatalf("jadx-go --clst failed: %v", err)
		}
		maxRSSClst, vmHWMClst := assertWithin50MiB(t, "48k-APK+clst", cmdClst, outClst, totalClasses, filepath.Join(outDirClst, "sources"), totalClasses)
		t.Logf("BENCHMARK RESULT (48k APK + core.jcst): %d classes in %v | Maxrss=%.2f MiB VmHWM=%.2f MiB",
			totalClasses, elapsedClst.Round(time.Millisecond), maxRSSClst, vmHWMClst)
	}
}

// TestWorkloadMemoryBudgets verifies <= 50 MiB Peak OS RSS across representative non-DEX-only workloads:
//   - APK with resources.arsc + binary XML + raw assets
//   - Crafted APK with a 30 MiB resources.arsc (must fail cleanly and stay <= 50 MiB RSS!)
//   - Nested split .apkm bundle and .aar library
//   - MCP stdio server session (initialize -> load_target -> list_classes -> decompile_method)
func TestWorkloadMemoryBudgets(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "jadx-go-workloads")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/jadx-go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// 1. Real APK with resources.arsc + AndroidManifest.xml + layout XML + DEX
	smallAPK := filepath.Join("..", "testdata", "fixtures", "small.apk")
	if _, err := os.Stat(smallAPK); err == nil {
		outSmall := filepath.Join(tmp, "out-small")
		cmd := exec.Command(binPath, "--mem-limit", "40", "-d", outSmall, smallAPK)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("small.apk failed: %v\n%s", err, string(out))
		}
		maxRSS, vmHWM := assertWithin50MiB(t, "small.apk+resources", cmd, out, -1, "", 0)
		t.Logf("WORKLOAD small.apk+resources: Maxrss=%.2f MiB VmHWM=%.2f MiB", maxRSS, vmHWM)
	}

	// 2. Crafted APK with a 30 MiB resources.arsc (the audit's 80.7 MiB RSS repro!)
	// Must fail nonzero AND stay strictly <= 50 MiB Peak OS RSS.
	craftedAPK := filepath.Join(tmp, "crafted-30m-arsc.apk")
	{
		f, err := os.Create(craftedAPK)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		// Valid small DEX so only resources.arsc triggers failure
		dw, _ := zw.Create("classes.dex")
		_, _ = dw.Write(BuildSyntheticDex(1, 2, false))
		// 30 MiB resources.arsc with valid RES_TABLE_TYPE header so both header peek and size cap are exercised!
		aw, _ := zw.CreateHeader(&zip.FileHeader{Name: "resources.arsc", Method: zip.Store})
		var arscHdr [12]byte
		binary.LittleEndian.PutUint16(arscHdr[0:2], 0x0002) // RES_TABLE_TYPE
		binary.LittleEndian.PutUint16(arscHdr[2:4], 12)
		binary.LittleEndian.PutUint32(arscHdr[4:8], 30<<20)
		_, _ = aw.Write(arscHdr[:])
		chunk := bytes.Repeat([]byte{0x42}, 1<<20)
		for i := 0; i < 30; i++ {
			if i == 0 {
				_, _ = aw.Write(chunk[12:])
			} else {
				_, _ = aw.Write(chunk)
			}
		}
		_ = zw.Close()
		_ = f.Close()
	}
	{
		cmd := exec.Command(binPath, "--mem-limit", "40", "-d", filepath.Join(tmp, "out-crafted"), craftedAPK)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected crafted 30 MiB resources.arsc APK to exit nonzero, got exit 0:\n%s", string(out))
		}
		maxRSS, vmHWM := assertWithin50MiB(t, "crafted-30MiB-arsc", cmd, out, -1, "", 0)
		t.Logf("WORKLOAD crafted-30MiB-arsc (rejected cleanly): Maxrss=%.2f MiB VmHWM=%.2f MiB", maxRSS, vmHWM)
	}

	// 3. AAR library (nested classes.jar + AndroidManifest.xml)
	testAAR := filepath.Join("..", "testdata", "fixtures", "test-lib.aar")
	if _, err := os.Stat(testAAR); err == nil {
		outAAR := filepath.Join(tmp, "out-aar")
		cmd := exec.Command(binPath, "--mem-limit", "40", "-d", outAAR, testAAR)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("test-lib.aar failed: %v\n%s", err, string(out))
		}
		maxRSS, vmHWM := assertWithin50MiB(t, "test-lib.aar", cmd, out, -1, "", 0)
		t.Logf("WORKLOAD test-lib.aar: Maxrss=%.2f MiB VmHWM=%.2f MiB", maxRSS, vmHWM)
	}

	// 4. MCP stdio session on small.apk
	if _, err := os.Stat(smallAPK); err == nil {
		cmd := exec.Command(binPath, "--mcp", "--mem-limit", "40", smallAPK)
		cmd.Stdin = bytes.NewBufferString(
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"bench","version":"1.0"}}}` + "\n" +
				`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_classes","arguments":{"limit":20}}}` + "\n" +
				`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_app_intel","arguments":{}}}` + "\n",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("mcp session failed: %v\n%s", err, string(out))
		}
		if !bytes.Contains(out, []byte(`MainActivity`)) || !bytes.Contains(out, []byte(`obfuscation_signals`)) {
			t.Fatalf("unexpected mcp output:\n%s", string(out))
		}
		if maxRSS, ok := childMaxRSSMiB(cmd.ProcessState); ok {
			if maxRSS > 50.0 {
				t.Errorf("mcp-session: Peak OS RSS (Maxrss) %.2f MiB exceeded 50 MiB gate", maxRSS)
			}
			t.Logf("WORKLOAD mcp-session: Maxrss=%.2f MiB", maxRSS)
		} else if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
			t.Errorf("mcp-session: missing Maxrss measurement")
		}
	}
}

func BenchmarkDecompile1000ClassesInMemory(b *testing.B) {
	debug.SetMemoryLimit(16 << 20)
	tmp := b.TempDir()
	dexPath := filepath.Join(tmp, "bench.dex")
	dexBytes := BuildSyntheticDex(1, 1000, false)
	if err := os.WriteFile(dexPath, dexBytes, 0o644); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bundle, err := dex.OpenInput(dexPath)
		if err != nil {
			b.Fatal(err)
		}
		_, err = ir.DecompileBundle(bundle, ir.Options{
			Threads: 4,
			OnClass: func(_ string, _ []byte) error { return nil },
		})
		_ = bundle.Close()
		if err != nil {
			b.Fatal(err)
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	b.ReportMetric(float64(ms.HeapInuse)/(1<<20), "heap-inuse-MiB")
}
