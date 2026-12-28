// Command jadxbench runs a head-to-head "huge" decompilation benchmark between
// jadx-go (Go) and Java JADX on synthetic multi-DEX APKs.
//
// For every requested size it generates an APK of small synthetic classes
// (branches, loops, arithmetic, field access, returns), warm-caches both
// decompilers with one unmeasured run, then alternates measured runs and
// reports median/best wall-clock time, peak OS RSS (rusage.Maxrss), and the
// number of emitted .java files.
//
// Java JADX is discovered in this order:
//
//  1. -jadx-java flag
//  2. $JADX_JAVA_BIN
//  3. <repo>/../jadx-cli/build/install/jadx/bin/jadx (gradle installDist of
//     the upstream checkout, the preferred comparison target)
//  4. ~/.apklab/jadx-*/bin/jadx (newest prebuilt release)
//  5. jadx on $PATH
//
// A discovered bin/jadx launcher is not executed as a shell script; the driver
// starts the JVM directly (java -cp <lib>/* jadx.cli.JadxCLI ...) so the
// measured Maxrss belongs to the decompiler process itself. Extra JVM options
// can be appended via $JADX_GO_JAVA_OPTS.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/skylot/jadx/jadx-go/bench"
)

type toolSpec struct {
	name        string
	path        string
	version     string
	mode        string // "binary", "jar", "classpath", "wrapper"
	rssAccurate bool
}

type runResult struct {
	tool       string
	run        int
	wall       time.Duration
	maxRSSMiB  float64
	hasRSS     bool
	javaFiles  int
	wantFiles  int
	outputFile string
	err        error
}

type sizeResult struct {
	classes  int
	methods  int
	dexFiles int
	rawMiB   float64
	apkMiB   float64
	goRuns   []runResult
	javaRuns []runResult
	goStats  map[string]float64
	javaSt   map[string]float64
}

func main() {
	var (
		sizesFlag     = flag.String("sizes", "10000,50000,100000", "comma-separated class counts to benchmark")
		classesPerDex = flag.Int("classes-per-dex", 5000, "classes per synthetic DEX file (4 methods each; keep < 16384 to stay under the 65536 method limit)")
		threads       = flag.Int("threads", 8, "worker threads passed to both decompilers (-j)")
		runs          = flag.Int("runs", 3, "measured runs per tool per size (plus one unmeasured warm-up)")
		timeout       = flag.Duration("timeout", 30*time.Minute, "per-run timeout")
		jadxGoFlag    = flag.String("jadx-go", "", "path to a prebuilt jadx-go binary (default: build ./cmd/jadx-go into a temp dir)")
		jadxJavaFlag  = flag.String("jadx-java", "", "path to a Java JADX launcher or -all jar (default: auto-detect)")
		javaXmx       = flag.String("java-xmx", "4g", "-Xmx given to the Java JADX JVM")
		goMemLimit    = flag.Int("go-mem-limit", 40, "--mem-limit (soft Go heap, MiB) passed to jadx-go; product default is 40")
		outDir        = flag.String("out", "bench/results", "directory for the Markdown report and per-run logs")
		keepTmp       = flag.Bool("keep-tmp", false, "keep generated APKs and outputs instead of deleting them")
	)
	flag.Parse()

	root, err := findRepoRoot()
	if err != nil {
		fatal("resolve repo root: %v", err)
	}

	sizes, err := parseSizes(*sizesFlag)
	if err != nil {
		fatal("parse -sizes: %v", err)
	}
	if *classesPerDex < 1 || *classesPerDex > 16000 {
		fatal("-classes-per-dex must be between 1 and 16000 (4 methods/class vs the 65536 method-id limit)")
	}
	if *runs < 1 {
		fatal("-runs must be >= 1")
	}

	goTool, err := resolveJadxGo(root, *jadxGoFlag)
	if err != nil {
		fatal("resolve jadx-go: %v", err)
	}
	if *jadxGoFlag == "" && os.Getenv("JADX_GO_BIN") == "" {
		defer os.RemoveAll(filepath.Dir(goTool.path)) // temp dir we built into
	}
	javaTool, err := resolveJavaJadx(root, *jadxJavaFlag)
	if err != nil {
		fatal("resolve Java JADX: %v", err)
	}

	fmt.Fprintf(os.Stderr, "jadx-go  : %s (%s)\n", goTool.version, goTool.path)
	fmt.Fprintf(os.Stderr, "Java JADX: %s (%s, mode=%s)\n", javaTool.version, javaTool.path, javaTool.mode)
	if !javaTool.rssAccurate {
		fmt.Fprintf(os.Stderr, "warning: %s is a wrapper script; peak RSS will measure the wrapper, not the JVM\n", javaTool.path)
	}

	resDir := *outDir
	if !filepath.IsAbs(resDir) {
		resDir = filepath.Join(root, resDir)
	}
	runsDir := filepath.Join(resDir, "runs")
	if err := os.MkdirAll(runsDir, 0o755); err != nil {
		fatal("create results dir: %v", err)
	}
	tmpBase, err := os.MkdirTemp("", "jadxbench-")
	if err != nil {
		fatal("create temp dir: %v", err)
	}
	if !*keepTmp {
		defer os.RemoveAll(tmpBase)
	} else {
		fmt.Fprintf(os.Stderr, "keeping temp workdir: %s\n", tmpBase)
	}

	machine := collectMachineInfo()

	var results []sizeResult
	for _, size := range sizes {
		numDex := (size + *classesPerDex - 1) / *classesPerDex
		classes := numDex * *classesPerDex
		apkPath := filepath.Join(tmpBase, fmt.Sprintf("synth-%dclasses.apk", classes))
		rawBytes, err := bench.BuildLargeMultiDexAPK(apkPath, numDex, *classesPerDex, true)
		if err != nil {
			fatal("generate %d-class APK: %v", classes, err)
		}
		apkInfo, err := os.Stat(apkPath)
		if err != nil {
			fatal("stat generated APK: %v", err)
		}
		res := sizeResult{
			classes:  classes,
			methods:  classes * 4,
			dexFiles: numDex,
			rawMiB:   float64(rawBytes) / (1 << 20),
			apkMiB:   float64(apkInfo.Size()) / (1 << 20),
		}
		fmt.Fprintf(os.Stderr, "\n== size %d classes (%d methods, %d dex, %.1f MiB raw DEX, %.1f MiB APK) ==\n",
			classes, res.methods, numDex, res.rawMiB, res.apkMiB)

		// Warm-up both tools once (unmeasured) so JVM JIT, Go caches, and the
		// OS page cache are exercised before timing starts.
		for _, ts := range []toolSpec{goTool, javaTool} {
			warmOut := filepath.Join(tmpBase, "warmup", ts.name)
			cmd := buildCmd(ts, *threads, *goMemLimit, *javaXmx, apkPath, warmOut, nil)
			if err := runTool(cmd, *timeout); err != nil {
				fatal("%s warm-up on %d-class APK failed: %v", ts.name, classes, err)
			}
			_ = os.RemoveAll(warmOut)
		}

		for i := 0; i < *runs; i++ {
			// Alternate the tools so thermal/IO drift hits both sides evenly.
			for _, ts := range []toolSpec{goTool, javaTool} {
				out := filepath.Join(tmpBase, fmt.Sprintf("out-%d-%s-%d", classes, ts.name, i+1))
				logFile := filepath.Join(runsDir, fmt.Sprintf("%dclasses-%s-%d.log", classes, ts.name, i+1))
				rr := runMeasured(ts, *threads, *goMemLimit, *javaXmx, *timeout, apkPath, out, logFile, i+1, classes)
				if rr.err != nil {
					fmt.Fprintf(os.Stderr, "FAIL %s (%d classes, run %d): %v (log: %s)\n", ts.name, classes, i+1, rr.err, logFile)
					os.Exit(1)
				}
				rr.outputFile = logFile
				if ts.name == "jadx-go" {
					res.goRuns = append(res.goRuns, rr)
				} else {
					res.javaRuns = append(res.javaRuns, rr)
				}
				_ = os.RemoveAll(out)
				fmt.Fprintf(os.Stderr, "  %-9s run %d/%d: %8s | %.2f MiB RSS | %d .java files\n",
					ts.name, i+1, *runs, rr.wall.Round(time.Millisecond), rr.maxRSSMiB, rr.javaFiles)
			}
		}
		res.goStats = summarize(res.goRuns)
		res.javaSt = summarize(res.javaRuns)
		results = append(results, res)
	}

	report := buildReport(machine, goTool, javaTool, results, *threads, *goMemLimit, *javaXmx, *runs)
	reportPath := filepath.Join(resDir, "jadx-vs-jadxgo.md")
	if err := os.WriteFile(reportPath, []byte(report), 0o644); err != nil {
		fatal("write report: %v", err)
	}
	writeJSON(filepath.Join(resDir, "jadx-vs-jadxgo.json"), machine, goTool, javaTool, results, *threads, *goMemLimit, *javaXmx, *runs)
	fmt.Printf("\n%s\n", report)
	fmt.Fprintf(os.Stderr, "\nreport written to %s\n", reportPath)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "jadxbench: "+format+"\n", args...)
	os.Exit(1)
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %s", dir)
		}
		dir = parent
	}
}

func parseSizes(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid size %q", part)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no sizes given")
	}
	return out, nil
}

func resolveJadxGo(root, flagPath string) (toolSpec, error) {
	path := flagPath
	if path == "" {
		path = os.Getenv("JADX_GO_BIN")
	}
	if path == "" {
		tmp, err := os.MkdirTemp("", "jadxbench-go-")
		if err != nil {
			return toolSpec{}, err
		}
		bin := filepath.Join(tmp, "jadx-go")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		build := exec.Command("go", "build", "-o", bin, "./cmd/jadx-go")
		build.Dir = root
		if out, err := build.CombinedOutput(); err != nil {
			return toolSpec{}, fmt.Errorf("go build: %v\n%s", err, out)
		}
		path = bin
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return toolSpec{}, err
	}
	if fi, err := os.Stat(abs); err != nil || fi.IsDir() {
		return toolSpec{}, fmt.Errorf("%s is not an executable file", abs)
	}
	version, err := firstLine(exec.Command(abs, "--version"))
	if err != nil {
		return toolSpec{}, err
	}
	return toolSpec{name: "jadx-go", path: abs, version: version, mode: "binary", rssAccurate: true}, nil
}

func resolveJavaJadx(root, flagPath string) (toolSpec, error) {
	candidates := make([]string, 0, 8)
	add := func(p string) {
		if p != "" {
			candidates = append(candidates, p)
		}
	}
	add(flagPath)
	add(os.Getenv("JADX_JAVA_BIN"))
	add(filepath.Join(root, "..", "jadx-cli", "build", "install", "jadx", "bin", "jadx"))
	add(filepath.Join(root, "..", "build", "install", "jadx", "bin", "jadx"))
	add(filepath.Join(root, "..", "build", "install", "jadx-cli", "bin", "jadx"))
	if home, err := os.UserHomeDir(); err == nil {
		matches, _ := filepath.Glob(filepath.Join(home, ".apklab", "jadx-*", "bin", "jadx"))
		sort.Slice(matches, func(i, j int) bool { return versionKey(matches[i]) > versionKey(matches[j]) })
		for _, m := range matches {
			add(m)
		}
	}
	if p, err := exec.LookPath("jadx"); err == nil {
		add(p)
	}

	var lastErr error
	for _, cand := range candidates {
		abs, err := filepath.Abs(cand)
		if err != nil {
			lastErr = err
			continue
		}
		if fi, err := os.Stat(abs); err != nil || fi.IsDir() {
			lastErr = fmt.Errorf("not a file: %s", abs)
			continue
		}
		ts, err := classifyJavaJadx(abs)
		if err != nil {
			lastErr = err
			continue
		}
		version, err := javaJadxVersion(ts)
		if err != nil {
			lastErr = fmt.Errorf("%s: version probe failed: %v", abs, err)
			continue
		}
		ts.version = version
		return ts, nil
	}
	return toolSpec{}, fmt.Errorf("no Java JADX found (tried %d candidates; last error: %v). "+
		"Set JADX_JAVA_BIN or pass -jadx-java", len(candidates), lastErr)
}

// versionKey normalizes "jadx-X.Y.Z" directory names for descending sort.
func versionKey(path string) string {
	base := filepath.Base(filepath.Dir(filepath.Dir(path))) // jadx-1.5.6
	ver := strings.TrimPrefix(base, "jadx-")
	parts := strings.Split(ver, ".")
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	return strings.Join(parts, ".")
}

func classifyJavaJadx(abs string) (toolSpec, error) {
	ts := toolSpec{name: "jadx-java", path: abs, rssAccurate: true}
	if strings.HasSuffix(strings.ToLower(abs), ".jar") {
		ts.mode = "jar"
		return ts, nil
	}
	if filepath.Base(filepath.Dir(abs)) == "bin" {
		libDir := filepath.Join(filepath.Dir(filepath.Dir(abs)), "lib")
		if _, err := os.Stat(libDir); err == nil {
			ts.mode = "classpath"
			return ts, nil
		}
	}
	ts.mode = "wrapper"
	ts.rssAccurate = false
	return ts, nil
}

func javaJadxVersion(ts toolSpec) (string, error) {
	var cmd *exec.Cmd
	switch ts.mode {
	case "jar":
		cmd = exec.Command("java", "-jar", ts.path, "--version")
	case "classpath":
		cmd = exec.Command("java", "-cp", classpathArg(ts.path), "jadx.cli.JadxCLI", "--version")
	default:
		cmd = exec.Command(ts.path, "--version")
	}
	return firstLine(cmd)
}

// classpathArg returns the "lib/*" wildcard classpath used by the shipped jadx launcher.
func classpathArg(binPath string) string {
	lib := filepath.Join(filepath.Dir(filepath.Dir(binPath)), "lib")
	return lib + string(os.PathSeparator) + "*"
}

// buildCmd assembles the decompiler invocation. A nil log file means the
// child inherits stdout/stderr.
func buildCmd(ts toolSpec, threads, goMemLimit int, javaXmx, apk, outDir string, logFile *os.File) *exec.Cmd {
	var cmd *exec.Cmd
	switch ts.mode {
	case "binary":
		cmd = exec.Command(ts.path,
			"-j", strconv.Itoa(threads),
			"--mem-limit", strconv.Itoa(goMemLimit),
			"-d", outDir, apk)
	case "jar":
		args := append(javaOpts(javaXmx), "-jar", ts.path,
			"-j", strconv.Itoa(threads), "-d", outDir, apk)
		cmd = exec.Command("java", args...)
	case "classpath":
		args := append(javaOpts(javaXmx), "-cp", classpathArg(ts.path), "jadx.cli.JadxCLI",
			"-j", strconv.Itoa(threads), "-d", outDir, apk)
		cmd = exec.Command("java", args...)
	default: // wrapper script
		cmd = exec.Command(ts.path,
			"-j", strconv.Itoa(threads), "-d", outDir, apk)
	}
	if logFile != nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}
	return cmd
}

func javaOpts(javaXmx string) []string {
	// Mirrors the shipped jadx launcher defaults, with the unbounded
	// MaxRAMPercentage replaced by an explicit -Xmx.
	opts := []string{
		"-XX:+IgnoreUnrecognizedVMOptions",
		"-Xms256M",
		"-Xmx" + javaXmx,
		"-XX:ParallelGCThreads=3",
		"-Djdk.util.zip.disableZip64ExtraFieldValidation=true",
		"--enable-native-access=ALL-UNNAMED",
	}
	if extra := strings.TrimSpace(os.Getenv("JADX_GO_JAVA_OPTS")); extra != "" {
		opts = append(opts, strings.Fields(extra)...)
	}
	return opts
}

// runTool starts cmd and waits, enforcing the per-run timeout.
func runTool(cmd *exec.Cmd, timeout time.Duration) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		<-done
		return fmt.Errorf("timed out after %s", timeout)
	}
}

func runMeasured(ts toolSpec, threads, goMemLimit int, javaXmx string, timeout time.Duration, apk, outDir, logFile string, runIdx, wantFiles int) runResult {
	var f *os.File
	if logFile != "" {
		var err error
		f, err = os.Create(logFile)
		if err != nil {
			return runResult{tool: ts.name, run: runIdx, err: fmt.Errorf("create log: %w", err), wantFiles: wantFiles}
		}
		defer f.Close()
	}
	cmd := buildCmd(ts, threads, goMemLimit, javaXmx, apk, outDir, f)
	start := time.Now()
	err := runTool(cmd, timeout)
	wall := time.Since(start)
	if err != nil {
		return runResult{tool: ts.name, run: runIdx, wall: wall, wantFiles: wantFiles, err: err}
	}
	javaFiles, err := countJavaFiles(filepath.Join(outDir, "sources"))
	if err != nil {
		return runResult{tool: ts.name, run: runIdx, wall: wall, wantFiles: wantFiles, err: fmt.Errorf("count output: %w", err)}
	}
	if javaFiles != wantFiles {
		return runResult{tool: ts.name, run: runIdx, wall: wall, javaFiles: javaFiles, wantFiles: wantFiles,
			err: fmt.Errorf("emitted %d .java files, want %d", javaFiles, wantFiles)}
	}
	rss, hasRSS := maxRSSMiB(cmd.ProcessState)
	return runResult{tool: ts.name, run: runIdx, wall: wall, maxRSSMiB: rss, hasRSS: hasRSS, javaFiles: javaFiles, wantFiles: wantFiles}
}

func countJavaFiles(dir string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".java") {
			n++
		}
		return nil
	})
	return n, err
}

func firstLine(cmd *exec.Cmd) (string, error) {
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	if sc.Scan() {
		return strings.TrimSpace(sc.Text()), nil
	}
	return "", fmt.Errorf("empty output")
}

func summarize(runs []runResult) map[string]float64 {
	if len(runs) == 0 {
		return nil
	}
	walls := make([]float64, len(runs))
	rss := make([]float64, 0, len(runs))
	for i, r := range runs {
		walls[i] = r.wall.Seconds()
		if r.hasRSS {
			rss = append(rss, r.maxRSSMiB)
		}
	}
	sort.Float64s(walls)
	out := map[string]float64{
		"median_sec": walls[len(walls)/2],
		"best_sec":   walls[0],
		"worst_sec":  walls[len(walls)-1],
	}
	if len(rss) > 0 {
		sort.Float64s(rss)
		out["median_rss_mib"] = rss[len(rss)/2]
		out["max_rss_mib"] = rss[len(rss)-1]
	}
	return out
}

type machineInfo struct {
	GoOS        string `json:"goos"`
	GoArch      string `json:"goarch"`
	NumCPU      int    `json:"num_cpu"`
	CPUModel    string `json:"cpu_model,omitempty"`
	MemTotalMiB int64  `json:"mem_total_mib,omitempty"`
	Kernel      string `json:"kernel,omitempty"`
	GoVersion   string `json:"go_version"`
	JavaVersion string `json:"java_version"`
}

func collectMachineInfo() machineInfo {
	m := machineInfo{
		GoOS:   runtime.GOOS,
		GoArch: runtime.GOARCH,
		NumCPU: runtime.NumCPU(),
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "model name") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					m.CPUModel = strings.TrimSpace(parts[1])
				}
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
						m.MemTotalMiB = kb / 1024
					}
				}
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		m.Kernel = strings.TrimSpace(string(b))
	}
	if out, err := exec.Command("go", "version").Output(); err == nil {
		m.GoVersion = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("java", "-version").CombinedOutput(); err == nil {
		m.JavaVersion = strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	}
	return m
}

func buildReport(m machineInfo, goTool, javaTool toolSpec, results []sizeResult, threads, goMemLimit int, javaXmx string, runs int) string {
	var b strings.Builder
	b.WriteString("# jadx-go vs Java JADX — synthetic huge-APK benchmark\n\n")
	b.WriteString(fmt.Sprintf("Generated %s on %s/%s.\n\n", time.Now().UTC().Format("2006-01-02"), m.GoOS, m.GoArch))
	b.WriteString("| Field | Value |\n|---|---|\n")
	b.WriteString(fmt.Sprintf("| Machine | %s (%d threads) |\n", orDash(m.CPUModel), m.NumCPU))
	b.WriteString(fmt.Sprintf("| RAM | %d MiB |\n", m.MemTotalMiB))
	b.WriteString(fmt.Sprintf("| Kernel | %s |\n", orDash(m.Kernel)))
	b.WriteString(fmt.Sprintf("| Go | %s |\n", m.GoVersion))
	b.WriteString(fmt.Sprintf("| Java | %s |\n", m.JavaVersion))
	b.WriteString(fmt.Sprintf("| jadx-go | %s |\n", shortVersion(goTool.version)))
	b.WriteString(fmt.Sprintf("| Java JADX | %s |\n", shortVersion(javaTool.version)))
	b.WriteString(fmt.Sprintf("| Threads | -j %d (both tools) |\n", threads))
	b.WriteString(fmt.Sprintf("| jadx-go memory | --mem-limit %d (soft Go heap cap, product default 40) |\n", goMemLimit))
	b.WriteString(fmt.Sprintf("| Java JADX heap | -Xms256M -Xmx%s (shipped launcher defaults, bounded heap) |\n", javaXmx))
	b.WriteString(fmt.Sprintf("| Protocol | %d measured runs per tool per size after one unmeasured warm-up, alternating tool order; median/best reported |\n", runs))
	b.WriteString("\nInput is a generated multi-DEX APK of tiny classes (each class has `<init>`, one branchy loop method, one arithmetic method, and one field-touching method — 4 methods per class). This measures decompiler and emitter throughput on code-shaped bytecode, not a real-app distribution.\n\n")
	b.WriteString("| Classes | Methods | APK | Tool | Median | Best | classes/sec | Peak RSS | Output |\n")
	b.WriteString("|---:|---:|---:|---|---|---:|---:|---:|---:|---|\n")
	for _, r := range results {
		b.WriteString(rowFor(r, "jadx-go", goTool.version, r.goStats))
		b.WriteString(rowFor(r, "jadx-java", javaTool.version, r.javaSt))
	}
	b.WriteString("\n- **Wall clock** = process start→exit, median of measured runs; **classes/sec** uses the median wall time.\n")
	b.WriteString("- **Peak RSS** = median of per-run `rusage.Maxrss` (the JVM process for Java JADX, the Go binary for jadx-go).\n")
	b.WriteString("- **Output** = `.java` files emitted under `<out>/sources`; every measured run must emit exactly one file per class or the harness fails.\n")
	b.WriteString("- The APK stays in the OS page cache after the first run; the unmeasured warm-up run equalizes this for both tools.\n")
	b.WriteString("\nReproduce with:\n\n```bash\n")
	b.WriteString("go run ./bench/cmd/jadxbench\n")
	b.WriteString("# or: JADX_JAVA_BIN=/path/to/jadx-1.5.6/bin/jadx go run ./bench/cmd/jadxbench -sizes 5000,50000\n```\n")
	return b.String()
}

func rowFor(r sizeResult, tool, version string, stats map[string]float64) string {
	if stats == nil {
		return ""
	}
	clsSec := float64(r.classes) / stats["median_sec"]
	rss := "—"
	if v, ok := stats["median_rss_mib"]; ok {
		rss = fmt.Sprintf("%.0f MiB", v)
	}
	return fmt.Sprintf("| %d | %d | %.1f MiB (%d dex) | %s %s | %.2fs | %.2fs | %.0f | %s | %d files |\n",
		r.classes, r.methods, r.apkMiB, r.dexFiles, tool, shortVersion(version),
		stats["median_sec"], stats["best_sec"], clsSec, rss, r.classes)
}

// shortVersion strips the tool-name prefixes that --version prints so the
// report cells don't read "jadx-go jadx-go 0.9.0-preview".
func shortVersion(version string) string {
	version = strings.TrimSpace(version)
	version = strings.TrimPrefix(version, "jadx version: ")
	return strings.TrimPrefix(version, "jadx-go ")
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

type jsonReport struct {
	GeneratedAt string            `json:"generated_at"`
	Machine     machineInfo       `json:"machine"`
	JadxGo      map[string]string `json:"jadx_go"`
	JadxJava    map[string]string `json:"jadx_java"`
	Threads     int               `json:"threads"`
	GoMemLimit  int               `json:"go_mem_limit_mib"`
	JavaXmx     string            `json:"java_xmx"`
	Runs        int               `json:"runs"`
	Sizes       []jsonSize        `json:"sizes"`
}

type jsonSize struct {
	Classes  int                 `json:"classes"`
	Methods  int                 `json:"methods"`
	DexFiles int                 `json:"dex_files"`
	RawMiB   float64             `json:"raw_dex_mib"`
	APKMiB   float64             `json:"apk_mib"`
	Tools    map[string]jsonTool `json:"tools"`
}

type jsonTool struct {
	Version string             `json:"version"`
	Stats   map[string]float64 `json:"stats"`
	Runs    []jsonRun          `json:"runs"`
}

type jsonRun struct {
	WallSec   float64 `json:"wall_sec"`
	MaxRSSMiB float64 `json:"max_rss_mib,omitempty"`
	JavaFiles int     `json:"java_files"`
}

func writeJSON(path string, m machineInfo, goTool, javaTool toolSpec, results []sizeResult, threads, goMemLimit int, javaXmx string, runs int) {
	rep := jsonReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Machine:     m,
		JadxGo:      map[string]string{"version": goTool.version, "path": goTool.path},
		JadxJava:    map[string]string{"version": javaTool.version, "path": javaTool.path, "mode": javaTool.mode},
		Threads:     threads,
		GoMemLimit:  goMemLimit,
		JavaXmx:     javaXmx,
		Runs:        runs,
	}
	for _, r := range results {
		js := jsonSize{
			Classes:  r.classes,
			Methods:  r.methods,
			DexFiles: r.dexFiles,
			RawMiB:   r.rawMiB,
			APKMiB:   r.apkMiB,
			Tools:    map[string]jsonTool{},
		}
		js.Tools["jadx-go"] = jsonToolFor(goTool.version, r.goStats, r.goRuns)
		js.Tools["jadx-java"] = jsonToolFor(javaTool.version, r.javaSt, r.javaRuns)
		rep.Sizes = append(rep.Sizes, js)
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err == nil {
		_ = os.WriteFile(path, b, 0o644)
	}
}

func jsonToolFor(version string, stats map[string]float64, runs []runResult) jsonTool {
	jt := jsonTool{Version: version, Stats: stats}
	for _, r := range runs {
		jr := jsonRun{WallSec: r.wall.Seconds(), JavaFiles: r.javaFiles}
		if r.hasRSS {
			jr.MaxRSSMiB = r.maxRSSMiB
		}
		jt.Runs = append(jt.Runs, jr)
	}
	return jt
}
