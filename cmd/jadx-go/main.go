package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/export"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
	"github.com/skylot/jadx/jadx-go/pkg/jvm"
	"github.com/skylot/jadx/jadx-go/pkg/mcp"
	"github.com/skylot/jadx/jadx-go/pkg/security"
	"github.com/skylot/jadx/jadx-go/pkg/smali"
	"github.com/skylot/jadx/jadx-go/pkg/xref"
)

// Version is the semantic release version of jadx-go (overridable via -ldflags "-X main.Version=...").
var Version = "0.9.0-preview"

func main() {
	var (
		outDir           string
		outDirSrc        string
		outDirRes        string
		threads          int
		memLimitMB       int64
		maxResourceMB    int64
		bestEffort       bool
		clstPath         string
		noClst           bool
		buildClst        string
		clstAPI          int
		deobfOn          bool
		deobfMin         int
		deobfMax         int
		deobfCfgFile     string
		deobfCfgMode     string
		decryptStrings   bool
		mappingsPath     string
		exportGradle     bool
		searchQuery      string
		xrefQuery        string
		maxHits          int
		noRes            bool
		noSrc            bool
		fsCaseSensitive  bool
		singleClass      string
		singleClassOut   string
		singleMethod     string
		cfgTarget        string
		cfgFormat        string
		callGraphTarget  string
		intelFlag        bool
		mcpMode          bool
		showStats        bool
		quiet            bool
		verbose          bool
		showVersion      bool
	)

	flag.StringVar(&outDir, "d", "out", "output directory")
	flag.StringVar(&outDir, "output-dir", "out", "output directory")
	flag.StringVar(&outDirSrc, "ds", "", "output directory for sources")
	flag.StringVar(&outDirSrc, "output-dir-src", "", "output directory for sources")
	flag.StringVar(&outDirRes, "dr", "", "output directory for resources")
	flag.StringVar(&outDirRes, "output-dir-res", "", "output directory for resources")
	flag.IntVar(&threads, "j", 0, "number of worker threads (default: min(GOMAXPROCS, 8))")
	flag.Int64Var(&memLimitMB, "mem-limit", 40, "soft Go runtime heap limit in MiB via debug.SetMemoryLimit (not an OS RSS cap; pair with --max-resource-mb)")
	flag.Int64Var(&maxResourceMB, "max-resource-mb", 0, "hard in-memory cap in MiB for single resources.arsc / binary XML entries (0 = auto-bounded from --mem-limit, up to 16 MiB)")
	flag.BoolVar(&bestEffort, "best-effort", false, "continue past partial entry decode/decompile failures and emit diagnostics (still exits nonzero on partial failure)")
	flag.StringVar(&clstPath, "clst", "", "path to custom JADX core.jcst classpath file (default: embedded Android API 37 core.jcst)")
	flag.BoolVar(&noClst, "no-clst", false, "disable loading embedded Android SDK core.jcst (app hierarchy graph still runs)")
	flag.StringVar(&buildClst, "build-clst", "", "build a JADX v6 .jcst classpath archive from input .jar/.jmod/.class/dir paths")
	flag.IntVar(&clstAPI, "clst-api", 37, "Android API level metadata when building a .jcst archive with --build-clst")
	flag.BoolVar(&deobfOn, "deobf", false, "enable deterministic, hierarchy-aware identifier deobfuscation")
	flag.IntVar(&deobfMin, "deobf-min", 3, "min identifier length before deobfuscation")
	flag.IntVar(&deobfMax, "deobf-max", 64, "max identifier length before deobfuscation")
	flag.StringVar(&deobfCfgFile, "deobf-cfg-file", "", "JADX .jobf mappings file for auto-generated deobf names (default: <input>.jobf)")
	flag.StringVar(&deobfCfgMode, "deobf-cfg-file-mode", "read", "mode for .jobf file: read, read-or-save, overwrite, ignore")
	flag.BoolVar(&decryptStrings, "decrypt-strings", true, "automatically decrypt dynamic string encryption via sandboxed micro-VM")
	flag.StringVar(&mappingsPath, "mappings", "", "optional ProGuard or JADX (.jobf) rename mappings file")
	flag.BoolVar(&exportGradle, "export-gradle", false, "export output as an Android Gradle project")
	flag.BoolVar(&exportGradle, "e", false, "export output as an Android Gradle project (short alias)")
	flag.StringVar(&searchQuery, "search", "", "search classes/methods/fields/strings without writing output")
	flag.StringVar(&xrefQuery, "xref", "", "find cross-references (callers/field/type refs) for a symbol without writing output")
	flag.IntVar(&maxHits, "max-hits", 100, "maximum results for --search or --xref")
	flag.BoolVar(&noRes, "no-res", false, "skip decoding APK resources (resources.arsc, binary XML, assets)")
	flag.BoolVar(&noRes, "r", false, "skip decoding APK resources (short alias)")
	flag.BoolVar(&noSrc, "no-src", false, "skip decompiling classes")
	flag.BoolVar(&noSrc, "s", false, "skip decompiling classes (short alias)")
	flag.BoolVar(&fsCaseSensitive, "fs-case-sensitive", false, "treat output filesystem as case-sensitive (disable _cN collision suffixes)")
	flag.StringVar(&singleClass, "single-class", "", "decompile a single class (full dotted name) to stdout or --single-class-output")
	flag.StringVar(&singleClassOut, "single-class-output", "", "file or directory for --single-class / --single-method output")
	flag.StringVar(&singleMethod, "single-method", "", "decompile a single method (Class.method) to stdout or --single-class-output")
	flag.StringVar(&cfgTarget, "cfg", "", "print control-flow graph for Class.method (no output files written)")
	flag.StringVar(&cfgFormat, "cfg-format", "compact", "CFG output format: compact, mermaid, dot, or json")
	flag.StringVar(&callGraphTarget, "call-graph", "", "print BFS call graph for a class or method symbol (no output files written)")
	flag.BoolVar(&intelFlag, "intel", false, "print executive app intelligence briefing (no output files written)")
	flag.BoolVar(&mcpMode, "mcp", false, "run as a bundled stdio MCP server for AI agents (optional positional target path)")
	flag.BoolVar(&showStats, "stats", true, "print timing and memory/RSS statistics")
	flag.BoolVar(&quiet, "q", false, "suppress progress and statistics output")
	flag.BoolVar(&quiet, "quiet", false, "suppress progress and statistics output")
	flag.BoolVar(&verbose, "v", false, "enable verbose diagnostic warnings")
	flag.BoolVar(&verbose, "verbose", false, "enable verbose diagnostic warnings")
	flag.BoolVar(&showVersion, "version", false, "print jadx-go version and exit")

	// Allow flags after positional inputs (e.g., `jadx-go app.apk -d out --deobf`)
	_ = flag.CommandLine.Parse(reorderFlagsFirst(os.Args[1:], flag.CommandLine))

	if showVersion {
		fmt.Printf("jadx-go %s\n", Version)
		return
	}
	if quiet {
		showStats = false
	}

	if !mcpMode && flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "Usage: jadx-go [options] <input.apk|aab|apkm|apks|xapk|dex|class|jar|aar|smali|smali-dir> [...]\n")
		fmt.Fprintf(os.Stderr, "       jadx-go --mcp [options] [optional-target]\n")
		flag.PrintDefaults()
		os.Exit(1)
	}

	if memLimitMB > 0 {
		debug.SetMemoryLimit(memLimitMB << 20)
		if memLimitMB <= 24 {
			debug.SetGCPercent(50)
		}
	}

	var clspGraph *clsp.Graph
	switch {
	case clstPath != "":
		g, err := clsp.LoadFile(clstPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to load clst %s: %v\n", clstPath, err)
			clspGraph = clsp.NewGraph(64)
		} else {
			clspGraph = g
		}
	case !noClst:
		g, err := clsp.LoadEmbedded()
		if err != nil {
			if verbose {
				fmt.Fprintf(os.Stderr, "warning: failed to load embedded core.jcst: %v\n", err)
			}
			clspGraph = clsp.NewGraph(64)
		} else {
			clspGraph = g
		}
	default:
		clspGraph = clsp.NewGraph(64)
	}

	// Build-clst utility mode
	if buildClst != "" {
		n, err := jvm.BuildCLSTFromJars(buildClst, clstAPI, clstAPI*100, flag.Args())
		if err != nil {
			fmt.Fprintf(os.Stderr, "build-clst error: %v\n", err)
			os.Exit(2)
		}
		if !quiet {
			fmt.Printf("built %s with %d classes (api=%d)\n", buildClst, n, clstAPI)
		}
		return
	}

	// Determine effective .jobf config file path for deobf persistence
	effectiveJOBF := deobfCfgFile
	if effectiveJOBF == "" && flag.NArg() >= 1 {
		firstIn := flag.Arg(0)
		ext := filepath.Ext(firstIn)
		effectiveJOBF = strings.TrimSuffix(firstIn, ext) + ".jobf"
	}

	var renamer *deobf.Renamer
	if deobfOn || mappingsPath != "" || (deobfCfgFile != "" && deobfCfgMode != "ignore" && deobfCfgMode != "overwrite") {
		r, err := deobf.New(deobf.Config{
			Enabled:      deobfOn,
			MinLen:       deobfMin,
			MaxLen:       deobfMax,
			MappingsPath: mappingsPath,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error loading mappings: %v\n", err)
			os.Exit(1)
		}
		if effectiveJOBF != "" && (deobfCfgMode == "read" || deobfCfgMode == "read-or-save") {
			if _, statErr := os.Stat(effectiveJOBF); statErr == nil {
				if err := r.LoadMappingsFile(effectiveJOBF); err != nil {
					fmt.Fprintf(os.Stderr, "warning: failed to load jobf %s: %v\n", effectiveJOBF, err)
				}
			}
		}
		renamer = r
	}

	maxResBytes := effectiveMaxResourceBytes(memLimitMB, maxResourceMB)

	if mcpMode {
		var initial string
		if flag.NArg() >= 1 {
			initial = flag.Arg(0)
		}
		srv, err := mcp.NewServer(mcp.Config{
			InitialTarget:  initial,
			Clsp:           clspGraph,
			Renamer:        renamer,
			DisableDecrypt: !decryptStrings,
			MaxResBytes:    maxResBytes,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp init error: %v\n", err)
			os.Exit(1)
		}
		defer srv.Close()
		if err := srv.ServeStdio(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
			os.Exit(2)
		}
		return
	}

	// 0. Direct CLI single-class / single-method / graph / intelligence shortcuts (reuses MCP engine)
	if singleClass != "" || singleMethod != "" || cfgTarget != "" || callGraphTarget != "" || intelFlag {
		inputPath := flag.Arg(0)
		srv, err := mcp.NewServer(mcp.Config{
			InitialTarget:  inputPath,
			Clsp:           clspGraph,
			Renamer:        renamer,
			DisableDecrypt: !decryptStrings,
			MaxResBytes:    maxResBytes,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error opening %s: %v\n", inputPath, err)
			os.Exit(1)
		}
		defer srv.Close()
		var outText string
		var isErr bool
		switch {
		case intelFlag:
			outText, isErr = srv.CallToolRaw("get_app_intel", map[string]any{})
		case singleClass != "":
			outText, isErr = srv.CallToolRaw("decompile_class", map[string]any{
				"class_name": singleClass,
				"max_chars":  1 << 30,
			})
		case singleMethod != "":
			dot := strings.LastIndexByte(singleMethod, '.')
			if dot <= 0 || dot == len(singleMethod)-1 {
				fmt.Fprintf(os.Stderr, "error: --single-method expects Class.method (e.g. com.example.App.main)\n")
				os.Exit(1)
			}
			outText, isErr = srv.CallToolRaw("decompile_method", map[string]any{
				"class_name":  singleMethod[:dot],
				"method_name": singleMethod[dot+1:],
				"max_chars":   1 << 30,
			})
		case cfgTarget != "":
			dot := strings.LastIndexByte(cfgTarget, '.')
			if dot <= 0 || dot == len(cfgTarget)-1 {
				fmt.Fprintf(os.Stderr, "error: --cfg expects Class.method (e.g. com.example.App.main)\n")
				os.Exit(1)
			}
			outText, isErr = srv.CallToolRaw("get_method_cfg", map[string]any{
				"class_name":  cfgTarget[:dot],
				"method_name": cfgTarget[dot+1:],
				"format":      cfgFormat,
				"deobf":       true,
			})
		case callGraphTarget != "":
			outText, isErr = srv.CallToolRaw("get_call_graph", map[string]any{
				"symbol": callGraphTarget,
				"format": cfgFormat,
			})
		}
		if isErr {
			fmt.Fprintf(os.Stderr, "error: %s\n", outText)
			os.Exit(2)
		}
		if singleClassOut != "" && (singleClass != "" || singleMethod != "") {
			dest := singleClassOut
			if fi, serr := os.Stat(dest); (serr == nil && fi.IsDir()) || strings.HasSuffix(dest, string(os.PathSeparator)) {
				name := singleClass
				if name == "" {
					name = singleMethod
				}
				dest = filepath.Join(dest, security.SanitizeRelPath(name)+".java")
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "error creating output dir: %v\n", err)
				os.Exit(2)
			}
			if err := os.WriteFile(dest, []byte(outText), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "error writing %s: %v\n", dest, err)
				os.Exit(2)
			}
			return
		}
		fmt.Println(outText)
		return
	}

	// Process one or more positional input files
	for _, inputPath := range flag.Args() {
		start := time.Now()
		if err := processInput(inputPath, runConfig{
			outDir:          outDir,
			outDirSrc:       outDirSrc,
			outDirRes:       outDirRes,
			threads:         threads,
			clspGraph:       clspGraph,
			renamer:         renamer,
			decryptStrings:  decryptStrings,
			exportGradle:    exportGradle,
			searchQuery:     searchQuery,
			xrefQuery:       xrefQuery,
			maxHits:         maxHits,
			noRes:           noRes,
			noSrc:           noSrc,
			fsCaseSensitive: fsCaseSensitive,
			bestEffort:      bestEffort,
			maxResBytes:     maxResBytes,
			showStats:       showStats,
			verbose:         verbose,
		}, start); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", inputPath, err)
			os.Exit(2)
		}
	}

	// Persist auto-generated .jobf mappings when requested
	if renamer != nil && effectiveJOBF != "" && (deobfCfgMode == "overwrite" || deobfCfgMode == "read-or-save") {
		shouldSave := deobfCfgMode == "overwrite"
		if deobfCfgMode == "read-or-save" {
			if _, err := os.Stat(effectiveJOBF); os.IsNotExist(err) {
				shouldSave = true
			}
		}
		if shouldSave {
			if err := renamer.SaveJOBF(effectiveJOBF); err != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to save jobf %s: %v\n", effectiveJOBF, err)
			}
		}
	}
}

type runConfig struct {
	outDir          string
	outDirSrc       string
	outDirRes       string
	threads         int
	clspGraph       *clsp.Graph
	renamer         *deobf.Renamer
	decryptStrings  bool
	exportGradle    bool
	searchQuery     string
	xrefQuery       string
	maxHits         int
	noRes           bool
	noSrc           bool
	fsCaseSensitive bool
	bestEffort      bool
	maxResBytes     int64
	showStats       bool
	verbose         bool
}

func processInput(inputPath string, cfg runConfig, start time.Time) error {
	srcOut := cfg.outDirSrc
	resOut := cfg.outDirRes
	if cfg.exportGradle {
		if srcOut == "" {
			srcOut = filepath.Join(cfg.outDir, "app", "src", "main", "java")
		}
		if resOut == "" {
			resOut = filepath.Join(cfg.outDir, "app", "src", "main")
		}
	} else {
		if srcOut == "" {
			srcOut = filepath.Join(cfg.outDir, "sources")
		}
		if resOut == "" {
			resOut = filepath.Join(cfg.outDir, "resources")
		}
	}

	// 1. Smali file or directory -> Smali-to-Java translator
	if handled, err := maybeHandleSmaliInput(inputPath, srcOut, cfg, start); handled {
		if err != nil {
			return fmt.Errorf("smali translate error: %w", err)
		}
		return nil
	}

	// 2. JVM .class / .jar / .aar -> JVM bytecode decompiler
	lowerIn := strings.ToLower(inputPath)
	if strings.HasSuffix(lowerIn, ".class") || strings.HasSuffix(lowerIn, ".jar") || strings.HasSuffix(lowerIn, ".aar") {
		st, err := jvm.DecompilePathWithOptions(inputPath, cfg.outDir, jvm.DecompileOptions{
			Clsp:           cfg.clspGraph,
			Renamer:        cfg.renamer,
			DisableDecrypt: !cfg.decryptStrings,
			BestEffort:     cfg.bestEffort,
			MaxResBytes:    cfg.maxResBytes,
			OutDirSrc:      srcOut,
			OutDirRes:      resOut,
		})
		for _, f := range st.Failed {
			fmt.Fprintf(os.Stderr, "error: %s: %s\n", f.Entry, f.Reason)
		}
		if cfg.showStats && (st.Classes > 0 || st.Resources > 0) {
			printMemStats("jadx-go (jvm)", start, 0, int64(st.Classes), st.Resources, st.BytesOut)
		}
		if err != nil {
			return fmt.Errorf("jvm decompile error: %w", err)
		}
		if len(st.Failed) > 0 {
			return fmt.Errorf("jvm decompile completed with %d failed entry/entries (partial output: classes=%d resources=%d)",
				len(st.Failed), st.Classes, st.Resources)
		}
		return nil
	}

	// 3. DEX / APK / AAB / APKM / APKS / XAPK bundle
	bundle, err := dex.OpenInput(inputPath)
	if err != nil {
		return fmt.Errorf("error opening: %w", err)
	}
	defer bundle.Close()
	bundle.BestEffort = cfg.bestEffort

	// Fast streaming search or cross-reference mode (no full decompilation needed)
	if cfg.searchQuery != "" || cfg.xrefQuery != "" {
		var hits []xref.Hit
		if cfg.searchQuery != "" {
			hits, err = xref.SearchBundle(bundle, cfg.searchQuery, cfg.maxHits)
		} else {
			hits, err = xref.FindXRefs(bundle, cfg.xrefQuery, cfg.maxHits)
		}
		rep := bundle.LastReport()
		for _, f := range rep.Failed {
			fmt.Fprintf(os.Stderr, "error: %s: %s\n", f.Entry, f.Reason)
		}
		if err != nil {
			return fmt.Errorf("index query error: %w", err)
		}
		for _, h := range hits {
			fmt.Printf("[%s] %s -> %s\n", h.Kind, h.Location, h.Detail)
		}
		if cfg.showStats {
			printMemStats("jadx-go (index)", start, int64(rep.ProcessedDex), int64(len(hits)), 0, 0)
		}
		if len(rep.Failed) > 0 {
			return fmt.Errorf("index query completed with %d failed DEX/split entry/entries", len(rep.Failed))
		}
		return nil
	}

	// Decode resources.arsc, binary XML, raw res/**, and assets/** (when APK/AAB)
	var resResult ResourceResult
	if bundle.IsZip && !cfg.noRes {
		resResult = extractAPKResources(bundle, resOut, resourceExtractOptions{
			verbose:     cfg.verbose,
			bestEffort:  cfg.bestEffort,
			maxResBytes: cfg.maxResBytes,
		})
		for _, iss := range resResult.Issues {
			fmt.Fprintf(os.Stderr, "resource %s: %s: %s\n", iss.Kind, iss.Entry, iss.Reason)
		}
		for _, fb := range resResult.RawFallbacks {
			fmt.Fprintf(os.Stderr, "warning: %s: %s\n", fb.Entry, fb.Reason)
		}
	}

	if cfg.exportGradle {
		if len(resResult.ManifestBytes) == 0 {
			reason := "decoded AndroidManifest.xml is unavailable"
			if resResult.ManifestRaw {
				reason = "AndroidManifest.xml failed binary XML decoding"
			} else if cfg.noRes {
				reason = "--no-res disabled AndroidManifest.xml extraction"
			}
			if !cfg.bestEffort {
				return fmt.Errorf("gradle export error: %s (pass --best-effort to scaffold with fallback metadata)", reason)
			}
			fmt.Fprintf(os.Stderr, "warning: gradle export using fallback metadata because %s\n", reason)
		}
		if err := export.WriteGradleProject(cfg.outDir, resResult.ManifestBytes); err != nil {
			return fmt.Errorf("gradle export error: %w", err)
		}
	}

	// Stream-decompile all DEX files
	var stats ir.Stats
	var dexErr error
	if !cfg.noSrc {
		var resLookup func(uint32) (string, bool)
		if resResult.Table != nil {
			resLookup = resResult.Table.ResolveJavaR
		}
		stats, dexErr = ir.DecompileBundle(bundle, ir.Options{
			OutDir:          srcOut,
			Threads:         cfg.threads,
			ResLookup:       resLookup,
			Clsp:            cfg.clspGraph,
			Renamer:         cfg.renamer,
			DisableDecrypt:  !cfg.decryptStrings,
			CaseSensitiveFS: cfg.fsCaseSensitive,
		})
	}
	dexReport := bundle.LastReport()
	for _, f := range dexReport.Failed {
		fmt.Fprintf(os.Stderr, "dex error: %s: %s\n", f.Entry, f.Reason)
	}
	if cfg.verbose {
		for _, sk := range dexReport.Skipped {
			fmt.Fprintf(os.Stderr, "dex skipped: %s: %s\n", sk.Entry, sk.Reason)
		}
	}

	if cfg.showStats && (stats.Classes > 0 || resResult.FilesWritten > 0) {
		printMemStats("jadx-go", start, stats.DexFiles, stats.Classes, resResult.FilesWritten, stats.BytesOut)
	}

	if dexErr != nil {
		return fmt.Errorf("decompile error: %w", dexErr)
	}
	if len(dexReport.Failed) > 0 {
		return fmt.Errorf("partial decompilation: %d DEX/split entry failure(s) (processed dex=%d classes=%d)",
			len(dexReport.Failed), dexReport.ProcessedDex, stats.Classes)
	}
	if len(resResult.Issues) > 0 {
		return fmt.Errorf("partial resource extraction: %d resource issue(s) (written=%d)",
			len(resResult.Issues), resResult.FilesWritten)
	}
	if !cfg.noSrc && bundle.HasCodeEntries() && stats.Classes == 0 {
		return fmt.Errorf("no usable classes decompiled from %s (dex entries declared, 0 classes processed)", inputPath)
	}
	if stats.Classes == 0 && resResult.FilesWritten == 0 {
		return fmt.Errorf("no usable classes or resources produced from %s", inputPath)
	}
	return nil
}

// reorderFlagsFirst moves CLI flags (and their values) ahead of positional arguments so both
// `jadx-go -d out app.apk` and `jadx-go app.apk -d out` work with Go's standard flag package.
func reorderFlagsFirst(args []string, fs *flag.FlagSet) []string {
	flags := make([]string, 0, len(args))
	pos := make([]string, 0, 4)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		if strings.Contains(a, "=") {
			continue
		}
		name := strings.TrimLeft(a, "-")
		if f := fs.Lookup(name); f != nil {
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		}
	}
	return append(flags, pos...)
}

func printMemStats(prefix string, start time.Time, dexFiles, classes int64, resCount int, bytesOut int64) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	vmRSS, vmHWM := readLinuxRSSKB()
	fmt.Printf("%s done in %v | dex=%d classes=%d resources=%d bytesOut=%d\n",
		prefix, time.Since(start).Round(time.Millisecond), dexFiles, classes, resCount, bytesOut)
	if vmRSS > 0 || vmHWM > 0 {
		fmt.Printf("memory: HeapAlloc=%.1f MiB HeapInuse=%.1f MiB Sys=%.1f MiB | OS VmRSS=%.1f MiB Peak(VmHWM)=%.1f MiB\n",
			float64(ms.HeapAlloc)/(1<<20), float64(ms.HeapInuse)/(1<<20), float64(ms.Sys)/(1<<20),
			float64(vmRSS)/1024.0, float64(vmHWM)/1024.0)
	} else {
		fmt.Printf("memory: HeapAlloc=%.1f MiB HeapInuse=%.1f MiB Sys=%.1f MiB\n",
			float64(ms.HeapAlloc)/(1<<20), float64(ms.HeapInuse)/(1<<20), float64(ms.Sys)/(1<<20))
	}
}

func maybeHandleSmaliInput(inputPath, srcOut string, cfg runConfig, start time.Time) (bool, error) {
	fi, err := os.Stat(inputPath)
	if err != nil {
		return false, nil
	}
	var smaliFiles []string
	if fi.IsDir() {
		_ = filepath.WalkDir(inputPath, func(p string, d os.DirEntry, werr error) error {
			if werr == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".smali") {
				smaliFiles = append(smaliFiles, p)
			}
			return nil
		})
		if len(smaliFiles) == 0 {
			return false, nil
		}
	} else if strings.HasSuffix(strings.ToLower(inputPath), ".smali") {
		smaliFiles = []string{inputPath}
	} else {
		return false, nil
	}

	var bytesOut int64
	tOpts := smali.TranslateOptions{
		Clsp:           cfg.clspGraph,
		Renamer:        cfg.renamer,
		DisableDecrypt: !cfg.decryptStrings,
	}
	for _, sf := range smaliFiles {
		clsDesc, code, err := smali.TranslateFileWithOptions(sf, tOpts)
		if err != nil {
			return true, fmt.Errorf("%s: %w", sf, err)
		}
		relPath := security.SanitizeRelPath(ir.ClassDescToFilePath(clsDesc))
		dest, err := security.SafeJoin(srcOut, relPath)
		if err != nil {
			return true, err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return true, err
		}
		if err := os.WriteFile(dest, code, 0o644); err != nil {
			return true, err
		}
		bytesOut += int64(len(code))
	}
	if cfg.showStats {
		printMemStats("jadx-go (smali)", start, 0, int64(len(smaliFiles)), 0, bytesOut)
	}
	return true, nil
}

func readLinuxRSSKB() (rssKB int64, hwmKB int64) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				rssKB, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		} else if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				hwmKB, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		}
	}
	return rssKB, hwmKB
}
