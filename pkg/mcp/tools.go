package mcp

import (
	"bytes"
	"container/heap"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/axml"
	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
	"github.com/skylot/jadx/jadx-go/pkg/jvm"
	"github.com/skylot/jadx/jadx-go/pkg/security"
	"github.com/skylot/jadx/jadx-go/pkg/smali"
	"github.com/skylot/jadx/jadx-go/pkg/xref"
)

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "load_target",
			"description": "[Targets: dex, jvm, smali] Open and inspect an Android APK/AAB/APKM/APKS/XAPK/DEX, JVM .class/.jar/.aar, or Smali file/dir. Returns compact metadata, supported_tools, and any partial/resource warnings.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":            map[string]any{"type": "string", "description": "Path to target file or Smali directory"},
					"deobf":           map[string]any{"type": "boolean", "description": "Enable automatic identifier deobfuscation"},
					"decrypt_strings": map[string]any{"type": "boolean", "description": "Enable sandboxed micro-VM dynamic string decryption (default true)"},
				},
				"required": []string{"path"},
			},
		},
		{
			"name":        "get_manifest",
			"description": "[Targets: dex (APK/AAB)] Read decoded AndroidManifest.xml. Use summary_only=true for a compact JSON overview of package, SDKs, permissions, and exported components.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":         map[string]any{"type": "string", "description": "Optional target path if not preloaded"},
					"summary_only": map[string]any{"type": "boolean", "description": "Return compact structured summary instead of full XML (default true)"},
					"max_chars":    map[string]any{"type": "integer", "description": "Max response characters to return (default 24000)"},
				},
			},
		},
		{
			"name":        "list_packages",
			"description": "[Targets: dex, jvm, smali] List packages with class counts and offset/limit pagination.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":   map[string]any{"type": "string"},
					"prefix": map[string]any{"type": "string", "description": "Optional package prefix filter"},
					"offset": map[string]any{"type": "integer"},
					"limit":  map[string]any{"type": "integer", "description": "Max packages to return (default 100)"},
				},
			},
		},
		{
			"name":        "list_classes",
			"description": "[Targets: dex, jvm, smali] List classes filtered by package or substring with bounded-memory selection and offset/limit pagination.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string"},
					"package": map[string]any{"type": "string", "description": "Optional package prefix"},
					"query":   map[string]any{"type": "string", "description": "Case-insensitive substring match"},
					"offset":  map[string]any{"type": "integer"},
					"limit":   map[string]any{"type": "integer", "description": "Max classes to return (default 100)"},
				},
			},
		},
		{
			"name":        "get_class_outline",
			"description": "[Targets: dex, jvm, smali] Return a compact skeleton of a class (superclass, interfaces, fields, method signatures/descriptors, inner classes) WITHOUT method bodies.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"class_name": map[string]any{"type": "string", "description": "Full class name (com.foo.Bar), descriptor (Lcom/foo/Bar;), or unique simple name"},
				},
				"required": []string{"class_name"},
			},
		},
		{
			"name":        "decompile_class",
			"description": "[Targets: dex, jvm, smali] Decompile a single class (including nested inner classes for DEX) with automatic string decryption and control-flow deobfuscation.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"class_name": map[string]any{"type": "string"},
					"line_start": map[string]any{"type": "integer", "description": "Optional 1-indexed start line"},
					"line_end":   map[string]any{"type": "integer", "description": "Optional 1-indexed end line"},
					"max_chars":  map[string]any{"type": "integer", "description": "Max response characters (default 24000)"},
				},
				"required": []string{"class_name"},
			},
		},
		{
			"name":        "decompile_method",
			"description": "[Targets: dex, jvm, smali] Decompile a single method directly via method-level IR/codegen without emitting unrelated methods in the class. Supports exact overload selection via `signature`.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"class_name":  map[string]any{"type": "string"},
					"method_name": map[string]any{"type": "string", "description": "Method name, <init>, <clinit>, class simple name, or inline Class/method(params)"},
					"param_count": map[string]any{"type": "integer", "description": "Optional parameter count to disambiguate overloads"},
					"signature":   map[string]any{"type": "string", "description": "Optional DEX descriptor (e.g. '(Ljava/lang/String;I)V') or Java param types (e.g. 'String, int')"},
					"max_chars":   map[string]any{"type": "integer"},
				},
				"required": []string{"class_name", "method_name"},
			},
		},
		{
			"name":        "search",
			"description": "[Targets: dex] Fast streaming search across classes, methods, fields, and strings with zero full decompilation.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string"},
					"query":    map[string]any{"type": "string", "description": "Case-insensitive substring"},
					"kind":     map[string]any{"type": "string", "enum": []string{"all", "class", "method", "field", "string"}, "description": "Filter result kind (default all)"},
					"max_hits": map[string]any{"type": "integer", "description": "Max matches (default 50)"},
				},
				"required": []string{"query"},
			},
		},
		{
			"name":        "find_xrefs",
			"description": "[Targets: dex] Find streaming bytecode cross-references (method callers, field accesses, type references) for a symbol.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string"},
					"symbol":   map[string]any{"type": "string", "description": "Class, method, or field substring"},
					"max_hits": map[string]any{"type": "integer", "description": "Max references (default 50)"},
				},
				"required": []string{"symbol"},
			},
		},
		{
			"name":        "list_resources",
			"description": "[Targets: dex (APK/AAB)] List APK resource files matching an optional substring filter with offset/limit pagination.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":   map[string]any{"type": "string"},
					"query":  map[string]any{"type": "string"},
					"offset": map[string]any{"type": "integer", "description": "Pagination offset (default 0)"},
					"limit":  map[string]any{"type": "integer", "description": "Max entries (default 100)"},
				},
			},
		},
		{
			"name":        "get_resource",
			"description": "[Targets: dex (APK/AAB)] Decode a binary XML resource file (enforcing in-memory size caps) OR resolve an Android resource ID (e.g. 0x7f0b001c).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string"},
					"name":      map[string]any{"type": "string", "description": "ZIP resource path (e.g. res/layout/main.xml)"},
					"res_id":    map[string]any{"type": "string", "description": "Hex or decimal resource ID (e.g. 0x7f080001)"},
					"max_chars": map[string]any{"type": "integer", "description": "Max response characters (limits output text; internal entry read cap is enforced separately)"},
				},
			},
		},
		{
			"name":        "security_scan",
			"description": "[Targets: dex] Static heuristic triage scanner reporting manifest flags, URLs, potential secrets, and API references with evidence locations, confidence labels, and scope limits.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":             map[string]any{"type": "string"},
					"max_per_category": map[string]any{"type": "integer", "description": "Max items per category (default 25)"},
				},
			},
		},
		{
			"name":        "get_app_intel",
			"description": "[Targets: dex] Single-call static heuristic triage briefing: manifest identity, entry points, obfuscation signals, package-prefix SDK fingerprints, native .so libs, and weighted hotspot leads.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "get_method_cfg",
			"description": "[Targets: dex] Ultra-fast Control-Flow Graph (CFG) mapper directly from Dalvik bytecode. Supports json, mermaid, dot, or compact format and optional `signature` overload selection.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"class_name":  map[string]any{"type": "string"},
					"method_name": map[string]any{"type": "string"},
					"param_count": map[string]any{"type": "integer", "description": "Optional param count to disambiguate overloads"},
					"signature":   map[string]any{"type": "string", "description": "Optional DEX descriptor or Java param types"},
					"deobf":       map[string]any{"type": "boolean", "description": "Run CFF/MBA/opaque-predicate cleanup before emitting CFG (default true)"},
					"format":      map[string]any{"type": "string", "enum": []string{"json", "mermaid", "dot", "compact"}, "description": "Output format (default json)"},
					"max_chars":   map[string]any{"type": "integer"},
				},
				"required": []string{"class_name", "method_name"},
			},
		},
		{
			"name":        "get_call_graph",
			"description": "[Targets: dex] Bounded streaming BFS direct-bytecode-invoke call graph keyed by full method prototype (Class.method(Params):Ret). Reports exact/substring seed resolution, truncation metadata, and known dynamic omissions.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"symbol":     map[string]any{"type": "string", "description": "Seed class, Class.method, or Class.method(params)"},
					"match_mode": map[string]any{"type": "string", "enum": []string{"auto", "exact", "substring"}, "description": "Seed matching strategy (default auto: exact first, substring fallback)"},
					"direction":  map[string]any{"type": "string", "enum": []string{"callees", "callers", "both"}, "description": "Traversal direction (default both)"},
					"depth":      map[string]any{"type": "integer", "description": "Max BFS depth 1..4 (default 2)"},
					"max_nodes":  map[string]any{"type": "integer", "description": "Max graph nodes (default 60)"},
					"format":     map[string]any{"type": "string", "enum": []string{"json", "mermaid"}, "description": "Output format (default json)"},
				},
				"required": []string{"symbol"},
			},
		},
		{
			"name":        "find_strings_in_class",
			"description": "[Targets: dex] Extract literal and micro-VM decrypted strings inside a class (or single method) with method and PC attribution.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"class_name":  map[string]any{"type": "string"},
					"method_name": map[string]any{"type": "string", "description": "Optional method filter"},
				},
				"required": []string{"class_name"},
			},
		},
		{
			"name":        "get_method_smali",
			"description": "[Targets: dex] Fast Dalvik bytecode disassembly for a method with resolved string, method, field, type, branch target, and try/catch metadata.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"class_name":  map[string]any{"type": "string"},
					"method_name": map[string]any{"type": "string"},
					"param_count": map[string]any{"type": "integer"},
					"signature":   map[string]any{"type": "string", "description": "Optional DEX descriptor or Java param types"},
					"max_chars":   map[string]any{"type": "integer"},
				},
				"required": []string{"class_name", "method_name"},
			},
		},
		{
			"name":        "list_native_libs",
			"description": "[Targets: dex] List embedded native .so libraries by ABI with sizes plus declared Java native methods.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
			},
		},
	}
}

// stringMaxHeap keeps only the lexicographically smallest K strings in memory (root is largest).
type stringMaxHeap []string

func (h stringMaxHeap) Len() int           { return len(h) }
func (h stringMaxHeap) Less(i, j int) bool { return h[i] > h[j] }
func (h stringMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *stringMaxHeap) Push(x any)        { *h = append(*h, x.(string)) }
func (h *stringMaxHeap) Pop() any {
	old := *h
	n := len(old)
	v := old[n-1]
	*h = old[:n-1]
	return v
}

type boundedTopK struct {
	capK  int
	total int
	h     stringMaxHeap
}

func newBoundedTopK(k int) *boundedTopK {
	if k < 0 {
		k = 0
	}
	return &boundedTopK{capK: k}
}

func (b *boundedTopK) add(s string) {
	b.total++
	if b.capK == 0 {
		return
	}
	if len(b.h) < b.capK {
		heap.Push(&b.h, s)
	} else if s < b.h[0] {
		b.h[0] = s
		heap.Fix(&b.h, 0)
	}
}

func (b *boundedTopK) page(offset, limit int) (items []string, start, end int) {
	if offset < 0 {
		offset = 0
	}
	start = min(offset, b.total)
	end = min(start+limit, b.total)
	if len(b.h) == 0 || start >= end {
		return []string{}, start, end
	}
	sorted := append([]string(nil), b.h...)
	sort.Strings(sorted)
	if start >= len(sorted) {
		return []string{}, start, end
	}
	hi := min(end, len(sorted))
	return sorted[start:hi], start, end
}

func (s *Server) callTool(name string, rawArgs json.RawMessage) (string, bool) {
	switch name {
	case "load_target":
		var a struct {
			Path           string `json:"path"`
			Deobf          *bool  `json:"deobf"`
			DecryptStrings *bool  `json:"decrypt_strings"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Path == "" {
			return "invalid arguments: `path` is required", true
		}
		res, err := s.openTarget(a.Path, a.Deobf, a.DecryptStrings)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(res)

	case "get_manifest":
		var a struct {
			Path        string `json:"path"`
			SummaryOnly *bool  `json:"summary_only"`
			MaxChars    int    `json:"max_chars"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		s.mu.Lock()
		kind := s.targetKind
		mf := s.manifestXML
		s.mu.Unlock()
		if kind != "dex" {
			return unsupportedTargetErr("get_manifest", kind, "dex"), true
		}
		if len(mf) == 0 {
			return "no AndroidManifest.xml found in target", true
		}
		summaryOnly := true
		if a.SummaryOnly != nil {
			summaryOnly = *a.SummaryOnly
		}
		if summaryOnly {
			return toJSON(summarizeManifest(mf))
		}
		txt, _ := truncateText(string(mf), a.MaxChars)
		return txt, false

	case "list_packages":
		var a struct {
			Path   string `json:"path"`
			Prefix string `json:"prefix"`
			Offset int    `json:"offset"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		if a.Limit <= 0 {
			a.Limit = defaultLimit
		}
		s.mu.Lock()
		kind := s.targetKind
		tPath := s.targetPath
		b := s.bundle
		s.mu.Unlock()

		counts := map[string]int{}
		addClass := func(javaName string) {
			pkg := "(default)"
			if dot := strings.LastIndexByte(javaName, '.'); dot >= 0 {
				pkg = javaName[:dot]
			}
			if a.Prefix != "" && !strings.HasPrefix(pkg, a.Prefix) {
				return
			}
			counts[pkg]++
		}

		switch kind {
		case "jvm":
			classes, err := jvm.ListClassesInTarget(tPath)
			if err != nil {
				return err.Error(), true
			}
			for _, c := range classes {
				addClass(c)
			}
		case "smali":
			entries, err := smali.ListClassesInTarget(tPath)
			if err != nil {
				return err.Error(), true
			}
			for _, e := range entries {
				addClass(e.ClassName)
			}
		case "dex":
			if b == nil {
				return unsupportedTargetErr("list_packages", kind, "dex", "jvm", "smali"), true
			}
			if err := b.ForEachDex(func(_ int, df *dex.File) error {
				for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
					addClass(dex.DescriptorToJava(df.TypeDescriptor(df.ClassDefAt(i).ClassIdx)))
				}
				df.ResetCache()
				return nil
			}); err != nil {
				return err.Error(), true
			}
		default:
			return unsupportedTargetErr("list_packages", kind, "dex", "jvm", "smali"), true
		}

		keys := make([]string, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		total := len(keys)
		start := min(max(a.Offset, 0), total)
		end := min(start+a.Limit, total)
		items := make([]map[string]any, 0, end-start)
		for _, k := range keys[start:end] {
			items = append(items, map[string]any{"package": k, "classes": counts[k]})
		}
		res := map[string]any{
			"total":       total,
			"offset":      start,
			"truncated":   end < total,
			"next_offset": end,
			"packages":    items,
		}
		s.attachPartialMetadata(res)
		return toJSON(res)

	case "list_classes":
		var a struct {
			Path    string `json:"path"`
			Package string `json:"package"`
			Query   string `json:"query"`
			Offset  int    `json:"offset"`
			Limit   int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		if a.Limit <= 0 {
			a.Limit = defaultLimit
		}
		if a.Offset < 0 {
			a.Offset = 0
		}
		s.mu.Lock()
		kind := s.targetKind
		tPath := s.targetPath
		b := s.bundle
		s.mu.Unlock()

		lq := strings.ToLower(a.Query)
		// Bounded top-K selection: keeps at most (offset + limit) strings in memory during scan!
		topK := newBoundedTopK(a.Offset + a.Limit)
		consider := func(javaName string) {
			if a.Package != "" && !strings.HasPrefix(javaName, a.Package) {
				return
			}
			if lq != "" && !strings.Contains(strings.ToLower(javaName), lq) {
				return
			}
			topK.add(javaName)
		}

		switch kind {
		case "jvm":
			classes, err := jvm.ListClassesInTarget(tPath)
			if err != nil {
				return err.Error(), true
			}
			for _, c := range classes {
				consider(c)
			}
		case "smali":
			entries, err := smali.ListClassesInTarget(tPath)
			if err != nil {
				return err.Error(), true
			}
			for _, e := range entries {
				consider(e.ClassName)
			}
		case "dex":
			if b == nil {
				return unsupportedTargetErr("list_classes", kind, "dex", "jvm", "smali"), true
			}
			if err := b.ForEachDex(func(_ int, df *dex.File) error {
				for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
					consider(dex.DescriptorToJava(df.TypeDescriptor(df.ClassDefAt(i).ClassIdx)))
				}
				df.ResetCache()
				return nil
			}); err != nil {
				return err.Error(), true
			}
		default:
			return unsupportedTargetErr("list_classes", kind, "dex", "jvm", "smali"), true
		}

		page, start, end := topK.page(a.Offset, a.Limit)
		res := map[string]any{
			"total":       topK.total,
			"offset":      start,
			"truncated":   end < topK.total,
			"next_offset": end,
			"classes":     page,
		}
		s.attachPartialMetadata(res)
		return toJSON(res)

	case "get_class_outline":
		var a struct {
			Path      string `json:"path"`
			ClassName string `json:"class_name"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.ClassName == "" {
			return "invalid arguments: `class_name` is required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		outline, err := s.buildClassOutline(a.ClassName)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(outline)

	case "decompile_class":
		var a struct {
			Path      string `json:"path"`
			ClassName string `json:"class_name"`
			LineStart int    `json:"line_start"`
			LineEnd   int    `json:"line_end"`
			MaxChars  int    `json:"max_chars"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.ClassName == "" {
			return "invalid arguments: `class_name` is required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		s.mu.Lock()
		kind := s.targetKind
		tPath := s.targetPath
		clspG := s.cfg.Clsp
		s.mu.Unlock()
		if kind == "smali" {
			return s.decompileSmaliTarget(tPath, a.ClassName, a.LineStart, a.LineEnd, a.MaxChars)
		}
		if kind == "jvm" {
			return s.decompileJVMTarget(tPath, a.ClassName, clspG, a.LineStart, a.LineEnd, a.MaxChars)
		}
		_, src, err := s.decompileOneClass(a.ClassName)
		if err != nil {
			return err.Error(), true
		}
		if a.LineStart > 0 || a.LineEnd > 0 {
			sliced, total := sliceLines(src, a.LineStart, a.LineEnd)
			src = fmt.Sprintf("// total_lines=%d\n%s", total, sliced)
		}
		out, _ := truncateText(src, a.MaxChars)
		return out, false

	case "decompile_method":
		var a struct {
			Path       string `json:"path"`
			ClassName  string `json:"class_name"`
			MethodName string `json:"method_name"`
			ParamCount *int   `json:"param_count"`
			Signature  string `json:"signature"`
			MaxChars   int    `json:"max_chars"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.ClassName == "" || a.MethodName == "" {
			return "invalid arguments: `class_name` and `method_name` are required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		pc := -1
		if a.ParamCount != nil {
			pc = *a.ParamCount
		}
		mSrc, err := s.decompileOneMethod(a.ClassName, a.MethodName, pc, a.Signature)
		if err != nil {
			return err.Error(), true
		}
		out, _ := truncateText(mSrc, a.MaxChars)
		return out, false

	case "search":
		var a struct {
			Path    string `json:"path"`
			Query   string `json:"query"`
			Kind    string `json:"kind"`
			MaxHits int    `json:"max_hits"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Query == "" {
			return "invalid arguments: `query` is required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		if a.MaxHits <= 0 {
			a.MaxHits = 50
		}
		s.mu.Lock()
		b := s.bundle
		kind := s.targetKind
		s.mu.Unlock()
		if b == nil {
			return unsupportedTargetErr("search", kind, "dex"), true
		}
		scanCap := a.MaxHits
		if a.Kind != "" && a.Kind != "all" {
			scanCap = a.MaxHits * 20
			if scanCap > 5000 {
				scanCap = 5000
			}
		}
		hits, err := xref.SearchBundle(b, a.Query, scanCap)
		if err != nil {
			return err.Error(), true
		}
		filtered := make([]xref.Hit, 0)
		for _, h := range hits {
			if a.Kind == "" || a.Kind == "all" || h.Kind == a.Kind {
				filtered = append(filtered, h)
				if len(filtered) >= a.MaxHits {
					break
				}
			}
		}
		res := map[string]any{"count": len(filtered), "hits": filtered}
		s.attachPartialMetadata(res)
		return toJSON(res)

	case "find_xrefs":
		var a struct {
			Path    string `json:"path"`
			Symbol  string `json:"symbol"`
			MaxHits int    `json:"max_hits"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Symbol == "" {
			return "invalid arguments: `symbol` is required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		if a.MaxHits <= 0 {
			a.MaxHits = 50
		}
		s.mu.Lock()
		b := s.bundle
		kind := s.targetKind
		s.mu.Unlock()
		if b == nil {
			return unsupportedTargetErr("find_xrefs", kind, "dex"), true
		}
		hits, err := xref.FindXRefs(b, a.Symbol, a.MaxHits)
		if err != nil {
			return err.Error(), true
		}
		if hits == nil {
			hits = []xref.Hit{}
		}
		res := map[string]any{"count": len(hits), "hits": hits}
		s.attachPartialMetadata(res)
		return toJSON(res)

	case "list_resources":
		var a struct {
			Path   string `json:"path"`
			Query  string `json:"query"`
			Offset int    `json:"offset"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		if a.Limit <= 0 {
			a.Limit = defaultLimit
		}
		if a.Offset < 0 {
			a.Offset = 0
		}
		s.mu.Lock()
		b := s.bundle
		kind := s.targetKind
		s.mu.Unlock()
		if kind != "dex" {
			return unsupportedTargetErr("list_resources", kind, "dex"), true
		}
		if b == nil || !b.IsZip {
			return "no zip resources available in target", true
		}
		lq := strings.ToLower(a.Query)
		topK := newBoundedTopK(a.Offset + a.Limit)
		for _, zf := range b.ZipFiles() {
			if zf.FileInfo().IsDir() {
				continue
			}
			if !strings.HasPrefix(zf.Name, "res/") && !strings.HasPrefix(zf.Name, "base/res/") && zf.Name != "AndroidManifest.xml" && zf.Name != "resources.arsc" {
				continue
			}
			if lq != "" && !strings.Contains(strings.ToLower(zf.Name), lq) {
				continue
			}
			topK.add(zf.Name)
		}
		page, start, end := topK.page(a.Offset, a.Limit)
		res := map[string]any{
			"total":       topK.total,
			"offset":      start,
			"limit":       a.Limit,
			"truncated":   end < topK.total,
			"next_offset": end,
			"resources":   page,
		}
		s.attachPartialMetadata(res)
		return toJSON(res)

	case "get_resource":
		var a struct {
			Path     string `json:"path"`
			Name     string `json:"name"`
			ResID    string `json:"res_id"`
			MaxChars int    `json:"max_chars"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		s.mu.Lock()
		b := s.bundle
		rt := s.resTable
		kind := s.targetKind
		maxRes := s.maxResBytes()
		s.mu.Unlock()
		if kind != "dex" {
			return unsupportedTargetErr("get_resource", kind, "dex"), true
		}
		if a.ResID != "" {
			if rt == nil {
				return "no resources.arsc loaded in target", true
			}
			id, ok := parseResID(a.ResID)
			if !ok {
				return "invalid res_id: " + a.ResID, true
			}
			rname, found := rt.ResolveJavaR(id)
			if !found {
				return fmt.Sprintf("resource id 0x%08x not found", id), true
			}
			return toJSON(map[string]any{"res_id": fmt.Sprintf("0x%08x", id), "name": rname})
		}
		if a.Name == "" || b == nil || !b.IsZip {
			return "provide `name` (for XML resource) or `res_id` (e.g. 0x7f080001)", true
		}
		zf := b.FindZipEntry(a.Name)
		if zf == nil {
			return "resource not found: " + a.Name, true
		}
		raw, oversized, err := security.ReadBoundedZipEntry(zf, maxRes)
		if err != nil {
			if oversized {
				return fmt.Sprintf("oversized resource %q: %v", a.Name, err), true
			}
			return err.Error(), true
		}
		decoded := raw
		if len(raw) >= 4 && raw[0] == 0x03 && raw[1] == 0x00 {
			x, xerr := axml.DecodeBinaryXML(raw, rt)
			if xerr != nil {
				return fmt.Sprintf("failed to decode binary XML %q: %v", a.Name, xerr), true
			}
			decoded = x
		}
		txt, _ := truncateText(string(decoded), a.MaxChars)
		return txt, false

	case "security_scan":
		var a struct {
			Path           string `json:"path"`
			MaxPerCategory int    `json:"max_per_category"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		res, err := s.runSecurityScan(a.MaxPerCategory)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(res)

	case "get_app_intel":
		var a struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		res, err := s.buildAppIntel()
		if err != nil {
			return err.Error(), true
		}
		return toJSON(res)

	case "get_method_cfg":
		var a struct {
			Path       string `json:"path"`
			ClassName  string `json:"class_name"`
			MethodName string `json:"method_name"`
			ParamCount *int   `json:"param_count"`
			Signature  string `json:"signature"`
			Deobf      *bool  `json:"deobf"`
			Format     string `json:"format"`
			MaxChars   int    `json:"max_chars"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.ClassName == "" || a.MethodName == "" {
			return "invalid arguments: `class_name` and `method_name` are required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		pc := -1
		if a.ParamCount != nil {
			pc = *a.ParamCount
		}
		doDeobf := true
		if a.Deobf != nil {
			doDeobf = *a.Deobf
		}
		txt, isErr := s.buildMethodCFG(a.ClassName, a.MethodName, pc, a.Signature, doDeobf, a.Format)
		if isErr {
			return txt, true
		}
		out, _ := truncateText(txt, a.MaxChars)
		return out, false

	case "get_call_graph":
		var a struct {
			Path      string `json:"path"`
			Symbol    string `json:"symbol"`
			MatchMode string `json:"match_mode"`
			Direction string `json:"direction"`
			Depth     int    `json:"depth"`
			MaxNodes  int    `json:"max_nodes"`
			Format    string `json:"format"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.Symbol == "" {
			return "invalid arguments: `symbol` is required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		return s.buildCallGraph(a.Symbol, a.Direction, a.MatchMode, a.Depth, a.MaxNodes, a.Format)

	case "find_strings_in_class":
		var a struct {
			Path       string `json:"path"`
			ClassName  string `json:"class_name"`
			MethodName string `json:"method_name"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.ClassName == "" {
			return "invalid arguments: `class_name` is required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		res, err := s.findStringsInClass(a.ClassName, a.MethodName)
		if err != nil {
			return err.Error(), true
		}
		return toJSON(res)

	case "get_method_smali":
		var a struct {
			Path       string `json:"path"`
			ClassName  string `json:"class_name"`
			MethodName string `json:"method_name"`
			ParamCount *int   `json:"param_count"`
			Signature  string `json:"signature"`
			MaxChars   int    `json:"max_chars"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil || a.ClassName == "" || a.MethodName == "" {
			return "invalid arguments: `class_name` and `method_name` are required", true
		}
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		pc := -1
		if a.ParamCount != nil {
			pc = *a.ParamCount
		}
		txt, isErr := s.disassembleMethod(a.ClassName, a.MethodName, pc, a.Signature)
		if isErr {
			return txt, true
		}
		out, _ := truncateText(txt, a.MaxChars)
		return out, false

	case "list_native_libs":
		var a struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(rawArgs, &a)
		if err := s.ensureTarget(a.Path); err != nil {
			return err.Error(), true
		}
		res, err := s.listNativeLibs()
		if err != nil {
			return err.Error(), true
		}
		return toJSON(res)

	default:
		return "unknown tool: " + name, true
	}
}

func (s *Server) decompileSmaliTarget(path, className string, start, end, maxChars int) (string, bool) {
	cls, err := smali.LoadClassFromTarget(path, className)
	if err != nil {
		return err.Error(), true
	}
	s.mu.Lock()
	clspG := s.cfg.Clsp
	renamer := s.renamer
	s.mu.Unlock()
	_, code, err := smali.TranslateClassWithOptions(cls, smali.TranslateOptions{
		Clsp:    clspG,
		Renamer: renamer,
	})
	if err != nil {
		return err.Error(), true
	}
	src := string(code)
	if start > 0 || end > 0 {
		src, _ = sliceLines(src, start, end)
	}
	out, _ := truncateText(src, maxChars)
	return out, false
}

func (s *Server) decompileJVMTarget(path, className string, clspG *clsp.Graph, start, end, maxChars int) (string, bool) {
	cf, err := jvm.LoadClassFromTarget(path, className, s.maxResBytes())
	if err != nil {
		return err.Error(), true
	}
	s.mu.Lock()
	renamer := s.renamer
	s.mu.Unlock()
	ext := cf.ToExternalClass(clspG)
	cg := ir.ClassCodegen{Clsp: clspG, Renamer: renamer}
	var buf bytes.Buffer
	cg.EmitExternalClass(ext, &buf)
	found := buf.String()
	if start > 0 || end > 0 {
		found, _ = sliceLines(found, start, end)
	}
	out, _ := truncateText(found, maxChars)
	return out, false
}
