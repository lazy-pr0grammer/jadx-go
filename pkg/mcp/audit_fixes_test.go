package mcp

import (
	"archive/zip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/internal/testutil"
)

func writeTestZip(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMCPLoadTargetCorruptAndPartialMetadata(t *testing.T) {
	tmp := t.TempDir()
	helloDex := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	dexBytes, err := os.ReadFile(helloDex)
	if err != nil {
		t.Fatal(err)
	}

	corruptAPK := filepath.Join(tmp, "corrupt.apk")
	writeTestZip(t, corruptAPK, map[string][]byte{"classes.dex": []byte("bad dex")})

	corruptJAR := filepath.Join(tmp, "corrupt.jar")
	writeTestZip(t, corruptJAR, map[string][]byte{"Bad.class": []byte("bad class")})

	mixedAPK := filepath.Join(tmp, "mixed.apk")
	writeTestZip(t, mixedAPK, map[string][]byte{
		"classes.dex":  dexBytes,
		"classes2.dex": []byte("corrupt secondary"),
	})

	srv, err := NewServer(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Corrupt APK returns isError=true
	txt, isErr := srv.CallToolRaw("load_target", map[string]any{"path": corruptAPK})
	if !isErr {
		t.Fatalf("expected load_target on corrupt.apk to return isError=true, got: %s", txt)
	}

	// 2. Corrupt JAR returns isError=true
	txt, isErr = srv.CallToolRaw("load_target", map[string]any{"path": corruptJAR})
	if !isErr {
		t.Fatalf("expected load_target on corrupt.jar to return isError=true, got: %s", txt)
	}

	// 3. Mixed APK loads partial metadata and propagates it to list_classes / search
	txt, isErr = srv.CallToolRaw("load_target", map[string]any{"path": mixedAPK})
	if isErr {
		t.Fatalf("expected mixed.apk to load with partial metadata, got error: %s", txt)
	}
	if !strings.Contains(txt, `"partial": true`) || !strings.Contains(txt, `"classes2.dex"`) {
		t.Errorf("expected partial=true and classes2.dex in load_target response:\n%s", txt)
	}

	lcTxt, isErr := srv.CallToolRaw("list_classes", map[string]any{})
	if isErr || !strings.Contains(lcTxt, `"partial": true`) {
		t.Errorf("expected partial metadata propagated to list_classes: isErr=%v txt=%s", isErr, lcTxt)
	}
}

func TestMCPDecompileMethodOverloadsConstructorsAndTargets(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "demo")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	for _, d := range []string{srcDir, clsDir, dexDir} {
		_ = os.MkdirAll(d, 0o755)
	}

	javaSrc := `package demo;
public class Overloads {
    private final String label;
    public Overloads(String s) {
        this.label = "STR:" + s;
    }
    public String format(String s) {
        return "str=" + s + ":" + this.label;
    }
    public String format(Integer n) {
        return "int=" + n + ":" + this.label;
    }
    public String unrelatedHugeHelper() {
        return "UNRELATED_SENTINEL_MARKER";
    }
    public static class Nested {
        public int bump(int x) { return x + 41; }
    }
}
`
	jp := filepath.Join(srcDir, "Overloads.java")
	_ = os.WriteFile(jp, []byte(javaSrc), 0o644)
	if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	clsFiles := []string{
		filepath.Join(clsDir, "demo", "Overloads.class"),
		filepath.Join(clsDir, "demo", "Overloads$Nested.class"),
	}
	if out, err := exec.Command(d8Path, append([]string{"--min-api", "26", "--output", dexDir}, clsFiles...)...).CombinedOutput(); err != nil {
		t.Fatalf("d8: %v\n%s", err, out)
	}

	// Build a JAR from the same classes to verify JVM target support
	jarPath := filepath.Join(tmp, "overloads.jar")
	c1, _ := os.ReadFile(clsFiles[0])
	c2, _ := os.ReadFile(clsFiles[1])
	writeTestZip(t, jarPath, map[string][]byte{
		"demo/Overloads.class":        c1,
		"demo/Overloads$Nested.class": c2,
	})

	srv, err := NewServer(Config{InitialTarget: filepath.Join(dexDir, "classes.dex")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Equal-arity overload selection via signature on DEX
	strOverload, isErr := srv.CallToolRaw("decompile_method", map[string]any{
		"class_name":  "demo.Overloads",
		"method_name": "format",
		"signature":   "String",
	})
	if isErr || !strings.Contains(strOverload, `"str="`) || strings.Contains(strOverload, `"int="`) || strings.Contains(strOverload, "UNRELATED_SENTINEL_MARKER") {
		t.Fatalf("unexpected String overload output (isErr=%v):\n%s", isErr, strOverload)
	}

	intOverload, isErr := srv.CallToolRaw("decompile_method", map[string]any{
		"class_name":  "demo.Overloads",
		"method_name": "format",
		"signature":   "(Ljava/lang/Integer;)Ljava/lang/String;",
	})
	if isErr || !strings.Contains(intOverload, `"int="`) || strings.Contains(intOverload, `"str="`) {
		t.Fatalf("unexpected Integer overload output (isErr=%v):\n%s", isErr, intOverload)
	}

	// 2. Constructor selection via <init>
	ctorOut, isErr := srv.CallToolRaw("decompile_method", map[string]any{
		"class_name":  "demo.Overloads",
		"method_name": "<init>",
	})
	if isErr || !strings.Contains(ctorOut, `"STR:"`) {
		t.Fatalf("unexpected constructor output (isErr=%v):\n%s", isErr, ctorOut)
	}

	// 3. Nested inner class method
	nestedOut, isErr := srv.CallToolRaw("decompile_method", map[string]any{
		"class_name":  "demo.Overloads$Nested",
		"method_name": "bump",
	})
	if isErr || !strings.Contains(nestedOut, "41") {
		t.Fatalf("unexpected nested class method output (isErr=%v):\n%s", isErr, nestedOut)
	}

	// 4. Same overload selection on JVM .jar target
	if txt, isErr := srv.CallToolRaw("load_target", map[string]any{"path": jarPath}); isErr {
		t.Fatalf("load_target(jar) failed: %s", txt)
	}
	jvmOut, isErr := srv.CallToolRaw("decompile_method", map[string]any{
		"class_name":  "demo.Overloads",
		"method_name": "format",
		"signature":   "Integer",
	})
	if isErr || !strings.Contains(jvmOut, `"int="`) || strings.Contains(jvmOut, "UNRELATED_SENTINEL_MARKER") {
		t.Fatalf("unexpected JVM decompile_method output (isErr=%v):\n%s", isErr, jvmOut)
	}

	// 5. Smali target decompile_method
	smaliPath := filepath.Join("..", "..", "testdata", "fixtures", "HelloWorld.smali")
	if txt, isErr := srv.CallToolRaw("load_target", map[string]any{"path": smaliPath}); isErr {
		t.Fatalf("load_target(smali) failed: %s", txt)
	}
	smaliOut, isErr := srv.CallToolRaw("decompile_method", map[string]any{
		"class_name":  "smali.HelloWorld",
		"method_name": "main",
	})
	if isErr || !strings.Contains(smaliOut, "Hello, World") {
		t.Fatalf("unexpected Smali decompile_method output (isErr=%v):\n%s", isErr, smaliOut)
	}
}

func TestMCPCallGraphPrototypesTruncationAndExactSeeds(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "cg")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	for _, d := range []string{srcDir, clsDir, dexDir} {
		_ = os.MkdirAll(d, 0o755)
	}

	javaSrc := `package cg;
public class GraphDemo {
    public static int entry(int n) {
        return work(n) + work("s");
    }
    public static int work(int n) {
        if (n <= 0) return 0;
        return work(n - 1) + leafA();
    }
    public static int work(String s) {
        return leafB();
    }
    public static int leafA() { return 1; }
    public static int leafB() { return 2; }
    public static int unrelatedWorkHelper() { return 3; }
}
`
	jp := filepath.Join(srcDir, "GraphDemo.java")
	_ = os.WriteFile(jp, []byte(javaSrc), 0o644)
	if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	if out, err := exec.Command(d8Path, "--min-api", "26", "--output", dexDir, filepath.Join(clsDir, "cg", "GraphDemo.class")).CombinedOutput(); err != nil {
		t.Fatalf("d8: %v\n%s", err, out)
	}

	srv, err := NewServer(Config{InitialTarget: filepath.Join(dexDir, "classes.dex")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Exact seed distinguishes overloads and excludes unrelatedWorkHelper
	txt, isErr := srv.CallToolRaw("get_call_graph", map[string]any{
		"symbol":     "cg.GraphDemo.work(int)",
		"match_mode": "exact",
		"direction":  "both",
		"depth":      2,
	})
	if isErr {
		t.Fatalf("get_call_graph failed: %s", txt)
	}
	if !strings.Contains(txt, "cg.GraphDemo.work(int):int") || !strings.Contains(txt, "cg.GraphDemo.leafA():int") {
		t.Errorf("expected prototype-keyed work(int):int and leafA():int:\n%s", txt)
	}
	if strings.Contains(txt, "unrelatedWorkHelper") {
		t.Errorf("exact seed should not match unrelatedWorkHelper:\n%s", txt)
	}
	if !strings.Contains(txt, `"edge_kind": "direct_bytecode_invoke"`) || !strings.Contains(txt, `"known_omissions"`) {
		t.Errorf("expected scope & omissions metadata:\n%s", txt)
	}

	// 2. Cap truncation sets truncated=true
	capTxt, isErr := srv.CallToolRaw("get_call_graph", map[string]any{
		"symbol":    "cg.GraphDemo.entry",
		"direction": "callees",
		"depth":     3,
		"max_nodes": 2,
	})
	if isErr || !strings.Contains(capTxt, `"truncated": true`) {
		t.Fatalf("expected truncated=true when max_nodes=2: isErr=%v\n%s", isErr, capTxt)
	}
}

func TestMCPResourcePaginationAndOversizedCap(t *testing.T) {
	tmp := t.TempDir()
	helloDex := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	dexBytes, err := os.ReadFile(helloDex)
	if err != nil {
		t.Fatal(err)
	}

	apkPath := filepath.Join(tmp, "res-page.apk")
	writeTestZip(t, apkPath, map[string][]byte{
		"classes.dex":         dexBytes,
		"res/raw/a.txt":       []byte("a"),
		"res/raw/b.txt":       []byte("b"),
		"res/raw/c.txt":       []byte("c"),
		"res/raw/d.txt":       []byte("d"),
		"res/raw/e.txt":       []byte("e"),
		"res/raw/oversize.tx": make([]byte, 4096),
	})

	srv, err := NewServer(Config{InitialTarget: apkPath, MaxResBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Page through all 6 resources with limit=2 and verify every entry retrieved exactly once
	seen := map[string]int{}
	offset := 0
	for {
		txt, isErr := srv.CallToolRaw("list_resources", map[string]any{"offset": offset, "limit": 2})
		if isErr {
			t.Fatalf("list_resources(offset=%d) failed: %s", offset, txt)
		}
		var page struct {
			Total      int      `json:"total"`
			Offset     int      `json:"offset"`
			Truncated  bool     `json:"truncated"`
			NextOffset int      `json:"next_offset"`
			Resources  []string `json:"resources"`
		}
		if err := json.Unmarshal([]byte(txt), &page); err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Resources {
			seen[r]++
		}
		if !page.Truncated {
			break
		}
		offset = page.NextOffset
	}
	if len(seen) != 6 {
		t.Fatalf("expected 6 unique resources across pages, got %d (%v)", len(seen), seen)
	}
	for k, v := range seen {
		if v != 1 {
			t.Errorf("resource %q seen %d times across pages, want 1", k, v)
		}
	}

	// Oversized resource returns explicit isError=true
	errTxt, isErr := srv.CallToolRaw("get_resource", map[string]any{"name": "res/raw/oversize.tx"})
	if !isErr || !strings.Contains(errTxt, "oversized") {
		t.Fatalf("expected oversized error for res/raw/oversize.tx, got isErr=%v txt=%s", isErr, errTxt)
	}
}

func TestMCPSecurityScanConfidenceAndTargetMatrix(t *testing.T) {
	smallAPK := filepath.Join("..", "..", "testdata", "fixtures", "small.apk")
	helloClass := filepath.Join("..", "..", "testdata", "fixtures", "HelloWorld.class")
	helloSmali := filepath.Join("..", "..", "testdata", "fixtures", "HelloWorld.smali")

	srv, err := NewServer(Config{InitialTarget: smallAPK})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. security_scan & get_app_intel include analysis_scope and heuristic metadata
	scanTxt, isErr := srv.CallToolRaw("security_scan", map[string]any{})
	if isErr {
		t.Fatalf("security_scan failed: %s", scanTxt)
	}
	if !strings.Contains(scanTxt, `"static_heuristic_triage"`) || !strings.Contains(scanTxt, `"incomplete_areas"`) {
		t.Errorf("expected analysis_scope & incomplete_areas in security_scan:\n%s", scanTxt)
	}
	intelTxt, isErr := srv.CallToolRaw("get_app_intel", map[string]any{})
	if isErr || !strings.Contains(intelTxt, `"static_heuristic_triage"`) {
		t.Errorf("expected analysis_scope in get_app_intel: isErr=%v\n%s", isErr, intelTxt)
	}

	// 2. Test all 18 tools against JVM and Smali targets for supported behavior or stable unsupported_for_target
	dexOnlyTools := []struct {
		name string
		args map[string]any
	}{
		{"get_manifest", map[string]any{}},
		{"search", map[string]any{"query": "Hello"}},
		{"find_xrefs", map[string]any{"symbol": "println"}},
		{"list_resources", map[string]any{}},
		{"get_resource", map[string]any{"name": "AndroidManifest.xml"}},
		{"security_scan", map[string]any{}},
		{"get_app_intel", map[string]any{}},
		{"get_method_cfg", map[string]any{"class_name": "HelloWorld", "method_name": "main"}},
		{"get_call_graph", map[string]any{"symbol": "HelloWorld"}},
		{"find_strings_in_class", map[string]any{"class_name": "HelloWorld"}},
		{"get_method_smali", map[string]any{"class_name": "HelloWorld", "method_name": "main"}},
		{"list_native_libs", map[string]any{}},
	}

	for _, tc := range []struct {
		kind      string
		path      string
		className string
	}{
		{"jvm", helloClass, "HelloWorld"},
		{"smali", helloSmali, "smali.HelloWorld"},
	} {
		loadTxt, isErr := srv.CallToolRaw("load_target", map[string]any{"path": tc.path})
		if isErr || !strings.Contains(loadTxt, `"supported_tools"`) {
			t.Fatalf("load_target(%s) failed: isErr=%v txt=%s", tc.kind, isErr, loadTxt)
		}
		for _, okTool := range []struct {
			name string
			args map[string]any
		}{
			{"list_packages", map[string]any{}},
			{"list_classes", map[string]any{}},
			{"get_class_outline", map[string]any{"class_name": tc.className}},
			{"decompile_class", map[string]any{"class_name": tc.className}},
			{"decompile_method", map[string]any{"class_name": tc.className, "method_name": "main"}},
		} {
			out, isErr := srv.CallToolRaw(okTool.name, okTool.args)
			if isErr {
				t.Errorf("[%s] expected %s to succeed, got error: %s", tc.kind, okTool.name, out)
			}
		}
		for _, dt := range dexOnlyTools {
			out, isErr := srv.CallToolRaw(dt.name, dt.args)
			if !isErr || !strings.Contains(out, "unsupported_for_target") {
				t.Errorf("[%s] expected %s to return unsupported_for_target, got isErr=%v out=%s", tc.kind, dt.name, isErr, out)
			}
		}
	}
}
