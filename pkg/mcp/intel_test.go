package mcp

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/internal/testutil"
)

func TestMCPIntelCFGCallGraphAndSmali(t *testing.T) {
	sampleAPK := filepath.ToSlash(filepath.Join("..", "..", "testdata", "fixtures", "small.apk"))
	helloDex := filepath.ToSlash(filepath.Join("..", "..", "testdata", "fixtures", "hello.dex"))

	srv, err := NewServer(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"load_target","arguments":{"path":"` + sampleAPK + `"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_app_intel","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_native_libs","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"load_target","arguments":{"path":"` + helloDex + `"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_method_cfg","arguments":{"class_name":"HelloWorld","method_name":"main","format":"json"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_method_cfg","arguments":{"class_name":"HelloWorld","method_name":"main","format":"mermaid"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_method_cfg","arguments":{"class_name":"HelloWorld","method_name":"main","format":"dot"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_method_cfg","arguments":{"class_name":"HelloWorld","method_name":"main","format":"compact"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"get_call_graph","arguments":{"symbol":"HelloWorld","direction":"callees","depth":2,"format":"mermaid"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"get_call_graph","arguments":{"symbol":"HelloWorld","direction":"callees","depth":2,"format":"json"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"find_strings_in_class","arguments":{"class_name":"HelloWorld"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"get_method_smali","arguments":{"class_name":"HelloWorld","method_name":"main"}}}`,
	}

	resps := sendBatch(t, srv, reqs)
	if len(resps) != len(reqs) {
		t.Fatalf("expected %d responses, got %d", len(reqs), len(resps))
	}

	tools := resps[0].Result.(map[string]any)["tools"].([]any)
	if len(tools) != 18 {
		t.Errorf("expected 18 MCP tools, got %d", len(tools))
	}

	intelTxt, isErr := toolResultText(t, resps[2])
	if isErr || !strings.Contains(intelTxt, `"obfuscation_signals"`) || !strings.Contains(intelTxt, `"detected_sdks"`) {
		t.Fatalf("get_app_intel failed: isErr=%v text=%s", isErr, intelTxt)
	}
	libsTxt, isErr := toolResultText(t, resps[3])
	if isErr || !strings.Contains(libsTxt, `"libraries"`) {
		t.Fatalf("list_native_libs failed: isErr=%v text=%s", isErr, libsTxt)
	}

	cfgJSON, isErr := toolResultText(t, resps[5])
	if isErr || !strings.Contains(cfgJSON, `"cyclomatic_complexity"`) || !strings.Contains(cfgJSON, `"Hello, World"`) {
		t.Fatalf("get_method_cfg(json) failed: isErr=%v text=%s", isErr, cfgJSON)
	}
	cfgMermaid, isErr := toolResultText(t, resps[6])
	if isErr || !strings.Contains(cfgMermaid, "flowchart TD") {
		t.Fatalf("get_method_cfg(mermaid) failed: isErr=%v text=%s", isErr, cfgMermaid)
	}
	cfgDot, isErr := toolResultText(t, resps[7])
	if isErr || !strings.Contains(cfgDot, "digraph ") {
		t.Fatalf("get_method_cfg(dot) failed: isErr=%v text=%s", isErr, cfgDot)
	}
	cfgCompact, isErr := toolResultText(t, resps[8])
	if isErr || !strings.Contains(cfgCompact, "CFG ") || !strings.Contains(cfgCompact, "CC=") {
		t.Fatalf("get_method_cfg(compact) failed: isErr=%v text=%s", isErr, cfgCompact)
	}

	cgMermaid, isErr := toolResultText(t, resps[9])
	if isErr || !strings.Contains(cgMermaid, "flowchart LR") || !strings.Contains(cgMermaid, "println") {
		t.Fatalf("get_call_graph(mermaid) failed: isErr=%v text=%s", isErr, cgMermaid)
	}
	cgJSON, isErr := toolResultText(t, resps[10])
	if isErr || !strings.Contains(cgJSON, `"edges"`) {
		t.Fatalf("get_call_graph(json) failed: isErr=%v text=%s", isErr, cgJSON)
	}

	strTxt, isErr := toolResultText(t, resps[11])
	if isErr || !strings.Contains(strTxt, `"Hello, World"`) {
		t.Fatalf("find_strings_in_class failed: isErr=%v text=%s", isErr, strTxt)
	}
	smaliTxt, isErr := toolResultText(t, resps[12])
	if isErr || !strings.Contains(smaliTxt, "const-string") || !strings.Contains(smaliTxt, "invoke-virtual") {
		t.Fatalf("get_method_smali failed: isErr=%v text=%s", isErr, smaliTxt)
	}
}

func TestMCPCFGDetectsAndUnflattensCFF(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "c")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	for _, d := range []string{srcDir, clsDir, dexDir} {
		_ = os.MkdirAll(d, 0o755)
	}
	src := `package c;
public class CffCheck {
    public static int run(int x) {
        int state = 1;
        int acc = 0;
        while (true) {
            switch (state) {
                case 1:
                    acc = x + 1;
                    state = x > 0 ? 2 : 3;
                    break;
                case 2:
                    acc = acc * 3;
                    state = 4;
                    break;
                case 3:
                    acc = acc - 2;
                    state = 4;
                    break;
                case 4:
                    return acc;
            }
        }
    }
}
`
	jp := filepath.Join(srcDir, "CffCheck.java")
	_ = os.WriteFile(jp, []byte(src), 0o644)
	if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	if out, err := exec.Command(d8Path, "--min-api", "26", "--output", dexDir, filepath.Join(clsDir, "c", "CffCheck.class")).CombinedOutput(); err != nil {
		t.Fatalf("d8: %v\n%s", err, out)
	}

	srv, err := NewServer(Config{InitialTarget: filepath.Join(dexDir, "classes.dex")})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	resps := sendBatch(t, srv, []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_method_cfg","arguments":{"class_name":"c.CffCheck","method_name":"run","deobf":false,"format":"json"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_method_cfg","arguments":{"class_name":"c.CffCheck","method_name":"run","deobf":true,"format":"json"}}}`,
	})
	rawTxt, isErr := toolResultText(t, resps[0])
	if isErr {
		t.Fatalf("raw cfg failed: %s", rawTxt)
	}
	cleanTxt, isErr := toolResultText(t, resps[1])
	if isErr {
		t.Fatalf("clean cfg failed: %s", cleanTxt)
	}

	var rawCfg, cleanCfg cfgResult
	_ = json.Unmarshal([]byte(rawTxt), &rawCfg)
	_ = json.Unmarshal([]byte(cleanTxt), &cleanCfg)

	if !rawCfg.HasCFFDispatcher {
		t.Errorf("expected raw CFG to detect CFF dispatcher")
	}
	if cleanCfg.HasSwitch {
		t.Errorf("expected deobfuscated CFG to remove CFF switch")
	}
	if cleanCfg.Blocks >= rawCfg.Blocks {
		t.Errorf("expected deobfuscated CFG to have fewer blocks than raw (%d vs %d)", cleanCfg.Blocks, rawCfg.Blocks)
	}
}
