package mcp

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func sendBatch(t *testing.T, srv *Server, requests []string) []rpcResponse {
	t.Helper()
	in := strings.NewReader(strings.Join(requests, "\n") + "\n")
	var out bytes.Buffer
	if err := srv.ServeStdio(in, &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	var resps []rpcResponse
	for _, ln := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if ln == "" {
			continue
		}
		var r rpcResponse
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			t.Fatalf("invalid json response %q: %v", ln, err)
		}
		resps = append(resps, r)
	}
	return resps
}

func toolResultText(t *testing.T, r rpcResponse) (string, bool) {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("unexpected RPC error: %+v", r.Error)
	}
	m, ok := r.Result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result type: %T", r.Result)
	}
	isErr, _ := m["isError"].(bool)
	content, _ := m["content"].([]any)
	if len(content) == 0 {
		return "", isErr
	}
	first, _ := content[0].(map[string]any)
	txt, _ := first["text"].(string)
	return txt, isErr
}

func TestMCPStdioLifecycleAndAllTools(t *testing.T) {
	sampleAPK := filepath.ToSlash(filepath.Join("..", "..", "testdata", "fixtures", "small.apk"))

	srv, err := NewServer(Config{})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer srv.Close()

	reqs := []string{
		`{invalid json`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"load_target","arguments":{"path":"` + sampleAPK + `"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_packages","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_classes","arguments":{"limit":20}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_manifest","arguments":{"summary_only":true}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"search","arguments":{"query":"Hello","kind":"class"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"find_xrefs","arguments":{"symbol":"println","max_hits":10}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"security_scan","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"decompile_class","arguments":{"class_name":"DoesNotExist"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"unknown/method"}`,
	}

	resps := sendBatch(t, srv, reqs)
	// 14 requests minus 1 notification = 13 responses
	if len(resps) != 13 {
		t.Fatalf("expected 13 responses, got %d", len(resps))
	}

	// 0: parse error
	if resps[0].Error == nil || resps[0].Error.Code != -32700 {
		t.Errorf("expected -32700 parse error, got %+v", resps[0].Error)
	}
	// 1: initialize
	initRes, _ := resps[1].Result.(map[string]any)
	if initRes["protocolVersion"] != ProtocolVersion {
		t.Errorf("unexpected protocolVersion: %v", initRes["protocolVersion"])
	}
	if _, ok := initRes["instructions"].(string); !ok {
		t.Errorf("expected AI instructions in initialize response")
	}
	// 2: ping
	if resps[2].Error != nil {
		t.Errorf("ping failed: %+v", resps[2].Error)
	}
	// 3: tools/list
	toolsRes := resps[3].Result.(map[string]any)["tools"].([]any)
	if len(toolsRes) < 12 {
		t.Errorf("expected >= 12 tools, got %d", len(toolsRes))
	}
	// 4: load_target
	txt, isErr := toolResultText(t, resps[4])
	if isErr || !strings.Contains(txt, `"dex_files"`) {
		t.Errorf("load_target failed: isErr=%v text=%s", isErr, txt)
	}
	// 5: list_packages
	txt, isErr = toolResultText(t, resps[5])
	if isErr || !strings.Contains(txt, `"packages"`) {
		t.Errorf("list_packages failed: isErr=%v text=%s", isErr, txt)
	}
	// 6: list_classes
	txt, isErr = toolResultText(t, resps[6])
	if isErr || !strings.Contains(txt, `"classes"`) {
		t.Errorf("list_classes failed: isErr=%v text=%s", isErr, txt)
	}
	// Extract first class name to test outline + decompile_class + decompile_method
	var lc struct {
		Classes []string `json:"classes"`
	}
	_ = json.Unmarshal([]byte(txt), &lc)
	if len(lc.Classes) == 0 {
		t.Fatalf("expected at least 1 class in small.apk")
	}
	firstCls := lc.Classes[0]

	// 10 (id 10): security_scan
	txt, isErr = toolResultText(t, resps[10])
	if isErr || !strings.Contains(txt, `"findings"`) {
		t.Errorf("security_scan failed: isErr=%v text=%s", isErr, txt)
	}
	// 11 (id 11): missing class returns isError=true cleanly
	_, isErr = toolResultText(t, resps[11])
	if !isErr {
		t.Errorf("expected isError=true for missing class")
	}
	// 12 (id 12): unknown method returns -32601
	if resps[12].Error == nil || resps[12].Error.Code != -32601 {
		t.Errorf("expected -32601 for unknown method, got %+v", resps[12].Error)
	}

	// Follow-up calls using discovered class name
	followReqs := []string{
		`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"get_class_outline","arguments":{"class_name":"` + firstCls + `"}}}`,
		`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"decompile_class","arguments":{"class_name":"` + firstCls + `","line_start":1,"line_end":30}}}`,
	}
	follow := sendBatch(t, srv, followReqs)
	outlineTxt, isErr := toolResultText(t, follow[0])
	if isErr || !strings.Contains(outlineTxt, `"methods"`) {
		t.Fatalf("get_class_outline failed: isErr=%v text=%s", isErr, outlineTxt)
	}
	var outline struct {
		Methods []struct {
			Name   string `json:"name"`
			Params int    `json:"params"`
		} `json:"methods"`
	}
	_ = json.Unmarshal([]byte(outlineTxt), &outline)

	decTxt, isErr := toolResultText(t, follow[1])
	if isErr || !strings.Contains(decTxt, "class ") || !strings.Contains(decTxt, "1: ") {
		t.Fatalf("decompile_class failed: isErr=%v text=%s", isErr, decTxt)
	}

	// Test decompile_method against hello.dex (HelloWorld.main)
	helloDex := filepath.ToSlash(filepath.Join("..", "..", "testdata", "fixtures", "hello.dex"))
	mReqs := []string{
		`{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"load_target","arguments":{"path":"` + helloDex + `"}}}`,
		`{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"decompile_method","arguments":{"class_name":"HelloWorld","method_name":"main","param_count":1}}}`,
	}
	mResps := sendBatch(t, srv, mReqs)
	mTxt, isErr := toolResultText(t, mResps[1])
	if isErr || !strings.Contains(mTxt, "main(") || !strings.Contains(mTxt, "println") {
		t.Fatalf("decompile_method failed: isErr=%v text=%s", isErr, mTxt)
	}
}
