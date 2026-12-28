package mcp

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/skylot/jadx/jadx-go/pkg/axml"
	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/jvm"
	"github.com/skylot/jadx/jadx-go/pkg/security"
	"github.com/skylot/jadx/jadx-go/pkg/smali"
)

const (
	// ProtocolVersion is the MCP specification version implemented by this server.
	ProtocolVersion = "2024-11-05"
	// ServerName is advertised during MCP initialize.
	ServerName = "jadx-go-mcp"
	// ServerVersion is advertised during MCP initialize.
	ServerVersion = "0.9.0-preview"

	defaultMaxChars = 24000
	defaultLimit    = 100
	maxScannerBytes = 16 << 20 // 16 MiB max JSON-RPC message line
)

// Config configures the bundled MCP server.
type Config struct {
	InitialTarget  string
	Clsp           *clsp.Graph
	Renamer        *deobf.Renamer
	DisableDecrypt bool
	MaxResBytes    int64
}

// Server is a pure-stdlib, zero-dependency, bounded-memory MCP server over stdio.
type Server struct {
	cfg Config

	mu               sync.Mutex
	targetPath       string
	targetKind       string // "dex", "jvm", "smali"
	bundle           *dex.InputBundle
	resTable         *axml.ResourceTable
	manifestXML      []byte
	disableDecrypt   bool
	renamer          *deobf.Renamer
	partialLoad      bool
	failedEntries    []dex.EntryIssue
	skippedEntries   []dex.EntryIssue
	resourceWarnings []string
}

// NewServer creates a new MCP server instance.
func NewServer(cfg Config) (*Server, error) {
	s := &Server{
		cfg:            cfg,
		disableDecrypt: cfg.DisableDecrypt,
		renamer:        cfg.Renamer,
	}
	if cfg.InitialTarget != "" {
		if _, err := s.openTarget(cfg.InitialTarget, nil, nil); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Server) maxResBytes() int64 {
	if s.cfg.MaxResBytes > 0 {
		return s.cfg.MaxResBytes
	}
	return security.MaxInMemoryResourceBytes()
}

// Close releases any open input bundles and temp mappings.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle != nil {
		_ = s.bundle.Close()
		s.bundle = nil
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// CallToolRaw invokes a named MCP tool directly (used by CLI flags like --cfg, --intel, --call-graph).
func (s *Server) CallToolRaw(name string, args map[string]any) (string, bool) {
	raw, _ := json.Marshal(args)
	return s.callTool(name, raw)
}

// ServeStdio runs the MCP JSON-RPC 2.0 loop reading from in and writing responses to out.
// Diagnostics are never written to out so stdio framing stays clean.
func (s *Server) ServeStdio(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxScannerBytes)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      nil,
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// Notifications (no ID) produce no response
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		var idVal any
		_ = json.Unmarshal(req.ID, &idVal)
		resp := s.handleRequest(req, idVal)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(req rpcRequest, id any) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"serverInfo": map[string]any{
					"name":    ServerName,
					"version": ServerVersion,
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"instructions": "AI-friendly Android/Java reverse-engineering MCP powered by jadx-go (18 tools, zero persistent AST retention, bounded response/resource caps). " +
					"Recommended workflow: (1) load_target (check supported_tools and partial/warnings metadata), (2) get_app_intel for static heuristic triage briefing (DEX/APK), " +
					"(3) security_scan / search / find_xrefs / get_call_graph to locate leads, " +
					"(4) get_method_cfg or get_class_outline + find_strings_in_class before decompile_method (method-level IR/codegen) / decompile_class (or get_method_smali). " +
					"DEX/APK targets support all 18 tools; JVM (.class/.jar/.aar) and Smali targets support load_target, list_packages, list_classes, get_class_outline, decompile_class, and decompile_method.",
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}

	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		text, isErr := s.callTool(p.Name, p.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": text},
				},
				"isError": isErr,
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func supportedToolsForKind(kind string) (supported []string, unsupported []string) {
	all := []string{
		"load_target", "get_manifest", "list_packages", "list_classes",
		"get_class_outline", "decompile_class", "decompile_method",
		"search", "find_xrefs", "list_resources", "get_resource",
		"security_scan", "get_app_intel", "get_method_cfg", "get_call_graph",
		"find_strings_in_class", "get_method_smali", "list_native_libs",
	}
	if kind == "dex" {
		return all, nil
	}
	common := map[string]bool{
		"load_target":       true,
		"list_packages":     true,
		"list_classes":      true,
		"get_class_outline": true,
		"decompile_class":   true,
		"decompile_method":  true,
	}
	for _, t := range all {
		if common[t] {
			supported = append(supported, t)
		} else {
			unsupported = append(unsupported, t)
		}
	}
	return supported, unsupported
}

func unsupportedTargetErr(toolName, actualKind string, supportedKinds ...string) string {
	return fmt.Sprintf("unsupported_for_target: tool %q is not supported for target kind %q (supported: %s)",
		toolName, actualKind, strings.Join(supportedKinds, ", "))
}

func (s *Server) attachPartialMetadata(m map[string]any) {
	s.mu.Lock()
	partial := s.partialLoad
	failed := s.failedEntries
	skipped := s.skippedEntries
	resWarn := s.resourceWarnings
	s.mu.Unlock()
	if partial {
		m["partial"] = true
	}
	if len(failed) > 0 {
		m["failed_entries"] = failed
	}
	if len(skipped) > 0 {
		m["skipped_entries"] = skipped
	}
	if len(resWarn) > 0 {
		m["resource_warnings"] = resWarn
	}
}

func (s *Server) openTarget(path string, enableDeobf *bool, decryptStrings *bool) (map[string]any, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if enableDeobf != nil {
		if *enableDeobf {
			r, rerr := deobf.New(deobf.Config{Enabled: true, MinLen: 3, MaxLen: 64})
			if rerr != nil {
				return nil, rerr
			}
			s.renamer = r
		} else {
			s.renamer = nil
		}
	}
	if decryptStrings != nil {
		s.disableDecrypt = !*decryptStrings
	}

	// Reset previous target
	if s.bundle != nil {
		_ = s.bundle.Close()
		s.bundle = nil
	}
	s.resTable = nil
	s.manifestXML = nil
	s.partialLoad = false
	s.failedEntries = nil
	s.skippedEntries = nil
	s.resourceWarnings = nil
	s.targetPath = ""
	s.targetKind = ""

	lower := strings.ToLower(absPath)
	if fi.IsDir() || strings.HasSuffix(lower, ".smali") {
		entries, err := smali.ListClassesInTarget(absPath)
		if err != nil {
			return nil, fmt.Errorf("failed to inspect smali target %s: %w", absPath, err)
		}
		if len(entries) == 0 {
			return nil, fmt.Errorf("no valid .smali classes found in %s", absPath)
		}
		s.targetPath = absPath
		s.targetKind = "smali"
		sup, unsup := supportedToolsForKind("smali")
		return map[string]any{
			"target":            absPath,
			"kind":              "smali",
			"smali_files":       len(entries),
			"classes":           len(entries),
			"supported_tools":   sup,
			"unsupported_tools": unsup,
		}, nil
	}
	if strings.HasSuffix(lower, ".class") || strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".aar") {
		classes, err := jvm.ListClassesInTarget(absPath)
		if err != nil {
			return nil, fmt.Errorf("failed to inspect JVM target %s: %w", absPath, err)
		}
		if len(classes) == 0 {
			return nil, fmt.Errorf("no usable .class entries found in %s", absPath)
		}
		// Spot-check first class parses cleanly for corrupt-only archives
		if _, err := jvm.LoadClassFromTarget(absPath, classes[0], s.maxResBytes()); err != nil && len(classes) == 1 {
			return nil, fmt.Errorf("corrupt JVM class %s: %w", classes[0], err)
		}
		s.targetPath = absPath
		s.targetKind = "jvm"
		sup, unsup := supportedToolsForKind("jvm")
		return map[string]any{
			"target":            absPath,
			"kind":              "jvm",
			"classes":           len(classes),
			"supported_tools":   sup,
			"unsupported_tools": unsup,
		}, nil
	}

	b, err := dex.OpenInput(absPath)
	if err != nil {
		return nil, err
	}
	// Allow MCP to inspect partially damaged archives while surfacing exact failure metadata;
	// if 0 usable DEX entries remain when DEX entries were declared, reject the target.
	b.BestEffort = true

	var resTable *axml.ResourceTable
	var manifestXML []byte
	var resWarnings []string
	maxRes := s.maxResBytes()

	if b.IsZip {
		if arscEntry := b.FindZipEntry("resources.arsc"); arscEntry != nil {
			if rc, rerr := security.OpenSafeZipFile(arscEntry, 16); rerr != nil {
				resWarnings = append(resWarnings, fmt.Sprintf("resources.arsc: %v", rerr))
			} else {
				var hdr [12]byte
				n, _ := io.ReadFull(rc, hdr[:])
				_ = rc.Close()
				if n < 12 || binary.LittleEndian.Uint16(hdr[0:2]) != axml.ResTableType {
					resWarnings = append(resWarnings, "resources.arsc: invalid RES_TABLE_TYPE header")
				} else {
					data, _, derr := security.ReadBoundedZipEntry(arscEntry, maxRes)
					if derr != nil {
						resWarnings = append(resWarnings, fmt.Sprintf("resources.arsc: %v", derr))
					} else if rt, perr := axml.ParseARSC(data); perr != nil {
						resWarnings = append(resWarnings, fmt.Sprintf("resources.arsc: %v", perr))
					} else {
						resTable = rt
					}
				}
			}
		}
		for _, name := range []string{"AndroidManifest.xml", "base/manifest/AndroidManifest.xml"} {
			if mf := b.FindZipEntry(name); mf != nil {
				raw, _, derr := security.ReadBoundedZipEntry(mf, maxRes)
				if derr != nil {
					resWarnings = append(resWarnings, fmt.Sprintf("%s: %v", name, derr))
				} else if len(raw) >= 4 && raw[0] == 0x03 && raw[1] == 0x00 {
					decoded, xerr := axml.DecodeBinaryXML(raw, resTable)
					if xerr != nil {
						resWarnings = append(resWarnings, fmt.Sprintf("%s: binary XML decode failed: %v", name, xerr))
					} else {
						manifestXML = decoded
					}
				} else {
					manifestXML = raw
				}
				break
			}
		}
	}

	var classes, methods, stringsCount int64
	report, scanErr := b.ForEachDexReport(func(_ int, df *dex.File) error {
		classes += int64(df.Header.ClassDefsSize)
		methods += int64(df.Header.MethodIDsSize)
		stringsCount += int64(df.Header.StringIDsSize)
		df.ResetCache()
		return nil
	})
	if scanErr != nil {
		_ = b.Close()
		return nil, fmt.Errorf("failed to load DEX entries from %s: %w", absPath, scanErr)
	}
	if b.HasCodeEntries() && report.ProcessedDex == 0 && len(manifestXML) == 0 && resTable == nil {
		_ = b.Close()
		return nil, fmt.Errorf("no usable DEX entries or resources found in %s", absPath)
	}

	s.bundle = b
	s.targetPath = absPath
	s.targetKind = "dex"
	s.resTable = resTable
	s.manifestXML = manifestXML
	s.failedEntries = report.Failed
	s.skippedEntries = report.Skipped
	s.resourceWarnings = resWarnings
	s.partialLoad = len(report.Failed) > 0 || len(resWarnings) > 0

	sup, unsup := supportedToolsForKind("dex")
	summary := map[string]any{
		"target":            absPath,
		"kind":              "dex",
		"dex_files":         report.ProcessedDex,
		"classes":           classes,
		"methods":           methods,
		"strings":           stringsCount,
		"has_resources":     s.resTable != nil,
		"has_manifest":      len(s.manifestXML) > 0,
		"deobf_enabled":     s.renamer != nil,
		"decrypt_strings":   !s.disableDecrypt,
		"supported_tools":   sup,
		"unsupported_tools": unsup,
	}
	if s.partialLoad {
		summary["partial"] = true
	}
	if len(report.Failed) > 0 {
		summary["failed_entries"] = report.Failed
	}
	if len(report.Skipped) > 0 {
		summary["skipped_entries"] = report.Skipped
	}
	if len(resWarnings) > 0 {
		summary["resource_warnings"] = resWarnings
	}
	if len(s.manifestXML) > 0 {
		if ms := summarizeManifest(s.manifestXML); ms.Package != "" {
			summary["package"] = ms.Package
			summary["min_sdk"] = ms.MinSDK
			summary["target_sdk"] = ms.TargetSDK
			summary["permissions_count"] = len(ms.Permissions)
			summary["exported_components_count"] = len(ms.ExportedComponents)
		}
	}
	return summary, nil
}

func (s *Server) ensureTarget(pathOpt string) error {
	if pathOpt != "" {
		s.mu.Lock()
		same := s.targetPath == pathOpt || (s.targetPath != "" && absOrSelf(pathOpt) == s.targetPath)
		has := s.bundle != nil || s.targetKind != ""
		s.mu.Unlock()
		if !same || !has {
			_, err := s.openTarget(pathOpt, nil, nil)
			return err
		}
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.targetPath == "" {
		return fmt.Errorf("no target loaded; pass `path` or call `load_target` first")
	}
	return nil
}

func absOrSelf(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}
