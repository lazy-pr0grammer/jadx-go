package mcp

import (
	"fmt"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

type cfgNode struct {
	ID         int      `json:"id"`
	PCRange    string   `json:"pc_range"`
	Tags       []string `json:"tags,omitempty"`
	InsnCount  int      `json:"insn_count"`
	Calls      []string `json:"calls,omitempty"`
	Strings    []string `json:"strings,omitempty"`
	Preview    []string `json:"preview,omitempty"`
	IDom       int      `json:"idom"`
}

type cfgEdge struct {
	From int    `json:"from"`
	To   int    `json:"to"`
	Kind string `json:"kind"`
}

type cfgResult struct {
	Class                string    `json:"class"`
	Method               string    `json:"method"`
	Signature            string    `json:"signature"`
	Deobfuscated         bool      `json:"deobfuscated"`
	Blocks               int       `json:"blocks"`
	Edges                int       `json:"edges"`
	CyclomaticComplexity int       `json:"cyclomatic_complexity"`
	LoopHeaders          []int     `json:"loop_headers,omitempty"`
	TryGroups            int       `json:"try_groups"`
	HasSwitch            bool      `json:"has_switch,omitempty"`
	HasCFFDispatcher     bool      `json:"has_cff_dispatcher_raw,omitempty"`
	Nodes                []cfgNode `json:"nodes"`
	EdgeList             []cfgEdge `json:"edge_list"`
}

func (s *Server) locateMethod(classQuery, methodName string, paramCount int, signature string) (dfOut *dex.File, cdOut dex.ClassDef, emOut dex.EncodedMethod, mthOut dex.MethodID, err error) {
	nq := normalizeClassQuery(classQuery)
	lnq := strings.ToLower(nq)
	var found bool

	scanErr := s.bundle.ForEachDex(func(_ int, df *dex.File) error {
		if found {
			return nil
		}
		hitIdx := -1
		for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
			cd := df.ClassDefAt(i)
			javaName := dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx))
			if javaName == nq {
				hitIdx = int(i)
				break
			}
			if hitIdx < 0 && (strings.HasSuffix(javaName, "."+nq) || strings.ToLower(javaName) == lnq) {
				hitIdx = int(i)
			}
		}
		if hitIdx < 0 {
			df.ResetCache()
			return nil
		}
		cd := df.ClassDefAt(uint32(hitIdx))
		clsSimple := shortJavaType(df.TypeDescriptor(cd.ClassIdx))
		cdata := df.ParseClassData(cd)
		allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
		for _, em := range allM {
			m := df.Method(em.MethodIdx)
			if !ir.MatchMethodSelector(m.Name, clsSimple, m.ReturnType, m.Params, methodName, paramCount, signature) {
				continue
			}
			dfOut, cdOut, emOut, mthOut, found = df, cd, em, m, true
			return fmt.Errorf("stop")
		}
		df.ResetCache()
		return nil
	})
	if !found {
		if scanErr != nil && scanErr.Error() != "stop" {
			return nil, dex.ClassDef{}, dex.EncodedMethod{}, dex.MethodID{}, scanErr
		}
		return nil, dex.ClassDef{}, dex.EncodedMethod{}, dex.MethodID{}, fmt.Errorf("method %s not found in %s", methodName, classQuery)
	}
	return dfOut, cdOut, emOut, mthOut, nil
}

// buildMethodCFG maps a method's Control-Flow Graph super fast directly from DEX bytecode.
func (s *Server) buildMethodCFG(classQuery, methodName string, paramCount int, signature string, doDeobf bool, format string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle == nil {
		return unsupportedTargetErr("get_method_cfg", s.targetKind, "dex"), true
	}

	df, cd, em, mth, err := s.locateMethod(classQuery, methodName, paramCount, signature)
	if err != nil {
		return err.Error(), true
	}
	if em.CodeOff == 0 {
		return fmt.Sprintf("method %s.%s has no bytecode (abstract or native)", dex.DescriptorToJava(df.TypeDescriptor(cd.ClassIdx)), mth.Name), true
	}
	ci, ok := df.ParseCodeItem(em.CodeOff)
	if !ok {
		return "failed to parse code item", true
	}
	insns := df.DecodeInstructions(ci, nil)
	mir := &ir.MethodIR{
		Dex:         df,
		ClassDesc:   df.TypeDescriptor(cd.ClassIdx),
		Method:      mth,
		AccessFlags: em.AccessFlags,
		Code:        ci,
		Clsp:        s.cfg.Clsp,
	}
	ir.BuildCFG(mir, insns)
	ir.BuildSSA(mir)
	ir.InferTypes(mir)

	// Detect raw CFF dispatcher shape BEFORE running deobfuscation
	hasRawCFF := detectRawCFFShape(mir)

	if doDeobf {
		if !s.disableDecrypt {
			decIdx := ir.BuildDecryptorIndex(df)
			ir.DecryptStrings(mir, decIdx)
		}
		ir.DeobfuscateIR(mir)
	}

	// Build compact live-block map (skip pruned unreachable blocks when deobfuscated)
	live := make([]bool, len(mir.Blocks))
	for _, bb := range mir.Blocks {
		if bb.ID == 0 || len(bb.Preds) > 0 || bb.IsCatch {
			live[bb.ID] = true
			continue
		}
		for _, ins := range bb.Insns {
			if !ins.Dead {
				live[bb.ID] = true
				break
			}
		}
	}

	var nodes []cfgNode
	var edges []cfgEdge
	var loopHeaders []int
	hasSwitch := false

	for _, bb := range mir.Blocks {
		if !live[bb.ID] {
			continue
		}
		var tags []string
		if bb.ID == 0 {
			tags = append(tags, "entry")
		}
		if bb.IsLoopHeader {
			tags = append(tags, "loop_header")
			loopHeaders = append(loopHeaders, bb.ID)
		}
		if bb.TryStart >= 0 {
			tags = append(tags, "try")
		}
		if bb.IsCatch {
			tags = append(tags, "catch")
		}

		var calls, strs, preview []string
		seenCall := map[string]bool{}
		seenStr := map[string]bool{}
		liveInsns := 0
		var last *ir.Insn
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op == ir.OpNop || ins.Op == ir.OpPhi {
				continue
			}
			liveInsns++
			last = ins
			switch ins.Op {
			case ir.OpInvoke:
				call := shortJavaType(ins.MethodRef.Class) + "." + ins.MethodRef.Name
				if !seenCall[call] && len(calls) < 8 {
					seenCall[call] = true
					calls = append(calls, call)
				}
			case ir.OpConstStr:
				lit := ins.StrLit
				if len(lit) > 48 {
					lit = lit[:45] + "..."
				}
				if !seenStr[lit] && len(strs) < 6 {
					seenStr[lit] = true
					strs = append(strs, lit)
				}
			case ir.OpSwitch:
				hasSwitch = true
			}
			if len(preview) < 4 {
				if p := compactInsnPreview(ins); p != "" {
					preview = append(preview, p)
				}
			}
		}
		if last != nil {
			switch last.Op {
			case ir.OpIf:
				tags = append(tags, "branch")
			case ir.OpSwitch:
				tags = append(tags, "switch")
			case ir.OpThrow:
				tags = append(tags, "throw", "exit")
			case ir.OpReturn:
				tags = append(tags, "return", "exit")
			}
		} else if len(bb.Succs) == 0 {
			tags = append(tags, "exit")
		}

		nodes = append(nodes, cfgNode{
			ID:        bb.ID,
			PCRange:   fmt.Sprintf("0x%x-0x%x", bb.StartPC, bb.EndPC),
			Tags:      tags,
			InsnCount: liveInsns,
			Calls:     calls,
			Strings:   strs,
			Preview:   preview,
			IDom:      bb.IDom,
		})

		// Outgoing edges
		if last != nil && last.Op == ir.OpIf && len(bb.Succs) == 2 {
			tKind, fKind := "true", "false"
			if mir.Dominates(bb.Succs[0], bb.ID) {
				tKind = "true/back_edge"
			}
			if mir.Dominates(bb.Succs[1], bb.ID) {
				fKind = "false/back_edge"
			}
			edges = append(edges, cfgEdge{From: bb.ID, To: bb.Succs[0], Kind: tKind})
			edges = append(edges, cfgEdge{From: bb.ID, To: bb.Succs[1], Kind: fKind})
		} else if last != nil && last.Op == ir.OpSwitch {
			targetKeys := map[int][]string{}
			for _, sc := range last.Switch {
				if bid, ok2 := mir.BlockAtPC(sc.Target); ok2 {
					targetKeys[bid] = append(targetKeys[bid], fmt.Sprintf("%d", sc.Key))
				}
			}
			for _, sc := range bb.Succs {
				if !live[sc] {
					continue
				}
				kind := "default"
				if keys := targetKeys[sc]; len(keys) > 0 {
					kind = "case:" + strings.Join(keys, ",")
				}
				edges = append(edges, cfgEdge{From: bb.ID, To: sc, Kind: kind})
			}
		} else {
			for _, sc := range bb.Succs {
				if !live[sc] {
					continue
				}
				kind := "fallthrough"
				if last != nil && last.Op == ir.OpGoto {
					kind = "goto"
				}
				if mir.Dominates(sc, bb.ID) {
					kind = "back_edge"
				}
				edges = append(edges, cfgEdge{From: bb.ID, To: sc, Kind: kind})
			}
		}
		// Exception edges
		for _, tid := range bb.TryIDs {
			if tid < 0 || tid >= len(mir.TryGroups) {
				continue
			}
			tg := mir.TryGroups[tid]
			for _, h := range tg.Handlers {
				if live[h.BlockID] {
					edges = append(edges, cfgEdge{From: bb.ID, To: h.BlockID, Kind: "catch:" + shortJavaType(h.TypeDesc)})
				}
			}
			if tg.CatchAllBB >= 0 && live[tg.CatchAllBB] {
				edges = append(edges, cfgEdge{From: bb.ID, To: tg.CatchAllBB, Kind: "catch_all"})
			}
		}
	}

	var params []string
	for _, p := range mth.Params {
		params = append(params, shortJavaType(p))
	}
	res := cfgResult{
		Class:                dex.DescriptorToJava(mir.ClassDesc),
		Method:               mth.Name,
		Signature:            fmt.Sprintf("%s %s(%s)", shortJavaType(mth.ReturnType), mth.Name, strings.Join(params, ", ")),
		Deobfuscated:         doDeobf,
		Blocks:               len(nodes),
		Edges:                len(edges),
		CyclomaticComplexity: max(1, len(edges)-len(nodes)+2),
		LoopHeaders:          loopHeaders,
		TryGroups:            len(mir.TryGroups),
		HasSwitch:            hasSwitch,
		HasCFFDispatcher:     hasRawCFF,
		Nodes:                nodes,
		EdgeList:             edges,
	}
	df.ResetCache()

	switch strings.ToLower(format) {
	case "mermaid":
		return formatCFGMermaid(res), false
	case "dot":
		return formatCFGDot(res), false
	case "compact":
		return formatCFGCompact(res), false
	default:
		return toJSON(res)
	}
}

func detectRawCFFShape(m *ir.MethodIR) bool {
	for _, bb := range m.Blocks {
		if !bb.IsLoopHeader || len(bb.Preds) < 2 {
			continue
		}
		for i := len(bb.Insns) - 1; i >= 0; i-- {
			ins := bb.Insns[i]
			if ins.Dead {
				continue
			}
			if ins.Op == ir.OpSwitch && len(ins.Switch) >= 2 {
				return true
			}
			break
		}
	}
	return false
}

func compactInsnPreview(ins *ir.Insn) string {
	switch ins.Op {
	case ir.OpInvoke:
		return fmt.Sprintf("call %s.%s", shortJavaType(ins.MethodRef.Class), ins.MethodRef.Name)
	case ir.OpConstStr:
		lit := ins.StrLit
		if len(lit) > 28 {
			lit = lit[:25] + "..."
		}
		return fmt.Sprintf("str %q", lit)
	case ir.OpConstInt:
		return fmt.Sprintf("const %d", ins.IntLit)
	case ir.OpBinary:
		if ins.HasLit {
			return fmt.Sprintf("bin %s %d", ins.SubOp, ins.IntLit)
		}
		return "bin " + ins.SubOp
	case ir.OpIf:
		return "if " + ins.Cond.String()
	case ir.OpSwitch:
		return fmt.Sprintf("switch (%d cases)", len(ins.Switch))
	case ir.OpReturn:
		if len(ins.Args) == 0 {
			return "return"
		}
		return "return val"
	case ir.OpThrow:
		return "throw"
	case ir.OpInstanceGet:
		return "iget " + ins.FieldRef.Name
	case ir.OpInstancePut:
		return "iput " + ins.FieldRef.Name
	case ir.OpStaticGet:
		return "sget " + shortJavaType(ins.FieldRef.Class) + "." + ins.FieldRef.Name
	case ir.OpStaticPut:
		return "sput " + shortJavaType(ins.FieldRef.Class) + "." + ins.FieldRef.Name
	case ir.OpNewInstance:
		return "new " + shortJavaType(ins.TypeRef.Desc)
	case ir.OpNewArray:
		return "new-array " + shortJavaType(ins.TypeRef.Desc)
	default:
		return ""
	}
}

func formatCFGMermaid(r cfgResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "flowchart TD\n")
	fmt.Fprintf(&sb, "    %%%% %s.%s | CC=%d | blocks=%d edges=%d", r.Class, r.Signature, r.CyclomaticComplexity, r.Blocks, r.Edges)
	if r.HasCFFDispatcher {
		sb.WriteString(" | RAW_CFF_DETECTED")
	}
	sb.WriteByte('\n')
	for _, n := range r.Nodes {
		lbl := fmt.Sprintf("B%d (%s)", n.ID, n.PCRange)
		if len(n.Tags) > 0 {
			lbl += " [" + strings.Join(n.Tags, ",") + "]"
		}
		for _, p := range n.Preview {
			safe := strings.ReplaceAll(strings.ReplaceAll(p, `"`, `'`), "\n", " ")
			lbl += "\\n" + safe
		}
		fmt.Fprintf(&sb, "    B%d[\"%s\"]\n", n.ID, lbl)
	}
	for _, e := range r.EdgeList {
		lbl := strings.ReplaceAll(e.Kind, `"`, `'`)
		if lbl == "fallthrough" || lbl == "goto" {
			fmt.Fprintf(&sb, "    B%d --> B%d\n", e.From, e.To)
		} else {
			fmt.Fprintf(&sb, "    B%d -->|%s| B%d\n", e.From, lbl, e.To)
		}
	}
	return sb.String()
}

func formatCFGDot(r cfgResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "digraph \"%s.%s\" {\n", r.Class, r.Method)
	sb.WriteString("  node [shape=box, fontname=monospace];\n")
	for _, n := range r.Nodes {
		lbl := fmt.Sprintf("B%d %s\\l", n.ID, n.PCRange)
		for _, p := range n.Preview {
			lbl += strings.ReplaceAll(p, `"`, `'`) + "\\l"
		}
		fmt.Fprintf(&sb, "  B%d [label=\"%s\"];\n", n.ID, lbl)
	}
	for _, e := range r.EdgeList {
		fmt.Fprintf(&sb, "  B%d -> B%d [label=\"%s\"];\n", e.From, e.To, strings.ReplaceAll(e.Kind, `"`, `'`))
	}
	sb.WriteString("}\n")
	return sb.String()
}

func formatCFGCompact(r cfgResult) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "CFG %s.%s | blocks=%d edges=%d CC=%d loops=%v tries=%d deobf=%v rawCFF=%v\n",
		r.Class, r.Signature, r.Blocks, r.Edges, r.CyclomaticComplexity, r.LoopHeaders, r.TryGroups, r.Deobfuscated, r.HasCFFDispatcher)
	outMap := map[int][]string{}
	for _, e := range r.EdgeList {
		outMap[e.From] = append(outMap[e.From], fmt.Sprintf("B%d(%s)", e.To, e.Kind))
	}
	for _, n := range r.Nodes {
		tagStr := ""
		if len(n.Tags) > 0 {
			tagStr = " [" + strings.Join(n.Tags, ",") + "]"
		}
		fmt.Fprintf(&sb, "  B%d %s%s -> %s", n.ID, n.PCRange, tagStr, strings.Join(outMap[n.ID], ", "))
		if len(n.Calls) > 0 {
			fmt.Fprintf(&sb, " | calls:%s", strings.Join(n.Calls, ","))
		}
		if len(n.Strings) > 0 {
			fmt.Fprintf(&sb, " | str:%q", n.Strings)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func formatCallGraphMethodKey(m dex.MethodID) string {
	cls := dex.DescriptorToJava(m.Class)
	params := make([]string, len(m.Params))
	for i, p := range m.Params {
		params[i] = dex.DescriptorToJava(p)
	}
	return fmt.Sprintf("%s.%s(%s):%s", cls, m.Name, strings.Join(params, ", "), dex.DescriptorToJava(m.ReturnType))
}

func matchesSeedExact(m dex.MethodID, key string, normSeed string) bool {
	cls := dex.DescriptorToJava(m.Class)
	clsMethod := cls + "." + m.Name
	if key == normSeed || clsMethod == normSeed || cls == normSeed {
		return true
	}
	// Also support Class.method(SimpleParam1, SimpleParam2)
	if lp := strings.IndexByte(normSeed, '('); lp > 0 {
		prefix := normSeed[:lp]
		if prefix == clsMethod {
			return ir.MatchMethodSelector(m.Name, shortJavaType(m.Class), m.ReturnType, m.Params, m.Name, -1, normSeed[lp:])
		}
	}
	// Simple class name match (e.g. "HelloWorld" matching "HelloWorld" or "pkg.HelloWorld")
	if !strings.ContainsRune(normSeed, '.') && (cls == normSeed || strings.HasSuffix(cls, "."+normSeed)) {
		return true
	}
	return false
}

// buildCallGraph runs a bounded-memory streaming BFS direct-invoke call graph starting from seed symbol.
func (s *Server) buildCallGraph(seed, direction, matchMode string, maxDepth, maxNodes int, format string) (string, bool) {
	if maxDepth <= 0 {
		maxDepth = 2
	}
	if maxDepth > 4 {
		maxDepth = 4
	}
	if maxNodes <= 0 {
		maxNodes = 60
	}
	if direction == "" {
		direction = "both"
	}
	if matchMode == "" {
		matchMode = "auto"
	}
	wantCallees := direction == "callees" || direction == "both"
	wantCallers := direction == "callers" || direction == "both"

	s.mu.Lock()
	b := s.bundle
	kind := s.targetKind
	s.mu.Unlock()
	if b == nil {
		return unsupportedTargetErr("get_call_graph", kind, "dex"), true
	}

	type cgEdge struct {
		From string `json:"from"`
		To   string `json:"to"`
	}

	normSeed := normalizeClassQuery(seed)
	seedLow := strings.ToLower(normSeed)

	// Step 1: Resolve exact seeds first (unless match_mode == "substring") so broad seeds
	// do not accidentally match unrelated symbols.
	frontierSet := map[string]bool{}
	matchModeUsed := matchMode
	resolveSeeds := func(useExact bool) error {
		return b.ForEachDex(func(_ int, df *dex.File) error {
			for i := uint32(0); i < df.Header.MethodIDsSize; i++ {
				m := df.Method(i)
				k := formatCallGraphMethodKey(m)
				if useExact {
					if matchesSeedExact(m, k, normSeed) {
						frontierSet[k] = true
					}
				} else {
					if strings.Contains(strings.ToLower(k), seedLow) {
						frontierSet[k] = true
					}
				}
			}
			df.ResetCache()
			return nil
		})
	}

	switch matchMode {
	case "exact":
		if err := resolveSeeds(true); err != nil {
			return err.Error(), true
		}
		matchModeUsed = "exact"
	case "substring":
		if err := resolveSeeds(false); err != nil {
			return err.Error(), true
		}
		matchModeUsed = "substring"
	default: // "auto"
		if err := resolveSeeds(true); err != nil {
			return err.Error(), true
		}
		if len(frontierSet) > 0 {
			matchModeUsed = "exact"
		} else {
			if err := resolveSeeds(false); err != nil {
				return err.Error(), true
			}
			matchModeUsed = "substring"
		}
	}

	resolvedSeeds := make([]string, 0, len(frontierSet))
	for k := range frontierSet {
		resolvedSeeds = append(resolvedSeeds, k)
	}
	sort.Strings(resolvedSeeds)

	seenNode := map[string]int{} // full method key -> depth
	seenEdge := map[string]bool{}
	var edges []cgEdge
	var order []string
	var insnBuf []dex.DecodedInsn
	truncated := false
	truncationReason := ""

	addNode := func(nm string, d int) bool {
		if _, ok := seenNode[nm]; ok {
			return true
		}
		if len(seenNode) >= maxNodes {
			truncated = true
			if truncationReason == "" {
				truncationReason = fmt.Sprintf("max_nodes limit (%d) reached", maxNodes)
			}
			return false
		}
		seenNode[nm] = d
		order = append(order, nm)
		return true
	}

	frontier := make(map[string]bool, len(frontierSet))
	for _, sKey := range resolvedSeeds {
		if len(frontier) >= maxNodes {
			truncated = true
			truncationReason = fmt.Sprintf("max_nodes limit (%d) reached while seeding", maxNodes)
			break
		}
		frontier[sKey] = true
	}

	expanded := map[string]bool{}
	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		if len(seenNode) >= maxNodes {
			truncated = true
			if truncationReason == "" {
				truncationReason = fmt.Sprintf("max_nodes limit (%d) reached", maxNodes)
			}
			break
		}
		nextSet := map[string]bool{}
		err := b.ForEachDex(func(_ int, df *dex.File) error {
			mMatch := make([]bool, df.Header.MethodIDsSize)
			anyM := false
			for i := uint32(0); i < df.Header.MethodIDsSize; i++ {
				k := formatCallGraphMethodKey(df.Method(i))
				if frontier[k] {
					mMatch[i] = true
					anyM = true
				}
			}
			for ci := uint32(0); ci < df.Header.ClassDefsSize; ci++ {
				cd := df.ClassDefAt(ci)
				cdata := df.ParseClassData(cd)
				allM := append(append([]dex.EncodedMethod(nil), cdata.DirectMethods...), cdata.VirtualMethods...)
				for _, em := range allM {
					if em.CodeOff == 0 {
						continue
					}
					callerKey := formatCallGraphMethodKey(df.Method(em.MethodIdx))
					callerHit := frontier[callerKey]
					if !callerHit && !anyM {
						continue
					}
					codeItem, ok := df.ParseCodeItem(em.CodeOff)
					if !ok {
						continue
					}
					insnBuf = df.DecodeInstructions(codeItem, insnBuf)
					for _, di := range insnBuf {
						if di.Op < 0x6e || di.Op > 0x78 || di.Op == 0x73 {
							continue
						}
						if di.B < 0 || uint32(di.B) >= df.Header.MethodIDsSize {
							continue
						}
						calleeID := uint32(di.B)
						calleeHit := anyM && mMatch[calleeID]
						if (wantCallees && callerHit) || (wantCallers && calleeHit) {
							calleeKey := formatCallGraphMethodKey(df.Method(calleeID))
							ek := callerKey + "->" + calleeKey
							if !seenEdge[ek] {
								if !addNode(callerKey, depth) || !addNode(calleeKey, depth+1) {
									continue
								}
								seenEdge[ek] = true
								edges = append(edges, cgEdge{From: callerKey, To: calleeKey})
								if wantCallees && callerHit && !expanded[calleeKey] {
									nextSet[calleeKey] = true
								}
								if wantCallers && calleeHit && !expanded[callerKey] {
									nextSet[callerKey] = true
								}
							}
						}
					}
				}
			}
			df.ResetCache()
			return nil
		})
		if err != nil {
			return err.Error(), true
		}
		for k := range frontier {
			expanded[k] = true
		}
		frontier = nextSet
		if depth == maxDepth-1 && len(frontier) > 0 && !truncated {
			truncated = true
			truncationReason = fmt.Sprintf("max_depth limit (%d) reached with %d unexpanded node(s)", maxDepth, len(frontier))
		}
	}

	if edges == nil {
		edges = []cgEdge{}
	}
	if order == nil {
		order = []string{}
	}
	knownOmissions := []string{
		"virtual/interface dispatch targets beyond declared bytecode callee type",
		"reflection (Method.invoke / Constructor.newInstance)",
		"dynamic proxies and invoke-custom/lambda targets",
		"JNI native-to-Java callbacks",
	}

	if strings.ToLower(format) == "mermaid" {
		var sb strings.Builder
		sb.WriteString("flowchart LR\n")
		fmt.Fprintf(&sb, "    %%%% scope: direct_bytecode_invoke | match_mode=%s | depth=%d | max_nodes=%d | truncated=%v\n",
			matchModeUsed, maxDepth, maxNodes, truncated)
		idMap := map[string]string{}
		for i, n := range order {
			id := fmt.Sprintf("N%d", i)
			idMap[n] = id
			short := strings.ReplaceAll(n, `"`, `'`)
			if len(short) > 64 {
				short = short[len(short)-61:]
			}
			fmt.Fprintf(&sb, "    %s[\"%s\"]\n", id, short)
		}
		for _, e := range edges {
			if f, ok1 := idMap[e.From]; ok1 {
				if t, ok2 := idMap[e.To]; ok2 {
					fmt.Fprintf(&sb, "    %s --> %s\n", f, t)
				}
			}
		}
		return sb.String(), false
	}

	res := map[string]any{
		"seed":            seed,
		"match_mode":      matchModeUsed,
		"resolved_seeds":  resolvedSeeds,
		"direction":       direction,
		"depth":           maxDepth,
		"max_nodes":       maxNodes,
		"truncated":       truncated,
		"edge_kind":       "direct_bytecode_invoke",
		"known_omissions": knownOmissions,
		"nodes":           order,
		"edges":           edges,
	}
	if truncationReason != "" {
		res["truncation_reason"] = truncationReason
	}
	s.attachPartialMetadata(res)
	return toJSON(res)
}

// disassembleMethod returns compact Dalvik bytecode disassembly with resolved refs and try/catch info.
func (s *Server) disassembleMethod(classQuery, methodName string, paramCount int, signature string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bundle == nil {
		return unsupportedTargetErr("get_method_smali", s.targetKind, "dex"), true
	}
	df, cd, em, mth, err := s.locateMethod(classQuery, methodName, paramCount, signature)
	if err != nil {
		return err.Error(), true
	}
	if em.CodeOff == 0 {
		return fmt.Sprintf(".method %s(%s)%s # abstract/native", mth.Name, strings.Join(mth.Params, ""), mth.ReturnType), false
	}
	ci, ok := df.ParseCodeItem(em.CodeOff)
	if !ok {
		return "failed to parse code item", true
	}
	insns := df.DecodeInstructions(ci, nil)
	var sb strings.Builder
	fmt.Fprintf(&sb, ".class %s\n.method %s(%s)%s\n", df.TypeDescriptor(cd.ClassIdx), mth.Name, strings.Join(mth.Params, ""), mth.ReturnType)
	fmt.Fprintf(&sb, "    .registers %d  # ins=%d outs=%d tries=%d\n", ci.RegistersSize, ci.InsSize, ci.OutsSize, len(ci.Tries))
	for _, di := range insns {
		info := dalvikOpName(di.Op)
		switch {
		case di.Op == 0x1a || di.Op == 0x1b:
			info += fmt.Sprintf(" v%d, %q", di.A, df.String(uint32(di.B)))
		case di.Op >= 0x6e && di.Op <= 0x78 && di.Op != 0x73:
			cm := df.Method(uint32(di.B))
			info += fmt.Sprintf(" %s->%s(%s)%s", cm.Class, cm.Name, strings.Join(cm.Params, ""), cm.ReturnType)
		case di.Op >= 0x52 && di.Op <= 0x5f:
			f := df.Field(uint32(di.C))
			info += fmt.Sprintf(" v%d, v%d, %s->%s:%s", di.A, di.B, f.Class, f.Name, f.Type)
		case di.Op >= 0x60 && di.Op <= 0x6d:
			f := df.Field(uint32(di.B))
			info += fmt.Sprintf(" v%d, %s->%s:%s", di.A, f.Class, f.Name, f.Type)
		case di.Op == 0x1c || di.Op == 0x1f || di.Op == 0x22:
			info += fmt.Sprintf(" v%d, %s", di.A, df.TypeDescriptor(uint32(di.B)))
		case di.Target >= 0:
			info += fmt.Sprintf(" -> 0x%x", di.Target)
		case di.Op == 0x16 || di.Op == 0x17 || di.Op == 0x18 || di.Op == 0x19:
			info += fmt.Sprintf(" v%d, %d", di.A, di.WideLit)
		case di.Op >= 0x12 && di.Op <= 0x15:
			info += fmt.Sprintf(" v%d, %d", di.A, di.B)
		default:
			if di.A != 0 || di.B != 0 {
				info += fmt.Sprintf(" v%d, %d", di.A, di.B)
			}
		}
		fmt.Fprintf(&sb, "    %04x: %s\n", di.PC, info)
	}
	for i, tr := range ci.Tries {
		fmt.Fprintf(&sb, "    .try[%d] 0x%x..0x%x", i, tr.StartAddr, tr.StartAddr+uint32(tr.InsnCount))
		for _, h := range tr.Handlers {
			fmt.Fprintf(&sb, " catch %s -> 0x%x", h.TypeDesc, h.Addr)
		}
		if tr.CatchAllAt >= 0 {
			fmt.Fprintf(&sb, " catchall -> 0x%x", tr.CatchAllAt)
		}
		sb.WriteByte('\n')
	}
	df.ResetCache()
	return sb.String(), false
}

func dalvikOpName(op byte) string {
	switch op {
	case 0x00:
		return "nop"
	case 0x01, 0x02, 0x03:
		return "move"
	case 0x04, 0x05, 0x06:
		return "move-wide"
	case 0x07, 0x08, 0x09:
		return "move-object"
	case 0x0a:
		return "move-result"
	case 0x0b:
		return "move-result-wide"
	case 0x0c:
		return "move-result-object"
	case 0x0d:
		return "move-exception"
	case 0x0e:
		return "return-void"
	case 0x0f:
		return "return"
	case 0x10:
		return "return-wide"
	case 0x11:
		return "return-object"
	case 0x12, 0x13, 0x14, 0x15:
		return "const"
	case 0x16, 0x17, 0x18, 0x19:
		return "const-wide"
	case 0x1a, 0x1b:
		return "const-string"
	case 0x1c:
		return "const-class"
	case 0x1d:
		return "monitor-enter"
	case 0x1e:
		return "monitor-exit"
	case 0x1f:
		return "check-cast"
	case 0x20:
		return "instance-of"
	case 0x21:
		return "array-length"
	case 0x22:
		return "new-instance"
	case 0x23:
		return "new-array"
	case 0x24, 0x25:
		return "filled-new-array"
	case 0x26:
		return "fill-array-data"
	case 0x27:
		return "throw"
	case 0x28, 0x29, 0x2a:
		return "goto"
	case 0x2b:
		return "packed-switch"
	case 0x2c:
		return "sparse-switch"
	case 0x32:
		return "if-eq"
	case 0x33:
		return "if-ne"
	case 0x34:
		return "if-lt"
	case 0x35:
		return "if-ge"
	case 0x36:
		return "if-gt"
	case 0x37:
		return "if-le"
	case 0x38:
		return "if-eqz"
	case 0x39:
		return "if-nez"
	case 0x3a:
		return "if-ltz"
	case 0x3b:
		return "if-gez"
	case 0x3c:
		return "if-gtz"
	case 0x3d:
		return "if-lez"
	case 0x6e, 0x74:
		return "invoke-virtual"
	case 0x6f, 0x75:
		return "invoke-super"
	case 0x70, 0x76:
		return "invoke-direct"
	case 0x71, 0x77:
		return "invoke-static"
	case 0x72, 0x78:
		return "invoke-interface"
	case 0xfc, 0xfd:
		return "invoke-custom"
	default:
		if op >= 0x44 && op <= 0x4a {
			return "aget"
		}
		if op >= 0x4b && op <= 0x51 {
			return "aput"
		}
		if op >= 0x52 && op <= 0x58 {
			return "iget"
		}
		if op >= 0x59 && op <= 0x5f {
			return "iput"
		}
		if op >= 0x60 && op <= 0x66 {
			return "sget"
		}
		if op >= 0x67 && op <= 0x6d {
			return "sput"
		}
		return fmt.Sprintf("op_0x%02x", op)
	}
}
