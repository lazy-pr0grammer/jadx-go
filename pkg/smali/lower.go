package smali

import (
	"bytes"
	"math"
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

// TranslateOptions configures Smali-to-Java translation.
type TranslateOptions struct {
	Clsp           *clsp.Graph
	Renamer        *deobf.Renamer
	DisableDecrypt bool
}

// TranslateFile parses a .smali file and translates it into clean Java source code.
func TranslateFile(path string) (string, []byte, error) {
	return TranslateFileWithOptions(path, TranslateOptions{})
}

// TranslateFileWithOptions parses a .smali file and translates it into Java using opts.
func TranslateFileWithOptions(path string, opts TranslateOptions) (string, []byte, error) {
	cls, err := ParseFile(path)
	if err != nil {
		return "", nil, err
	}
	return TranslateClassWithOptions(cls, opts)
}

// TranslateString parses Smali source text and translates it into clean Java source code.
func TranslateString(src string) (string, []byte, error) {
	cls, err := ParseString(src)
	if err != nil {
		return "", nil, err
	}
	return TranslateClassWithOptions(cls, TranslateOptions{})
}

// TranslateClass lowers a parsed Smali Class into pkg/ir and emits Java source code.
func TranslateClass(cls *Class) (string, []byte, error) {
	return TranslateClassWithOptions(cls, TranslateOptions{})
}

// TranslateClassWithOptions lowers a parsed Smali Class into pkg/ir using opts.
func TranslateClassWithOptions(cls *Class, opts TranslateOptions) (string, []byte, error) {
	ext := &ir.ExternalClass{
		Descriptor:  cls.Descriptor,
		SuperDesc:   cls.SuperDesc,
		Interfaces:  cls.Interfaces,
		AccessFlags: cls.AccessFlags,
		Signature:   cls.Signature,
		Fields:      make([]ir.ExternalField, len(cls.Fields)),
		Methods:     make([]ir.ExternalMethod, len(cls.Methods)),
	}
	for i, f := range cls.Fields {
		ext.Fields[i] = ir.ExternalField{
			Name:        f.Name,
			TypeDesc:    f.TypeDesc,
			AccessFlags: f.AccessFlags,
			Signature:   f.Signature,
			InitExpr:    f.InitExpr,
		}
	}
	for i := range cls.Methods {
		ext.Methods[i] = lowerMethod(cls, &cls.Methods[i])
	}

	cg := ir.ClassCodegen{
		Clsp:    opts.Clsp,
		Renamer: opts.Renamer,
	}
	var out bytes.Buffer
	cg.EmitExternalClass(ext, &out)
	return cls.Descriptor, out.Bytes(), nil
}

func lowerMethod(cls *Class, m *Method) ir.ExternalMethod {
	totalRegs := m.TotalRegisters()
	insSize := m.InsCount()
	localsCount := totalRegs - insSize
	if localsCount < 0 {
		localsCount = 0
	}

	// Map p-register parameter names to sequential parameter indices
	paramNames := make([]string, len(m.ParamDescs))
	pSlot := 0
	if m.AccessFlags&dex.AccStatic == 0 {
		pSlot = 1 // p0 is 'this'
	}
	for i, pDesc := range m.ParamDescs {
		if nm, ok := m.ParamNames[pSlot]; ok {
			paramNames[i] = nm
		}
		if dex.IsWideDescriptor(pDesc) {
			pSlot += 2
		} else {
			pSlot++
		}
	}

	em := ir.ExternalMethod{
		Name:        m.Name,
		ReturnDesc:  m.ReturnDesc,
		ParamDescs:  m.ParamDescs,
		ParamNames:  paramNames,
		AccessFlags: m.AccessFlags,
		Signature:   m.Signature,
		Throws:      m.Throws,
		HasCode:     len(m.Insns) > 0,
	}
	if len(m.Insns) == 0 {
		return em
	}

	// Build debug local hints mapped to resolved registers
	debugInfo := dex.DebugInfo{ParamNames: paramNames}
	for _, lh := range m.LocalHints {
		r := resolveReg(lh.RegToken, localsCount)
		if r >= 0 {
			debugInfo.Locals = append(debugInfo.Locals, dex.LocalVar{
				Reg:      int(r),
				Name:     lh.Name,
				TypeDesc: lh.TypeDesc,
				StartPC:  0,
				EndPC:    uint32(len(m.Insns) + 1),
			})
		}
	}

	mir := &ir.MethodIR{
		ClassDesc: cls.Descriptor,
		Method: dex.MethodID{
			Class:      cls.Descriptor,
			Name:       m.Name,
			ReturnType: m.ReturnDesc,
			Params:     m.ParamDescs,
		},
		AccessFlags: m.AccessFlags,
		Code: dex.CodeItem{
			RegistersSize: uint16(totalRegs),
			InsSize:       uint16(insSize),
			InsnsSize:     uint32(len(m.Insns)),
		},
		Debug:     debugInfo,
		Signature: m.Signature,
		Throws:    m.Throws,
	}

	buildSmaliCFG(mir, m, localsCount)
	em.IR = mir
	return em
}

func buildSmaliCFG(mir *ir.MethodIR, m *Method, localsCount int) {
	nInsns := len(m.Insns)
	if nInsns == 0 {
		return
	}

	// 1. Identify basic block leader instruction indices
	leaders := make([]bool, nInsns+1)
	leaders[0] = true

	for idx, ri := range m.Insns {
		op := ri.Opcode
		if strings.HasPrefix(op, "goto") {
			if tgt, ok := m.Labels[strings.TrimSpace(ri.Operands)]; ok && tgt < nInsns {
				leaders[tgt] = true
			}
			if idx+1 < nInsns {
				leaders[idx+1] = true
			}
		} else if strings.HasPrefix(op, "if-") {
			ops := splitOperands(ri.Operands)
			if len(ops) > 0 {
				if tgt, ok := m.Labels[ops[len(ops)-1]]; ok && tgt < nInsns {
					leaders[tgt] = true
				}
			}
			if idx+1 < nInsns {
				leaders[idx+1] = true
			}
		} else if op == "packed-switch" || op == "sparse-switch" {
			ops := splitOperands(ri.Operands)
			if len(ops) >= 2 {
				lbl := ops[1]
				if ps, ok := m.PackedSwitches[lbl]; ok {
					for _, t := range ps.Targets {
						if ti, ok := m.Labels[t]; ok && ti < nInsns {
							leaders[ti] = true
						}
					}
				}
				if ss, ok := m.SparseSwitches[lbl]; ok {
					for _, e := range ss {
						if ti, ok := m.Labels[e.Target]; ok && ti < nInsns {
							leaders[ti] = true
						}
					}
				}
			}
			if idx+1 < nInsns {
				leaders[idx+1] = true
			}
		} else if strings.HasPrefix(op, "return") || op == "throw" {
			if idx+1 < nInsns {
				leaders[idx+1] = true
			}
		}
	}

	catchTypes := make(map[int]string)
	isCatchIdx := make(map[int]bool)
	for _, cs := range m.Catches {
		if s, ok := m.Labels[cs.StartLbl]; ok && s < nInsns {
			leaders[s] = true
		}
		if e, ok := m.Labels[cs.EndLbl]; ok && e < nInsns {
			leaders[e] = true
		}
		if h, ok := m.Labels[cs.HandLbl]; ok && h < nInsns {
			leaders[h] = true
			isCatchIdx[h] = true
			if _, exists := catchTypes[h]; !exists {
				catchTypes[h] = cs.TypeDesc
			}
		}
	}

	// 2. Partition instructions into BasicBlocks and lower opcodes to IR
	idxToBlock := make([]int, nInsns)
	for i := range idxToBlock {
		idxToBlock[i] = -1
	}

	var cur *ir.BasicBlock
	var lastPending *ir.Insn

	for idx, ri := range m.Insns {
		if cur == nil || leaders[idx] {
			bb := &ir.BasicBlock{
				ID:        len(mir.Blocks),
				StartPC:   uint32(idx),
				IDom:      -1,
				TryStart:  -1,
				IsCatch:   isCatchIdx[idx],
				CatchType: catchTypes[idx],
			}
			mir.Blocks = append(mir.Blocks, bb)
			idxToBlock[idx] = bb.ID
			mir.SetBlockAtPC(uint32(idx), bb.ID)
			cur = bb
			lastPending = nil
		}
		cur.EndPC = uint32(idx + 1)

		// Fold move-result* directly into preceding invoke / filled-new-array
		if strings.HasPrefix(ri.Opcode, "move-result") {
			if lastPending != nil {
				r := resolveReg(ri.Operands, localsCount)
				resType := ir.TUnknown
				if lastPending.Op == ir.OpInvoke && lastPending.MethodRef.ReturnType != "" {
					resType = ir.TypeFromDesc(lastPending.MethodRef.ReturnType)
				} else if lastPending.Op == ir.OpFilledNewArray {
					resType = lastPending.TypeRef
				} else if ri.Opcode == "move-result-wide" {
					resType = ir.TLong
				}
				lastPending.HasDst = true
				lastPending.Dst = ir.VarRef{Reg: r, Type: resType}
				lastPending = nil
				continue
			}
		}
		lastPending = nil

		ins := lowerSmaliInsn(ri, m, localsCount)
		if ins == nil {
			continue
		}
		cur.Insns = append(cur.Insns, ins)
		if ins.Op == ir.OpInvoke || ins.Op == ir.OpFilledNewArray {
			lastPending = ins
		}
	}

	// 3. Build TryGroups
	for _, cs := range m.Catches {
		sIdx, ok1 := m.Labels[cs.StartLbl]
		eIdx, ok2 := m.Labels[cs.EndLbl]
		hIdx, ok3 := m.Labels[cs.HandLbl]
		if !ok1 || !ok2 || !ok3 || hIdx >= nInsns || idxToBlock[hIdx] < 0 {
			continue
		}
		tgIdx := -1
		for i := range mir.TryGroups {
			if mir.TryGroups[i].StartPC == uint32(sIdx) && mir.TryGroups[i].EndPC == uint32(eIdx) {
				tgIdx = i
				break
			}
		}
		if tgIdx < 0 {
			tgIdx = len(mir.TryGroups)
			mir.TryGroups = append(mir.TryGroups, ir.TryGroup{
				ID:         tgIdx,
				StartPC:    uint32(sIdx),
				EndPC:      uint32(eIdx),
				CatchAllBB: -1,
			})
		}
		if cs.TypeDesc == "" {
			mir.TryGroups[tgIdx].CatchAllBB = idxToBlock[hIdx]
		} else {
			mir.TryGroups[tgIdx].Handlers = append(mir.TryGroups[tgIdx].Handlers, ir.CatchLink{
				TypeDesc: cs.TypeDesc,
				BlockID:  idxToBlock[hIdx],
			})
		}
	}

	// 4. Connect CFG edges
	addEdge := func(from, to int) {
		if from < 0 || from >= len(mir.Blocks) || to < 0 || to >= len(mir.Blocks) {
			return
		}
		fb := mir.Blocks[from]
		for _, s := range fb.Succs {
			if s == to {
				return
			}
		}
		fb.Succs = append(fb.Succs, to)
		mir.Blocks[to].Preds = append(mir.Blocks[to].Preds, from)
	}

	blockAtIdx := func(idx int) (int, bool) {
		if idx >= 0 && idx < len(idxToBlock) && idxToBlock[idx] >= 0 {
			return idxToBlock[idx], true
		}
		return 0, false
	}

	for i, bb := range mir.Blocks {
		for _, tg := range mir.TryGroups {
			if bb.StartPC >= tg.StartPC && bb.StartPC < tg.EndPC {
				if bb.TryStart == -1 {
					bb.TryStart = tg.ID
				}
				bb.TryIDs = append(bb.TryIDs, tg.ID)
			}
		}

		if len(bb.Insns) == 0 {
			if i+1 < len(mir.Blocks) {
				addEdge(i, i+1)
			}
			continue
		}
		last := bb.Insns[len(bb.Insns)-1]
		switch last.Op {
		case ir.OpGoto:
			if tbb, ok := blockAtIdx(int(last.IntLit)); ok {
				addEdge(i, tbb)
			}
		case ir.OpIf:
			if tbb, ok := blockAtIdx(int(last.IntLit)); ok {
				addEdge(i, tbb)
			}
			if i+1 < len(mir.Blocks) {
				addEdge(i, i+1)
			}
		case ir.OpSwitch:
			for _, sc := range last.Switch {
				if tbb, ok := blockAtIdx(int(sc.Target)); ok {
					addEdge(i, tbb)
				}
			}
			if i+1 < len(mir.Blocks) {
				addEdge(i, i+1)
			}
		case ir.OpReturn, ir.OpThrow:
		default:
			if i+1 < len(mir.Blocks) {
				addEdge(i, i+1)
			}
		}
	}
}

func lowerSmaliInsn(ri RawInsn, m *Method, localsCount int) *ir.Insn {
	op := ri.Opcode
	if op == "nop" {
		return nil
	}
	ops := splitOperands(ri.Operands)
	reg := func(i int) ir.VarRef {
		if i < len(ops) {
			return ir.VarRef{Reg: resolveReg(ops[i], localsCount)}
		}
		return ir.VarRef{Reg: -1}
	}
	in := &ir.Insn{PC: uint32(ri.Index)}

	switch {
	// Moves
	case strings.HasPrefix(op, "move-exception"):
		in.Op = ir.OpMoveException
		in.HasDst = true
		in.Dst = reg(0)
		return in
	case strings.HasPrefix(op, "move") && !strings.HasPrefix(op, "move-result"):
		in.Op = ir.OpMove
		in.HasDst = true
		in.Dst = reg(0)
		in.Args = []ir.VarRef{reg(1)}
		return in

	// Returns & Throw
	case op == "return-void":
		in.Op = ir.OpReturn
		return in
	case strings.HasPrefix(op, "return"):
		in.Op = ir.OpReturn
		in.Args = []ir.VarRef{reg(0)}
		return in
	case op == "throw":
		in.Op = ir.OpThrow
		in.Args = []ir.VarRef{reg(0)}
		return in

	// Monitors
	case op == "monitor-enter":
		in.Op = ir.OpMonitorEnter
		in.Args = []ir.VarRef{reg(0)}
		return in
	case op == "monitor-exit":
		in.Op = ir.OpMonitorExit
		in.Args = []ir.VarRef{reg(0)}
		return in

	// Constants
	case op == "const-string" || op == "const-string/jumbo":
		in.Op = ir.OpConstStr
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TString}
		if len(ops) >= 2 {
			in.StrLit = unquoteSmaliString(ops[1])
		}
		return in
	case op == "const-class":
		in.Op = ir.OpConstClass
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TypeFromDesc("Ljava/lang/Class;")}
		if len(ops) >= 2 {
			in.TypeRef = ir.TypeFromDesc(ops[1])
		}
		return in
	case strings.HasPrefix(op, "const-wide"):
		in.Op = ir.OpConstInt
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TLong}
		if len(ops) >= 2 {
			tok := ops[1]
			if strings.HasSuffix(tok, "d") && !strings.HasPrefix(tok, "0x") && !strings.HasPrefix(tok, "-0x") {
				if fv, err := strconv.ParseFloat(strings.TrimSuffix(tok, "d"), 64); err == nil {
					in.Op = ir.OpConstDouble
					in.Dst.Type = ir.TDouble
					in.FloatLit = fv
					return in
				}
			}
			in.IntLit = parseSmaliInt(tok)
		}
		return in
	case strings.HasPrefix(op, "const"):
		in.Op = ir.OpConstInt
		in.HasDst = true
		in.Dst = reg(0)
		if len(ops) >= 2 {
			tok := ops[1]
			if strings.HasSuffix(tok, "f") && !strings.HasPrefix(tok, "0x") && !strings.HasPrefix(tok, "-0x") {
				if fv, err := strconv.ParseFloat(strings.TrimSuffix(tok, "f"), 32); err == nil {
					in.Op = ir.OpConstFloat
					in.Dst.Type = ir.TFloat
					in.FloatLit = float64(float32(fv))
					in.IntLit = int64(math.Float32bits(float32(fv)))
					return in
				}
			}
			in.IntLit = parseSmaliInt(tok)
		}
		return in

	// Allocations & type checks
	case op == "new-instance":
		in.Op = ir.OpNewInstance
		if len(ops) >= 2 {
			t := ir.TypeFromDesc(ops[1])
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: t}
			in.TypeRef = t
		}
		return in
	case op == "new-array":
		in.Op = ir.OpNewArray
		if len(ops) >= 3 {
			t := ir.TypeFromDesc(ops[2])
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: t}
			in.Args = []ir.VarRef{reg(1)}
			in.TypeRef = t
		}
		return in
	case op == "filled-new-array" || op == "filled-new-array/range":
		in.Op = ir.OpFilledNewArray
		if len(ops) >= 2 {
			in.TypeRef = ir.TypeFromDesc(ops[1])
			for _, r := range parseRegList(ops[0], localsCount) {
				in.Args = append(in.Args, ir.VarRef{Reg: r})
			}
		}
		return in
	case op == "fill-array-data":
		in.Op = ir.OpFillArrayData
		in.Args = []ir.VarRef{reg(0)}
		if len(ops) >= 2 {
			in.ArrayData = m.ArrayPayloads[ops[1]]
		}
		return in
	case op == "array-length":
		in.Op = ir.OpArrayLen
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TInt}
		in.Args = []ir.VarRef{reg(1)}
		return in
	case op == "check-cast":
		in.Op = ir.OpCheckCast
		if len(ops) >= 2 {
			t := ir.TypeFromDesc(ops[1])
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: t}
			in.Args = []ir.VarRef{reg(0)}
			in.TypeRef = t
		}
		return in
	case op == "instance-of":
		in.Op = ir.OpInstanceOf
		if len(ops) >= 3 {
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TBoolean}
			in.Args = []ir.VarRef{reg(1)}
			in.TypeRef = ir.TypeFromDesc(ops[2])
		}
		return in

	// Branches & Switches
	case strings.HasPrefix(op, "goto"):
		in.Op = ir.OpGoto
		if len(ops) >= 1 {
			if tgt, ok := m.Labels[ops[0]]; ok {
				in.IntLit = int64(tgt)
			}
		}
		return in
	case strings.HasPrefix(op, "if-"):
		in.Op = ir.OpIf
		cond, isZero := parseSmaliCond(op)
		in.Cond = cond
		in.HasLit = isZero
		if isZero && len(ops) >= 2 {
			in.Args = []ir.VarRef{reg(0)}
			in.IntLit = int64(m.Labels[ops[1]])
		} else if len(ops) >= 3 {
			in.Args = []ir.VarRef{reg(0), reg(1)}
			in.IntLit = int64(m.Labels[ops[2]])
		}
		return in
	case op == "packed-switch" || op == "sparse-switch":
		in.Op = ir.OpSwitch
		in.Args = []ir.VarRef{reg(0)}
		if len(ops) >= 2 {
			lbl := ops[1]
			if ps, ok := m.PackedSwitches[lbl]; ok {
				for i, t := range ps.Targets {
					if ti, ok := m.Labels[t]; ok {
						in.Switch = append(in.Switch, dex.SwitchCase{Key: ps.FirstKey + int32(i), Target: uint32(ti)})
					}
				}
			} else if ss, ok := m.SparseSwitches[lbl]; ok {
				for _, e := range ss {
					if ti, ok := m.Labels[e.Target]; ok {
						in.Switch = append(in.Switch, dex.SwitchCase{Key: e.Key, Target: uint32(ti)})
					}
				}
			}
		}
		return in

	// Field & Array access
	case strings.HasPrefix(op, "sget"):
		if len(ops) >= 2 {
			fld := parseFieldRef(ops[1])
			in.Op = ir.OpStaticGet
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TypeFromDesc(fld.Type)}
			in.FieldRef = fld
		}
		return in
	case strings.HasPrefix(op, "sput"):
		if len(ops) >= 2 {
			fld := parseFieldRef(ops[1])
			in.Op = ir.OpStaticPut
			in.Args = []ir.VarRef{{Reg: reg(0).Reg, Type: ir.TypeFromDesc(fld.Type)}}
			in.FieldRef = fld
		}
		return in
	case strings.HasPrefix(op, "iget"):
		if len(ops) >= 3 {
			fld := parseFieldRef(ops[2])
			in.Op = ir.OpInstanceGet
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TypeFromDesc(fld.Type)}
			in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: ir.TypeFromDesc(fld.Class)}}
			in.FieldRef = fld
		}
		return in
	case strings.HasPrefix(op, "iput"):
		if len(ops) >= 3 {
			fld := parseFieldRef(ops[2])
			in.Op = ir.OpInstancePut
			in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: ir.TypeFromDesc(fld.Class)}, {Reg: reg(0).Reg, Type: ir.TypeFromDesc(fld.Type)}}
			in.FieldRef = fld
		}
		return in
	case strings.HasPrefix(op, "aget"):
		in.Op = ir.OpArrayGet
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: smaliArrayType(op)}
		in.Args = []ir.VarRef{reg(1), reg(2)}
		return in
	case strings.HasPrefix(op, "aput"):
		in.Op = ir.OpArrayPut
		in.Args = []ir.VarRef{reg(1), reg(2), {Reg: reg(0).Reg, Type: smaliArrayType(op)}}
		return in

	// Invokes
	case strings.HasPrefix(op, "invoke-"):
		if len(ops) >= 2 {
			mth := parseMethodRef(ops[1])
			in.Op = ir.OpInvoke
			in.MethodRef = mth
			in.InvokeKind = smaliInvokeKind(op)
			rawRegs := parseRegList(ops[0], localsCount)
			idx := 0
			if in.InvokeKind != ir.InvokeStatic && idx < len(rawRegs) {
				in.Args = append(in.Args, ir.VarRef{Reg: rawRegs[idx], Type: ir.TypeFromDesc(mth.Class)})
				idx++
			}
			for _, pDesc := range mth.Params {
				if idx >= len(rawRegs) {
					break
				}
				in.Args = append(in.Args, ir.VarRef{Reg: rawRegs[idx], Type: ir.TypeFromDesc(pDesc)})
				if dex.IsWideDescriptor(pDesc) {
					idx += 2
				} else {
					idx++
				}
			}
		}
		return in

	// Comparisons
	case strings.HasPrefix(op, "cmp"):
		in.Op = ir.OpCmp
		in.SubOp = op
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: ir.TInt}
		t := ir.TLong
		if strings.Contains(op, "float") {
			t = ir.TFloat
		} else if strings.Contains(op, "double") {
			t = ir.TDouble
		}
		in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: t}, {Reg: reg(2).Reg, Type: t}}
		return in

	// Unary ops
	case strings.HasPrefix(op, "neg-") || strings.HasPrefix(op, "not-"):
		in.Op = ir.OpUnary
		in.SubOp = "-"
		if strings.HasPrefix(op, "not-") {
			in.SubOp = "~"
		}
		t := smaliPrimSuffix(op)
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: t}
		in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: t}}
		return in

	// Primitive casts (`int-to-long`, `float-to-double`, etc.)
	case strings.Contains(op, "-to-"):
		parts := strings.Split(op, "-to-")
		if len(parts) == 2 {
			srcT := smaliPrimName(parts[0])
			dstT := smaliPrimName(parts[1])
			in.Op = ir.OpCast
			in.HasDst = true
			in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: dstT}
			in.TypeRef = dstT
			in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: srcT}}
			return in
		}
	}

	// Binary ops (3-reg, /2addr, /lit16, /lit8)
	if sub, opT, rhsT, mode, ok := parseSmaliBinop(op); ok {
		in.Op = ir.OpBinary
		in.SubOp = sub
		in.HasDst = true
		in.Dst = ir.VarRef{Reg: reg(0).Reg, Type: opT}
		switch mode {
		case "3reg":
			in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: opT}, {Reg: reg(2).Reg, Type: rhsT}}
		case "2addr":
			in.Args = []ir.VarRef{{Reg: reg(0).Reg, Type: opT}, {Reg: reg(1).Reg, Type: rhsT}}
		case "lit":
			in.HasLit = true
			if len(ops) >= 3 {
				in.IntLit = parseSmaliInt(ops[2])
			}
			in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: opT}}
		case "rsub":
			in.HasLit = true
			in.StrLit = "rsub"
			if len(ops) >= 3 {
				in.IntLit = parseSmaliInt(ops[2])
			}
			in.Args = []ir.VarRef{{Reg: reg(1).Reg, Type: opT}}
		}
		return in
	}

	return nil
}

func parseSmaliCond(op string) (ir.CondOp, bool) {
	isZero := strings.HasSuffix(op, "z")
	core := strings.TrimPrefix(op, "if-")
	core = strings.TrimSuffix(core, "z")
	switch core {
	case "eq":
		return ir.CondEQ, isZero
	case "ne":
		return ir.CondNE, isZero
	case "lt":
		return ir.CondLT, isZero
	case "ge":
		return ir.CondGE, isZero
	case "gt":
		return ir.CondGT, isZero
	case "le":
		return ir.CondLE, isZero
	default:
		return ir.CondEQ, isZero
	}
}

func smaliArrayType(op string) ir.Type {
	switch {
	case strings.HasSuffix(op, "-wide"):
		return ir.TLong
	case strings.HasSuffix(op, "-object"):
		return ir.TObject
	case strings.HasSuffix(op, "-boolean"):
		return ir.TBoolean
	case strings.HasSuffix(op, "-byte"):
		return ir.TByte
	case strings.HasSuffix(op, "-char"):
		return ir.TChar
	case strings.HasSuffix(op, "-short"):
		return ir.TShort
	default:
		return ir.TUnknown
	}
}

func smaliInvokeKind(op string) ir.InvokeKind {
	switch {
	case strings.HasPrefix(op, "invoke-static"):
		return ir.InvokeStatic
	case strings.HasPrefix(op, "invoke-direct"):
		return ir.InvokeDirect
	case strings.HasPrefix(op, "invoke-super"):
		return ir.InvokeSuper
	case strings.HasPrefix(op, "invoke-interface"):
		return ir.InvokeInterface
	default:
		return ir.InvokeVirtual
	}
}

func smaliPrimName(s string) ir.Type {
	switch s {
	case "boolean":
		return ir.TBoolean
	case "byte":
		return ir.TByte
	case "char":
		return ir.TChar
	case "short":
		return ir.TShort
	case "int":
		return ir.TInt
	case "long":
		return ir.TLong
	case "float":
		return ir.TFloat
	case "double":
		return ir.TDouble
	default:
		return ir.TInt
	}
}

func smaliPrimSuffix(op string) ir.Type {
	if idx := strings.LastIndexByte(op, '-'); idx >= 0 {
		return smaliPrimName(op[idx+1:])
	}
	return ir.TInt
}

func parseSmaliBinop(op string) (sub string, opT, rhsT ir.Type, mode string, ok bool) {
	mode = "3reg"
	base := op
	if strings.HasSuffix(base, "/2addr") {
		mode = "2addr"
		base = strings.TrimSuffix(base, "/2addr")
	} else if strings.HasSuffix(base, "/lit16") {
		mode = "lit"
		base = strings.TrimSuffix(base, "/lit16")
	} else if strings.HasSuffix(base, "/lit8") {
		mode = "lit"
		base = strings.TrimSuffix(base, "/lit8")
	}

	if base == "rsub-int" {
		return "-", ir.TInt, ir.TInt, "rsub", true
	}

	dash := strings.IndexByte(base, '-')
	if dash < 0 {
		return "", ir.TUnknown, ir.TUnknown, "", false
	}
	opName := base[:dash]
	typeName := base[dash+1:]
	opT = smaliPrimName(typeName)
	rhsT = opT

	switch opName {
	case "add":
		sub = "+"
	case "sub":
		sub = "-"
	case "mul":
		sub = "*"
	case "div":
		sub = "/"
	case "rem":
		sub = "%"
	case "and":
		sub = "&"
	case "or":
		sub = "|"
	case "xor":
		sub = "^"
	case "shl":
		sub = "<<"
		rhsT = ir.TInt
	case "shr":
		sub = ">>"
		rhsT = ir.TInt
	case "ushr":
		sub = ">>>"
		rhsT = ir.TInt
	default:
		return "", ir.TUnknown, ir.TUnknown, "", false
	}
	return sub, opT, rhsT, mode, true
}
