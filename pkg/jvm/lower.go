package jvm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

// DecompileOptions configures JVM .class/.jar/.aar decompilation.
type DecompileOptions struct {
	Clsp           *clsp.Graph
	Renamer        *deobf.Renamer
	DisableDecrypt bool
	BestEffort     bool
	MaxResBytes    int64
	OutDirSrc      string
	OutDirRes      string
}

// DecompileClass parses a JVM .class file and decompiles it to Java source via pkg/ir.
func DecompileClass(data []byte, graph *clsp.Graph) (string, []byte, error) {
	return DecompileClassWithOptions(data, DecompileOptions{Clsp: graph})
}

// DecompileClassWithOptions parses a JVM .class file and decompiles it using opts.
func DecompileClassWithOptions(data []byte, opts DecompileOptions) (string, []byte, error) {
	cf, err := ParseClassFile(data)
	if err != nil {
		return "", nil, err
	}
	ext := cf.ToExternalClass(opts.Clsp)
	cg := ir.ClassCodegen{
		Clsp:    opts.Clsp,
		Renamer: opts.Renamer,
	}
	var out bytes.Buffer
	cg.EmitExternalClass(ext, &out)
	return ext.Descriptor, out.Bytes(), nil
}

// ToExternalClass converts a parsed JVM ClassFile into ir.ExternalClass for SSA/codegen.
func (cf *ClassFile) ToExternalClass(graph *clsp.Graph) *ir.ExternalClass {
	ext := &ir.ExternalClass{
		Descriptor:  internalToDesc(cf.ThisClass),
		SuperDesc:   internalToDesc(cf.SuperClass),
		AccessFlags: uint32(cf.AccessFlags),
		Signature:   cf.Signature,
		Fields:      make([]ir.ExternalField, len(cf.Fields)),
		Methods:     make([]ir.ExternalMethod, len(cf.Methods)),
	}
	for _, ifc := range cf.Interfaces {
		ext.Interfaces = append(ext.Interfaces, internalToDesc(ifc))
	}
	for i, f := range cf.Fields {
		ext.Fields[i] = ir.ExternalField{
			Name:        f.Name,
			TypeDesc:    f.Desc,
			AccessFlags: uint32(f.AccessFlags),
			Signature:   f.Signature,
			InitExpr:    cf.formatConstValue(f.ConstIdx, f.Desc),
		}
	}
	for i := range cf.Methods {
		ext.Methods[i] = cf.lowerMethod(&cf.Methods[i], graph)
	}
	return ext
}

func (cf *ClassFile) formatConstValue(idx uint16, desc string) string {
	if idx == 0 || int(idx) >= len(cf.CP) {
		return ""
	}
	e := cf.CP[idx]
	switch e.tag {
	case cpInteger:
		if desc == "Z" {
			if e.i64 != 0 {
				return "true"
			}
			return "false"
		}
		return strconv.FormatInt(e.i64, 10)
	case cpLong:
		return strconv.FormatInt(e.i64, 10) + "L"
	case cpFloat:
		return fmt.Sprintf("%gf", e.f64)
	case cpDouble:
		return fmt.Sprintf("%gd", e.f64)
	case cpString:
		return strconv.Quote(cf.utf8(e.u16a))
	default:
		return ""
	}
}

func (cf *ClassFile) lowerMethod(m *MethodInfo, graph *clsp.Graph) ir.ExternalMethod {
	params, ret := parseMethodDesc(m.Desc)
	em := ir.ExternalMethod{
		Name:        m.Name,
		ReturnDesc:  ret,
		ParamDescs:  params,
		AccessFlags: uint32(m.AccessFlags),
		Signature:   m.Signature,
		Throws:      m.Throws,
		HasCode:     m.Code != nil && len(m.Code.Code) > 0,
	}
	if !em.HasCode {
		return em
	}

	// Parameter layout in JVM: locals [0..insSlots-1] hold `this` + params.
	// In Dalvik/pkg/ir: params occupy the LAST ins_size registers `[regSize - insSize .. regSize - 1]`.
	// We map JVM local `l` -> IR reg:
	//   - if l < insSlots: `(totalRegs - insSlots) + l`
	//   - else:            `l - insSlots`
	//   - stack slot `s`:  `(maxLocals - insSlots) + s`
	insSlots := 0
	if m.AccessFlags&uint16(dex.AccStatic) == 0 {
		insSlots++
	}
	for _, p := range params {
		if dex.IsWideDescriptor(p) {
			insSlots += 2
		} else {
			insSlots++
		}
	}
	maxLocals := int(m.Code.MaxLocals)
	if maxLocals < insSlots {
		maxLocals = insSlots
	}
	maxStack := int(m.Code.MaxStack) + 4
	totalRegs := maxLocals + maxStack

	mapLocal := func(l int) int32 {
		if l < insSlots {
			return int32((totalRegs - insSlots) + l)
		}
		return int32(l - insSlots)
	}
	mapStack := func(s int) int32 {
		return int32((maxLocals - insSlots) + s)
	}

	// Extract parameter and local names from LocalVariableTable
	paramNames := make([]string, len(params))
	debugInfo := dex.DebugInfo{}
	slot := 0
	if m.AccessFlags&uint16(dex.AccStatic) == 0 {
		slot = 1
	}
	slotToParamIdx := make(map[int]int)
	for i, p := range params {
		slotToParamIdx[slot] = i
		if dex.IsWideDescriptor(p) {
			slot += 2
		} else {
			slot++
		}
	}
	for _, lv := range m.Code.Locals {
		if lv.StartPC == 0 {
			if pIdx, ok := slotToParamIdx[int(lv.Index)]; ok && paramNames[pIdx] == "" {
				paramNames[pIdx] = lv.Name
			}
		}
		debugInfo.Locals = append(debugInfo.Locals, dex.LocalVar{
			Reg:      int(mapLocal(int(lv.Index))),
			Name:     lv.Name,
			TypeDesc: lv.Desc,
			StartPC:  uint32(lv.StartPC),
			EndPC:    uint32(lv.StartPC + lv.Length),
		})
	}
	debugInfo.ParamNames = paramNames
	em.ParamNames = paramNames

	mir := &ir.MethodIR{
		ClassDesc: internalToDesc(cf.ThisClass),
		Method: dex.MethodID{
			Class:      internalToDesc(cf.ThisClass),
			Name:       m.Name,
			ReturnType: ret,
			Params:     params,
		},
		AccessFlags: uint32(m.AccessFlags),
		Code: dex.CodeItem{
			RegistersSize: uint16(totalRegs),
			InsSize:       uint16(insSlots),
			InsnsSize:     uint32(len(m.Code.Code)),
		},
		Debug:     debugInfo,
		Signature: m.Signature,
		Throws:    m.Throws,
		Clsp:      graph,
	}

	cf.buildJVMCFG(mir, m.Code, mapLocal, mapStack)
	em.IR = mir
	return em
}

func (cf *ClassFile) buildJVMCFG(mir *ir.MethodIR, ca *CodeAttr, mapLocal, mapStack func(int) int32) {
	code := ca.Code
	n := len(code)
	if n == 0 {
		return
	}

	// 1. Scan instructions and find all basic block leaders
	leaders := make([]bool, n+1)
	leaders[0] = true

	var pcs []int
	pc := 0
	for pc < n {
		pcs = append(pcs, pc)
		op := code[pc]
		sz, targets, isTerm := jvmInsnInfo(code, pc)
		if sz <= 0 {
			sz = 1
		}
		for _, t := range targets {
			if t >= 0 && t < n {
				leaders[t] = true
			}
		}
		if (len(targets) > 0 || isTerm) && pc+sz < n {
			leaders[pc+sz] = true
		}
		if op == 0xc4 { // wide prefix
			// handled by jvmInsnInfo
		}
		pc += sz
	}

	catchTypes := make(map[int]string)
	isCatchPC := make(map[int]bool)
	for _, ex := range ca.Exceptions {
		if int(ex.StartPC) < n {
			leaders[ex.StartPC] = true
		}
		if int(ex.EndPC) < n {
			leaders[ex.EndPC] = true
		}
		if int(ex.HandlerPC) < n {
			leaders[ex.HandlerPC] = true
			isCatchPC[int(ex.HandlerPC)] = true
			if _, exists := catchTypes[int(ex.HandlerPC)]; !exists {
				catchTypes[int(ex.HandlerPC)] = ex.CatchType
			}
		}
	}

	// 2. Partition into BasicBlocks and simulate operand stack per block
	var cur *ir.BasicBlock
	sp := 0
	// Track entry stack depth for catch blocks (depth 1 with exception on stack)
	entrySP := make(map[int]int)
	for hpc := range isCatchPC {
		entrySP[hpc] = 1
	}

	push := func() int32 {
		r := mapStack(sp)
		sp++
		return r
	}
	pop := func() int32 {
		if sp > 0 {
			sp--
		}
		return mapStack(sp)
	}
	peek := func(off int) int32 {
		idx := sp - 1 - off
		if idx < 0 {
			idx = 0
		}
		return mapStack(idx)
	}

	for _, curPC := range pcs {
		if cur == nil || leaders[curPC] {
			bb := &ir.BasicBlock{
				ID:        len(mir.Blocks),
				StartPC:   uint32(curPC),
				IDom:      -1,
				TryStart:  -1,
				IsCatch:   isCatchPC[curPC],
				CatchType: catchTypes[curPC],
			}
			mir.Blocks = append(mir.Blocks, bb)
			mir.SetBlockAtPC(uint32(curPC), bb.ID)
			cur = bb
			sp = entrySP[curPC]
			if bb.IsCatch {
				// Exception object arrives at stack slot 0
				cur.Insns = append(cur.Insns, &ir.Insn{
					PC:     uint32(curPC),
					Op:     ir.OpMoveException,
					HasDst: true,
					Dst:    ir.VarRef{Reg: mapStack(0)},
				})
				sp = 1
			}
		}
		sz, targets, _ := jvmInsnInfo(code, curPC)
		cur.EndPC = uint32(curPC + sz)

		// Propagate stack depth to branch targets (for ternary/expression joins)
		cf.emitJVMInsn(cur, code, curPC, &sp, mapLocal, push, pop, peek)
		for _, t := range targets {
			if _, exists := entrySP[t]; !exists {
				entrySP[t] = sp
			}
		}
	}

	// 3. Build TryGroups
	for _, ex := range ca.Exceptions {
		hbb, ok := mir.BlockAtPC(uint32(ex.HandlerPC))
		if !ok {
			continue
		}
		tgIdx := -1
		for i := range mir.TryGroups {
			if mir.TryGroups[i].StartPC == uint32(ex.StartPC) && mir.TryGroups[i].EndPC == uint32(ex.EndPC) {
				tgIdx = i
				break
			}
		}
		if tgIdx < 0 {
			tgIdx = len(mir.TryGroups)
			mir.TryGroups = append(mir.TryGroups, ir.TryGroup{
				ID:         tgIdx,
				StartPC:    uint32(ex.StartPC),
				EndPC:      uint32(ex.EndPC),
				CatchAllBB: -1,
			})
		}
		if ex.CatchType == "" {
			mir.TryGroups[tgIdx].CatchAllBB = hbb
		} else {
			mir.TryGroups[tgIdx].Handlers = append(mir.TryGroups[tgIdx].Handlers, ir.CatchLink{
				TypeDesc: ex.CatchType,
				BlockID:  hbb,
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
			if tbb, ok := mir.BlockAtPC(uint32(last.IntLit)); ok {
				addEdge(i, tbb)
			}
		case ir.OpIf:
			if tbb, ok := mir.BlockAtPC(uint32(last.IntLit)); ok {
				addEdge(i, tbb)
			}
			if i+1 < len(mir.Blocks) {
				addEdge(i, i+1)
			}
		case ir.OpSwitch:
			for _, sc := range last.Switch {
				if tbb, ok := mir.BlockAtPC(sc.Target); ok {
					addEdge(i, tbb)
				}
			}
			if last.IntLit >= 0 {
				if dbb, ok := mir.BlockAtPC(uint32(last.IntLit)); ok {
					addEdge(i, dbb)
				}
			} else if i+1 < len(mir.Blocks) {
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

func (cf *ClassFile) emitJVMInsn(
	bb *ir.BasicBlock, code []byte, pc int, sp *int,
	mapLocal func(int) int32, push, pop func() int32, peek func(int) int32,
) {
	op := code[pc]
	u16 := func(off int) uint16 { return binary.BigEndian.Uint16(code[off : off+2]) }
	i16 := func(off int) int16 { return int16(u16(off)) }
	i32 := func(off int) int32 { return int32(binary.BigEndian.Uint32(code[off : off+4])) }
	emit := func(ins *ir.Insn) {
		ins.PC = uint32(pc)
		bb.Insns = append(bb.Insns, ins)
	}

	switch op {
	case 0x00: // nop
	case 0x01: // aconst_null
		emit(&ir.Insn{Op: ir.OpConstNull, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TNull}})
	case 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08: // iconst_m1..iconst_5
		emit(&ir.Insn{Op: ir.OpConstInt, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TInt}, IntLit: int64(op) - 3})
	case 0x09, 0x0a: // lconst_0, lconst_1
		emit(&ir.Insn{Op: ir.OpConstInt, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TLong}, IntLit: int64(op - 0x09)})
	case 0x0b, 0x0c, 0x0d: // fconst_0..2
		emit(&ir.Insn{Op: ir.OpConstFloat, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TFloat}, FloatLit: float64(op - 0x0b)})
	case 0x0e, 0x0f: // dconst_0..1
		emit(&ir.Insn{Op: ir.OpConstDouble, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TDouble}, FloatLit: float64(op - 0x0e)})
	case 0x10: // bipush
		emit(&ir.Insn{Op: ir.OpConstInt, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TInt}, IntLit: int64(int8(code[pc+1]))})
	case 0x11: // sipush
		emit(&ir.Insn{Op: ir.OpConstInt, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TInt}, IntLit: int64(i16(pc + 1))})
	case 0x12, 0x13, 0x14: // ldc, ldc_w, ldc2_w
		idx := uint16(code[pc+1])
		if op != 0x12 {
			idx = u16(pc + 1)
		}
		cf.emitLDC(emit, push(), idx)

	// Loads
	case 0x15, 0x16, 0x17, 0x18, 0x19: // iload..aload idx
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: mapLocal(int(code[pc+1]))}}})
	case 0x1a, 0x1b, 0x1c, 0x1d: // iload_0..3
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: mapLocal(int(op - 0x1a))}}})
	case 0x1e, 0x1f, 0x20, 0x21: // lload_0..3
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: mapLocal(int(op - 0x1e))}}})
	case 0x22, 0x23, 0x24, 0x25: // fload_0..3
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: mapLocal(int(op - 0x22))}}})
	case 0x26, 0x27, 0x28, 0x29: // dload_0..3
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: mapLocal(int(op - 0x26))}}})
	case 0x2a, 0x2b, 0x2c, 0x2d: // aload_0..3
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: mapLocal(int(op - 0x2a))}}})

	// Array loads
	case 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35:
		idxR := pop()
		arrR := pop()
		emit(&ir.Insn{Op: ir.OpArrayGet, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: arrR}, {Reg: idxR}}})

	// Stores
	case 0x36, 0x37, 0x38, 0x39, 0x3a: // istore..astore idx
		v := pop()
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: mapLocal(int(code[pc+1]))}, Args: []ir.VarRef{{Reg: v}}})
	case 0x3b, 0x3c, 0x3d, 0x3e: // istore_0..3
		v := pop()
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: mapLocal(int(op - 0x3b))}, Args: []ir.VarRef{{Reg: v}}})
	case 0x3f, 0x40, 0x41, 0x42: // lstore_0..3
		v := pop()
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: mapLocal(int(op - 0x3f))}, Args: []ir.VarRef{{Reg: v}}})
	case 0x43, 0x44, 0x45, 0x46: // fstore_0..3
		v := pop()
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: mapLocal(int(op - 0x43))}, Args: []ir.VarRef{{Reg: v}}})
	case 0x47, 0x48, 0x49, 0x4a: // dstore_0..3
		v := pop()
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: mapLocal(int(op - 0x47))}, Args: []ir.VarRef{{Reg: v}}})
	case 0x4b, 0x4c, 0x4d, 0x4e: // astore_0..3
		v := pop()
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: mapLocal(int(op - 0x4b))}, Args: []ir.VarRef{{Reg: v}}})

	// Array stores
	case 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56:
		valR := pop()
		idxR := pop()
		arrR := pop()
		emit(&ir.Insn{Op: ir.OpArrayPut, Args: []ir.VarRef{{Reg: arrR}, {Reg: idxR}, {Reg: valR}}})

	// Stack manipulation
	case 0x57: // pop
		pop()
	case 0x58: // pop2
		pop()
	case 0x59: // dup
		top := peek(0)
		emit(&ir.Insn{Op: ir.OpMove, HasDst: true, Dst: ir.VarRef{Reg: push()}, Args: []ir.VarRef{{Reg: top}}})

	// Arithmetic & bitwise binary ops (0x60..0x83)
	case 0x60, 0x61, 0x62, 0x63, // add
		0x64, 0x65, 0x66, 0x67, // sub
		0x68, 0x69, 0x6a, 0x6b, // mul
		0x6c, 0x6d, 0x6e, 0x6f, // div
		0x70, 0x71, 0x72, 0x73, // rem
		0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, // shl, shr, ushr
		0x7e, 0x7f, 0x80, 0x81, 0x82, 0x83: // and, or, xor
		sub, t := jvmBinopMeta(op)
		rhs := pop()
		lhs := pop()
		emit(&ir.Insn{Op: ir.OpBinary, SubOp: sub, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: t}, Args: []ir.VarRef{{Reg: lhs, Type: t}, {Reg: rhs, Type: t}}})

	case 0x74, 0x75, 0x76, 0x77: // neg
		types := []ir.Type{ir.TInt, ir.TLong, ir.TFloat, ir.TDouble}
		t := types[op-0x74]
		v := pop()
		emit(&ir.Insn{Op: ir.OpUnary, SubOp: "-", HasDst: true, Dst: ir.VarRef{Reg: push(), Type: t}, Args: []ir.VarRef{{Reg: v, Type: t}}})

	case 0x84: // iinc local, const
		loc := mapLocal(int(code[pc+1]))
		inc := int64(int8(code[pc+2]))
		emit(&ir.Insn{Op: ir.OpBinary, SubOp: "+", HasDst: true, Dst: ir.VarRef{Reg: loc, Type: ir.TInt}, HasLit: true, IntLit: inc, Args: []ir.VarRef{{Reg: loc, Type: ir.TInt}}})

	// Primitive conversions (0x85..0x93)
	case 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93:
		dstT := jvmCastDest(op)
		v := pop()
		emit(&ir.Insn{Op: ir.OpCast, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: dstT}, TypeRef: dstT, Args: []ir.VarRef{{Reg: v}}})

	// Comparisons (lcmp, fcmpl, fcmpg, dcmpl, dcmpg)
	case 0x94, 0x95, 0x96, 0x97, 0x98:
		rhs := pop()
		lhs := pop()
		emit(&ir.Insn{Op: ir.OpCmp, SubOp: "cmp", HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TInt}, Args: []ir.VarRef{{Reg: lhs}, {Reg: rhs}}})

	// Branches
	case 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e: // ifeq..ifle
		v := pop()
		conds := []ir.CondOp{ir.CondEQ, ir.CondNE, ir.CondLT, ir.CondGE, ir.CondGT, ir.CondLE}
		emit(&ir.Insn{Op: ir.OpIf, Cond: conds[op-0x99], HasLit: true, IntLit: int64(pc + int(i16(pc+1))), Args: []ir.VarRef{{Reg: v}}})
	case 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4: // if_icmpeq..if_icmple
		b := pop()
		a := pop()
		conds := []ir.CondOp{ir.CondEQ, ir.CondNE, ir.CondLT, ir.CondGE, ir.CondGT, ir.CondLE}
		emit(&ir.Insn{Op: ir.OpIf, Cond: conds[op-0x9f], IntLit: int64(pc + int(i16(pc+1))), Args: []ir.VarRef{{Reg: a}, {Reg: b}}})
	case 0xa5, 0xa6: // if_acmpeq, if_acmpne
		b := pop()
		a := pop()
		c := ir.CondEQ
		if op == 0xa6 {
			c = ir.CondNE
		}
		emit(&ir.Insn{Op: ir.OpIf, Cond: c, IntLit: int64(pc + int(i16(pc+1))), Args: []ir.VarRef{{Reg: a}, {Reg: b}}})
	case 0xc6, 0xc7: // ifnull, ifnonnull
		v := pop()
		c := ir.CondEQ
		if op == 0xc7 {
			c = ir.CondNE
		}
		emit(&ir.Insn{Op: ir.OpIf, Cond: c, HasLit: true, IntLit: int64(pc + int(i16(pc+1))), Args: []ir.VarRef{{Reg: v}}})
	case 0xa7: // goto
		emit(&ir.Insn{Op: ir.OpGoto, IntLit: int64(pc + int(i16(pc+1)))})
	case 0xc8: // goto_w
		emit(&ir.Insn{Op: ir.OpGoto, IntLit: int64(pc + int(i32(pc+1)))})

	// Switches
	case 0xaa: // tableswitch
		v := pop()
		pad := (pc + 4) &^ 3
		defTgt := pc + int(i32(pad))
		low := i32(pad + 4)
		high := i32(pad + 8)
		var cases []dex.SwitchCase
		for k := low; k <= high; k++ {
			off := i32(pad + 12 + int(k-low)*4)
			cases = append(cases, dex.SwitchCase{Key: k, Target: uint32(pc + int(off))})
		}
		emit(&ir.Insn{Op: ir.OpSwitch, IntLit: int64(defTgt), Args: []ir.VarRef{{Reg: v}}, Switch: cases})
	case 0xab: // lookupswitch
		v := pop()
		pad := (pc + 4) &^ 3
		defTgt := pc + int(i32(pad))
		npairs := i32(pad + 4)
		var cases []dex.SwitchCase
		for k := int32(0); k < npairs; k++ {
			key := i32(pad + 8 + int(k)*8)
			off := i32(pad + 12 + int(k)*8)
			cases = append(cases, dex.SwitchCase{Key: key, Target: uint32(pc + int(off))})
		}
		emit(&ir.Insn{Op: ir.OpSwitch, IntLit: int64(defTgt), Args: []ir.VarRef{{Reg: v}}, Switch: cases})

	// Returns & Throw
	case 0xac, 0xad, 0xae, 0xaf, 0xb0: // ireturn..areturn
		emit(&ir.Insn{Op: ir.OpReturn, Args: []ir.VarRef{{Reg: pop()}}})
	case 0xb1: // return
		emit(&ir.Insn{Op: ir.OpReturn})
	case 0xbf: // athrow
		emit(&ir.Insn{Op: ir.OpThrow, Args: []ir.VarRef{{Reg: pop()}}})

	// Fields
	case 0xb2: // getstatic
		fld := cf.resolveField(u16(pc + 1))
		emit(&ir.Insn{Op: ir.OpStaticGet, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TypeFromDesc(fld.Type)}, FieldRef: fld})
	case 0xb3: // putstatic
		fld := cf.resolveField(u16(pc + 1))
		emit(&ir.Insn{Op: ir.OpStaticPut, Args: []ir.VarRef{{Reg: pop(), Type: ir.TypeFromDesc(fld.Type)}}, FieldRef: fld})
	case 0xb4: // getfield
		fld := cf.resolveField(u16(pc + 1))
		obj := pop()
		emit(&ir.Insn{Op: ir.OpInstanceGet, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TypeFromDesc(fld.Type)}, Args: []ir.VarRef{{Reg: obj, Type: ir.TypeFromDesc(fld.Class)}}, FieldRef: fld})
	case 0xb5: // putfield
		fld := cf.resolveField(u16(pc + 1))
		val := pop()
		obj := pop()
		emit(&ir.Insn{Op: ir.OpInstancePut, Args: []ir.VarRef{{Reg: obj, Type: ir.TypeFromDesc(fld.Class)}, {Reg: val, Type: ir.TypeFromDesc(fld.Type)}}, FieldRef: fld})

	// Invokes
	case 0xb6, 0xb7, 0xb8, 0xb9: // invokevirtual, invokespecial, invokestatic, invokeinterface
		mth := cf.resolveMethod(u16(pc + 1))
		kind := ir.InvokeVirtual
		if op == 0xb7 {
			kind = ir.InvokeDirect
		} else if op == 0xb8 {
			kind = ir.InvokeStatic
		} else if op == 0xb9 {
			kind = ir.InvokeInterface
		}
		nArgs := len(mth.Params)
		if kind != ir.InvokeStatic {
			nArgs++
		}
		args := make([]ir.VarRef, nArgs)
		for i := nArgs - 1; i >= 0; i-- {
			args[i] = ir.VarRef{Reg: pop()}
		}
		ins := &ir.Insn{Op: ir.OpInvoke, InvokeKind: kind, MethodRef: mth, Args: args}
		if mth.ReturnType != "" && mth.ReturnType != "V" {
			ins.HasDst = true
			ins.Dst = ir.VarRef{Reg: push(), Type: ir.TypeFromDesc(mth.ReturnType)}
		}
		emit(ins)

	case 0xba: // invokedynamic
		cs := cf.resolveInvokeDynamic(u16(pc + 1))
		nArgs := len(cs.CallProto.Params)
		args := make([]ir.VarRef, nArgs)
		for i := nArgs - 1; i >= 0; i-- {
			args[i] = ir.VarRef{Reg: pop()}
		}
		ins := &ir.Insn{Op: ir.OpInvoke, InvokeKind: ir.InvokeCustom, CallSite: cs, Args: args}
		if cs.CallProto.ReturnType != "" && cs.CallProto.ReturnType != "V" {
			ins.HasDst = true
			ins.Dst = ir.VarRef{Reg: push(), Type: ir.TypeFromDesc(cs.CallProto.ReturnType)}
		}
		emit(ins)

	// Allocations & checks
	case 0xbb: // new
		t := ir.TypeFromDesc(internalToDesc(cf.className(u16(pc + 1))))
		emit(&ir.Insn{Op: ir.OpNewInstance, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: t}, TypeRef: t})
	case 0xbc: // newarray
		cnt := pop()
		t := jvmPrimArrayType(code[pc+1])
		emit(&ir.Insn{Op: ir.OpNewArray, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: t}, TypeRef: t, Args: []ir.VarRef{{Reg: cnt}}})
	case 0xbd: // anewarray
		cnt := pop()
		t := ir.TypeFromDesc("[" + internalToDesc(cf.className(u16(pc+1))))
		emit(&ir.Insn{Op: ir.OpNewArray, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: t}, TypeRef: t, Args: []ir.VarRef{{Reg: cnt}}})
	case 0xbe: // arraylength
		emit(&ir.Insn{Op: ir.OpArrayLen, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TInt}, Args: []ir.VarRef{{Reg: pop()}}})
	case 0xc0: // checkcast
		t := ir.TypeFromDesc(internalToDesc(cf.className(u16(pc + 1))))
		v := pop()
		emit(&ir.Insn{Op: ir.OpCheckCast, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: t}, TypeRef: t, Args: []ir.VarRef{{Reg: v}}})
	case 0xc1: // instanceof
		t := ir.TypeFromDesc(internalToDesc(cf.className(u16(pc + 1))))
		v := pop()
		emit(&ir.Insn{Op: ir.OpInstanceOf, HasDst: true, Dst: ir.VarRef{Reg: push(), Type: ir.TBoolean}, TypeRef: t, Args: []ir.VarRef{{Reg: v}}})
	case 0xc2: // monitorenter
		emit(&ir.Insn{Op: ir.OpMonitorEnter, Args: []ir.VarRef{{Reg: pop()}}})
	case 0xc3: // monitorexit
		emit(&ir.Insn{Op: ir.OpMonitorExit, Args: []ir.VarRef{{Reg: pop()}}})
	}
	_ = sp
}

func (cf *ClassFile) emitLDC(emit func(*ir.Insn), dst int32, idx uint16) {
	if int(idx) >= len(cf.CP) {
		return
	}
	e := cf.CP[idx]
	switch e.tag {
	case cpInteger:
		emit(&ir.Insn{Op: ir.OpConstInt, HasDst: true, Dst: ir.VarRef{Reg: dst, Type: ir.TInt}, IntLit: e.i64})
	case cpLong:
		emit(&ir.Insn{Op: ir.OpConstInt, HasDst: true, Dst: ir.VarRef{Reg: dst, Type: ir.TLong}, IntLit: e.i64})
	case cpFloat:
		emit(&ir.Insn{Op: ir.OpConstFloat, HasDst: true, Dst: ir.VarRef{Reg: dst, Type: ir.TFloat}, FloatLit: e.f64})
	case cpDouble:
		emit(&ir.Insn{Op: ir.OpConstDouble, HasDst: true, Dst: ir.VarRef{Reg: dst, Type: ir.TDouble}, FloatLit: e.f64})
	case cpString:
		emit(&ir.Insn{Op: ir.OpConstStr, HasDst: true, Dst: ir.VarRef{Reg: dst, Type: ir.TString}, StrLit: cf.utf8(e.u16a)})
	case cpClass:
		emit(&ir.Insn{Op: ir.OpConstClass, HasDst: true, Dst: ir.VarRef{Reg: dst, Type: ir.TypeFromDesc("Ljava/lang/Class;")}, TypeRef: ir.TypeFromDesc(internalToDesc(cf.utf8(e.u16a)))})
	}
}

func (cf *ClassFile) resolveField(idx uint16) dex.FieldID {
	if int(idx) >= len(cf.CP) {
		return dex.FieldID{}
	}
	e := cf.CP[idx]
	nm, tp := cf.nameAndType(e.u16b)
	return dex.FieldID{Class: internalToDesc(cf.className(e.u16a)), Name: nm, Type: tp}
}

func (cf *ClassFile) resolveMethod(idx uint16) dex.MethodID {
	if int(idx) >= len(cf.CP) {
		return dex.MethodID{}
	}
	e := cf.CP[idx]
	nm, desc := cf.nameAndType(e.u16b)
	params, ret := parseMethodDesc(desc)
	return dex.MethodID{Class: internalToDesc(cf.className(e.u16a)), Name: nm, Params: params, ReturnType: ret}
}

func (cf *ClassFile) resolveInvokeDynamic(idx uint16) dex.CallSite {
	if int(idx) >= len(cf.CP) || cf.CP[idx].tag != cpInvokeDynamic {
		return dex.CallSite{}
	}
	e := cf.CP[idx]
	bmIdx := int(e.u16a)
	nm, desc := cf.nameAndType(e.u16b)
	params, ret := parseMethodDesc(desc)
	cs := dex.CallSite{
		Valid:      true,
		MethodName: nm,
		CallProto:  dex.ProtoID{Params: params, ReturnType: ret},
	}
	if bmIdx < len(cf.Bootstraps) {
		bm := cf.Bootstraps[bmIdx]
		cs.Bootstrap = cf.resolveMH(bm.HandleIdx)
		for _, aIdx := range bm.Args {
			if int(aIdx) >= len(cf.CP) {
				continue
			}
			ae := cf.CP[aIdx]
			if ae.tag == cpString {
				cs.ExtraValues = append(cs.ExtraValues, dex.EncodedValue{Type: dex.ValueString, StrVal: cf.utf8(ae.u16a)})
			} else if ae.tag == cpMethodHandle {
				cs.ImplHandle = cf.resolveMH(aIdx)
			} else if ae.tag == cpMethodType {
				p, r := parseMethodDesc(cf.utf8(ae.u16a))
				if len(cs.SAMProto.Params) == 0 && cs.SAMProto.ReturnType == "" {
					cs.SAMProto = dex.ProtoID{Params: p, ReturnType: r}
				} else {
					cs.InstProto = dex.ProtoID{Params: p, ReturnType: r}
				}
			}
		}
	}
	return cs
}

func (cf *ClassFile) resolveMH(idx uint16) dex.MethodHandle {
	if int(idx) >= len(cf.CP) || cf.CP[idx].tag != cpMethodHandle {
		return dex.MethodHandle{}
	}
	e := cf.CP[idx]
	mh := dex.MethodHandle{MethodRef: cf.resolveMethod(e.u16a)}
	switch e.kind {
	case 5:
		mh.Type = dex.MHInvokeInstance
	case 6:
		mh.Type = dex.MHInvokeStatic
	case 7:
		mh.Type = dex.MHInvokeDirect
	case 8:
		mh.Type = dex.MHInvokeConstructor
	case 9:
		mh.Type = dex.MHInvokeInterface
	}
	return mh
}

func parseMethodDesc(desc string) ([]string, string) {
	lpar := strings.IndexByte(desc, '(')
	rpar := strings.IndexByte(desc, ')')
	if lpar < 0 || rpar < lpar {
		return nil, "V"
	}
	var params []string
	s := desc[lpar+1 : rpar]
	for i := 0; i < len(s); {
		start := i
		for i < len(s) && s[i] == '[' {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == 'L' {
			semi := strings.IndexByte(s[i:], ';')
			if semi < 0 {
				break
			}
			i += semi + 1
		} else {
			i++
		}
		params = append(params, s[start:i])
	}
	return params, desc[rpar+1:]
}

func jvmInsnInfo(code []byte, pc int) (size int, targets []int, isTerm bool) {
	op := code[pc]
	i16 := func(off int) int { return int(int16(binary.BigEndian.Uint16(code[off : off+2]))) }
	i32 := func(off int) int { return int(int32(binary.BigEndian.Uint32(code[off : off+4]))) }
	switch op {
	case 0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3a, 0xbc:
		return 2, nil, false
	case 0x11, 0x13, 0x14, 0x84, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xbb, 0xbd, 0xc0, 0xc1:
		return 3, nil, false
	case 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xc6, 0xc7:
		return 3, []int{pc + i16(pc+1)}, false
	case 0xa7:
		return 3, []int{pc + i16(pc+1)}, true
	case 0xc8:
		return 5, []int{pc + i32(pc+1)}, true
	case 0xb9, 0xba:
		return 5, nil, false
	case 0xc5: // multianewarray
		return 4, nil, false
	case 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xbf:
		return 1, nil, true
	case 0xaa: // tableswitch
		pad := (pc + 4) &^ 3
		low := i32(pad + 4)
		high := i32(pad + 8)
		cnt := high - low + 1
		tgts := make([]int, 0, cnt+1)
		tgts = append(tgts, pc+i32(pad))
		for k := 0; k < cnt; k++ {
			tgts = append(tgts, pc+i32(pad+12+k*4))
		}
		return (pad + 12 + cnt*4) - pc, tgts, true
	case 0xab: // lookupswitch
		pad := (pc + 4) &^ 3
		np := i32(pad + 4)
		tgts := make([]int, 0, np+1)
		tgts = append(tgts, pc+i32(pad))
		for k := 0; k < np; k++ {
			tgts = append(tgts, pc+i32(pad+12+k*8))
		}
		return (pad + 8 + np*8) - pc, tgts, true
	case 0xc4: // wide
		if pc+1 < len(code) && code[pc+1] == 0x84 {
			return 6, nil, false
		}
		return 4, nil, false
	default:
		return 1, nil, false
	}
}

func jvmBinopMeta(op byte) (string, ir.Type) {
	types := []ir.Type{ir.TInt, ir.TLong, ir.TFloat, ir.TDouble}
	switch {
	case op >= 0x60 && op <= 0x63:
		return "+", types[op-0x60]
	case op >= 0x64 && op <= 0x67:
		return "-", types[op-0x64]
	case op >= 0x68 && op <= 0x6b:
		return "*", types[op-0x68]
	case op >= 0x6c && op <= 0x6f:
		return "/", types[op-0x6c]
	case op >= 0x70 && op <= 0x73:
		return "%", types[op-0x70]
	case op == 0x78, op == 0x79:
		return "<<", types[op-0x78]
	case op == 0x7a, op == 0x7b:
		return ">>", types[op-0x7a]
	case op == 0x7c, op == 0x7d:
		return ">>>", types[op-0x7c]
	case op == 0x7e, op == 0x7f:
		return "&", types[op-0x7e]
	case op == 0x80, op == 0x81:
		return "|", types[op-0x80]
	case op == 0x82, op == 0x83:
		return "^", types[op-0x82]
	default:
		return "+", ir.TInt
	}
}

func jvmCastDest(op byte) ir.Type {
	switch op {
	case 0x85, 0x8b, 0x8e:
		return ir.TLong
	case 0x86, 0x89, 0x90:
		return ir.TFloat
	case 0x87, 0x8a, 0x8d:
		return ir.TDouble
	case 0x91:
		return ir.TByte
	case 0x92:
		return ir.TChar
	case 0x93:
		return ir.TShort
	default:
		return ir.TInt
	}
}

func jvmPrimArrayType(atype byte) ir.Type {
	switch atype {
	case 4:
		return ir.TypeFromDesc("[Z")
	case 5:
		return ir.TypeFromDesc("[C")
	case 6:
		return ir.TypeFromDesc("[F")
	case 7:
		return ir.TypeFromDesc("[D")
	case 8:
		return ir.TypeFromDesc("[B")
	case 9:
		return ir.TypeFromDesc("[S")
	case 10:
		return ir.TypeFromDesc("[I")
	case 11:
		return ir.TypeFromDesc("[J")
	default:
		return ir.TypeFromDesc("[I")
	}
}
