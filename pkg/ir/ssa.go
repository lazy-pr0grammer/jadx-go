package ir

import "github.com/skylot/jadx/jadx-go/pkg/dex"

// BuildSSA transforms the CFG into SSA form, performs copy/constant propagation,
// folds new-instance + <init> into OpConstructor, folds cmp* + if-*z, and eliminates dead stores.
func BuildSSA(m *MethodIR) {
	if len(m.Blocks) == 0 {
		return
	}
	numRegs := int(m.Code.RegistersSize)
	if numRegs <= 0 {
		return
	}
	// Pre-size SSAVars value slice once per method
	m.SSAVars = make([]SSAVarInfo, 1, len(m.insnSlab)+numRegs+2)

	// 1. Seed parameter & 'this' SSA variables (at entry block).
	// In Dalvik, parameters occupy the LAST ins_size registers:
	// [registers_size - ins_size .. registers_size - 1].
	paramStart := int(m.Code.RegistersSize) - int(m.Code.InsSize)
	if paramStart < 0 {
		paramStart = 0
	}

	initStack := make([][]int32, numRegs)
	curReg := paramStart
	if !m.IsStatic() && curReg < numRegs {
		id := m.NewSSAVar(int32(curReg), TypeFromDesc(m.ClassDesc), -1, nil)
		v := m.Var(id)
		v.IsThis = true
		v.Name = "this"
		m.ThisVar = id
		initStack[curReg] = append(initStack[curReg], id)
		curReg++
	}
	for i, pDesc := range m.Method.Params {
		if curReg >= numRegs {
			break
		}
		t := TypeFromDesc(pDesc)
		id := m.NewSSAVar(int32(curReg), t, -1, nil)
		v := m.Var(id)
		v.IsParam = true
		if i < len(m.Debug.ParamNames) && m.Debug.ParamNames[i] != "" {
			v.Name = m.Debug.ParamNames[i]
		}
		m.Params = append(m.Params, id)
		initStack[curReg] = append(initStack[curReg], id)
		if dex.IsWideDescriptor(pDesc) {
			curReg += 2
		} else {
			curReg++
		}
	}

	// 2. Collect defining blocks for each register using flat []uint8 matrices
	// (eliminates 2*numRegs map allocations per method!).
	numBlocks := len(m.Blocks)
	hasAnyPhi := false
	if numBlocks > 1 {
		defMat := make([]uint8, numRegs*numBlocks)
		phiMat := make([]uint8, numRegs*numBlocks)
		work := make([]int, 0, numBlocks)

		for r := 0; r < numRegs; r++ {
			if len(initStack[r]) > 0 {
				defMat[r*numBlocks+0] = 1
			}
		}
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.HasDst && ins.Dst.Reg >= 0 && int(ins.Dst.Reg) < numRegs {
					defMat[int(ins.Dst.Reg)*numBlocks+bb.ID] = 1
				}
			}
		}

		for r := 0; r < numRegs; r++ {
			row := r * numBlocks
			work = work[:0]
			for bid := 0; bid < numBlocks; bid++ {
				if defMat[row+bid] != 0 {
					work = append(work, bid)
				}
			}
			if len(work) == 0 {
				continue
			}
			for len(work) > 0 {
				b := work[len(work)-1]
				work = work[:len(work)-1]
				for _, df := range m.Blocks[b].DomFrontier {
					if phiMat[row+df] != 0 || len(m.Blocks[df].Preds) < 2 {
						continue
					}
					phiMat[row+df] = 1
					hasAnyPhi = true
					phi := &Insn{
						PC:       m.Blocks[df].StartPC,
						Op:       OpPhi,
						HasDst:   true,
						Dst:      VarRef{Reg: int32(r)},
						Args:     make([]VarRef, len(m.Blocks[df].Preds)),
						PhiPreds: append([]int(nil), m.Blocks[df].Preds...),
					}
					for i := range phi.Args {
						phi.Args[i] = VarRef{Reg: int32(r)}
					}
					m.Blocks[df].Insns = append([]*Insn{phi}, m.Blocks[df].Insns...)
					if defMat[row+df] == 0 {
						defMat[row+df] = 1
						work = append(work, df)
					}
				}
			}
		}
	}

	// 3. Rename registers along dominator tree.
	stacks := initStack
	var rename func(bid int)
	rename = func(bid int) {
		bb := m.Blocks[bid]
		var pushed []int32

		pushDef := func(ref *VarRef, ins *Insn) {
			r := ref.Reg
			if r < 0 || int(r) >= numRegs {
				return
			}
			id := m.NewSSAVar(r, ref.Type, bid, ins)
			if ins.Op == OpMoveException {
				v := m.Var(id)
				v.IsCatch = true
				if bb.CatchType != "" {
					v.Type = TypeFromDesc(bb.CatchType)
					ref.Type = v.Type
				} else {
					v.Type = TypeFromDesc("Ljava/lang/Throwable;")
					ref.Type = v.Type
				}
			}
			ref.SSA = id
			stacks[r] = append(stacks[r], id)
			pushed = append(pushed, r)
		}

		resolveUse := func(ref *VarRef) {
			r := ref.Reg
			if r < 0 || int(r) >= numRegs {
				return
			}
			if st := stacks[r]; len(st) > 0 {
				ref.SSA = st[len(st)-1]
			}
		}

		for _, ins := range bb.Insns {
			if ins.Op == OpPhi {
				pushDef(&ins.Dst, ins)
				continue
			}
			// First resolve all uses
			for i := range ins.Args {
				resolveUse(&ins.Args[i])
			}
			// Then define destination
			if ins.HasDst {
				pushDef(&ins.Dst, ins)
			}
		}

		// Fill phi arguments in CFG successors
		for _, succID := range bb.Succs {
			sbb := m.Blocks[succID]
			for _, ins := range sbb.Insns {
				if ins.Op != OpPhi {
					break
				}
				for i, p := range ins.PhiPreds {
					if p == bid {
						resolveUse(&ins.Args[i])
					}
				}
			}
		}

		for _, child := range bb.DomChildren {
			rename(child)
		}

		// Pop pushed definitions
		for i := len(pushed) - 1; i >= 0; i-- {
			r := pushed[i]
			stacks[r] = stacks[r][:len(stacks[r])-1]
		}
	}
	rename(0)

	// 4. Prune trivial / uninitialized phis (skip entirely if method has no phis!).
	if hasAnyPhi {
		pruneTrivialPhis(m)
	}

	// 5. Run clean SSA optimizations.
	copyPropagate(m)
	foldNewInstanceAndInit(m)
	foldCmpAndIf(m)
	foldFillArrayData(m)
	recomputeUseCounts(m)
	eliminateDeadPure(m)
	attachDebugVarNames(m)
}

func pruneTrivialPhis(m *MethodIR) {
	changed := true
	replace := make([]int32, len(m.SSAVars))
	for changed {
		changed = false
		anyRep := false
		for i := range replace {
			replace[i] = 0
		}
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.Op != OpPhi || ins.Dead {
					continue
				}
				var unique int32 = -1
				trivial := true
				for _, a := range ins.Args {
					if a.SSA == 0 || a.SSA == ins.Dst.SSA {
						continue
					}
					if unique == -1 {
						unique = a.SSA
					} else if unique != a.SSA {
						trivial = false
						break
					}
				}
				if trivial {
					ins.Dead = true
					if unique > 0 && int(ins.Dst.SSA) < len(replace) {
						replace[ins.Dst.SSA] = unique
						anyRep = true
						changed = true
					}
				}
			}
		}
		if anyRep {
			applySSAReplacements(m, replace)
		}
	}
}

func copyPropagate(m *MethodIR) {
	var replace []int32
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpMove || len(ins.Args) != 1 {
				continue
			}
			src := ins.Args[0].SSA
			dst := ins.Dst.SSA
			if src > 0 && dst > 0 && src != dst {
				if replace == nil {
					replace = make([]int32, len(m.SSAVars))
				}
				replace[dst] = src
				ins.Dead = true
			}
		}
	}
	if replace == nil {
		return
	}
	// Resolve transitive chains
	for k := 1; k < len(replace); k++ {
		if replace[k] == 0 {
			continue
		}
		cur := replace[k]
		for seen := 0; seen < 32 && int(cur) < len(replace) && replace[cur] != 0; seen++ {
			cur = replace[cur]
		}
		replace[k] = cur
	}
	applySSAReplacements(m, replace)
}

func applySSAReplacements(m *MethodIR, replace []int32) {
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead {
				continue
			}
			for i := range ins.Args {
				id := ins.Args[i].SSA
				if id > 0 && int(id) < len(replace) && replace[id] != 0 {
					ins.Args[i].SSA = replace[id]
				}
			}
		}
	}
}

// foldNewInstanceAndInit folds `vX = new-instance T; invoke-direct vX.<init>(args...)`
// into `vX = new T(args...)` (OpConstructor).
func foldNewInstanceAndInit(m *MethodIR) {
	var newInstDefs []*Insn
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if !ins.Dead && ins.Op == OpNewInstance && ins.HasDst && ins.Dst.SSA > 0 {
				if newInstDefs == nil {
					newInstDefs = make([]*Insn, len(m.SSAVars))
				}
				newInstDefs[ins.Dst.SSA] = ins
			}
		}
	}
	if newInstDefs == nil {
		return
	}

	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeDirect {
				continue
			}
			if ins.MethodRef.Name != "<init>" || len(ins.Args) == 0 {
				continue
			}
			recv := ins.Args[0].SSA
			if recv <= 0 || int(recv) >= len(newInstDefs) {
				continue
			}
			ni := newInstDefs[recv]
			if ni == nil || ni.Dead {
				continue
			}
			// Convert this invoke-direct <init> into OpConstructor assigning to recv!
			ni.Dead = true
			ins.Op = OpConstructor
			ins.HasDst = true
			ins.Dst = ni.Dst
			ins.TypeRef = ni.TypeRef
			ins.Args = ins.Args[1:] // drop uninitialized receiver
			if v := m.Var(recv); v != nil {
				v.DefInsn = ins
				v.DefBlock = bb.ID
			}
		}
	}
}

// foldCmpAndIf fuses `vC = cmp*(a, b)` followed by `if-*z vC` into `if (a <cond> b)`.
func foldCmpAndIf(m *MethodIR) {
	recomputeUseCounts(m)
	for _, bb := range m.Blocks {
		if len(bb.Insns) < 2 {
			continue
		}
		last := bb.Insns[len(bb.Insns)-1]
		if last.Dead || last.Op != OpIf || !last.HasLit || len(last.Args) != 1 {
			continue
		}
		condVar := m.Var(last.Args[0].SSA)
		if condVar == nil || condVar.DefInsn == nil || condVar.DefInsn.Dead || condVar.DefInsn.Op != OpCmp {
			continue
		}
		cmp := condVar.DefInsn
		if len(cmp.Args) != 2 {
			continue
		}
		// Replace `if (cmp(a, b) <op> 0)` directly with `if (a <op> b)`
		last.HasLit = false
		last.Args = []VarRef{cmp.Args[0], cmp.Args[1]}
		if condVar.UseCount > 0 {
			condVar.UseCount--
		}
		if condVar.UseCount == 0 {
			cmp.Dead = true
		}
	}
}

// foldFillArrayData attaches fill-array-data directly onto the preceding new-array instruction.
func foldFillArrayData(m *MethodIR) {
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpFillArrayData || len(ins.Args) != 1 {
				continue
			}
			arrVar := m.Var(ins.Args[0].SSA)
			if arrVar != nil && arrVar.DefInsn != nil && !arrVar.DefInsn.Dead && arrVar.DefInsn.Op == OpNewArray {
				arrVar.DefInsn.ArrayData = ins.ArrayData
				ins.Dead = true
			}
		}
	}
}

func recomputeUseCounts(m *MethodIR) {
	for i := 1; i < len(m.SSAVars); i++ {
		m.SSAVars[i].UseCount = 0
	}
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead {
				continue
			}
			for _, a := range ins.Args {
				if v := m.Var(a.SSA); v != nil {
					v.UseCount++
				}
			}
		}
	}
}

func eliminateDeadPure(m *MethodIR) {
	changed := true
	for changed {
		changed = false
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.Dead || !ins.HasDst {
					continue
				}
				v := m.Var(ins.Dst.SSA)
				if v == nil || v.UseCount > 0 {
					continue
				}
				switch ins.Op {
				case OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstClass, OpConstNull,
					OpMove, OpUnary, OpBinary, OpCast, OpCmp, OpInstanceOf, OpPhi:
					ins.Dead = true
					for _, a := range ins.Args {
						if av := m.Var(a.SSA); av != nil && av.UseCount > 0 {
							av.UseCount--
						}
					}
					changed = true
				}
			}
		}
	}
}

func attachDebugVarNames(m *MethodIR) {
	if len(m.Debug.Locals) == 0 {
		return
	}
	for i := 1; i < len(m.SSAVars); i++ {
		v := &m.SSAVars[i]
		if v.Name != "" || v.DefInsn == nil {
			continue
		}
		pc := v.DefInsn.PC
		for _, loc := range m.Debug.Locals {
			if int32(loc.Reg) == v.Reg && loc.Name != "" && pc >= loc.StartPC && pc <= loc.EndPC {
				v.Name = loc.Name
				if v.Type.Kind == TypeUnknown && loc.TypeDesc != "" {
					v.Type = TypeFromDesc(loc.TypeDesc)
				}
				break
			}
		}
	}
}
