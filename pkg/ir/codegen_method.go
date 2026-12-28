package ir

import (
	"bytes"
	"strconv"
)

// methodCodegen handles expression inlining, variable naming, declarations, and statement emission.
// varNames and inlineMap are flat slices indexed directly by SSA ID (zero hash map lookups!).
type methodCodegen struct {
	cg           *ClassCodegen
	m            *MethodIR
	usedNames    map[string]bool
	varNames     []string
	declared     map[string]bool
	loopDeclared map[string]bool // vars declared inside `for (T x : ...)` headers (never hoist!)
	inlineMap    []*Insn         // SSA IDs that will be inlined into their single use
}

func newMethodCodegen(cg *ClassCodegen, m *MethodIR, paramNames map[string]bool) *methodCodegen {
	nVars := len(m.SSAVars)
	if nVars == 0 {
		nVars = 1
	}
	if cg.usedNames == nil {
		cg.usedNames = make(map[string]bool, 16)
		cg.declared = make(map[string]bool, 16)
		cg.loopDeclared = make(map[string]bool, 4)
	} else {
		clear(cg.usedNames)
		clear(cg.declared)
		clear(cg.loopDeclared)
	}
	if cap(cg.varNames) < nVars {
		cg.varNames = make([]string, nVars)
		cg.inlineMap = make([]*Insn, nVars)
	} else {
		cg.varNames = cg.varNames[:nVars]
		cg.inlineMap = cg.inlineMap[:nVars]
		clear(cg.varNames)
		clear(cg.inlineMap)
	}
	mc := &methodCodegen{
		cg:           cg,
		m:            m,
		usedNames:    cg.usedNames,
		varNames:     cg.varNames,
		declared:     cg.declared,
		loopDeclared: cg.loopDeclared,
		inlineMap:    cg.inlineMap,
	}
	for k := range paramNames {
		mc.usedNames[k] = true
		mc.declared[k] = true
	}
	if m.ThisVar > 0 && int(m.ThisVar) < nVars {
		mc.varNames[m.ThisVar] = "this"
		mc.declared["this"] = true
	}
	for _, pid := range m.Params {
		if pv := m.Var(pid); pv != nil && int(pid) < nVars {
			mc.varNames[pid] = pv.Name
			mc.declared[pv.Name] = true
		}
	}
	mc.planInlining()
	mc.assignVarNames()
	return mc
}

func (mc *methodCodegen) getInline(ssaID int32) *Insn {
	if ssaID > 0 && int(ssaID) < len(mc.inlineMap) {
		return mc.inlineMap[ssaID]
	}
	return nil
}

func (mc *methodCodegen) getVarName(ssaID int32) string {
	if ssaID > 0 && int(ssaID) < len(mc.varNames) {
		return mc.varNames[ssaID]
	}
	return ""
}

// planInlining marks pure/single-use SSA temps inside the same basic block for
// inline expression emission so decompiled Java reads naturally (e.g. `return a + b * 2;`).
func (mc *methodCodegen) planInlining() {
	for i := 1; i < len(mc.m.SSAVars); i++ {
		v := &mc.m.SSAVars[i]
		if v.IsParam || v.IsThis || v.IsCatch || v.DefInsn == nil || v.DefInsn.Dead {
			continue
		}
		ins := v.DefInsn
		switch ins.Op {
		case OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstClass, OpConstNull:
			mc.inlineMap[v.ID] = ins
			ins.Inlined = true
			continue
		}
		if v.UseCount != 1 {
			continue
		}
		// Only inline non-constant expressions if used in the SAME basic block (preserves order/side effects)
		if !canInlineOp(ins.Op) {
			continue
		}
		// Keep Iterator.next() as a named local so tryEmitForEachIterator can lift `for (T item : list)`
		if ins.Op == OpInvoke && ins.MethodRef.Name == "next" && ins.MethodRef.Class == "Ljava/util/Iterator;" {
			continue
		}
		useBlock := mc.findSingleUseBlock(v.ID)
		if useBlock == v.DefBlock && mc.safeToInlineInBlock(v.DefBlock, ins, v.ID) {
			mc.inlineMap[v.ID] = ins
			ins.Inlined = true
		}
	}
}

func canInlineOp(op OpKind) bool {
	switch op {
	case OpUnary, OpBinary, OpCast, OpCmp, OpArrayLen, OpArrayGet,
		OpInstanceGet, OpStaticGet, OpCheckCast, OpInstanceOf,
		OpInvoke, OpConstructor, OpNewArray, OpFilledNewArray:
		return true
	default:
		return false
	}
}

func (mc *methodCodegen) findSingleUseBlock(ssaID int32) int {
	for _, bb := range mc.m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op == OpPhi {
				continue
			}
			for _, a := range ins.Args {
				if a.SSA == ssaID {
					return bb.ID
				}
			}
		}
	}
	return -1
}

// safeToInlineInBlock ensures no intervening side-effecting instruction sits between def and use
// if the def itself reads mutable state or has side effects.
func (mc *methodCodegen) safeToInlineInBlock(bid int, defInsn *Insn, ssaID int32) bool {
	if bid < 0 || bid >= len(mc.m.Blocks) {
		return false
	}
	// System.out / System.err are immutable singleton streams; allocating a fresh local
	// StringBuilder or appending to one is side-effect-free with respect to unrelated calls.
	isPureSystemStream := defInsn.Op == OpStaticGet && defInsn.FieldRef.Class == "Ljava/lang/System;" &&
		(defInsn.FieldRef.Name == "out" || defInsn.FieldRef.Name == "err")
	isPureLocalSB := (defInsn.Op == OpConstructor &&
		(defInsn.TypeRef.Desc == "Ljava/lang/StringBuilder;" || defInsn.TypeRef.Desc == "Ljava/lang/StringBuffer;") &&
		len(defInsn.Args) <= 1) ||
		(defInsn.Op == OpInvoke &&
			(defInsn.MethodRef.Class == "Ljava/lang/StringBuilder;" || defInsn.MethodRef.Class == "Ljava/lang/StringBuffer;") &&
			defInsn.MethodRef.Name == "append")
	bb := mc.m.Blocks[bid]
	seenDef := false
	hasSideEffects := !isPureSystemStream && !isPureLocalSB && (defInsn.Op == OpInvoke || defInsn.Op == OpConstructor ||
		defInsn.Op == OpInstanceGet || defInsn.Op == OpStaticGet || defInsn.Op == OpArrayGet)
	for _, ins := range bb.Insns {
		if ins.Dead {
			continue
		}
		if ins == defInsn {
			seenDef = true
			continue
		}
		if !seenDef {
			continue
		}
		// Check if this instruction uses ssaID
		for _, a := range ins.Args {
			if a.SSA == ssaID {
				return true
			}
		}
		// If an intervening instruction is not inlined and has side effects, stop inlining stateful ops.
		// Pure local StringBuilder/StringBuffer construction & append never interfere with unrelated calls.
		if hasSideEffects && !ins.Inlined && isSideEffecting(ins.Op) && !isLocalBuilderOp(ins) {
			return false
		}
	}
	return false
}

func isLocalBuilderOp(ins *Insn) bool {
	if ins.Op == OpConstructor &&
		(ins.TypeRef.Desc == "Ljava/lang/StringBuilder;" || ins.TypeRef.Desc == "Ljava/lang/StringBuffer;") &&
		len(ins.Args) <= 1 {
		return true
	}
	if ins.Op == OpInvoke &&
		(ins.MethodRef.Class == "Ljava/lang/StringBuilder;" || ins.MethodRef.Class == "Ljava/lang/StringBuffer;") &&
		ins.MethodRef.Name == "append" {
		return true
	}
	return false
}

func isSideEffecting(op OpKind) bool {
	switch op {
	case OpInvoke, OpConstructor, OpInstancePut, OpStaticPut, OpArrayPut,
		OpMonitorEnter, OpMonitorExit, OpThrow, OpReturn:
		return true
	default:
		return false
	}
}

func (mc *methodCodegen) assignVarNames() {
	nVars := len(mc.m.SSAVars)
	if nVars <= 1 {
		return
	}
	// First: unify SSA variable names across OpPhi using a flat slice (allocated only if phis exist)
	var phiGroup []int32
	var find func(int32) int32
	find = func(x int32) int32 {
		if phiGroup == nil || x <= 0 || int(x) >= len(phiGroup) {
			return x
		}
		for phiGroup[x] != 0 && phiGroup[x] != x {
			if phiGroup[phiGroup[x]] != 0 {
				phiGroup[x] = phiGroup[phiGroup[x]]
			}
			x = phiGroup[x]
		}
		return x
	}
	union := func(a, b int32) {
		if phiGroup == nil {
			phiGroup = make([]int32, nVars)
		}
		ra, rb := find(a), find(b)
		if ra != rb {
			phiGroup[rb] = ra
		}
	}
	for _, bb := range mc.m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpPhi {
				continue
			}
			dstT := TUnknown
			if dv := mc.m.Var(ins.Dst.SSA); dv != nil {
				dstT = dv.Type
			}
			for _, a := range ins.Args {
				if a.SSA > 0 && mc.getInline(a.SSA) == nil {
					srcT := TUnknown
					if sv := mc.m.Var(a.SSA); sv != nil {
						srcT = sv.Type
					}
					// Only unify SSA variables into one Java variable when their types are compatible
					// (prevents Dalvik register reuse across e.g. `long` and `Object` or `int` and `boolean`!).
					if typesCompatibleForSameVar(dstT, srcT) {
						union(ins.Dst.SSA, a.SSA)
					}
				}
			}
		}
	}

	var groupName []string
	if phiGroup != nil {
		groupName = make([]string, nVars)
	}
	for i := 1; i < nVars; i++ {
		v := &mc.m.SSAVars[i]
		if v.IsThis || v.IsParam || mc.inlineMap[v.ID] != nil {
			continue
		}
		root := find(v.ID)
		if groupName != nil && groupName[root] != "" {
			mc.varNames[v.ID] = groupName[root]
			continue
		}
		if mc.varNames[root] != "" {
			if groupName != nil {
				groupName[root] = mc.varNames[root]
			}
			mc.varNames[v.ID] = mc.varNames[root]
			continue
		}
		fallback := "v" + strconv.Itoa(int(v.Reg))
		if v.IsCatch {
			fallback = "e"
		}
		nm := pickUniqueName(v.Name, v.Type, fallback, mc.usedNames)
		if groupName != nil {
			groupName[root] = nm
		}
		mc.varNames[v.ID] = nm
	}
}

func (mc *methodCodegen) emitMethodRegion(w *bytes.Buffer, root *Region) {
	// Declare variables that are used in a different basic block from where they are defined
	// (including phi targets and variables defined inside try/if/loop and used outside)
	// at the top of the method so they are always in scope for javac.
	var hoisted map[string]string
	var hoistedOrder []string
	hoistVar := func(ssaID int32) {
		if mc.getInline(ssaID) != nil {
			return
		}
		nm := mc.getVarName(ssaID)
		if nm == "" || mc.declared[nm] {
			return
		}
		if hoisted == nil {
			hoisted = make(map[string]string, 4)
		}
		if _, seen := hoisted[nm]; seen {
			return
		}
		hoisted[nm] = mc.formatVarDeclType(ssaID)
		hoistedOrder = append(hoistedOrder, nm)
	}

	for _, bb := range mc.m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead {
				continue
			}
			if ins.Op == OpPhi {
				hoistVar(ins.Dst.SSA)
				continue
			}
			for _, a := range ins.Args {
				if v := mc.m.Var(a.SSA); v != nil && !v.IsParam && !v.IsThis && !v.IsCatch && v.DefBlock != bb.ID {
					hoistVar(a.SSA)
				}
			}
		}
	}
	for _, nm := range hoistedOrder {
		mc.declared[nm] = true
	}

	// Render method body into reusable scratch buffer first so we can prune
	// any hoisted local declarations that were eliminated by higher-level passes
	// (e.g. switch(str), for-each, string decryption, or dead-code removal).
	if len(hoistedOrder) == 0 {
		mc.emitRegion(w, root, "        ", true)
		return
	}
	mc.cg.methodBuf.Reset()
	mc.emitRegion(&mc.cg.methodBuf, root, "        ", true)

	if mc.cg.usedIdents == nil {
		mc.cg.usedIdents = make(map[string]bool, len(hoistedOrder))
	} else {
		clear(mc.cg.usedIdents)
	}
	for _, nm := range hoistedOrder {
		if !mc.loopDeclared[nm] {
			mc.cg.usedIdents[nm] = false
		}
	}
	markPresentIdentifiers(mc.cg.methodBuf.Bytes(), mc.cg.usedIdents)

	var hoistedList []hoistedDecl
	for _, nm := range hoistedOrder {
		if !mc.cg.usedIdents[nm] {
			continue
		}
		hoistedList = append(hoistedList, hoistedDecl{name: nm, typeStr: hoisted[nm]})
	}
	polishAndEmitHoisted(w, hoistedList, mc.cg.methodBuf.Bytes())
}
