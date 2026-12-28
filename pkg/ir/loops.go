package ir

import (
	"bytes"
	"strings"
)

// tryEmitForEachIterator recognizes the standard Java/Kotlin iterator loop:
//
//	Iterator it = coll.iterator();
//	while (it.hasNext()) {
//	    Elem e = (Elem) it.next();
//	    ...
//	}
//
// and emits clean `for (Elem e : coll) { ... }`.
func (mc *methodCodegen) tryEmitForEachIterator(w *bytes.Buffer, prevReg, loopReg *Region, indent string) bool {
	if prevReg == nil || loopReg == nil || loopReg.Kind != RegLoop {
		return false
	}
	loopKind, loopCond, loopBody := mc.normalizeWhileLoop(loopReg)
	if loopKind != LoopWhile || loopCond == nil || loopCond.IsCompound || loopCond.IfInsn == nil {
		return false
	}
	// Check condition is `it.hasNext()` (if-eqz / if-nez on boolean result of Iterator.hasNext)
	condInsn := loopCond.IfInsn
	if !condInsn.HasLit || len(condInsn.Args) != 1 {
		return false
	}
	op := condInsn.Cond
	if loopCond.Negate {
		op = op.Negate()
	}
	if op != CondNE {
		return false
	}
	hasNextDef := mc.getInline(condInsn.Args[0].SSA)
	if hasNextDef == nil {
		if v := mc.m.Var(condInsn.Args[0].SSA); v != nil {
			hasNextDef = v.DefInsn
		}
	}
	if hasNextDef == nil || hasNextDef.Op != OpInvoke || hasNextDef.MethodRef.Name != "hasNext" || len(hasNextDef.Args) != 1 {
		return false
	}
	iterSSA := hasNextDef.Args[0].SSA
	iterVar := mc.m.Var(iterSSA)
	if iterVar == nil || iterVar.DefInsn == nil || iterVar.DefInsn.Op != OpInvoke ||
		iterVar.DefInsn.MethodRef.Name != "iterator" || len(iterVar.DefInsn.Args) != 1 {
		return false
	}
	// Make sure prevReg ends with defining iterSSA
	prevBlk := mc.unwrapSingleVisibleBlock(prevReg)
	if prevBlk == nil || prevBlk.BlockID != iterVar.DefBlock {
		return false
	}
	collExpr := mc.formatVar(iterVar.DefInsn.Args[0].SSA, 0)

	// Find first non-empty statement in loopBody calling `it.next()`
	firstBlk := mc.firstVisibleBlock(loopBody)
	if firstBlk == nil {
		return false
	}
	bb := mc.m.Blocks[firstBlk.BlockID]
	var nextInsn *Insn
	var castInsn *Insn
	for idx, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpPhi || ins.Op == OpNop {
			continue
		}
		if ins.Op == OpInvoke && ins.MethodRef.Name == "next" && len(ins.Args) == 1 && ins.Args[0].SSA == iterSSA {
			nextInsn = ins
			// Check if next instruction is a check-cast on nextInsn's result
			if idx+1 < len(bb.Insns) {
				nxt := bb.Insns[idx+1]
				if !nxt.Dead && nxt.Op == OpCheckCast && len(nxt.Args) == 1 && nxt.Args[0].SSA == ins.Dst.SSA {
					castInsn = nxt
				}
			}
			break
		}
		if ins.Op == OpCheckCast && len(ins.Args) == 1 {
			if srcDef := mc.getInline(ins.Args[0].SSA); srcDef != nil && srcDef.Op == OpInvoke &&
				srcDef.MethodRef.Name == "next" && len(srcDef.Args) == 1 && srcDef.Args[0].SSA == iterSSA {
				nextInsn = srcDef
				castInsn = ins
				break
			}
		}
		break
	}
	if nextInsn == nil {
		return false
	}

	// Emit any statements in prevBlk BEFORE `it = coll.iterator()`
	iterVar.DefInsn.Dead = true
	mc.emitBlock(w, prevBlk, indent, false)

	elemSSA := nextInsn.Dst.SSA
	elemType := TObject
	if castInsn != nil {
		elemSSA = castInsn.Dst.SSA
		elemType = castInsn.TypeRef
		castInsn.Dead = true
		if int(elemSSA) < len(mc.inlineMap) {
			mc.inlineMap[elemSSA] = nil
		}
		castInsn.Inlined = false
	} else if v := mc.m.Var(elemSSA); v != nil && v.Type.Kind != TypeUnknown {
		elemType = v.Type
	}
	nextInsn.Dead = true

	elemName := mc.getVarName(elemSSA)
	if elemName == "" {
		elemName = pickUniqueName("", elemType, "item", mc.usedNames)
		if elemSSA > 0 && int(elemSSA) < len(mc.varNames) {
			mc.varNames[elemSSA] = elemName
		}
	}
	mc.declared[elemName] = true
	mc.loopDeclared[elemName] = true

	if loopReg.Label != "" {
		w.WriteString(indent)
		w.WriteString(loopReg.Label)
		w.WriteString(":\n")
	}
	elemTypeStr := mc.cg.formatType(elemType)
	if v := mc.m.Var(elemSSA); v != nil && v.GenType != "" && !strings.HasPrefix(v.GenType, "?") {
		if elemType.Kind == TypeUnknown || elemType.Desc == "Ljava/lang/Object;" || erasedBaseType(v.GenType) == elemTypeStr {
			elemTypeStr = v.GenType
		}
	}
	w.WriteString(indent)
	w.WriteString("for (")
	w.WriteString(elemTypeStr)
	w.WriteByte(' ')
	w.WriteString(elemName)
	w.WriteString(" : ")
	w.WriteString(collExpr)
	w.WriteString(") {\n")
	mc.emitRegion(w, loopBody, indent+"    ", false)
	w.WriteString(indent)
	w.WriteString("}\n")
	return true
}

// tryEmitForLoop recognizes indexed `for (init; cond; step)` loops:
//
//	prevReg ends with `i = init;`
//	loopReg is `while (cond)` whose body ends with `i++;` / `i--;` / `i += k;`
func (mc *methodCodegen) tryEmitForLoop(w *bytes.Buffer, prevReg, loopReg *Region, indent string) bool {
	if prevReg == nil || loopReg == nil || loopReg.Kind != RegLoop {
		return false
	}
	loopKind, loopCond, loopBody := mc.normalizeWhileLoop(loopReg)
	if loopKind != LoopWhile || loopCond == nil {
		return false
	}

	// 1. Scan all PhiMoves in prevBlk for an induction variable appearing in loopCond AND updated at loop end
	prevBlk := mc.unwrapSingleVisibleBlock(prevReg)
	if prevBlk == nil || len(prevBlk.PhiMoves) == 0 {
		return false
	}
	lastBlk := mc.lastVisibleBlock(loopBody)
	if lastBlk == nil {
		return false
	}
	condStr := mc.formatCond(loopCond)
	var initVar, initExpr, stepExpr string
	var removeStep func() func()
	initPhiIdx := -1
	for idx, pm := range prevBlk.PhiMoves {
		dst := mc.getVarName(pm.DstSSA)
		if dst == "" || !strings.Contains(condStr, dst) {
			continue
		}
		step, rem := mc.extractTrailingStep(lastBlk, dst)
		if step == "" {
			continue
		}
		t := TUnknown
		if v := mc.m.Var(pm.DstSSA); v != nil {
			t = v.Type
		}
		initVar = dst
		initExpr = mc.formatVarTyped(pm.SrcSSA, 0, t)
		stepExpr = step
		removeStep = rem
		initPhiIdx = idx
		break
	}
	if initPhiIdx < 0 {
		return false
	}

	// 3. Emit preceding statements of prevBlk (excluding the consumed init PhiMove)
	savedPhi := prevBlk.PhiMoves
	filtered := make([]PhiMove, 0, len(savedPhi)-1)
	for i, pm := range savedPhi {
		if i != initPhiIdx {
			filtered = append(filtered, pm)
		}
	}
	prevBlk.PhiMoves = filtered
	mc.emitBlock(w, prevBlk, indent, false)
	prevBlk.PhiMoves = savedPhi

	// Remove the trailing step from lastBlk while emitting loop body
	restoreStep := removeStep()
	defer restoreStep()

	if loopReg.Label != "" {
		w.WriteString(indent)
		w.WriteString(loopReg.Label)
		w.WriteString(":\n")
	}
	w.WriteString(indent)
	w.WriteString("for (")
	w.WriteString(initVar)
	w.WriteString(" = ")
	w.WriteString(initExpr)
	w.WriteString("; ")
	w.WriteString(mc.formatCond(loopCond))
	w.WriteString("; ")
	w.WriteString(stepExpr)
	w.WriteString(") {\n")
	mc.emitRegion(w, loopBody, indent+"    ", false)
	w.WriteString(indent)
	w.WriteString("}\n")
	return true
}

func (mc *methodCodegen) normalizeWhileLoop(r *Region) (LoopKind, *CondExpr, *Region) {
	loopKind := r.LoopKind
	loopCond := r.Cond
	loopBody := r.Body
	if loopKind == LoopInfinite && loopBody != nil && loopBody.Kind == RegSeq {
		for idx, it := range loopBody.Items {
			if mc.isVisuallyEmpty(it) {
				continue
			}
			if it.Kind == RegIf && mc.isVisuallyEmpty(it.Else) && isSingleBreak(it.Then) {
				loopKind = LoopWhile
				loopCond = it.Cond.Negated()
				loopBody = &Region{Kind: RegSeq, Items: loopBody.Items[idx+1:]}
			}
			break
		}
	}
	return loopKind, loopCond, loopBody
}

func (mc *methodCodegen) extractTrailingStep(blk *Region, varName string) (string, func() func()) {
	bb := mc.m.Blocks[blk.BlockID]
	// Check last live instruction in block
	for i := len(bb.Insns) - 1; i >= 0; i-- {
		ins := bb.Insns[i]
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ins.HasDst && mc.getVarName(ins.Dst.SSA) == varName && ins.Op == OpBinary {
			expr := mc.formatExpr(ins, 0)
			if step := formatForStep(varName, expr); step != "" {
				return step, func() func() {
					ins.Dead = true
					return func() { ins.Dead = false }
				}
			}
		}
		break
	}
	return "", nil
}

func formatForStep(varName, expr string) string {
	if expr == varName+" + 1" {
		return varName + "++"
	}
	if expr == varName+" - 1" {
		return varName + "--"
	}
	for _, op := range []string{" + ", " - "} {
		prefix := varName + op
		if strings.HasPrefix(expr, prefix) {
			rhs := expr[len(prefix):]
			if !strings.ContainsAny(rhs, " \t") {
				return varName + " " + strings.TrimSpace(op) + "= " + rhs
			}
		}
	}
	return ""
}

func (mc *methodCodegen) firstVisibleBlock(r *Region) *Region {
	if r == nil {
		return nil
	}
	if r.Kind == RegBlock {
		if mc.isVisuallyEmpty(r) {
			return nil
		}
		return r
	}
	if r.Kind == RegSeq {
		for _, it := range r.Items {
			if b := mc.firstVisibleBlock(it); b != nil {
				return b
			}
		}
	}
	return nil
}

func (mc *methodCodegen) lastVisibleBlock(r *Region) *Region {
	if r == nil {
		return nil
	}
	if r.Kind == RegBlock {
		if mc.isVisuallyEmpty(r) {
			return nil
		}
		return r
	}
	if r.Kind == RegSeq {
		for i := len(r.Items) - 1; i >= 0; i-- {
			if !mc.isVisuallyEmpty(r.Items[i]) {
				return mc.lastVisibleBlock(r.Items[i])
			}
		}
	}
	return nil
}

// tryEmitWhileAssign upgrades the classic Java reader loop:
//
//	while (true) {
//	    x = expr();
//	    if (x == null) {
//	        break;
//	    }
//	    body...
//	}
//
// into idiomatic `while ((x = expr()) != null) { body... }`.
func (mc *methodCodegen) tryEmitWhileAssign(w *bytes.Buffer, body *Region, indent string) bool {
	if body == nil || body.Kind != RegSeq {
		return false
	}
	// Find first two visually non-empty items: [assignBlk, breakIf]
	firstIdx, secondIdx := -1, -1
	for i, it := range body.Items {
		if mc.isVisuallyEmpty(it) {
			continue
		}
		if firstIdx < 0 {
			firstIdx = i
		} else {
			secondIdx = i
			break
		}
	}
	if firstIdx < 0 || secondIdx < 0 {
		return false
	}
	assignBlk := mc.unwrapSingleVisibleBlock(body.Items[firstIdx])
	breakIf := body.Items[secondIdx]
	if assignBlk == nil || len(assignBlk.PhiMoves) > 0 || breakIf.Kind != RegIf ||
		!mc.isVisuallyEmpty(breakIf.Else) || !isSingleBreak(breakIf.Then) {
		return false
	}
	if breakIf.Cond == nil || breakIf.Cond.IsCompound || breakIf.Cond.IfInsn == nil {
		return false
	}

	// Verify assignBlk contains exactly ONE visible instruction assigning to a declared variable `x`
	bb := mc.m.Blocks[assignBlk.BlockID]
	var assignInsn *Insn
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto || ins.Op == OpIf {
			continue
		}
		if assignInsn != nil || !ins.HasDst || ins.Dst.SSA <= 0 {
			return false
		}
		assignInsn = ins
	}
	if assignInsn == nil {
		return false
	}
	dstSSA := assignInsn.Dst.SSA
	dstName := mc.getVarName(dstSSA)
	if dstName == "" || !mc.declared[dstName] {
		return false
	}

	// Verify breakIf.Cond tests `dstSSA` directly (`if (x == null) break;` or `if (x < 0) break;` etc.)
	condInsn := breakIf.Cond.IfInsn
	if len(condInsn.Args) == 0 || condInsn.Args[0].SSA != dstSSA {
		return false
	}
	// Negate the break condition to form the loop continuation condition
	contCond := breakIf.Cond.Negated()
	op := contCond.IfInsn.Cond
	if contCond.Negate {
		op = op.Negate()
	}

	assignExpr := mc.formatExpr(assignInsn, 0)
	var rhsCond string
	if condInsn.HasLit && len(condInsn.Args) == 1 {
		v := mc.m.Var(dstSSA)
		if v != nil && v.Type.Kind == TypeBoolean {
			if op == CondNE {
				rhsCond = ""
			} else {
				return false
			}
		} else if v != nil && v.Type.IsRef() {
			rhsCond = " " + op.String() + " null"
		} else {
			rhsCond = " " + op.String() + " 0"
		}
	} else if len(condInsn.Args) == 2 {
		rhsCond = " " + op.String() + " " + mc.formatVar(condInsn.Args[1].SSA, 9)
	} else {
		return false
	}

	restBody := &Region{Kind: RegSeq, Items: body.Items[secondIdx+1:]}
	w.WriteString(indent)
	w.WriteString("while (")
	if rhsCond == "" {
		w.WriteByte('(')
		w.WriteString(dstName)
		w.WriteString(" = ")
		w.WriteString(assignExpr)
		w.WriteByte(')')
	} else {
		w.WriteByte('(')
		w.WriteString(dstName)
		w.WriteString(" = ")
		w.WriteString(assignExpr)
		w.WriteByte(')')
		w.WriteString(rhsCond)
	}
	w.WriteString(") {\n")
	mc.emitRegion(w, restBody, indent+"    ", false)
	w.WriteString(indent)
	w.WriteString("}\n")
	return true
}
