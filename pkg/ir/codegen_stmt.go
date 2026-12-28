package ir

import (
	"bytes"
	"fmt"
	"strings"
)

func (mc *methodCodegen) emitRegion(w *bytes.Buffer, r *Region, indent string, isTopLevel bool) {
	if r == nil {
		return
	}
	switch r.Kind {
	case RegSeq:
		for i := 0; i < len(r.Items); i++ {
			it := r.Items[i]
			// Look ahead to the next visually non-empty sibling for 2-region patterns
			nextIdx := -1
			for j := i + 1; j < len(r.Items); j++ {
				if !mc.isVisuallyEmpty(r.Items[j]) {
					nextIdx = j
					break
				}
			}
			var next, afterNext *Region
			afterIdx := -1
			if nextIdx >= 0 {
				next = r.Items[nextIdx]
				for j := nextIdx + 1; j < len(r.Items); j++ {
					if !mc.isVisuallyEmpty(r.Items[j]) {
						afterIdx = j
						afterNext = r.Items[j]
						break
					}
				}
			}

			// 1. synchronized (lock) { ... } and try-with-resources (AutoCloseable)
			if next != nil && next.Kind == RegTryCatch {
				if consumedAfter, ok := mc.tryEmitSynchronized(w, it, next, afterNext, indent); ok {
					if consumedAfter && afterIdx >= 0 {
						i = afterIdx
					} else {
						i = nextIdx
					}
					continue
				}
				if consumedAfter, ok := mc.tryEmitTryWithResources(w, it, next, afterNext, indent); ok {
					if consumedAfter && afterIdx >= 0 {
						i = afterIdx
					} else {
						i = nextIdx
					}
					continue
				}
			}

			// 2. try { ... } finally { ... } with post-try duplicate cleanup stripping
			if it.Kind == RegTryCatch {
				finallyDup := mc.emitTryCatchWithFinally(w, it, indent)
				if finallyDup != "" && next != nil {
					declSnap := snapshotBoolMap(mc.declared)
					var nxtBuf bytes.Buffer
					mc.emitRegion(&nxtBuf, next, indent, isTopLevel && nextIdx == len(r.Items)-1)
					nxtStr := nxtBuf.String()
					if strings.HasPrefix(nxtStr, finallyDup) {
						w.WriteString(strings.TrimPrefix(nxtStr, finallyDup))
						i = nextIdx
					} else {
						restoreBoolMap(mc.declared, declSnap)
					}
				}
				continue
			}

			// 3. for-each (Iterator / array) and indexed for (init; cond; step) loops
			if next != nil && next.Kind == RegLoop {
				if mc.tryEmitForEachIterator(w, it, next, indent) ||
					mc.tryEmitForEachArray(w, it, next, indent) ||
					mc.tryEmitForLoop(w, it, next, indent) {
					i = nextIdx
					continue
				}
			}

			// 3b. switch (enum) over synthetic $SwitchMap$ (strips dead map load in prevReg)
			if next != nil && next.Kind == RegSwitch {
				if mc.tryEmitSwitchOverEnum(w, it, next, indent) {
					i = nextIdx
					continue
				}
			}

			// 4. switch (str) over String hashCode()+equals() (allowing an intermediate `idx = -1` block before sw2)
			if it.Kind == RegSwitch {
				sw2, sw2Idx := next, nextIdx
				if sw2 != nil && sw2.Kind != RegSwitch && afterNext != nil && afterNext.Kind == RegSwitch {
					sw2, sw2Idx = afterNext, afterIdx
				}
				if consumed2, ok := mc.tryEmitSwitchOverString(w, it, sw2, indent); ok {
					if consumed2 && sw2Idx >= 0 {
						i = sw2Idx
					}
					continue
				}
			}

			// 4. Pattern: `if (c) { return true; } return false;` -> `return c;`
			if it.Kind == RegIf && mc.isVisuallyEmpty(it.Else) && next != nil {
				if retBool, ok := mc.matchBoolReturnIf(it.Then, next); ok {
					cond := it.Cond
					if !retBool {
						cond = cond.Negated()
					}
					w.WriteString(indent)
					w.WriteString("return ")
					w.WriteString(mc.formatCond(cond))
					w.WriteString(";\n")
					i = nextIdx
					continue
				}
			}
			mc.emitRegion(w, it, indent, isTopLevel && i == len(r.Items)-1)
		}

	case RegBlock:
		mc.emitBlock(w, r, indent, isTopLevel)

	case RegIf:
		cond := r.Cond
		thenReg := r.Then
		elseReg := r.Else
		// Flip empty-then `if (c) {} else { B }` into clean `if (!c) { B }`!
		if mc.isVisuallyEmpty(thenReg) && elseReg != nil && !mc.isVisuallyEmpty(elseReg) {
			cond = cond.Negated()
			thenReg = elseReg
			elseReg = nil
		}
		if mc.isVisuallyEmpty(thenReg) && mc.isVisuallyEmpty(elseReg) {
			return
		}
		// Merge nested `if (A) { if (B) { body } }` (no else on either) into `if (A && B) { body }`!
		for mc.isVisuallyEmpty(elseReg) {
			innerIf := mc.unwrapSingleVisibleIf(thenReg)
			if innerIf == nil || !mc.isVisuallyEmpty(innerIf.Else) {
				break
			}
			cond = &CondExpr{
				IsCompound: true,
				LogicOp:    "&&",
				Left:       cond,
				Right:      innerIf.Cond,
			}
			thenReg = innerIf.Then
		}
		// Check for simple ternary assignment or ternary return:
		//   `if (c) { x = a; } else { x = b; }` -> `x = c ? a : b;`
		//   `if (c) { return a; } else { return b; }` -> `return c ? a : b;`
		//   (and simplify `c ? true : false` -> `c`, `c ? false : true` -> `!c`!)
		if elseReg != nil && !mc.isVisuallyEmpty(elseReg) {
			if dstName, tExpr, eExpr, ok := mc.matchTernaryAssign(thenReg, elseReg); ok {
				w.WriteString(indent)
				w.WriteString(dstName)
				w.WriteString(" = ")
				if tExpr == "true" && eExpr == "false" {
					w.WriteString(mc.formatCond(cond))
				} else if tExpr == "false" && eExpr == "true" {
					w.WriteString(mc.formatCond(cond.Negated()))
				} else {
					w.WriteString(mc.formatCond(cond))
					w.WriteString(" ? ")
					w.WriteString(tExpr)
					w.WriteString(" : ")
					w.WriteString(eExpr)
				}
				w.WriteString(";\n")
				return
			}
			if tExpr, eExpr, ok := mc.matchTernaryReturn(thenReg, elseReg); ok {
				w.WriteString(indent)
				w.WriteString("return ")
				if tExpr == "true" && eExpr == "false" {
					w.WriteString(mc.formatCond(cond))
				} else if tExpr == "false" && eExpr == "true" {
					w.WriteString(mc.formatCond(cond.Negated()))
				} else {
					w.WriteString(mc.formatCond(cond))
					w.WriteString(" ? ")
					w.WriteString(tExpr)
					w.WriteString(" : ")
					w.WriteString(eExpr)
				}
				w.WriteString(";\n")
				return
			}
		}
		// If Else is a short terminating branch (`throw`/`return`) while Then is nested `if`,
		// flip polarity so the guard clause flattens cleanly (`if (i == 1) throw ...; if (i == 2) ...`).
		if elseReg != nil && !mc.isVisuallyEmpty(elseReg) && mc.endsWithJump(elseReg) &&
			mc.unwrapSingleVisibleIf(thenReg) != nil && mc.unwrapSingleVisibleIf(elseReg) == nil {
			cond = cond.Negated()
			thenReg, elseReg = elseReg, thenReg
		}
		w.WriteString(indent)
		w.WriteString("if (")
		w.WriteString(mc.formatCond(cond))
		w.WriteString(") {\n")
		mc.emitRegion(w, thenReg, indent+"    ", false)
		if elseReg != nil && !mc.isVisuallyEmpty(elseReg) {
			// If Then unconditionally exits (return/throw/break/continue), flatten Else instead of nesting!
			if mc.endsWithJump(thenReg) {
				w.WriteString(indent)
				w.WriteString("}\n")
				mc.emitRegion(w, elseReg, indent, isTopLevel)
				return
			}
			// Emit clean `else if (...)` chain when Else contains a single IfRegion
			if singleIf := mc.unwrapSingleVisibleIf(elseReg); singleIf != nil {
				w.WriteString(indent)
				w.WriteString("} else ")
				mc.emitElseIf(w, singleIf, indent)
				return
			}
			w.WriteString(indent)
			w.WriteString("} else {\n")
			mc.emitRegion(w, elseReg, indent+"    ", false)
		}
		w.WriteString(indent)
		w.WriteString("}\n")

	case RegLoop:
		loopKind := r.LoopKind
		loopCond := r.Cond
		loopBody := r.Body
		// Upgrade `while (true) { [visually-empty blocks] if (cond) { break; } rest... }` -> `while (!cond) { rest... }`!
		if loopKind == LoopInfinite && loopBody != nil && loopBody.Kind == RegSeq {
			if r.Label == "" && mc.tryEmitWhileAssign(w, loopBody, indent) {
				return
			}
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
		if r.Label != "" {
			w.WriteString(indent)
			w.WriteString(r.Label)
			w.WriteString(":\n")
		}
		switch loopKind {
		case LoopWhile:
			w.WriteString(indent)
			w.WriteString("while (")
			w.WriteString(mc.formatCond(loopCond))
			w.WriteString(") {\n")
			mc.emitRegion(w, loopBody, indent+"    ", false)
			w.WriteString(indent)
			w.WriteString("}\n")
		case LoopDoWhile:
			w.WriteString(indent)
			w.WriteString("do {\n")
			mc.emitRegion(w, loopBody, indent+"    ", false)
			w.WriteString(indent)
			w.WriteString("} while (")
			w.WriteString(mc.formatCond(loopCond))
			w.WriteString(");\n")
		case LoopInfinite:
			w.WriteString(indent)
			w.WriteString("while (true) {\n")
			mc.emitRegion(w, loopBody, indent+"    ", false)
			w.WriteString(indent)
			w.WriteString("}\n")
		}

	case RegSwitch:
		if mc.tryEmitSwitchOverEnum(w, nil, r, indent) {
			return
		}
		w.WriteString(indent)
		w.WriteString("switch (")
		w.WriteString(mc.formatVar(r.SwitchVar.SSA, 0))
		w.WriteString(") {\n")
		for _, c := range r.Cases {
			// Skip empty `default: break;` boilerplate
			if c.IsDefault && mc.isVisuallyEmpty(c.Body) {
				continue
			}
			if c.IsDefault {
				w.WriteString(indent)
				w.WriteString("    default:\n")
			} else {
				for _, k := range c.Keys {
					w.WriteString(indent)
					fmt.Fprintf(w, "    case %d:\n", k)
				}
			}
			mc.emitRegion(w, c.Body, indent+"        ", false)
			if !c.Fallthrough && !mc.endsWithJump(c.Body) {
				w.WriteString(indent)
				w.WriteString("        break;\n")
			}
		}
		w.WriteString(indent)
		w.WriteString("}\n")

	case RegTryCatch:
		mc.emitTryCatchWithFinally(w, r, indent)

	case RegBreak:
		w.WriteString(indent)
		if r.Label != "" {
			w.WriteString("break ")
			w.WriteString(r.Label)
			w.WriteString(";\n")
		} else {
			w.WriteString("break;\n")
		}

	case RegContinue:
		w.WriteString(indent)
		if r.Label != "" {
			w.WriteString("continue ")
			w.WriteString(r.Label)
			w.WriteString(";\n")
		} else {
			w.WriteString("continue;\n")
		}
	}
}

func (mc *methodCodegen) emitElseIf(w *bytes.Buffer, r *Region, indent string) {
	w.WriteString("if (")
	w.WriteString(mc.formatCond(r.Cond))
	w.WriteString(") {\n")
	mc.emitRegion(w, r.Then, indent+"    ", false)
	if r.Else != nil && !mc.isVisuallyEmpty(r.Else) {
		if singleIf := mc.unwrapSingleVisibleIf(r.Else); singleIf != nil {
			w.WriteString(indent)
			w.WriteString("} else ")
			mc.emitElseIf(w, singleIf, indent)
			return
		}
		w.WriteString(indent)
		w.WriteString("} else {\n")
		mc.emitRegion(w, r.Else, indent+"    ", false)
	}
	w.WriteString(indent)
	w.WriteString("}\n")
}

func (mc *methodCodegen) unwrapSingleVisibleIf(r *Region) *Region {
	if r == nil {
		return nil
	}
	if r.Kind == RegIf {
		return r
	}
	if r.Kind == RegSeq {
		var found *Region
		for _, it := range r.Items {
			if mc.isVisuallyEmpty(it) {
				continue
			}
			if found != nil || it.Kind != RegIf {
				return nil
			}
			found = it
		}
		return found
	}
	return nil
}

func (mc *methodCodegen) matchBoolReturnIf(thenReg, nextReg *Region) (bool, bool) {
	if TypeFromDesc(mc.m.Method.ReturnType).Kind != TypeBoolean {
		return false, false
	}
	tVal, ok1 := mc.singleReturnBoolConst(thenReg)
	nVal, ok2 := mc.singleReturnBoolConst(nextReg)
	if ok1 && ok2 && tVal != nVal {
		return tVal, true
	}
	return false, false
}

func (mc *methodCodegen) singleReturnBoolConst(r *Region) (bool, bool) {
	blk := mc.unwrapSingleVisibleBlock(r)
	if blk == nil || len(blk.PhiMoves) > 0 {
		return false, false
	}
	bb := mc.m.Blocks[blk.BlockID]
	var ret *Insn
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ret != nil || ins.Op != OpReturn || len(ins.Args) != 1 {
			return false, false
		}
		ret = ins
	}
	if ret == nil {
		return false, false
	}
	if def := mc.getInline(ret.Args[0].SSA); def != nil && def.Op == OpConstInt && (def.IntLit == 0 || def.IntLit == 1) {
		return def.IntLit != 0, true
	}
	return false, false
}

func (mc *methodCodegen) matchTernaryAssign(thenReg, elseReg *Region) (string, string, string, bool) {
	tDst, tExpr, ok1 := mc.singlePhiOrVarAssign(thenReg)
	eDst, eExpr, ok2 := mc.singlePhiOrVarAssign(elseReg)
	if ok1 && ok2 && tDst == eDst && mc.declared[tDst] {
		return tDst, tExpr, eExpr, true
	}
	return "", "", "", false
}

func (mc *methodCodegen) matchTernaryReturn(thenReg, elseReg *Region) (string, string, bool) {
	retType := TypeFromDesc(mc.m.Method.ReturnType)
	if retType.Kind == TypeVoid {
		return "", "", false
	}
	tExpr, ok1 := mc.singleReturnExpr(thenReg, retType)
	eExpr, ok2 := mc.singleReturnExpr(elseReg, retType)
	if ok1 && ok2 && len(tExpr)+len(eExpr) <= 100 {
		return tExpr, eExpr, true
	}
	return "", "", false
}

func (mc *methodCodegen) singleReturnExpr(r *Region, retType Type) (string, bool) {
	blk := mc.unwrapSingleVisibleBlock(r)
	if blk == nil || len(blk.PhiMoves) > 0 {
		return "", false
	}
	bb := mc.m.Blocks[blk.BlockID]
	var ret *Insn
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ret != nil || ins.Op != OpReturn || len(ins.Args) != 1 {
			return "", false
		}
		ret = ins
	}
	if ret == nil {
		return "", false
	}
	return mc.formatVarTyped(ret.Args[0].SSA, 0, retType), true
}

func (mc *methodCodegen) singlePhiOrVarAssign(r *Region) (string, string, bool) {
	blk := mc.unwrapSingleVisibleBlock(r)
	if blk == nil {
		return "", "", false
	}
	bb := mc.m.Blocks[blk.BlockID]
	var live []*Insn
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto || ins.Op == OpMoveException {
			continue
		}
		live = append(live, ins)
	}
	if len(live) == 0 && len(blk.PhiMoves) == 1 {
		pm := blk.PhiMoves[0]
		dst := mc.getVarName(pm.DstSSA)
		if dst != "" {
			t := TUnknown
			if v := mc.m.Var(pm.DstSSA); v != nil {
				t = v.Type
			}
			return dst, mc.formatVarTyped(pm.SrcSSA, 0, t), true
		}
	}
	if len(live) == 1 && len(blk.PhiMoves) == 0 && live[0].HasDst && live[0].Dst.SSA > 0 {
		dst := mc.getVarName(live[0].Dst.SSA)
		if dst != "" {
			return dst, mc.formatExpr(live[0], 0), true
		}
	}
	return "", "", false
}

func (mc *methodCodegen) unwrapSingleVisibleBlock(r *Region) *Region {
	if r == nil {
		return nil
	}
	if r.Kind == RegBlock {
		return r
	}
	if r.Kind == RegSeq {
		var found *Region
		for _, it := range r.Items {
			if mc.isVisuallyEmpty(it) {
				continue
			}
			if found != nil || it.Kind != RegBlock {
				return nil
			}
			found = it
		}
		return found
	}
	return nil
}

func (mc *methodCodegen) isTrailingVoidReturn(r *Region) bool {
	if r == nil || r.Kind != RegBlock {
		return false
	}
	bb := mc.m.Blocks[r.BlockID]
	var live []*Insn
	for _, ins := range bb.Insns {
		if !ins.Dead && !ins.Inlined && ins.Op != OpPhi && ins.Op != OpGoto {
			live = append(live, ins)
		}
	}
	return len(live) == 1 && live[0].Op == OpReturn && len(live[0].Args) == 0 && len(r.PhiMoves) == 0
}

func (mc *methodCodegen) isVisuallyEmpty(r *Region) bool {
	if r == nil {
		return true
	}
	switch r.Kind {
	case RegSeq:
		for _, it := range r.Items {
			if !mc.isVisuallyEmpty(it) {
				return false
			}
		}
		return true
	case RegBlock:
		if len(r.PhiMoves) > 0 {
			for _, pm := range r.PhiMoves {
				if dst := mc.getVarName(pm.DstSSA); dst != "" && mc.formatVar(pm.SrcSSA, 0) != dst {
					return false
				}
			}
		}
		bb := mc.m.Blocks[r.BlockID]
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Inlined {
				continue
			}
			switch ins.Op {
			case OpNop, OpPhi, OpGoto, OpIf, OpSwitch, OpMoveException, OpMonitorExit:
				continue
			default:
				return false
			}
		}
		return true
	case RegIf:
		return mc.isVisuallyEmpty(r.Then) && mc.isVisuallyEmpty(r.Else)
	default:
		return false
	}
}

func (mc *methodCodegen) endsWithJump(r *Region) bool {
	if r == nil {
		return false
	}
	switch r.Kind {
	case RegBreak, RegContinue:
		return true
	case RegBlock:
		bb := mc.m.Blocks[r.BlockID]
		for i := len(bb.Insns) - 1; i >= 0; i-- {
			ins := bb.Insns[i]
			if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
				continue
			}
			return ins.Op == OpReturn || ins.Op == OpThrow
		}
		return false
	case RegSeq:
		for i := len(r.Items) - 1; i >= 0; i-- {
			if mc.isVisuallyEmpty(r.Items[i]) {
				continue
			}
			return mc.endsWithJump(r.Items[i])
		}
		return false
	case RegIf:
		return mc.isVisuallyEmpty(r.Then) && mc.isVisuallyEmpty(r.Else)
	default:
		return false
	}
}

func (mc *methodCodegen) emitBlock(w *bytes.Buffer, r *Region, indent string, isLastTopLevel bool) {
	bb := mc.m.Blocks[r.BlockID]
	lastLiveIdx := -1
	for i := len(bb.Insns) - 1; i >= 0; i-- {
		ins := bb.Insns[i]
		if !ins.Dead && !ins.Inlined && ins.Op != OpNop && ins.Op != OpPhi && ins.Op != OpGoto {
			lastLiveIdx = i
			break
		}
	}
	for idx, ins := range bb.Insns {
		if ins.Dead || ins.Inlined {
			continue
		}
		switch ins.Op {
		case OpNop, OpPhi, OpGoto, OpIf, OpSwitch, OpMoveException:
			continue
		case OpReturn:
			if mc.m.Method.Name == "<clinit>" && len(ins.Args) == 0 {
				continue
			}
			if isLastTopLevel && idx == lastLiveIdx && len(ins.Args) == 0 && len(r.PhiMoves) == 0 {
				continue
			}
			w.WriteString(indent)
			if len(ins.Args) == 0 {
				w.WriteString("return;\n")
			} else {
				w.WriteString("return ")
				w.WriteString(mc.formatVarTyped(ins.Args[0].SSA, 0, TypeFromDesc(mc.m.Method.ReturnType)))
				w.WriteString(";\n")
			}
		case OpThrow:
			w.WriteString(indent)
			w.WriteString("throw ")
			w.WriteString(mc.formatVar(ins.Args[0].SSA, 0))
			w.WriteString(";\n")
		case OpInstancePut:
			lhs := mc.formatInstanceField(ins.Args[0].SSA, ins.FieldRef)
			rhs := mc.formatVarTyped(ins.Args[1].SSA, 0, TypeFromDesc(ins.FieldRef.Type))
			mc.emitFieldAssign(w, indent, lhs, rhs)
		case OpStaticPut:
			lhs := mc.formatStaticField(ins.FieldRef)
			rhs := mc.formatVarTyped(ins.Args[0].SSA, 0, TypeFromDesc(ins.FieldRef.Type))
			mc.emitFieldAssign(w, indent, lhs, rhs)
		case OpArrayPut:
			w.WriteString(indent)
			w.WriteString(mc.formatVar(ins.Args[0].SSA, 15))
			w.WriteByte('[')
			w.WriteString(mc.formatVar(ins.Args[1].SSA, 0))
			w.WriteString("] = ")
			w.WriteString(mc.formatVar(ins.Args[2].SSA, 0))
			w.WriteString(";\n")
		case OpMonitorEnter:
			// If immediately paired with OpMonitorExit on the same lock (memory barrier), emit `synchronized (lock) {}`
			pairedEmpty := false
			for j := idx + 1; j < len(bb.Insns); j++ {
				nxt := bb.Insns[j]
				if nxt.Dead || nxt.Inlined || nxt.Op == OpNop || nxt.Op == OpPhi {
					continue
				}
				if nxt.Op == OpMonitorExit && len(nxt.Args) == 1 && len(ins.Args) == 1 && nxt.Args[0].SSA == ins.Args[0].SSA {
					pairedEmpty = true
				}
				break
			}
			w.WriteString(indent)
			if pairedEmpty {
				w.WriteString("synchronized (")
				w.WriteString(mc.formatVar(ins.Args[0].SSA, 0))
				w.WriteString(") {\n")
				w.WriteString(indent)
				w.WriteString("}\n")
			} else {
				w.WriteString("// synchronized (")
				w.WriteString(mc.formatVar(ins.Args[0].SSA, 0))
				w.WriteString(")\n")
			}
		case OpMonitorExit:
			// Paired monitor-exit omitted for cleanliness
		case OpInvoke:
			// Omit dx/d8 verification artifact `Double.isNaN(x)` / `Float.isNaN(x)` when result is unused
			if (!ins.HasDst || ins.Dst.SSA == 0 || (mc.m.Var(ins.Dst.SSA) != nil && mc.m.Var(ins.Dst.SSA).UseCount == 0)) &&
				ins.InvokeKind == InvokeStatic && ins.MethodRef.Name == "isNaN" &&
				(ins.MethodRef.Class == "Ljava/lang/Double;" || ins.MethodRef.Class == "Ljava/lang/Float;") {
				continue
			}
			expr := mc.formatInvoke(ins)
			if expr == "" {
				continue
			}
			if ins.HasDst && ins.Dst.SSA > 0 {
				if v := mc.m.Var(ins.Dst.SSA); v != nil && v.UseCount > 0 {
					mc.emitAssign(w, indent, ins.Dst.SSA, expr)
					continue
				}
			}
			w.WriteString(indent)
			w.WriteString(expr)
			w.WriteString(";\n")
		case OpConstructor:
			expr := mc.formatExpr(ins, 0)
			if ins.HasDst && ins.Dst.SSA > 0 {
				if v := mc.m.Var(ins.Dst.SSA); v != nil && v.UseCount > 0 {
					mc.emitAssign(w, indent, ins.Dst.SSA, expr)
					continue
				}
			}
			w.WriteString(indent)
			w.WriteString(expr)
			w.WriteString(";\n")
		default:
			if ins.HasDst && ins.Dst.SSA > 0 {
				expr := mc.formatExpr(ins, 0)
				mc.emitAssign(w, indent, ins.Dst.SSA, expr)
			}
		}
	}

	// Emit lowered Phi moves at end of block (skip self-assignments `x = x`)
	for _, pm := range r.PhiMoves {
		dstName := mc.getVarName(pm.DstSSA)
		if dstName == "" {
			continue
		}
		dstType := TUnknown
		if dv := mc.m.Var(pm.DstSSA); dv != nil {
			dstType = dv.Type
		}
		srcExpr := mc.formatVarTyped(pm.SrcSSA, 0, dstType)
		if srcExpr == dstName {
			continue
		}
		w.WriteString(indent)
		w.WriteString(dstName)
		w.WriteString(" = ")
		w.WriteString(srcExpr)
		w.WriteString(";\n")
	}
}

func (mc *methodCodegen) emitFieldAssign(w *bytes.Buffer, indent, lhs, expr string) {
	w.WriteString(indent)
	if expr == lhs+" + 1" {
		w.WriteString(lhs)
		w.WriteString("++;\n")
		return
	}
	if expr == lhs+" - 1" {
		w.WriteString(lhs)
		w.WriteString("--;\n")
		return
	}
	for _, op := range []string{" + ", " - ", " * ", " / ", " % ", " & ", " | ", " ^ "} {
		prefix := lhs + op
		if strings.HasPrefix(expr, prefix) {
			rhs := expr[len(prefix):]
			if !strings.ContainsAny(rhs, " \t") {
				w.WriteString(lhs)
				w.WriteByte(' ')
				w.WriteString(strings.TrimSpace(op))
				w.WriteString("= ")
				w.WriteString(rhs)
				w.WriteString(";\n")
				return
			}
		}
	}
	w.WriteString(lhs)
	w.WriteString(" = ")
	w.WriteString(expr)
	w.WriteString(";\n")
}

func (mc *methodCodegen) emitAssign(w *bytes.Buffer, indent string, dstSSA int32, expr string) {
	nm := mc.getVarName(dstSSA)
	if nm == "" {
		nm = FormatVarName(dstSSA)
	}
	w.WriteString(indent)
	if !mc.declared[nm] {
		w.WriteString(mc.formatVarDeclType(dstSSA))
		w.WriteByte(' ')
		mc.declared[nm] = true
	} else {
		// Emit idiomatic ++ / -- / += / -= when reassigning an already-declared variable
		if expr == nm+" + 1" {
			w.WriteString(nm)
			w.WriteString("++;\n")
			return
		}
		if expr == nm+" - 1" {
			w.WriteString(nm)
			w.WriteString("--;\n")
			return
		}
		for _, op := range []string{" + ", " - ", " * ", " / ", " % ", " & ", " | ", " ^ "} {
			prefix := nm + op
			if strings.HasPrefix(expr, prefix) {
				rhs := expr[len(prefix):]
				if !strings.ContainsAny(rhs, " \t") {
					w.WriteString(nm)
					w.WriteByte(' ')
					w.WriteString(strings.TrimSpace(op))
					w.WriteString("= ")
					w.WriteString(rhs)
					w.WriteString(";\n")
					return
				}
			}
		}
	}
	w.WriteString(nm)
	w.WriteString(" = ")
	w.WriteString(expr)
	w.WriteString(";\n")
}
