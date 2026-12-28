package ir

import "bytes"

// tryEmitSwitchOverString recognizes the standard javac/kotlinc/d8 switch-over-String lowering:
//
//	Phase 1: switch (s.hashCode()) { case H1: if (s.equals("foo")) { idx = 0; } break; ... }
//	Phase 2: switch (idx) { case 0: ...; default: ... }
//
// and also direct 1-phase `switch (s.hashCode()) { case H1: if (s.equals("foo")) { body; } break; ... }`,
// emitting clean `switch (s) { case "foo": ... default: ... }`.
func (mc *methodCodegen) tryEmitSwitchOverString(w *bytes.Buffer, sw1 *Region, sw2 *Region, indent string) (consumedSecond bool, ok bool) {
	if sw1 == nil || sw1.Kind != RegSwitch {
		return false, false
	}
	// Check that sw1 switches on `strVar.hashCode()`
	hcDef := mc.getInline(sw1.SwitchVar.SSA)
	if hcDef == nil {
		if v := mc.m.Var(sw1.SwitchVar.SSA); v != nil {
			hcDef = v.DefInsn
		}
	}
	if hcDef == nil || hcDef.Op != OpInvoke ||
		hcDef.MethodRef.Class != "Ljava/lang/String;" || hcDef.MethodRef.Name != "hashCode" || len(hcDef.Args) != 1 {
		return false, false
	}
	strSSA := hcDef.Args[0].SSA
	strExpr := mc.formatVar(strSSA, 0)

	// Pattern A: 2-phase switch (hashCode -> idx switch)
	if sw2 != nil && sw2.Kind == RegSwitch {
		idxName := mc.getVarName(sw2.SwitchVar.SSA)
		if idxName != "" {
			idxToStrings := mc.extractHashCodeToIndexMap(sw1, strSSA, idxName)
			if len(idxToStrings) > 0 {
				w.WriteString(indent)
				w.WriteString("switch (")
				w.WriteString(strExpr)
				w.WriteString(") {\n")
				for _, c := range sw2.Cases {
					if c.IsDefault {
						w.WriteString(indent)
						w.WriteString("    default:\n")
					} else {
						emittedLabel := false
						for _, k := range c.Keys {
							for _, sLit := range idxToStrings[k] {
								w.WriteString(indent)
								w.WriteString("    case ")
								w.WriteString(quoteJavaString(sLit))
								w.WriteString(":\n")
								emittedLabel = true
							}
						}
						if !emittedLabel {
							continue
						}
					}
					mc.emitRegion(w, c.Body, indent+"        ", false)
					if !mc.endsWithJump(c.Body) {
						w.WriteString(indent)
						w.WriteString("        break;\n")
					}
				}
				w.WriteString(indent)
				w.WriteString("}\n")
				return true, true
			}
		}
	}

	// Pattern B: 1-phase switch (each hashCode case directly checks `if (str.equals("lit")) { body }`)
	type strCase struct {
		lit  string
		body *Region
	}
	var cases []strCase
	var defBody *Region
	for _, c := range sw1.Cases {
		if c.IsDefault {
			defBody = c.Body
			continue
		}
		ifReg := mc.unwrapSingleVisibleIf(c.Body)
		if ifReg == nil {
			return false, false
		}
		lit, matched := mc.matchStringEqualsCond(ifReg.Cond, strSSA)
		if !matched {
			return false, false
		}
		cases = append(cases, strCase{lit: lit, body: ifReg.Then})
		if ifReg.Else != nil && !mc.isVisuallyEmpty(ifReg.Else) && defBody == nil {
			defBody = ifReg.Else
		}
	}
	if len(cases) == 0 {
		return false, false
	}

	w.WriteString(indent)
	w.WriteString("switch (")
	w.WriteString(strExpr)
	w.WriteString(") {\n")
	for _, sc := range cases {
		w.WriteString(indent)
		w.WriteString("    case ")
		w.WriteString(quoteJavaString(sc.lit))
		w.WriteString(":\n")
		mc.emitRegion(w, sc.body, indent+"        ", false)
		if !mc.endsWithJump(sc.body) {
			w.WriteString(indent)
			w.WriteString("        break;\n")
		}
	}
	if defBody != nil && !mc.isVisuallyEmpty(defBody) {
		w.WriteString(indent)
		w.WriteString("    default:\n")
		mc.emitRegion(w, defBody, indent+"        ", false)
		if !mc.endsWithJump(defBody) {
			w.WriteString(indent)
			w.WriteString("        break;\n")
		}
	}
	w.WriteString(indent)
	w.WriteString("}\n")
	return false, true
}

func (mc *methodCodegen) extractHashCodeToIndexMap(sw *Region, strSSA int32, idxName string) map[int32][]string {
	res := make(map[int32][]string)
	var visit func(r *Region)
	visit = func(r *Region) {
		if r == nil {
			return
		}
		switch r.Kind {
		case RegSeq:
			for i := 0; i < len(r.Items); i++ {
				it := r.Items[i]
				// Handle negated guard: `if (!s.equals("lit")) { break; } idx = k;`
				if it.Kind == RegIf && mc.isVisuallyEmpty(it.Else) && isSingleBreak(it.Then) {
					if lit, ok := mc.matchStringEqualsCond(it.Cond.Negated(), strSSA); ok {
						for j := i + 1; j < len(r.Items); j++ {
							if !mc.isVisuallyEmpty(r.Items[j]) {
								if k, ok2 := mc.extractConstIntAssign(r.Items[j], idxName); ok2 {
									res[k] = append(res[k], lit)
								}
								break
							}
						}
						continue
					}
				}
				visit(it)
			}
		case RegIf:
			cond := r.Cond
			thenReg := r.Then
			elseReg := r.Else
			// Handle negated guard `if (!s.equals("a")) { [empty|break] } else { ... }`
			// AND hash-collision chain `if (!s.equals("a")) { if (s.equals("b")) { idx=1 } } else { idx=0 }`
			if (mc.isVisuallyEmpty(thenReg) || mc.isSingleVisibleBreak(thenReg)) && elseReg != nil && !mc.isVisuallyEmpty(elseReg) {
				cond = cond.Negated()
				thenReg = elseReg
				elseReg = nil
			} else if lit, ok := mc.matchStringEqualsCond(cond.Negated(), strSSA); ok && elseReg != nil {
				// Negated condition with non-empty Then (nested collision checks) and Else (matched assign)
				if k, ok2 := mc.extractConstIntAssign(elseReg, idxName); ok2 {
					res[k] = append(res[k], lit)
				}
				visit(thenReg)
				return
			}
			if lit, ok := mc.matchStringEqualsCond(cond, strSSA); ok {
				if k, ok2 := mc.extractConstIntAssign(thenReg, idxName); ok2 {
					res[k] = append(res[k], lit)
				}
			}
			visit(elseReg)
		}
	}
	for _, c := range sw.Cases {
		if !c.IsDefault {
			visit(c.Body)
		}
	}
	return res
}

func (mc *methodCodegen) isSingleVisibleBreak(r *Region) bool {
	if r == nil {
		return false
	}
	if r.Kind == RegBreak {
		return true
	}
	if r.Kind == RegSeq {
		found := false
		for _, it := range r.Items {
			if mc.isVisuallyEmpty(it) {
				continue
			}
			if found || it.Kind != RegBreak {
				return false
			}
			found = true
		}
		return found
	}
	return false
}

func (mc *methodCodegen) matchStringEqualsCond(cond *CondExpr, strSSA int32) (string, bool) {
	if cond == nil || cond.IsCompound || cond.IfInsn == nil {
		return "", false
	}
	ins := cond.IfInsn
	if !ins.HasLit || len(ins.Args) != 1 {
		return "", false
	}
	op := ins.Cond
	if cond.Negate {
		op = op.Negate()
	}
	if op != CondNE {
		return "", false
	}
	eqDef := mc.getInline(ins.Args[0].SSA)
	if eqDef == nil {
		if v := mc.m.Var(ins.Args[0].SSA); v != nil {
			eqDef = v.DefInsn
		}
	}
	if eqDef == nil || eqDef.Op != OpInvoke || eqDef.MethodRef.Name != "equals" || len(eqDef.Args) != 2 {
		return "", false
	}
	a0, a1 := eqDef.Args[0].SSA, eqDef.Args[1].SSA
	var litSSA int32
	if a0 == strSSA {
		litSSA = a1
	} else if a1 == strSSA {
		litSSA = a0
	} else {
		return "", false
	}
	if litDef := mc.getInline(litSSA); litDef != nil && litDef.Op == OpConstStr {
		return litDef.StrLit, true
	}
	if v := mc.m.Var(litSSA); v != nil && v.ConstSet && v.ConstOp == OpConstStr {
		return v.ConstStr, true
	}
	return "", false
}

func (mc *methodCodegen) extractConstIntAssign(r *Region, varName string) (int32, bool) {
	blk := mc.firstVisibleBlock(r)
	if blk == nil {
		return 0, false
	}
	for _, pm := range blk.PhiMoves {
		if mc.getVarName(pm.DstSSA) == varName {
			if def := mc.getInline(pm.SrcSSA); def != nil && def.Op == OpConstInt {
				return int32(def.IntLit), true
			}
			if v := mc.m.Var(pm.SrcSSA); v != nil && v.ConstSet && v.ConstOp == OpConstInt {
				return int32(v.ConstInt), true
			}
		}
	}
	bb := mc.m.Blocks[blk.BlockID]
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ins.HasDst && mc.getVarName(ins.Dst.SSA) == varName && ins.Op == OpConstInt {
			return int32(ins.IntLit), true
		}
	}
	return 0, false
}
