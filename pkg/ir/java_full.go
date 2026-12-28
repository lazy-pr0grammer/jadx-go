package ir

import (
	"bytes"
	"strings"
	"unicode"
)

// cleanBoxingAndStringValueOf simplifies redundant Java auto-boxing/unboxing pairs
// and no-op String.valueOf(str) calls:
//   - Integer.valueOf(x).intValue() -> x (and Boolean, Byte, Character, Short, Long, Float, Double)
//   - String.valueOf(s) where s is already String -> s
func cleanBoxingAndStringValueOf(m *MethodIR) bool {
	changed := false
	var replace []int32
	setReplace := func(dst, src int32) {
		if dst <= 0 || src <= 0 || dst == src {
			return
		}
		if replace == nil {
			replace = make([]int32, len(m.SSAVars))
		}
		replace[dst] = src
	}

	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || !ins.HasDst || ins.Dst.SSA <= 0 {
				continue
			}

			// 1. String.valueOf(String) -> arg directly (when known String and non-null)
			if ins.InvokeKind == InvokeStatic && ins.MethodRef.Class == "Ljava/lang/String;" &&
				ins.MethodRef.Name == "valueOf" && len(ins.Args) == 1 {
				argSSA := ins.Args[0].SSA
				if v := m.Var(argSSA); v != nil && v.Type.Desc == "Ljava/lang/String;" && isKnownNonNull(m, argSSA) {
					ins.Dead = true
					setReplace(ins.Dst.SSA, argSSA)
					changed = true
					continue
				}
			}

			// 2. Wrapper.valueOf(prim).primValue() -> prim
			if ins.InvokeKind == InvokeVirtual && len(ins.Args) == 1 {
				if isUnboxMethod(ins.MethodRef.Class, ins.MethodRef.Name) {
					recv := m.Var(ins.Args[0].SSA)
					if recv != nil && recv.DefInsn != nil && !recv.DefInsn.Dead &&
						recv.DefInsn.Op == OpInvoke && recv.DefInsn.InvokeKind == InvokeStatic &&
						recv.DefInsn.MethodRef.Class == ins.MethodRef.Class &&
						recv.DefInsn.MethodRef.Name == "valueOf" && len(recv.DefInsn.Args) == 1 {
						primSSA := recv.DefInsn.Args[0].SSA
						ins.Dead = true
						setReplace(ins.Dst.SSA, primSSA)
						changed = true
					}
				}
			}
		}
	}

	if replace != nil {
		for k := 1; k < len(replace); k++ {
			if replace[k] == 0 {
				continue
			}
			cur := replace[k]
			for steps := 0; steps < 32 && int(cur) < len(replace) && replace[cur] != 0; steps++ {
				cur = replace[cur]
			}
			replace[k] = cur
		}
		applySSAReplacements(m, replace)
	}
	return changed
}

func isUnboxMethod(cls, name string) bool {
	switch cls {
	case "Ljava/lang/Integer;":
		return name == "intValue"
	case "Ljava/lang/Long;":
		return name == "longValue"
	case "Ljava/lang/Boolean;":
		return name == "booleanValue"
	case "Ljava/lang/Byte;":
		return name == "byteValue"
	case "Ljava/lang/Short;":
		return name == "shortValue"
	case "Ljava/lang/Character;":
		return name == "charValue"
	case "Ljava/lang/Float;":
		return name == "floatValue"
	case "Ljava/lang/Double;":
		return name == "doubleValue"
	}
	return false
}

// markPresentIdentifiers scans rendered Java code (skipping string/char literals
// and line comments) and marks any key already present in want as true.
// Uses Go's compiler-optimized zero-allocation map[string(byteSlice)] lookup!
func markPresentIdentifiers(src []byte, want map[string]bool) {
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		// Skip line comment
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Skip string or char literal
		if c == '"' || c == '\'' {
			q := c
			i++
			for i < n && src[i] != q {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		if isIdentStartByte(c) {
			start := i
			i++
			for i < n && isIdentPartByte(src[i]) {
				i++
			}
			if _, ok := want[string(src[start:i])]; ok {
				want[string(src[start:i])] = true
			}
			continue
		}
		i++
	}
}

func isIdentStartByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || (c >= 0x80 && unicode.IsLetter(rune(c)))
}

func isIdentPartByte(c byte) bool {
	return isIdentStartByte(c) || (c >= '0' && c <= '9')
}

// formatVarargsType converts a trailing array parameter type `T[]` into `T...`.
func formatVarargsType(typeStr string) string {
	if strings.HasSuffix(typeStr, "[]") {
		return typeStr[:len(typeStr)-2] + "..."
	}
	return typeStr
}

// tryEmitForEachArray upgrades classic javac/d8 enhanced-for array loops:
//
//	int len = arr.length; // or directly i < arr.length
//	for (i = 0; i < len; i++) {
//	    Elem e = arr[i];
//	    ... (no other references to i) ...
//	}
//
// into clean Java `for (Elem e : arr) { ... }`.
func (mc *methodCodegen) tryEmitForEachArray(w *bytes.Buffer, prevReg, loopReg *Region, indent string) bool {
	if prevReg == nil || loopReg == nil || loopReg.Kind != RegLoop {
		return false
	}
	loopKind, loopCond, loopBody := mc.normalizeWhileLoop(loopReg)
	if loopKind != LoopWhile || loopCond == nil || loopCond.IsCompound || loopCond.IfInsn == nil {
		return false
	}
	condInsn := loopCond.IfInsn
	if condInsn.HasLit || len(condInsn.Args) != 2 {
		return false
	}
	op := condInsn.Cond
	if loopCond.Negate {
		op = op.Negate()
	}
	if op != CondLT {
		return false
	}

	idxSSA := condInsn.Args[0].SSA
	boundSSA := condInsn.Args[1].SSA
	idxName := mc.getVarName(idxSSA)
	if idxName == "" {
		return false
	}

	// Check bound is `arr.length` (either inlined OpArrayLen or a local defined by OpArrayLen)
	arrLenDef := mc.getInline(boundSSA)
	if arrLenDef == nil {
		if bv := mc.m.Var(boundSSA); bv != nil {
			arrLenDef = bv.DefInsn
		}
	}
	if arrLenDef == nil || arrLenDef.Dead || arrLenDef.Op != OpArrayLen || len(arrLenDef.Args) != 1 {
		return false
	}
	arrSSA := arrLenDef.Args[0].SSA

	// Check prevReg initializes idxName = 0 via PhiMove
	prevBlk := mc.unwrapSingleVisibleBlock(prevReg)
	if prevBlk == nil || len(prevBlk.PhiMoves) == 0 {
		return false
	}
	initPhiIdx := -1
	for i, pm := range prevBlk.PhiMoves {
		if mc.getVarName(pm.DstSSA) == idxName {
			if c, _, ok := constIntVal(mc.m, pm.SrcSSA); ok && c == 0 {
				initPhiIdx = i
				break
			}
		}
	}
	if initPhiIdx < 0 {
		return false
	}

	// Check last visible block ends with idxName++
	lastBlk := mc.lastVisibleBlock(loopBody)
	if lastBlk == nil {
		return false
	}
	stepExpr, removeStep := mc.extractTrailingStep(lastBlk, idxName)
	if stepExpr != idxName+"++" {
		return false
	}

	// Check first visible (or inlined) statement in loopBody is `elem = arr[idx]`
	firstBlk := mc.firstVisibleBlock(loopBody)
	if firstBlk == nil {
		return false
	}
	fbb := mc.m.Blocks[firstBlk.BlockID]
	var agetInsn *Insn
	for _, ins := range fbb.Insns {
		if ins.Dead || ins.Op == OpPhi || ins.Op == OpNop {
			continue
		}
		if ins.Op == OpArrayGet && len(ins.Args) == 2 && ins.HasDst &&
			ins.Args[0].SSA == arrSSA && mc.getVarName(ins.Args[1].SSA) == idxName {
			agetInsn = ins
			break
		}
		if !ins.Inlined {
			break
		}
	}
	if agetInsn == nil {
		return false
	}

	// Render body speculatively without agetInsn and trailing i++, and verify idxName
	// is NOT referenced anywhere else in the loop body!
	restoreStep := removeStep()
	elemSSA := agetInsn.Dst.SSA
	savedInlined := agetInsn.Inlined
	var savedInlinePtr *Insn
	if elemSSA > 0 && int(elemSSA) < len(mc.inlineMap) {
		savedInlinePtr = mc.inlineMap[elemSSA]
		mc.inlineMap[elemSSA] = nil
	}
	agetInsn.Inlined = false
	agetInsn.Dead = true

	elemType := TObject
	if av := mc.m.Var(arrSSA); av != nil && av.Type.Kind == TypeArray {
		elemType = av.Type.ElemType()
	} else if ev := mc.m.Var(elemSSA); ev != nil && ev.Type.Kind != TypeUnknown {
		elemType = ev.Type
	}
	savedVarName := ""
	if elemSSA > 0 && int(elemSSA) < len(mc.varNames) {
		savedVarName = mc.varNames[elemSSA]
	}
	elemName := savedVarName
	if elemName == "" {
		elemName = pickUniqueName("", elemType, "item", mc.usedNames)
		if elemSSA > 0 && int(elemSSA) < len(mc.varNames) {
			mc.varNames[elemSSA] = elemName
		}
	}

	// Snapshot mc.declared in case we bail out
	declaredSnap := make(map[string]bool, len(mc.declared))
	for k, v := range mc.declared {
		declaredSnap[k] = v
	}
	mc.declared[elemName] = true

	var bodyBuf bytes.Buffer
	mc.emitRegion(&bodyBuf, loopBody, indent+"    ", false)

	wantIdx := map[string]bool{idxName: false}
	markPresentIdentifiers(bodyBuf.Bytes(), wantIdx)
	if wantIdx[idxName] {
		// Index variable is used directly inside body (e.g. `sum += i`) -> keep indexed `for` loop!
		agetInsn.Dead = false
		agetInsn.Inlined = savedInlined
		if elemSSA > 0 && int(elemSSA) < len(mc.inlineMap) {
			mc.inlineMap[elemSSA] = savedInlinePtr
			mc.varNames[elemSSA] = savedVarName
		}
		clear(mc.declared)
		for k, v := range declaredSnap {
			mc.declared[k] = v
		}
		restoreStep()
		return false
	}
	restoreStep()

	// If boundSSA was a single-purpose `int length = arr.length;` local in prevBlk, hide it too!
	if bv := mc.m.Var(boundSSA); bv != nil && bv.DefInsn == arrLenDef && bv.DefBlock == prevBlk.BlockID && bv.UseCount <= 1 {
		arrLenDef.Dead = true
	}

	// Emit preceding statements of prevBlk without the consumed `i = 0` phi move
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
	mc.loopDeclared[elemName] = true

	if loopReg.Label != "" {
		w.WriteString(indent)
		w.WriteString(loopReg.Label)
		w.WriteString(":\n")
	}
	w.WriteString(indent)
	w.WriteString("for (")
	w.WriteString(mc.cg.formatType(elemType))
	w.WriteByte(' ')
	w.WriteString(elemName)
	w.WriteString(" : ")
	w.WriteString(mc.formatVar(arrSSA, 0))
	w.WriteString(") {\n")
	w.Write(bodyBuf.Bytes())
	w.WriteString(indent)
	w.WriteString("}\n")
	return true
}

// typesCompatibleForSameVar returns true only when two SSA types can safely share
// a single Java local variable declaration without producing type-mismatch compile errors.
func typesCompatibleForSameVar(a, b Type) bool {
	if a.Kind == TypeUnknown || b.Kind == TypeUnknown {
		return true
	}
	if a.Kind == b.Kind {
		return true
	}
	if a.IsRef() && b.IsRef() {
		return true
	}
	// Never merge boolean with int/long/etc., or long/double/float with int/ref
	if a.Kind == TypeBoolean || b.Kind == TypeBoolean {
		return false
	}
	if a.IsIntLike() && b.IsIntLike() {
		return true
	}
	return false
}

// isThisAlias returns true if ssaID is `this` or a phi/copy whose operands all
// originate from `this` (common in Kotlin default-argument constructors).
func (mc *methodCodegen) isThisAlias(ssaID int32) bool {
	if mc.m.ThisVar <= 0 || ssaID <= 0 {
		return false
	}
	if ssaID == mc.m.ThisVar {
		return true
	}
	var seen [16]int32
	seenN := 0
	var check func(id int32, depth int) bool
	check = func(id int32, depth int) bool {
		if id == mc.m.ThisVar {
			return true
		}
		if id <= 0 || depth > 8 {
			return false
		}
		for i := 0; i < seenN; i++ {
			if seen[i] == id {
				return true
			}
		}
		if seenN < len(seen) {
			seen[seenN] = id
			seenN++
		}
		v := mc.m.Var(id)
		if v == nil || v.DefInsn == nil {
			return false
		}
		switch v.DefInsn.Op {
		case OpMove:
			return len(v.DefInsn.Args) == 1 && check(v.DefInsn.Args[0].SSA, depth+1)
		case OpPhi:
			if len(v.DefInsn.Args) == 0 {
				return false
			}
			for _, a := range v.DefInsn.Args {
				if a.SSA == id {
					continue
				}
				if !check(a.SSA, depth+1) {
					return false
				}
			}
			return true
		}
		return false
	}
	return check(ssaID, 0)
}

func snapshotBoolMap(m map[string]bool) map[string]bool {
	cp := make(map[string]bool, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func restoreBoolMap(dst, snap map[string]bool) {
	clear(dst)
	for k, v := range snap {
		dst[k] = v
	}
}

// foldStringBuilderChains links sequential single-block `sb = new StringBuilder();
// sb.append(a); sb.append(b); res = sb.toString();` statements (where javac/d8 didn't
// capture the return value of append()) into a chained single-use SSA expression so
// codegen emits clean `a + b` string concatenation!
func foldStringBuilderChains(m *MethodIR) bool {
	changed := false
	for _, bb := range m.Blocks {
		for idx, ins := range bb.Insns {
			cls := ins.TypeRef.Desc
			if ins.Dead || ins.Op != OpConstructor ||
				(cls != "Ljava/lang/StringBuilder;" && cls != "Ljava/lang/StringBuffer;") ||
				!ins.HasDst || ins.Dst.SSA <= 0 {
				continue
			}
			if len(ins.Args) > 1 {
				continue
			}
			sbSSA := ins.Dst.SSA
			// Check every use of sbSSA across the method: all must be sequential append()s + one toString() in bb!
			var appends []*Insn
			var toStr *Insn
			valid := true
			for j := idx + 1; j < len(bb.Insns); j++ {
				cur := bb.Insns[j]
				if cur.Dead {
					continue
				}
				usesSB := false
				for _, a := range cur.Args {
					if a.SSA == sbSSA {
						usesSB = true
						break
					}
				}
				if !usesSB {
					continue
				}
				if toStr != nil {
					valid = false
					break
				}
				if cur.Op == OpInvoke && cur.MethodRef.Class == cls &&
					cur.MethodRef.Name == "append" && len(cur.Args) == 2 && cur.Args[0].SSA == sbSSA {
					// Only chain when the append's own result isn't separately used
					if !cur.HasDst || cur.Dst.SSA == 0 || (m.Var(cur.Dst.SSA) != nil && m.Var(cur.Dst.SSA).UseCount == 0) {
						appends = append(appends, cur)
						continue
					}
				}
				if cur.Op == OpInvoke && cur.MethodRef.Class == cls &&
					cur.MethodRef.Name == "toString" && len(cur.Args) == 1 && cur.Args[0].SSA == sbSSA {
					toStr = cur
					continue
				}
				valid = false
				break
			}
			if !valid || toStr == nil || len(appends) == 0 {
				continue
			}
			// Verify sbSSA is not used in any other block
			otherUses := 0
			for _, ob := range m.Blocks {
				if ob.ID == bb.ID {
					continue
				}
				for _, oi := range ob.Insns {
					if oi.Dead {
						continue
					}
					for _, a := range oi.Args {
						if a.SSA == sbSSA {
							otherUses++
						}
					}
				}
			}
			if otherUses > 0 {
				continue
			}
			// Re-link the chain: sb -> app[0] -> app[1] -> ... -> toStr!
			prevSSA := sbSSA
			for _, ap := range appends {
				ap.Args[0].SSA = prevSSA
				if !ap.HasDst || ap.Dst.SSA == 0 {
					newID := m.NewSSAVar(ins.Dst.Reg, ins.TypeRef, bb.ID, ap)
					ap.HasDst = true
					ap.Dst = VarRef{Reg: ins.Dst.Reg, SSA: newID, Type: ins.TypeRef}
				}
				prevSSA = ap.Dst.SSA
			}
			toStr.Args[0].SSA = prevSSA
			changed = true
		}
	}
	return changed
}
