package ir

import (
	"bytes"
	"strings"
)

// tryEmitSynchronized recognizes the standard Dalvik synchronized block pattern:
//
//	prevReg ends with `monitor-enter lock`
//	tcReg is `try { body...; monitor-exit lock; } catch (Throwable t) { monitor-exit lock; [throw t;] }`
//	(optionally followed by a trailing `throw t;` block after tcReg)
//
// and emits clean `synchronized (lock) { body... }`.
func (mc *methodCodegen) tryEmitSynchronized(w *bytes.Buffer, prevReg, tcReg, afterReg *Region, indent string) (consumedAfter bool, ok bool) {
	if prevReg == nil || tcReg == nil || tcReg.Kind != RegTryCatch {
		return false, false
	}
	prevBlk := mc.lastVisibleBlock(prevReg)
	if prevBlk == nil {
		return false, false
	}
	bb := mc.m.Blocks[prevBlk.BlockID]
	var monEnter *Insn
	for i := len(bb.Insns) - 1; i >= 0; i-- {
		ins := bb.Insns[i]
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ins.Op == OpMonitorEnter && len(ins.Args) == 1 {
			monEnter = ins
		}
		break
	}
	if monEnter == nil {
		return false, false
	}

	// Verify the try/catch ends with a catch-all handler that only exits monitor (and optionally rethrows).
	// When len(Catches) > 1 (e.g. `synchronized (lock) { try { ... } catch (RuntimeException e) { ... } }`),
	// strip the outer monitor-exit catch-all and wrap the inner try/catch inside `synchronized (lock) { ... }`!
	if len(tcReg.Catches) == 0 {
		return false, false
	}
	lastCatch := tcReg.Catches[len(tcReg.Catches)-1]
	if lastCatch.TypeDesc != "" {
		return false, false
	}
	exVar := lastCatch.ExVar
	hasThrowInside, validCatch := mc.isMonitorExitCatch(lastCatch.Body, exVar)
	if !validCatch {
		return false, false
	}
	if !hasThrowInside && afterReg != nil && mc.isSingleRethrow(afterReg, exVar) {
		consumedAfter = true
	}

	lockExpr := mc.formatVar(monEnter.Args[0].SSA, 0)
	monEnter.Dead = true
	if !mc.isVisuallyEmpty(prevReg) {
		mc.emitRegion(w, prevReg, indent, false)
	}

	w.WriteString(indent)
	w.WriteString("synchronized (")
	w.WriteString(lockExpr)
	w.WriteString(") {\n")
	if len(tcReg.Catches) == 1 {
		mc.emitRegion(w, tcReg.TryBody, indent+"    ", false)
	} else {
		innerTC := &Region{
			Kind:    RegTryCatch,
			TryBody: tcReg.TryBody,
			Catches: tcReg.Catches[:len(tcReg.Catches)-1],
		}
		mc.emitTryCatchWithFinally(w, innerTC, indent+"    ")
	}
	w.WriteString(indent)
	w.WriteString("}\n")
	return consumedAfter, true
}

func (mc *methodCodegen) isMonitorExitCatch(r *Region, exVar int32) (hasThrow bool, ok bool) {
	if r == nil {
		return false, false
	}
	hasMonExit := false
	valid := true
	var scan func(reg *Region)
	scan = func(reg *Region) {
		if reg == nil || !valid {
			return
		}
		switch reg.Kind {
		case RegSeq:
			for _, it := range reg.Items {
				scan(it)
			}
		case RegBlock:
			bb := mc.m.Blocks[reg.BlockID]
			for _, ins := range bb.Insns {
				if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto || ins.Op == OpMoveException {
					continue
				}
				if ins.Op == OpMonitorExit {
					hasMonExit = true
					continue
				}
				if ins.Op == OpThrow && len(ins.Args) == 1 && (exVar == 0 || ins.Args[0].SSA == exVar) {
					hasThrow = true
					continue
				}
				valid = false
				return
			}
		case RegTryCatch:
			// Dalvik/d8 wraps the catch-all monitor-exit block in a self-protecting try/catch!
			scan(reg.TryBody)
			for _, cb := range reg.Catches {
				if cb.TypeDesc != "" {
					valid = false
					return
				}
				scan(cb.Body)
			}
		default:
			valid = false
		}
	}
	scan(r)
	return hasThrow, valid && hasMonExit
}

func (mc *methodCodegen) isSingleRethrow(r *Region, exVar int32) bool {
	blk := mc.unwrapSingleVisibleBlock(r)
	if blk == nil {
		return false
	}
	bb := mc.m.Blocks[blk.BlockID]
	found := false
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto || ins.Op == OpMonitorExit {
			continue
		}
		if !found && ins.Op == OpThrow && len(ins.Args) == 1 && (exVar == 0 || ins.Args[0].SSA == exVar) {
			found = true
			continue
		}
		return false
	}
	return found
}

// emitTryCatchWithFinally emits a RegTryCatch, extracts a `finally { ... }` block
// when a catch-all handler runs cleanup statements and rethrows, and returns the
// extracted finally cleanup text (at indent) so a duplicate normal-path copy right after
// the try/finally can also be deduplicated.
func (mc *methodCodegen) emitTryCatchWithFinally(w *bytes.Buffer, r *Region, indent string) string {
	var finallyBody string
	catches := r.Catches
	if len(catches) > 0 {
		last := catches[len(catches)-1]
		if last.TypeDesc == "" {
			if body, ok := mc.extractFinallyCleanup(last.Body, last.ExVar, indent+"    "); ok {
				finallyBody = body
				catches = catches[:len(catches)-1]
			}
		}
	}

	var tryBuf bytes.Buffer
	mc.emitRegion(&tryBuf, r.TryBody, indent+"    ", false)
	tryStr := tryBuf.String()
	if finallyBody != "" {
		tryStr = stripFinallyCopies(tryStr, finallyBody)
	}

	w.WriteString(indent)
	w.WriteString("try {\n")
	w.WriteString(tryStr)

	for _, cb := range catches {
		w.WriteString(indent)
		w.WriteString("} catch (")
		typeStr := "Throwable"
		if cb.TypeDesc != "" {
			typeStr = mc.cg.formatTypeDesc(cb.TypeDesc)
		}
		w.WriteString(typeStr)
		for _, extraT := range cb.ExtraTypes {
			w.WriteString(" | ")
			w.WriteString(mc.cg.formatTypeDesc(extraT))
		}
		exName := "e"
		if nm := mc.getVarName(cb.ExVar); nm != "" {
			exName = nm
		}
		// Prevent catch variable name from colliding with an obfuscated lowercase type name (e.g. `catch (va va)`)
		if exName == typeStr {
			exName = pickUniqueName("e", TObject, "ex", mc.usedNames)
			if cb.ExVar > 0 && int(cb.ExVar) < len(mc.varNames) {
				mc.varNames[cb.ExVar] = exName
			}
		}
		mc.declared[exName] = true
		mc.loopDeclared[exName] = true
		w.WriteByte(' ')
		w.WriteString(exName)
		w.WriteString(") {\n")

		var cBuf bytes.Buffer
		mc.emitRegion(&cBuf, cb.Body, indent+"    ", false)
		cStr := cBuf.String()
		if finallyBody != "" {
			cStr = stripFinallyCopies(cStr, finallyBody)
		}
		w.WriteString(cStr)
	}

	if finallyBody != "" {
		w.WriteString(indent)
		w.WriteString("} finally {\n")
		w.WriteString(finallyBody)
	}
	w.WriteString(indent)
	w.WriteString("}\n")

	if finallyBody != "" {
		var unindented strings.Builder
		for _, ln := range strings.Split(strings.TrimSuffix(finallyBody, "\n"), "\n") {
			unindented.WriteString(indent)
			unindented.WriteString(strings.TrimPrefix(ln, indent+"    "))
			unindented.WriteByte('\n')
		}
		return unindented.String()
	}
	return ""
}

func (mc *methodCodegen) extractFinallyCleanup(body *Region, exVar int32, indent string) (string, bool) {
	lastBlk := mc.lastVisibleBlock(body)
	if lastBlk == nil {
		return "", false
	}
	bb := mc.m.Blocks[lastBlk.BlockID]
	var throwInsn *Insn
	for i := len(bb.Insns) - 1; i >= 0; i-- {
		ins := bb.Insns[i]
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ins.Op == OpThrow && len(ins.Args) == 1 && (exVar == 0 || ins.Args[0].SSA == exVar) {
			throwInsn = ins
		}
		break
	}
	if throwInsn == nil {
		return "", false
	}

	declSnap := snapshotBoolMap(mc.declared)
	throwInsn.Dead = true
	var buf bytes.Buffer
	mc.emitRegion(&buf, body, indent, false)
	throwInsn.Dead = false

	cleanup := buf.String()
	if strings.TrimSpace(cleanup) == "" {
		restoreBoolMap(mc.declared, declSnap)
		return "", false
	}
	// If the handler body references the caught Throwable variable (e.g. `try-with-resources`
	// `throwable.addSuppressed(throwable2)`), it is NOT a `finally` block (exVar wouldn't be in scope)!
	if exVar > 0 {
		if exName := mc.getVarName(exVar); exName != "" {
			wantEx := map[string]bool{exName: false}
			markPresentIdentifiers(buf.Bytes(), wantEx)
			if wantEx[exName] {
				restoreBoolMap(mc.declared, declSnap)
				return "", false
			}
		}
	}
	return cleanup, true
}

// stripFinallyCopies removes duplicated finally cleanup lines from both the end of a block
// AND immediately before any early `return`, `break`, or `continue` statements inside nested branches!
func stripFinallyCopies(blockStr, finallyBody string) string {
	// Extract trimmed non-empty lines of finallyBody for indentation-agnostic matching
	var fLines []string
	for _, ln := range strings.Split(finallyBody, "\n") {
		if tr := strings.TrimSpace(ln); tr != "" {
			fLines = append(fLines, tr)
		}
	}
	if len(fLines) == 0 {
		return blockStr
	}

	lines := strings.Split(blockStr, "\n")
	keep := make([]bool, len(lines))
	for i := range keep {
		keep[i] = true
	}

	matchesAt := func(start int) bool {
		if start < 0 || start+len(fLines) > len(lines) {
			return false
		}
		for k, fl := range fLines {
			if strings.TrimSpace(lines[start+k]) != fl {
				return false
			}
		}
		return true
	}

	// 1. Strip copies right before `return ...;`, `break;`, `continue;`
	for i := 0; i < len(lines); i++ {
		tr := strings.TrimSpace(lines[i])
		if strings.HasPrefix(tr, "return ") || tr == "return;" || tr == "break;" || tr == "continue;" {
			start := i - len(fLines)
			if matchesAt(start) {
				for k := 0; k < len(fLines); k++ {
					keep[start+k] = false
				}
			}
		}
	}

	// 2. Strip trailing copy at very end of block
	lastNonEmpty := len(lines) - 1
	for lastNonEmpty >= 0 && strings.TrimSpace(lines[lastNonEmpty]) == "" {
		lastNonEmpty--
	}
	if start := lastNonEmpty - len(fLines) + 1; matchesAt(start) {
		for k := 0; k < len(fLines); k++ {
			keep[start+k] = false
		}
	}

	var out strings.Builder
	for i, ln := range lines {
		if !keep[i] {
			continue
		}
		if i == len(lines)-1 && ln == "" {
			break
		}
		out.WriteString(ln)
		out.WriteByte('\n')
	}
	return out.String()
}
