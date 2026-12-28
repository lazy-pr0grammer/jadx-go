package ir

import (
	"bytes"
	"strings"
)

// tryEmitTryWithResources recognizes the javac/d8 try-with-resources lowering pattern:
//
//	res = expr;
//	try {
//	    body...
//	} catch (Throwable th) {
//	    try {
//	        res.close();
//	    } catch (Throwable th2) {
//	        th.addSuppressed(th2);
//	    }
//	    throw th;
//	}
//	res.close(); // or inside body before return
//
// and emits idiomatic Java:
//
//	try (ResType res = expr) {
//	    body...
//	}
func (mc *methodCodegen) tryEmitTryWithResources(w *bytes.Buffer, prevReg, tcReg, afterReg *Region, indent string) (consumedAfter bool, ok bool) {
	if prevReg == nil || tcReg == nil || tcReg.Kind != RegTryCatch {
		return false, false
	}
	if len(tcReg.Catches) != 1 || tcReg.Catches[0].TypeDesc != "" {
		return false, false
	}
	catchBranch := tcReg.Catches[0]
	resName, ok := mc.matchAddSuppressedCloseCatch(catchBranch.Body, catchBranch.ExVar)
	if !ok || resName == "" {
		return false, false
	}

	// Find the defining assignment `res = expr;` at the end of prevReg
	prevBlk := mc.lastVisibleBlock(prevReg)
	if prevBlk == nil {
		return false, false
	}
	bb := mc.m.Blocks[prevBlk.BlockID]
	var resInsn *Insn
	for i := len(bb.Insns) - 1; i >= 0; i-- {
		ins := bb.Insns[i]
		if ins.Dead || ins.Inlined || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ins.HasDst && ins.Dst.SSA > 0 && mc.getVarName(ins.Dst.SSA) == resName {
			resInsn = ins
		}
		break
	}
	if resInsn == nil {
		return false, false
	}

	resType := TObject
	if v := mc.m.Var(resInsn.Dst.SSA); v != nil && v.Type.Kind != TypeUnknown {
		resType = v.Type
	} else if resInsn.Dst.Type.Kind != TypeUnknown {
		resType = resInsn.Dst.Type
	}
	initExpr := mc.formatExpr(resInsn, 0)

	// Render try body and strip duplicate trailing/pre-return `res.close();`
	var tryBuf bytes.Buffer
	mc.emitRegion(&tryBuf, tcReg.TryBody, indent+"    ", false)
	tryStr := stripResourceCloseCalls(tryBuf.String(), resName)

	// Flatten nested single-statement try-with-resources:
	//   try (R1 r1 = e1) { try (R2 r2 = e2) { body } } -> try (R1 r1 = e1; R2 r2 = e2) { body }
	headerResources := mc.cg.formatType(resType) + " " + resName + " = " + initExpr
	for {
		innerHeader, innerBody, merged := unwrapNestedTryWithResources(tryStr, indent+"    ")
		if !merged {
			break
		}
		headerResources += "; " + innerHeader
		tryStr = innerBody
	}

	// Also consume trailing `res.close();` immediately following the try/catch
	var afterRemainder string
	if afterReg != nil {
		declSnap := snapshotBoolMap(mc.declared)
		var aBuf bytes.Buffer
		mc.emitRegion(&aBuf, afterReg, indent, false)
		aStr := aBuf.String()
		stripped, didStrip := stripLeadingResourceClose(aStr, resName)
		if didStrip {
			consumedAfter = true
			afterRemainder = stripped
		} else {
			restoreBoolMap(mc.declared, declSnap)
		}
	}

	// Emit any statements in prevReg BEFORE `res = expr;`
	resInsn.Dead = true
	if !mc.isVisuallyEmpty(prevReg) {
		mc.emitRegion(w, prevReg, indent, false)
	}

	mc.loopDeclared[resName] = true
	mc.declared[resName] = true
	w.WriteString(indent)
	w.WriteString("try (")
	w.WriteString(headerResources)
	w.WriteString(") {\n")
	w.WriteString(tryStr)
	w.WriteString(indent)
	w.WriteString("}\n")
	if afterRemainder != "" {
		w.WriteString(afterRemainder)
	}
	return consumedAfter, true
}

// unwrapNestedTryWithResources checks if bodyStr consists solely of a nested `try (...) { ... }` block
// and returns (innerResourcesHeader, dedentedInnerBody, true).
func unwrapNestedTryWithResources(bodyStr, innerIndent string) (string, string, bool) {
	lines := strings.Split(strings.TrimSuffix(bodyStr, "\n"), "\n")
	if len(lines) < 2 {
		return "", "", false
	}
	first := strings.TrimSpace(lines[0])
	last := strings.TrimSpace(lines[len(lines)-1])
	if !strings.HasPrefix(first, "try (") || !strings.HasSuffix(first, ") {") || last != "}" {
		return "", "", false
	}
	// Verify the opening `{` on line 0 matches line len-1 (no sibling blocks or trailing catch/finally!)
	depth := 0
	for i := 0; i < len(lines); i++ {
		depth += strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
		if depth == 0 && i < len(lines)-1 {
			return "", "", false
		}
	}
	if depth != 0 {
		return "", "", false
	}
	innerHeader := strings.TrimSuffix(strings.TrimPrefix(first, "try ("), ") {")
	var dedented strings.Builder
	for _, ln := range lines[1 : len(lines)-1] {
		if strings.HasPrefix(ln, "    ") {
			dedented.WriteString(ln[4:])
		} else {
			dedented.WriteString(ln)
		}
		dedented.WriteByte('\n')
	}
	return innerHeader, dedented.String(), true
}

// matchAddSuppressedCloseCatch matches:
//
//	try { [if (res != null)] res.close(); } catch (Throwable th2) { th.addSuppressed(th2); } throw th;
func (mc *methodCodegen) matchAddSuppressedCloseCatch(body *Region, exVar int32) (resName string, ok bool) {
	if body == nil || exVar <= 0 {
		return "", false
	}
	exName := mc.getVarName(exVar)
	if exName == "" {
		return "", false
	}
	var items []*Region
	if body.Kind == RegSeq {
		for _, it := range body.Items {
			if !mc.isVisuallyEmpty(it) {
				items = append(items, it)
			}
		}
	} else {
		items = []*Region{body}
	}
	if len(items) < 2 {
		return "", false
	}
	// Last item must be `throw exVar;`
	if !mc.isSingleRethrow(items[len(items)-1], exVar) {
		return "", false
	}
	// Pattern B: Java 9+/d8 helper `$closeResource(th, res); throw th;` or Kotlin `CloseableKt.closeFinally(res, th); throw th;`
	if len(items) == 2 && items[0].Kind == RegBlock {
		var tmpBlk bytes.Buffer
		declSnap := snapshotBoolMap(mc.declared)
		mc.emitRegion(&tmpBlk, items[0], "", false)
		restoreBoolMap(mc.declared, declSnap)
		if rName, ok := parseHelperCloseCall(tmpBlk.String(), exName); ok {
			return rName, true
		}
	}
	innerTC := items[len(items)-2]
	if innerTC.Kind != RegTryCatch || len(innerTC.Catches) != 1 {
		return "", false
	}
	// Check inner try body is just `res.close();` (optionally guarded by `if (res != null)`)
	var tmpTry bytes.Buffer
	declSnap := snapshotBoolMap(mc.declared)
	mc.emitRegion(&tmpTry, innerTC.TryBody, "", false)
	restoreBoolMap(mc.declared, declSnap)
	closeRes, ok1 := parseSingleCloseCall(tmpTry.String())
	if !ok1 {
		return "", false
	}
	// Check inner catch body is `exVar.addSuppressed(th2);`
	innerCatch := innerTC.Catches[0]
	var tmpCatch bytes.Buffer
	declSnap2 := snapshotBoolMap(mc.declared)
	mc.emitRegion(&tmpCatch, innerCatch.Body, "", false)
	restoreBoolMap(mc.declared, declSnap2)
	th2Name := mc.getVarName(innerCatch.ExVar)
	catchLine := strings.TrimSpace(tmpCatch.String())
	if th2Name == "" || catchLine != exName+".addSuppressed("+th2Name+");" {
		return "", false
	}
	// Ensure no unexpected extra statements before innerTC
	if len(items) > 2 {
		return "", false
	}
	return closeRes, true
}

func parseHelperCloseCall(src, exName string) (string, bool) {
	lines := nonEmptyTrimmed(src)
	if len(lines) != 1 {
		return "", false
	}
	ln := lines[0]
	// `$closeResource(th, res);`
	if idx := strings.Index(ln, "$closeResource("); idx >= 0 && strings.HasSuffix(ln, ");") {
		args := strings.Split(strings.TrimSuffix(ln[idx+len("$closeResource("):], ");"), ",")
		if len(args) == 2 && strings.TrimSpace(args[0]) == exName {
			res := strings.TrimSpace(args[1])
			if isValidJavaIdent(res) {
				return res, true
			}
		}
	}
	// `CloseableKt.closeFinally(res, th);`
	if idx := strings.Index(ln, "CloseableKt.closeFinally("); idx >= 0 && strings.HasSuffix(ln, ");") {
		args := strings.Split(strings.TrimSuffix(ln[idx+len("CloseableKt.closeFinally("):], ");"), ",")
		if len(args) == 2 && strings.TrimSpace(args[1]) == exName {
			res := strings.TrimSpace(args[0])
			if isValidJavaIdent(res) {
				return res, true
			}
		}
	}
	return "", false
}

func parseSingleCloseCall(src string) (string, bool) {
	lines := nonEmptyTrimmed(src)
	if len(lines) == 1 {
		if strings.HasSuffix(lines[0], ".close();") {
			res := strings.TrimSuffix(lines[0], ".close();")
			if isValidJavaIdent(res) {
				return res, true
			}
		}
		return "", false
	}
	// Guarded form: `if (res != null) { res.close(); }`
	if len(lines) == 3 && strings.HasPrefix(lines[0], "if (") && strings.HasSuffix(lines[0], " != null) {") && lines[2] == "}" {
		res := strings.TrimSuffix(strings.TrimPrefix(lines[0], "if ("), " != null) {")
		if isValidJavaIdent(res) && lines[1] == res+".close();" {
			return res, true
		}
	}
	return "", false
}

func nonEmptyTrimmed(s string) []string {
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if tr := strings.TrimSpace(ln); tr != "" {
			out = append(out, tr)
		}
	}
	return out
}

func isResourceCloseLine(tr, resName string) bool {
	if tr == resName+".close();" {
		return true
	}
	if strings.HasSuffix(tr, "$closeResource(null, "+resName+");") {
		return true
	}
	if strings.HasSuffix(tr, "CloseableKt.closeFinally("+resName+", null);") {
		return true
	}
	return false
}

func stripResourceCloseCalls(bodyStr, resName string) string {
	lines := strings.Split(bodyStr, "\n")
	keep := make([]bool, len(lines))
	for i := range keep {
		keep[i] = true
	}
	for i := 0; i < len(lines); i++ {
		if isResourceCloseLine(strings.TrimSpace(lines[i]), resName) {
			// Remove res.close() right before return/break/continue or at end of block
			if i+1 < len(lines) {
				nxt := strings.TrimSpace(lines[i+1])
				if strings.HasPrefix(nxt, "return ") || nxt == "return;" || nxt == "break;" || nxt == "continue;" {
					keep[i] = false
					continue
				}
			}
		}
	}
	// Trailing copy
	last := len(lines) - 1
	for last >= 0 && strings.TrimSpace(lines[last]) == "" {
		last--
	}
	if last >= 0 && isResourceCloseLine(strings.TrimSpace(lines[last]), resName) {
		keep[last] = false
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

func stripLeadingResourceClose(src, resName string) (string, bool) {
	lines := strings.Split(src, "\n")
	for i, ln := range lines {
		tr := strings.TrimSpace(ln)
		if tr == "" {
			continue
		}
		if isResourceCloseLine(tr, resName) {
			rest := strings.Join(lines[i+1:], "\n")
			return rest, true
		}
		return src, false
	}
	return src, false
}
