package ir

import (
	"bytes"
	"strings"
)

type hoistedDecl struct {
	name    string
	typeStr string
}

// polishAndEmitHoisted cleans up hoisted local declarations before emitting a method body:
//  1. Collapses `x = expr; return x;` (when x is not used elsewhere) into `return expr;`.
//  2. Moves hoisted `T i;` declarations into `for (T i = ...; ...; ...)` when `i` is only used inside the loop.
//  3. Merges hoisted `T x;` declarations with their first top-level assignment `x = expr;` -> `T x = expr;`.
func polishAndEmitHoisted(w *bytes.Buffer, hoisted []hoistedDecl, body []byte) {
	if len(hoisted) == 0 {
		w.Write(body)
		return
	}

	lines := strings.Split(string(body), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	hoistedMap := make(map[string]string, len(hoisted))
	for _, h := range hoisted {
		hoistedMap[h.name] = h.typeStr
	}

	// Pass 1: Collapse consecutive `x = expr;\n<same-indent>return x;` when `x` is hoisted
	// and never referenced on any OTHER line in the method body.
	droppedHoist := make(map[string]bool)
	removedLine := make([]bool, len(lines))
	for i := 0; i+1 < len(lines); i++ {
		if removedLine[i] {
			continue
		}
		lhs, expr, indent, ok := parseSimpleAssignLine(lines[i])
		if !ok {
			continue
		}
		if _, isHoisted := hoistedMap[lhs]; !isHoisted {
			continue
		}
		if strings.TrimSpace(lines[i+1]) != "return "+lhs+";" || leadingSpaces(lines[i+1]) != indent {
			continue
		}
		// Never fold if `expr` references `lhs` or if `lhs` appears on any other line
		if lineHasIdent(expr, lhs) || identAppearsOutsideLines(lines, removedLine, lhs, i, i+1) {
			continue
		}
		lines[i] = indent + "return " + expr + ";"
		removedLine[i+1] = true
		droppedHoist[lhs] = true
	}

	// Compact removed lines
	compact := lines[:0]
	for i, ln := range lines {
		if !removedLine[i] {
			compact = append(compact, ln)
		}
	}
	lines = compact

	// Pass 1b: Collapse `if (c) { x = a; } else { x = b; } return x;` -> `return c ? a : b;`
	// and `x = def; if (c) { x = a; } return x;` -> `return c ? a : def;`
	if len(lines) >= 3 {
		for i := 0; i+4 < len(lines); i++ {
			indent := leadingSpaces(lines[i])
			ifCond := strings.TrimSpace(lines[i])
			if !strings.HasPrefix(ifCond, "if (") || !strings.HasSuffix(ifCond, ") {") {
				continue
			}
			tLHS, tExpr, _, ok1 := parseSimpleAssignLine(lines[i+1])
			if !ok1 || leadingSpaces(lines[i+1]) != indent+"    " {
				continue
			}
			if _, isHoisted := hoistedMap[tLHS]; !isHoisted {
				continue
			}
			if strings.TrimSpace(lines[i+2]) != "} else {" || leadingSpaces(lines[i+2]) != indent {
				continue
			}
			eLHS, eExpr, _, ok2 := parseSimpleAssignLine(lines[i+3])
			if !ok2 || eLHS != tLHS || leadingSpaces(lines[i+3]) != indent+"    " {
				continue
			}
			if strings.TrimSpace(lines[i+4]) != "}" || leadingSpaces(lines[i+4]) != indent {
				continue
			}
			if i+5 >= len(lines) || strings.TrimSpace(lines[i+5]) != "return "+tLHS+";" || leadingSpaces(lines[i+5]) != indent {
				continue
			}
			if lineHasIdent(tExpr, tLHS) || lineHasIdent(eExpr, tLHS) || identAppearsOutsideRange(lines, tLHS, i, i+5) {
				continue
			}
			condStr := strings.TrimSuffix(strings.TrimPrefix(ifCond, "if ("), ") {")
			if lineHasIdent(condStr, tLHS) {
				continue
			}
			replacement := indent + "return " + condStr + " ? " + tExpr + " : " + eExpr + ";"
			if len(replacement) > 120 {
				continue
			}
			lines[i] = replacement
			lines = append(lines[:i+1], lines[i+6:]...)
			droppedHoist[tLHS] = true
		}
		for i := 0; i+3 < len(lines); i++ {
			indent := leadingSpaces(lines[i])
			dLHS, dExpr, _, ok1 := parseSimpleAssignLine(lines[i])
			if !ok1 {
				continue
			}
			if _, isHoisted := hoistedMap[dLHS]; !isHoisted || droppedHoist[dLHS] {
				continue
			}
			ifCond := strings.TrimSpace(lines[i+1])
			if !strings.HasPrefix(ifCond, "if (") || !strings.HasSuffix(ifCond, ") {") || leadingSpaces(lines[i+1]) != indent {
				continue
			}
			tLHS, tExpr, _, ok2 := parseSimpleAssignLine(lines[i+2])
			if !ok2 || tLHS != dLHS || leadingSpaces(lines[i+2]) != indent+"    " {
				continue
			}
			if strings.TrimSpace(lines[i+3]) != "}" || leadingSpaces(lines[i+3]) != indent {
				continue
			}
			if i+4 >= len(lines) || strings.TrimSpace(lines[i+4]) != "return "+dLHS+";" || leadingSpaces(lines[i+4]) != indent {
				continue
			}
			if lineHasIdent(dExpr, dLHS) || lineHasIdent(tExpr, dLHS) || identAppearsOutsideRange(lines, dLHS, i, i+4) {
				continue
			}
			condStr := strings.TrimSuffix(strings.TrimPrefix(ifCond, "if ("), ") {")
			if lineHasIdent(condStr, dLHS) {
				continue
			}
			replacement := indent + "return " + condStr + " ? " + tExpr + " : " + dExpr + ";"
			if len(replacement) > 120 {
				continue
			}
			lines[i] = replacement
			lines = append(lines[:i+1], lines[i+5:]...)
			droppedHoist[dLHS] = true
		}
	}

	// Pass 2: Move `T i;` into top-level `for (T i = ...; ...; ...)` when `i` is only used in that loop.
	for i := 0; i < len(lines); i++ {
		tr := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(tr, "for (") {
			continue
		}
		indent := leadingSpaces(lines[i])
		if len(indent) != 8 {
			continue
		}
		rest := tr[len("for ("):]
		eqIdx := strings.Index(rest, " = ")
		semiIdx := strings.IndexByte(rest, ';')
		if eqIdx <= 0 || semiIdx < 0 || eqIdx > semiIdx {
			continue
		}
		varName := strings.TrimSpace(rest[:eqIdx])
		typeStr, isHoisted := hoistedMap[varName]
		if !isHoisted || droppedHoist[varName] || strings.ContainsAny(varName, " \t.") {
			continue
		}
		endIdx := findMatchingBlockEnd(lines, i)
		if endIdx < i {
			continue
		}
		if identAppearsOutsideRange(lines, varName, i, endIdx) {
			continue
		}
		lines[i] = indent + "for (" + typeStr + " " + rest
		droppedHoist[varName] = true
	}

	// Pass 3: Merge remaining hoisted `T x;` with its first top-level assignment `x = expr;`
	// ONLY when `x` does not appear on any earlier line and `expr` does not reference `x`.
	for i := 0; i < len(lines); i++ {
		indent := leadingSpaces(lines[i])
		if len(indent) != 8 {
			continue
		}
		lhs, expr, _, ok := parseSimpleAssignLine(lines[i])
		if !ok {
			continue
		}
		typeStr, isHoisted := hoistedMap[lhs]
		if !isHoisted || droppedHoist[lhs] {
			continue
		}
		// Never sink a declaration if the variable was used on an earlier line or in its own RHS
		if lineHasIdent(expr, lhs) || identAppearsInRange(lines, lhs, 0, i-1) {
			continue
		}
		lines[i] = indent + typeStr + " " + lhs + " = " + expr + ";"
		droppedHoist[lhs] = true
	}

	// Pass 4: Also drop any hoisted declaration that became unreferenced after passes 1-3
	for _, h := range hoisted {
		if droppedHoist[h.name] {
			continue
		}
		if !identAppearsInRange(lines, h.name, 0, len(lines)-1) {
			continue
		}
		w.WriteString("        ")
		w.WriteString(h.typeStr)
		w.WriteByte(' ')
		w.WriteString(h.name)
		w.WriteString(";\n")
	}
	for _, ln := range lines {
		w.WriteString(ln)
		w.WriteByte('\n')
	}
}

func leadingSpaces(s string) string {
	i := 0
	for i < len(s) && s[i] == ' ' {
		i++
	}
	return s[:i]
}

func parseSimpleAssignLine(line string) (lhs, expr, indent string, ok bool) {
	indent = leadingSpaces(line)
	tr := strings.TrimSpace(line)
	if !strings.HasSuffix(tr, ";") {
		return "", "", "", false
	}
	if strings.HasPrefix(tr, "return ") || strings.HasPrefix(tr, "if ") ||
		strings.HasPrefix(tr, "for ") || strings.HasPrefix(tr, "while ") ||
		strings.HasPrefix(tr, "switch ") || strings.HasPrefix(tr, "throw ") {
		return "", "", "", false
	}
	eq := strings.Index(tr, " = ")
	if eq <= 0 {
		return "", "", "", false
	}
	lhs = tr[:eq]
	if !isValidJavaIdent(lhs) {
		return "", "", "", false
	}
	expr = strings.TrimSuffix(tr[eq+3:], ";")
	return lhs, expr, indent, true
}

func lineHasIdent(s, ident string) bool {
	want := map[string]bool{ident: false}
	markPresentIdentifiers([]byte(s), want)
	return want[ident]
}

func identAppearsInRange(lines []string, ident string, start, end int) bool {
	if start < 0 {
		start = 0
	}
	if end >= len(lines) {
		end = len(lines) - 1
	}
	if start > end {
		return false
	}
	want := map[string]bool{ident: false}
	for i := start; i <= end; i++ {
		markPresentIdentifiers([]byte(lines[i]), want)
		if want[ident] {
			return true
		}
	}
	return false
}

func identAppearsOutsideRange(lines []string, ident string, start, end int) bool {
	return identAppearsInRange(lines, ident, 0, start-1) || identAppearsInRange(lines, ident, end+1, len(lines)-1)
}

func identAppearsOutsideLines(lines []string, removed []bool, ident string, skipA, skipB int) bool {
	want := map[string]bool{ident: false}
	for i, ln := range lines {
		if i == skipA || i == skipB || removed[i] {
			continue
		}
		markPresentIdentifiers([]byte(ln), want)
		if want[ident] {
			return true
		}
	}
	return false
}

func findMatchingBlockEnd(lines []string, start int) int {
	depth := 0
	for i := start; i < len(lines); i++ {
		ln := lines[i]
		depth += strings.Count(ln, "{") - strings.Count(ln, "}")
		if depth <= 0 && strings.ContainsRune(ln, '}') {
			return i
		}
	}
	return -1
}
