package ir

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func (mc *methodCodegen) formatCond(c *CondExpr) string {
	if c == nil {
		return "true"
	}
	if c.IsCompound {
		l := mc.formatCond(c.Left)
		r := mc.formatCond(c.Right)
		if c.Left != nil && c.Left.IsCompound && c.Left.LogicOp != c.LogicOp {
			l = "(" + l + ")"
		}
		if c.Right != nil && c.Right.IsCompound && c.Right.LogicOp != c.LogicOp {
			r = "(" + r + ")"
		}
		return l + " " + c.LogicOp + " " + r
	}
	ins := c.IfInsn
	if ins == nil {
		return "true"
	}
	op := ins.Cond
	if c.Negate {
		op = op.Negate()
	}

	if ins.HasLit && len(ins.Args) == 1 {
		v := mc.m.Var(ins.Args[0].SSA)
		lhs := mc.formatVar(ins.Args[0].SSA, 9)
		if v != nil && v.Type.Kind == TypeBoolean {
			if op == CondNE {
				return lhs
			}
			if op == CondEQ {
				return "!" + mc.formatVar(ins.Args[0].SSA, 14)
			}
		}
		if v != nil && v.Type.IsRef() {
			return lhs + " " + op.String() + " null"
		}
		return lhs + " " + op.String() + " 0"
	}
	if len(ins.Args) == 2 {
		v0 := mc.m.Var(ins.Args[0].SSA)
		v1 := mc.m.Var(ins.Args[1].SSA)
		lhs := mc.formatVar(ins.Args[0].SSA, 9)
		rhs := mc.formatVar(ins.Args[1].SSA, 9)
		// Simplify boolean comparisons against literal true/false: `z == true` -> `z`, `z == false` -> `!z`
		if (op == CondEQ || op == CondNE) && ((v0 != nil && v0.Type.Kind == TypeBoolean) || (v1 != nil && v1.Type.Kind == TypeBoolean)) {
			if rhs == "true" {
				if op == CondEQ {
					return lhs
				}
				return "!" + mc.formatVar(ins.Args[0].SSA, 14)
			}
			if rhs == "false" {
				if op == CondEQ {
					return "!" + mc.formatVar(ins.Args[0].SSA, 14)
				}
				return lhs
			}
			if lhs == "true" {
				if op == CondEQ {
					return rhs
				}
				return "!" + mc.formatVar(ins.Args[1].SSA, 14)
			}
			if lhs == "false" {
				if op == CondEQ {
					return "!" + mc.formatVar(ins.Args[1].SSA, 14)
				}
				return rhs
			}
		}
		return lhs + " " + op.String() + " " + rhs
	}
	return "true"
}

func (mc *methodCodegen) formatVar(ssaID int32, parentPrec int) string {
	return mc.formatVarTyped(ssaID, parentPrec, TUnknown)
}

// formatVarTyped formats an SSA variable using an optional expected target type
// so shared Dalvik constant registers (e.g. `const/4 v0, 1` used as both `int 1` and `boolean true`)
// always emit the exact Java literal expected at each call/assignment site.
func (mc *methodCodegen) formatVarTyped(ssaID int32, parentPrec int, expected Type) string {
	if ins := mc.getInline(ssaID); ins != nil {
		if ins.Op == OpConstInt && expected.Kind != TypeUnknown {
			if expected.IsRef() && ins.IntLit == 0 {
				return "null"
			}
			return mc.formatIntLiteral(ins.IntLit, expected)
		}
		return mc.formatExpr(ins, parentPrec)
	}
	if nm := mc.getVarName(ssaID); nm != "" {
		return nm
	}
	return FormatVarName(ssaID)
}

func (mc *methodCodegen) formatExpr(ins *Insn, parentPrec int) string {
	wrap := func(s string, prec int) string {
		if prec < parentPrec {
			return "(" + s + ")"
		}
		return s
	}
	switch ins.Op {
	case OpConstInt:
		return mc.formatIntLiteral(ins.IntLit, ins.Dst.Type)
	case OpConstFloat:
		return formatFloat32(float32(ins.FloatLit))
	case OpConstDouble:
		return formatFloat64(ins.FloatLit)
	case OpConstStr:
		return quoteJavaString(ins.StrLit)
	case OpConstClass:
		return mc.cg.formatType(ins.TypeRef) + ".class"
	case OpConstNull:
		return "null"
	case OpUnary:
		return wrap(ins.SubOp+mc.formatVar(ins.Args[0].SSA, 14), 14)
	case OpBinary:
		prec := opPrecedence(ins.SubOp)
		if ins.HasLit {
			if ins.StrLit == "rsub" {
				lit := strconv.FormatInt(ins.IntLit, 10)
				return wrap(lit+" - "+mc.formatVar(ins.Args[0].SSA, prec+1), prec)
			}
			op := ins.SubOp
			litVal := ins.IntLit
			if op == "+" && litVal < 0 && litVal != math.MinInt64 {
				op = "-"
				litVal = -litVal
			} else if op == "-" && litVal < 0 && litVal != math.MinInt64 {
				op = "+"
				litVal = -litVal
			}
			lit := strconv.FormatInt(litVal, 10)
			return wrap(mc.formatVar(ins.Args[0].SSA, prec)+" "+op+" "+lit, prec)
		}
		// Normalize 2-arg `x + (-k)` -> `x - k` and `x - (-k)` -> `x + k` when rhs is a negative constant
		if (ins.SubOp == "+" || ins.SubOp == "-") && len(ins.Args) == 2 {
			if rhsDef := mc.getInline(ins.Args[1].SSA); rhsDef != nil && rhsDef.Op == OpConstInt && rhsDef.IntLit < 0 && rhsDef.IntLit != math.MinInt64 {
				op := "-"
				if ins.SubOp == "-" {
					op = "+"
				}
				return wrap(mc.formatVar(ins.Args[0].SSA, prec)+" "+op+" "+mc.formatIntLiteral(-rhsDef.IntLit, rhsDef.Dst.Type), prec)
			}
		}
		return wrap(mc.formatVar(ins.Args[0].SSA, prec)+" "+ins.SubOp+" "+mc.formatVar(ins.Args[1].SSA, prec+1), prec)
	case OpCast:
		return wrap("("+mc.cg.formatType(ins.TypeRef)+") "+mc.formatVar(ins.Args[0].SSA, 14), 14)
	case OpCheckCast:
		return wrap("("+mc.cg.formatType(ins.TypeRef)+") "+mc.formatVar(ins.Args[0].SSA, 14), 14)
	case OpInstanceOf:
		return wrap(mc.formatVar(ins.Args[0].SSA, 10)+" instanceof "+mc.cg.formatType(ins.TypeRef), 10)
	case OpArrayLen:
		return mc.formatVar(ins.Args[0].SSA, 15) + ".length"
	case OpArrayGet:
		return mc.formatVar(ins.Args[0].SSA, 15) + "[" + mc.formatVar(ins.Args[1].SSA, 0) + "]"
	case OpInstanceGet:
		return mc.formatInstanceField(ins.Args[0].SSA, ins.FieldRef)
	case OpStaticGet:
		return mc.formatStaticField(ins.FieldRef)
	case OpNewInstance:
		return "new " + mc.cg.formatType(ins.TypeRef) + "()"
	case OpNewArray:
		elem := ins.TypeRef.ElemType()
		if ins.ArrayData.Size > 0 {
			var sb strings.Builder
			sb.WriteString("new ")
			sb.WriteString(mc.cg.formatType(elem))
			sb.WriteString("[]{")
			for i := 0; i < int(ins.ArrayData.Size); i++ {
				if i > 0 {
					sb.WriteString(", ")
				}
				v := ins.ArrayData.ElementAsInt64(i)
				if elem.Kind == TypeByte {
					sb.WriteString(strconv.FormatInt(int64(int8(v)), 10))
				} else if elem.Kind == TypeShort {
					sb.WriteString(strconv.FormatInt(int64(int16(v)), 10))
				} else {
					sb.WriteString(mc.formatIntLiteral(v, elem))
				}
			}
			sb.WriteByte('}')
			return sb.String()
		}
		return fmt.Sprintf("new %s[%s]", mc.cg.formatType(elem), mc.formatVar(ins.Args[0].SSA, 0))
	case OpFilledNewArray:
		elem := ins.TypeRef.ElemType()
		var sb strings.Builder
		sb.WriteString("new ")
		sb.WriteString(mc.cg.formatType(elem))
		sb.WriteString("[]{")
		for i, a := range ins.Args {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(mc.formatVar(a.SSA, 0))
		}
		sb.WriteByte('}')
		return sb.String()
	case OpConstructor:
		if mc.cg.anonInlines != nil {
			if ai, ok := mc.cg.anonInlines[ins.TypeRef.Desc]; ok {
				return mc.formatInlineAnonClass(ins, ai)
			}
		}
		var sb strings.Builder
		sb.WriteString("new ")
		sb.WriteString(mc.cg.formatType(ins.TypeRef))
		if ins.Diamond {
			sb.WriteString("<>")
		}
		sb.WriteByte('(')
		for i, a := range ins.Args {
			if i > 0 {
				sb.WriteString(", ")
			}
			var exp Type
			if i < len(ins.MethodRef.Params) {
				exp = TypeFromDesc(ins.MethodRef.Params[i])
			}
			sb.WriteString(mc.formatVarTyped(a.SSA, 0, exp))
		}
		sb.WriteByte(')')
		return sb.String()
	case OpInvoke:
		return mc.formatInvoke(ins)
	case OpCmp:
		switch ins.SubOp {
		case "cmp-long":
			return fmt.Sprintf("Long.compare(%s, %s)", mc.formatVarTyped(ins.Args[0].SSA, 0, TLong), mc.formatVarTyped(ins.Args[1].SSA, 0, TLong))
		case "cmpl-float", "cmpg-float":
			return fmt.Sprintf("Float.compare(%s, %s)", mc.formatVarTyped(ins.Args[0].SSA, 0, TFloat), mc.formatVarTyped(ins.Args[1].SSA, 0, TFloat))
		default:
			return fmt.Sprintf("Double.compare(%s, %s)", mc.formatVarTyped(ins.Args[0].SSA, 0, TDouble), mc.formatVarTyped(ins.Args[1].SSA, 0, TDouble))
		}
	case OpMove:
		if len(ins.Args) == 1 {
			return mc.formatVar(ins.Args[0].SSA, parentPrec)
		}
		return "null"
	case OpMoveException:
		if nm := mc.getVarName(ins.Dst.SSA); nm != "" {
			return nm
		}
		return "e"
	default:
		return "null"
	}
}

func (mc *methodCodegen) formatInvoke(ins *Insn) string {
	// Reconstruct Java lambdas, method refs, and StringConcatFactory from invoke-custom
	if ins.InvokeKind == InvokeCustom {
		return mc.formatInvokeCustom(ins)
	}
	// Detect `new StringBuilder().append(a).append(b).toString()` and emit clean `a + b` concatenation!
	if concat, ok := mc.tryFormatStringBuilderConcat(ins); ok {
		return concat
	}

	mth := ins.MethodRef
	mthName := mth.Name
	if mc.cg.Renamer != nil {
		mthName = mc.cg.Renamer.RenameMethod(mth.Class, mthName)
	}
	var sb strings.Builder
	argStart := 0

	if ins.InvokeKind == InvokeStatic {
		if mth.Class != mc.m.ClassDesc {
			sb.WriteString(mc.cg.formatTypeDesc(mth.Class))
			sb.WriteByte('.')
		}
		sb.WriteString(sanitizeIdent(mthName, "method"))
	} else {
		if len(ins.Args) == 0 {
			return ""
		}
		recv := ins.Args[0].SSA
		argStart = 1

		// Constructor super() / this() call inside <init> (including this-aliased Kotlin default ctors)
		if mth.Name == "<init>" {
			if mc.m.IsConstructor() && (recv == mc.m.ThisVar || mc.isThisAlias(recv)) {
				if mth.Class == mc.m.ClassDesc {
					sb.WriteString("this")
				} else {
					// Omit default empty super() call to Ljava/lang/Object; and synthetic Enum super(name, ordinal)
					if mth.Class == "Ljava/lang/Object;" && len(ins.Args) == 1 {
						return ""
					}
					if mc.cg.isEnumClass && mth.Class == "Ljava/lang/Enum;" && len(ins.Args) == 3 {
						return ""
					}
					sb.WriteString("super")
				}
			} else {
				sb.WriteString(mc.formatVar(recv, 15))
				sb.WriteString(".<init>")
			}
		} else if ins.InvokeKind == InvokeSuper {
			sb.WriteString("super.")
			sb.WriteString(sanitizeIdent(mthName, "method"))
		} else {
			if recv != mc.m.ThisVar {
				sb.WriteString(mc.formatVar(recv, 15))
				sb.WriteByte('.')
			}
			sb.WriteString(sanitizeIdent(mthName, "method"))
		}
	}

	sb.WriteByte('(')
	for i := argStart; i < len(ins.Args); i++ {
		if i > argStart {
			sb.WriteString(", ")
		}
		paramIdx := i - argStart
		var exp Type
		if paramIdx < len(mth.Params) {
			exp = TypeFromDesc(mth.Params[paramIdx])
		}
		sb.WriteString(mc.formatVarTyped(ins.Args[i].SSA, 0, exp))
	}
	sb.WriteByte(')')
	return sb.String()
}

// tryFormatStringBuilderConcat folds `new StringBuilder().append(x).append(y).toString()`
// (and local `StringBuffer` equivalents) into idiomatic Java string concatenation `x + y`.
func (mc *methodCodegen) tryFormatStringBuilderConcat(ins *Insn) (string, bool) {
	cls := ins.MethodRef.Class
	if (cls != "Ljava/lang/StringBuilder;" && cls != "Ljava/lang/StringBuffer;") ||
		ins.MethodRef.Name != "toString" || len(ins.Args) != 1 {
		return "", false
	}
	var parts []string
	cur := ins.Args[0].SSA
	hasStringPart := false
	for steps := 0; steps < 32; steps++ {
		def := mc.getInline(cur)
		if def == nil {
			return "", false
		}
		if def.Op == OpConstructor && def.TypeRef.Desc == cls {
			if len(def.Args) == 1 {
				parts = append(parts, mc.formatVarTyped(def.Args[0].SSA, 11, TString))
				hasStringPart = true
			}
			break
		}
		if def.Op == OpInvoke && def.MethodRef.Class == cls &&
			def.MethodRef.Name == "append" && len(def.Args) == 2 {
			var exp Type
			if len(def.MethodRef.Params) == 1 {
				exp = TypeFromDesc(def.MethodRef.Params[0])
			}
			if exp.Desc == "Ljava/lang/String;" {
				hasStringPart = true
			}
			argSSA := def.Args[1].SSA
			// Unwrap redundant String.valueOf(x) inside StringBuilder.append(...)
			if argDef := mc.getInline(argSSA); argDef != nil && argDef.Op == OpInvoke &&
				argDef.InvokeKind == InvokeStatic && argDef.MethodRef.Class == "Ljava/lang/String;" &&
				argDef.MethodRef.Name == "valueOf" && len(argDef.Args) == 1 {
				argSSA = argDef.Args[0].SSA
				exp = TUnknown
			}
			parts = append(parts, mc.formatVarTyped(argSSA, 11, exp))
			cur = def.Args[0].SSA
			continue
		}
		return "", false
	}
	if len(parts) < 2 || !hasStringPart {
		return "", false
	}
	// Reverse parts (collected from tail to head)
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, " + "), true
}

func (mc *methodCodegen) formatInstanceField(recvSSA int32, fld dex.FieldID) string {
	// Anonymous class captured synthetic field substitution (`this.val$x` -> `x`, `this.this$0` -> `Outer.this`)
	if recvSSA == mc.m.ThisVar && fld.Class == mc.m.ClassDesc && len(mc.cg.anonFieldRepl) > 0 {
		if repl, ok := mc.cg.anonFieldRepl[fld.Name]; ok {
			return repl
		}
	}
	// Non-inlined non-static inner class outer reference (`this.this$0` -> `Outer.this`)
	if recvSSA == mc.m.ThisVar && fld.Class == mc.m.ClassDesc && fld.Name == "this$0" && !mc.m.IsConstructor() {
		outerSimple := ShortClassName(fld.Type)
		if d := strings.LastIndexByte(outerSimple, '$'); d >= 0 && d+1 < len(outerSimple) {
			outerSimple = outerSimple[d+1:]
		}
		if mc.cg.Renamer != nil {
			outerSimple = mc.cg.Renamer.RenameClass(fld.Type, outerSimple)
		}
		if isValidJavaIdent(outerSimple) {
			return outerSimple + ".this"
		}
	}

	fldName := fld.Name
	if mc.cg.Renamer != nil {
		fldName = mc.cg.Renamer.RenameField(fld.Class, fldName)
	}
	name := sanitizeIdent(fldName, "field")
	if recvSSA == mc.m.ThisVar {
		// ShadowFieldVisitor parity: qualify superclass field when shadowed by a field with the same name on `this`
		if fld.Class != "" && fld.Class != mc.m.ClassDesc && mc.cg.ownInstFields[fld.Name] {
			return "((" + mc.cg.formatTypeDesc(fld.Class) + ") this)." + name
		}
		return "this." + name
	}
	return mc.formatVar(recvSSA, 15) + "." + name
}

func (mc *methodCodegen) formatStaticField(fld dex.FieldID) string {
	fldName := fld.Name
	if mc.cg.Renamer != nil {
		fldName = mc.cg.Renamer.RenameField(fld.Class, fldName)
	}
	name := sanitizeIdent(fldName, "field")
	if fld.Class == mc.m.ClassDesc {
		return name
	}
	return mc.cg.formatTypeDesc(fld.Class) + "." + name
}

func (mc *methodCodegen) formatIntLiteral(val int64, t Type) string {
	switch t.Kind {
	case TypeBoolean:
		if val != 0 {
			return "true"
		}
		return "false"
	case TypeByte:
		return fmt.Sprintf("(byte) %d", int8(val))
	case TypeShort:
		return fmt.Sprintf("(short) %d", int16(val))
	case TypeChar:
		return quoteJavaChar(rune(val))
	case TypeLong:
		return strconv.FormatInt(val, 10) + "L"
	case TypeFloat:
		return formatFloat32(float32(BitsToFloat32(val)))
	case TypeDouble:
		return formatFloat64(BitsToFloat64(val))
	default:
		// Check Android resource ID resolution (0x7f000000..0x7fffffff)
		if mc.m.ResLookup != nil && val >= 0x7f000000 && val <= 0x7fffffff {
			if resName, ok := mc.m.ResLookup(uint32(val)); ok {
				return resName
			}
		}
		return strconv.FormatInt(val, 10)
	}
}

func opPrecedence(op string) int {
	switch op {
	case "*", "/", "%":
		return 12
	case "+", "-":
		return 11
	case "<<", ">>", ">>>":
		return 10
	case "&":
		return 7
	case "^":
		return 6
	case "|":
		return 5
	default:
		return 10
	}
}

func formatFloat32(f float32) string {
	if math.IsNaN(float64(f)) {
		return "Float.NaN"
	}
	if math.IsInf(float64(f), 1) {
		return "Float.POSITIVE_INFINITY"
	}
	if math.IsInf(float64(f), -1) {
		return "Float.NEGATIVE_INFINITY"
	}
	return strconv.FormatFloat(float64(f), 'g', -1, 32) + "f"
}

func formatFloat64(f float64) string {
	if math.IsNaN(f) {
		return "Double.NaN"
	}
	if math.IsInf(f, 1) {
		return "Double.POSITIVE_INFINITY"
	}
	if math.IsInf(f, -1) {
		return "Double.NEGATIVE_INFINITY"
	}
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return s + "d"
}

func quoteJavaString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + 2)
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		case '\b':
			sb.WriteString(`\b`)
		case '\f':
			sb.WriteString(`\f`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&sb, `\u%04x`, r)
			} else {
				sb.WriteRune(r)
			}
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func quoteJavaChar(r rune) string {
	switch r {
	case '\'':
		return `'\''`
	case '\\':
		return `'\\'`
	case '\n':
		return `'\n'`
	case '\r':
		return `'\r'`
	case '\t':
		return `'\t'`
	default:
		if r < 0x20 || r > 0x7e {
			return fmt.Sprintf(`'\u%04x'`, r)
		}
		return "'" + string(r) + "'"
	}
}

var javaKeywords = map[string]bool{
	"abstract": true, "assert": true, "boolean": true, "break": true, "byte": true,
	"case": true, "catch": true, "char": true, "class": true, "const": true,
	"continue": true, "default": true, "do": true, "double": true, "else": true,
	"enum": true, "extends": true, "final": true, "finally": true, "float": true,
	"for": true, "goto": true, "if": true, "implements": true, "import": true,
	"instanceof": true, "int": true, "interface": true, "long": true, "native": true,
	"new": true, "package": true, "private": true, "protected": true, "public": true,
	"return": true, "short": true, "static": true, "strictfp": true, "super": true,
	"switch": true, "synchronized": true, "this": true, "throw": true, "throws": true,
	"transient": true, "try": true, "void": true, "volatile": true, "while": true,
	"true": true, "false": true, "null": true,
}

func isValidJavaIdent(s string) bool {
	if s == "" || javaKeywords[s] {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !unicode.IsLetter(r) && r != '_' && r != '$' {
				return false
			}
		} else {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '$' {
				return false
			}
		}
	}
	return true
}

func sanitizeIdent(s, fallback string) string {
	if isValidJavaIdent(s) {
		return s
	}
	if s == "" {
		return fallback
	}
	return "_" + strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			return r
		}
		return '_'
	}, s)
}

func pickUniqueName(preferred string, t Type, fallback string, used map[string]bool) string {
	base := preferred
	if !isValidJavaIdent(base) {
		base = semanticBaseName(t, fallback)
	}
	if !used[base] {
		used[base] = true
		return base
	}
	for idx := 2; ; idx++ {
		cand := base + strconv.Itoa(idx)
		if !used[cand] {
			used[cand] = true
			return cand
		}
	}
}

func semanticBaseName(t Type, fallback string) string {
	switch t.Kind {
	case TypeBoolean:
		return "z"
	case TypeByte:
		return "b"
	case TypeChar:
		return "c"
	case TypeShort:
		return "s"
	case TypeInt:
		return "i"
	case TypeLong:
		return "j"
	case TypeFloat:
		return "f"
	case TypeDouble:
		return "d"
	case TypeObject:
		if t.Desc == "Ljava/lang/String;" {
			return "str"
		}
		if t.Desc == "Ljava/lang/StringBuilder;" {
			return "sb"
		}
		if t.Desc == "Ljava/lang/Object;" {
			return "obj"
		}
		short := ShortClassName(t.Desc)
		// Strip outer class prefix for nested types (`ApiModels$ConnectDataResponse` -> `ConnectDataResponse`)
		if dollar := strings.LastIndexByte(short, '$'); dollar >= 0 && dollar+1 < len(short) {
			short = short[dollar+1:]
		}
		// Map Java keyword-colliding wrapper/JDK class names cleanly instead of falling back to `v52`
		switch short {
		case "Boolean":
			return "bool"
		case "Byte":
			return "bVal"
		case "Character", "Char":
			return "ch"
		case "Short":
			return "sVal"
		case "Integer", "Int":
			return "num"
		case "Long":
			return "lVal"
		case "Float":
			return "fVal"
		case "Double":
			return "dVal"
		case "Class":
			return "cls"
		case "Package":
			return "pkg"
		case "Void":
			return "vVal"
		case "Enum":
			return "enumVal"
		case "Throwable":
			return "th"
		case "Exception":
			return "ex"
		case "Error":
			return "err"
		}
		if len(short) > 0 {
			cand := strings.ToLower(short[:1]) + short[1:]
			// Avoid colliding with lowercase obfuscated class names (e.g. `va va`)
			if cand != short && isValidJavaIdent(cand) {
				return cand
			}
			if isValidJavaIdent(cand + "Var") {
				return cand + "Var"
			}
		}
	case TypeArray:
		return "arr"
	}
	if isValidJavaIdent(fallback) {
		return fallback
	}
	return "v"
}
