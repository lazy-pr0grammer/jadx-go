package ir

import (
	"fmt"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// formatInvokeCustom reconstructs Java lambdas, method references (LambdaMetafactory),
// and Java 9+ string concatenations (StringConcatFactory) from DEX invoke-custom call sites.
func (mc *methodCodegen) formatInvokeCustom(ins *Insn) string {
	cs := ins.CallSite
	if !cs.Valid {
		return "/* invoke-custom */"
	}
	bsCls := cs.Bootstrap.MethodRef.Class
	bsName := cs.Bootstrap.MethodRef.Name

	// 1. Java 9+ StringConcatFactory.makeConcatWithConstants
	if bsCls == "Ljava/lang/invoke/StringConcatFactory;" && bsName == "makeConcatWithConstants" {
		return mc.formatStringConcatFactory(ins, cs)
	}

	// 2. LambdaMetafactory.metafactory / altMetafactory
	if bsCls == "Ljava/lang/invoke/LambdaMetafactory;" {
		return mc.formatLambdaMetafactory(ins, cs)
	}

	// 3. Java 16+ Record ObjectMethods.bootstrap (equals / hashCode / toString)
	if bsCls == "Ljava/lang/runtime/ObjectMethods;" && bsName == "bootstrap" {
		return mc.formatObjectMethodsBootstrap(ins, cs)
	}

	// Fallback: bootstrap call
	var sb strings.Builder
	sb.WriteString(mc.cg.formatTypeDesc(bsCls))
	sb.WriteByte('.')
	sb.WriteString(bsName)
	sb.WriteByte('(')
	for i, a := range ins.Args {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(mc.formatVar(a.SSA, 0))
	}
	sb.WriteByte(')')
	return sb.String()
}

func (mc *methodCodegen) formatStringConcatFactory(ins *Insn, cs dex.CallSite) string {
	recipe := ""
	if len(cs.ExtraValues) > 0 && cs.ExtraValues[0].Type == dex.ValueString {
		recipe = cs.ExtraValues[0].StrVal
	}
	var parts []string
	var lit strings.Builder
	argIdx := 0
	for i := 0; i < len(recipe); i++ {
		if recipe[i] == 0x01 {
			if lit.Len() > 0 {
				parts = append(parts, quoteJavaString(lit.String()))
				lit.Reset()
			}
			if argIdx < len(ins.Args) {
				parts = append(parts, mc.formatVar(ins.Args[argIdx].SSA, 11))
				argIdx++
			}
		} else {
			lit.WriteByte(recipe[i])
		}
	}
	if lit.Len() > 0 {
		parts = append(parts, quoteJavaString(lit.String()))
	}
	for argIdx < len(ins.Args) {
		parts = append(parts, mc.formatVar(ins.Args[argIdx].SSA, 11))
		argIdx++
	}
	if len(parts) == 0 {
		return `""`
	}
	return strings.Join(parts, " + ")
}

func (mc *methodCodegen) formatLambdaMetafactory(ins *Insn, cs dex.CallSite) string {
	impl := cs.ImplHandle
	mth := impl.MethodRef
	captured := ins.Args

	// Check for clean method reference syntax (`Foo::bar`, `Foo::new`, `obj::bar`)
	if impl.Type == dex.MHInvokeConstructor && len(captured) == 0 {
		return mc.cg.formatTypeDesc(mth.Class) + "::new"
	}
	isSyntheticLambda := strings.HasPrefix(mth.Name, "lambda$")
	if !isSyntheticLambda && mth.Name != "" {
		if impl.Type == dex.MHInvokeStatic && len(captured) == 0 {
			return mc.cg.formatTypeDesc(mth.Class) + "::" + sanitizeIdent(mth.Name, "apply")
		}
		if (impl.Type == dex.MHInvokeInstance || impl.Type == dex.MHInvokeInterface || impl.Type == dex.MHInvokeDirect) &&
			len(captured) == 1 && len(cs.InstProto.Params) == len(mth.Params) {
			return mc.formatVar(captured[0].SSA, 15) + "::" + sanitizeIdent(mth.Name, "apply")
		}
		if (impl.Type == dex.MHInvokeInstance || impl.Type == dex.MHInvokeInterface) &&
			len(captured) == 0 && len(cs.InstProto.Params) == len(mth.Params)+1 {
			return mc.cg.formatTypeDesc(mth.Class) + "::" + sanitizeIdent(mth.Name, "apply")
		}
	}

	// Build lambda parameter list from InstProto (or SAMProto)
	paramTypes := cs.InstProto.Params
	if len(paramTypes) == 0 {
		paramTypes = cs.SAMProto.Params
	}
	var params []string
	for i := range paramTypes {
		params = append(params, fmt.Sprintf("p%d", i))
	}

	var sb strings.Builder
	if len(params) == 1 {
		sb.WriteString(params[0])
	} else {
		sb.WriteByte('(')
		sb.WriteString(strings.Join(params, ", "))
		sb.WriteByte(')')
	}
	sb.WriteString(" -> ")

	// Build target call expression
	if impl.Type == dex.MHInvokeConstructor {
		sb.WriteString("new ")
		sb.WriteString(mc.cg.formatTypeDesc(mth.Class))
		sb.WriteByte('(')
		allArgs := mc.collectLambdaCallArgs(captured, params)
		sb.WriteString(strings.Join(allArgs, ", "))
		sb.WriteByte(')')
		return sb.String()
	}

	callArgs := captured
	if impl.Type == dex.MHInvokeStatic {
		if mth.Class != mc.m.ClassDesc {
			sb.WriteString(mc.cg.formatTypeDesc(mth.Class))
			sb.WriteByte('.')
		}
		sb.WriteString(sanitizeIdent(mth.Name, "lambda"))
	} else {
		if len(captured) > 0 {
			recv := captured[0]
			callArgs = captured[1:]
			if recv.SSA != mc.m.ThisVar {
				sb.WriteString(mc.formatVar(recv.SSA, 15))
				sb.WriteByte('.')
			}
		} else if len(params) > 0 {
			sb.WriteString(params[0])
			sb.WriteByte('.')
			params = params[1:]
		}
		sb.WriteString(sanitizeIdent(mth.Name, "lambda"))
	}

	sb.WriteByte('(')
	sb.WriteString(strings.Join(mc.collectLambdaCallArgs(callArgs, params), ", "))
	sb.WriteByte(')')
	return sb.String()
}

func (mc *methodCodegen) collectLambdaCallArgs(captured []VarRef, params []string) []string {
	out := make([]string, 0, len(captured)+len(params))
	for _, c := range captured {
		out = append(out, mc.formatVar(c.SSA, 0))
	}
	out = append(out, params...)
	return out
}

func (mc *methodCodegen) formatObjectMethodsBootstrap(ins *Insn, cs dex.CallSite) string {
	switch cs.MethodName {
	case "hashCode":
		if len(ins.Args) >= 1 {
			return "Objects.hash(" + mc.formatVar(ins.Args[0].SSA, 0) + ")"
		}
	case "equals":
		if len(ins.Args) >= 2 {
			return "Objects.equals(" + mc.formatVar(ins.Args[0].SSA, 0) + ", " + mc.formatVar(ins.Args[1].SSA, 0) + ")"
		}
	case "toString":
		if len(ins.Args) >= 1 {
			return "String.valueOf(" + mc.formatVar(ins.Args[0].SSA, 0) + ")"
		}
	}
	return "/* record:" + cs.MethodName + " */"
}
