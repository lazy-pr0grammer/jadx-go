package ir

// CleanKotlinIntrinsics inspects method IR for Kotlin compiler intrinsics:
//  1. Extracts real parameter names from `Intrinsics.checkNotNullParameter(p, "name")`
//     and `Intrinsics.checkParameterIsNotNull(p, "name")` (recovering names even in stripped APKs!).
//  2. Marks pure null-check Intrinsics statements dead so emitted Java stays clean and readable.
//  3. Rewrites `Intrinsics.areEqual(a, b)` -> `Objects.equals(a, b)`.
func CleanKotlinIntrinsics(m *MethodIR) {
	if m == nil || len(m.Blocks) == 0 {
		return
	}
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeStatic {
				continue
			}
			if ins.MethodRef.Class != "Lkotlin/jvm/internal/Intrinsics;" {
				continue
			}
			switch ins.MethodRef.Name {
			case "checkNotNullParameter", "checkParameterIsNotNull":
				if len(ins.Args) >= 2 {
					if name := extractConstString(m, ins.Args[1].SSA); name != "" && isValidJavaIdent(name) {
						if pv := m.Var(ins.Args[0].SSA); pv != nil && pv.IsParam {
							pv.Name = name
						}
					}
					ins.Dead = true
				}
			case "checkNotNullExpressionValue", "checkExpressionValueIsNotNull",
				"checkReturnedValueIsNotNull", "checkFieldIsNotNull", "checkNotNull":
				// Strip void null-check assertions (keep if return value is used)
				if !ins.HasDst || ins.Dst.SSA == 0 || (m.Var(ins.Dst.SSA) != nil && m.Var(ins.Dst.SSA).UseCount == 0) {
					ins.Dead = true
				}
			case "areEqual":
				if len(ins.Args) == 2 {
					ins.MethodRef.Class = "Ljava/util/Objects;"
					ins.MethodRef.Name = "equals"
				}
			case "stringPlus":
				if len(ins.Args) == 2 {
					ins.Op = OpBinary
					ins.SubOp = "+"
					ins.Dst.Type = TString
				}
			}
		}
	}
	// Strip standalone void `Objects.requireNonNull(x)` checks inserted by javac for method refs/lambdas
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeStatic {
				continue
			}
			if ins.MethodRef.Class == "Ljava/util/Objects;" && ins.MethodRef.Name == "requireNonNull" && len(ins.Args) == 1 {
				if !ins.HasDst || ins.Dst.SSA == 0 || (m.Var(ins.Dst.SSA) != nil && m.Var(ins.Dst.SSA).UseCount == 0) {
					ins.Dead = true
				}
			}
		}
	}
	cleanKotlinCloseFinally(m)
	CleanKotlinCoroutines(m)
}

func extractConstString(m *MethodIR, ssaID int32) string {
	v := m.Var(ssaID)
	if v == nil {
		return ""
	}
	if v.ConstSet && v.ConstOp == OpConstStr {
		return v.ConstStr
	}
	if v.DefInsn != nil && v.DefInsn.Op == OpConstStr {
		return v.DefInsn.StrLit
	}
	return ""
}

// isInternalMetadataAnnotation returns true for Dalvik/Kotlin compiler metadata annotations
// that clutter Java output (Ldalvik/annotation/*, Lkotlin/Metadata;).
func isInternalMetadataAnnotation(desc string) bool {
	return desc == "Lkotlin/Metadata;" ||
		desc == "Lkotlin/jvm/internal/SourceDebugExtension;" ||
		(len(desc) >= 19 && desc[:19] == "Ldalvik/annotation/")
}
