package ir

import "strings"

// CleanKotlinCoroutines improves readability of Kotlin coroutine state-machine methods
// (`invokeSuspend(Object $result)` and suspend functions calling `IntrinsicsKt.getCOROUTINE_SUSPENDED()`)
// by giving semantic names to `$result`, `coroutineSuspended`, and `continuation` while keeping
// the emitted Java 100% valid and compilable.
func CleanKotlinCoroutines(m *MethodIR) {
	if m == nil || len(m.Blocks) == 0 {
		return
	}

	isInvokeSuspend := m.Method.Name == "invokeSuspend" && len(m.Params) == 1 && m.Method.Params[0] == "Ljava/lang/Object;"
	if isInvokeSuspend {
		if pv := m.Var(m.Params[0]); pv != nil && pv.Name == "" {
			pv.Name = "result"
		}
	}

	// Name trailing Kotlin Continuation parameters cleanly
	if len(m.Params) > 0 && len(m.Method.Params) == len(m.Params) {
		lastIdx := len(m.Params) - 1
		if m.Method.Params[lastIdx] == "Lkotlin/coroutines/Continuation;" {
			if pv := m.Var(m.Params[lastIdx]); pv != nil && pv.Name == "" {
				pv.Name = "continuation"
			}
		}
	}

	// Name `IntrinsicsKt.getCOROUTINE_SUSPENDED()` result variable semantically
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeStatic || !ins.HasDst || ins.Dst.SSA <= 0 {
				continue
			}
			if ins.MethodRef.Name == "getCOROUTINE_SUSPENDED" &&
				strings.Contains(ins.MethodRef.Class, "IntrinsicsKt") {
				if v := m.Var(ins.Dst.SSA); v != nil && v.Name == "" {
					v.Name = "coroutineSuspended"
				}
			}
		}
	}
}
