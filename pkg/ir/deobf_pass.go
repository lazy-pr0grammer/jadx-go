package ir

import "math"

// DeobfuscateIR removes obfuscation artifacts from a method's SSA IR before
// control-flow structuring:
//   - Iterative constant folding (unary, binary, cast, cmp)
//   - Algebraic junk simplification (x+0, x-0, x*1, x^0, x|0, x&-1, x^x, x-x, x*0)
//   - Redundant cast elimination ((T) x when x already has type T)
//   - Opaque predicate elimination (constant branches, self-comparisons x==x / x!=x, non-null checks)
//   - Unreachable block pruning, goto-trampoline collapse, and dominator/loop refresh
//   - Aggressive junk DCE (including unused local arrays and their aput stores)
func DeobfuscateIR(m *MethodIR) {
	if m == nil || len(m.Blocks) == 0 {
		return
	}

	cfgChanged := false
	for round := 0; round < 6; round++ {
		folded := foldConstantsAndAlgebra(m)
		folded = cleanBoxingAndStringValueOf(m) || folded
		opaque := eliminateOpaquePredicates(m)
		opaque = eliminateOpaqueSwitches(m) || opaque
		if opaque {
			cfgChanged = true
			pruneUnreachableBlocks(m)
			pruneTrivialPhis(m)
		}
		if !folded && !opaque {
			break
		}
	}

	recomputeUseCounts(m)
	if unflattenCFG(m) {
		cfgChanged = true
		for round := 0; round < 3; round++ {
			folded := foldConstantsAndAlgebra(m)
			opaque := eliminateOpaquePredicates(m)
			opaque = eliminateOpaqueSwitches(m) || opaque
			if opaque {
				pruneUnreachableBlocks(m)
				pruneTrivialPhis(m)
			}
			if !folded && !opaque {
				break
			}
		}
	}

	for hop := 0; hop < 8; hop++ {
		if !collapseTrampolines(m) {
			break
		}
		cfgChanged = true
	}

	if cfgChanged {
		pruneUnreachableBlocks(m)
		pruneTrivialPhis(m)
		computeDominators(m)
		detectLoops(m)
	}

	recomputeUseCounts(m)
	if foldStringBuilderChains(m) {
		recomputeUseCounts(m)
	}
	eliminateJunkDCE(m)
}

func foldConstantsAndAlgebra(m *MethodIR) bool {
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
			if ins.Dead || !ins.HasDst || ins.Dst.SSA <= 0 {
				continue
			}
			switch ins.Op {
			case OpUnary:
				if len(ins.Args) != 1 {
					continue
				}
				if repSSA, ok := trySimplifyDoubleUnary(m, ins); ok {
					if repSSA > 0 {
						ins.Dead = true
						setReplace(ins.Dst.SSA, repSSA)
					}
					changed = true
					continue
				}
				c, isLong, ok := constIntVal(m, ins.Args[0].SSA)
				if !ok {
					continue
				}
				var res int64
				switch ins.SubOp {
				case "-":
					if isLong {
						res = -c
					} else {
						res = int64(-int32(c))
					}
				case "~":
					if isLong {
						res = ^c
					} else {
						res = int64(^int32(c))
					}
				default:
					continue
				}
				turnIntoConstInt(m, ins, res, isLong)
				changed = true

			case OpBinary:
				if trySimplifyUnaryAdd(m, ins) {
					changed = true
					continue
				}
				if trySimplifyMBA(m, ins) {
					changed = true
					continue
				}
				if repSSA, ok := tryReassociateConst(m, ins); ok {
					if repSSA > 0 {
						setReplace(ins.Dst.SSA, repSSA)
					}
					changed = true
					continue
				}
				if ins.HasLit && len(ins.Args) == 1 {
					aSSA := ins.Args[0].SSA
					lit := ins.IntLit
					if aVal, isLong, ok := constIntVal(m, aSSA); ok {
						if res, ok2 := evalBinOp(ins.SubOp, ins.StrLit == "rsub", aVal, lit, isLong); ok2 {
							turnIntoConstInt(m, ins, res, isLong)
							changed = true
							continue
						}
					}
					// Algebraic identity with literal
					if ins.StrLit != "rsub" {
						if simp, kind := simplifyBinOpLit(ins.SubOp, lit); kind == 1 {
							ins.Dead = true
							setReplace(ins.Dst.SSA, aSSA)
							changed = true
						} else if kind == 2 {
							turnIntoConstInt(m, ins, simp, ins.Dst.Type.Kind == TypeLong)
							changed = true
						}
					}
					continue
				}
				if len(ins.Args) != 2 {
					continue
				}
				aSSA, bSSA := ins.Args[0].SSA, ins.Args[1].SSA
				aVal, aLong, aOK := constIntVal(m, aSSA)
				bVal, bLong, bOK := constIntVal(m, bSSA)
				isLong := aLong || bLong || ins.Dst.Type.Kind == TypeLong
				if aOK && bOK {
					if res, ok := evalBinOp(ins.SubOp, false, aVal, bVal, isLong); ok {
						turnIntoConstInt(m, ins, res, isLong)
						changed = true
						continue
					}
				}
				// Self identities: x - x == 0, x ^ x == 0, x | x == x, x & x == x
				if aSSA == bSSA && aSSA > 0 {
					switch ins.SubOp {
					case "-", "^":
						turnIntoConstInt(m, ins, 0, isLong)
						changed = true
						continue
					case "|", "&":
						ins.Dead = true
						setReplace(ins.Dst.SSA, aSSA)
						changed = true
						continue
					}
				}
				if bOK {
					if simp, kind := simplifyBinOpLit(ins.SubOp, bVal); kind == 1 {
						ins.Dead = true
						setReplace(ins.Dst.SSA, aSSA)
						changed = true
						continue
					} else if kind == 2 {
						turnIntoConstInt(m, ins, simp, isLong)
						changed = true
						continue
					}
				}
				if aOK {
					if simp, kind := simplifyBinOpLeftLit(ins.SubOp, aVal); kind == 1 {
						ins.Dead = true
						setReplace(ins.Dst.SSA, bSSA)
						changed = true
						continue
					} else if kind == 2 {
						turnIntoConstInt(m, ins, simp, isLong)
						changed = true
						continue
					}
				}

			case OpCast:
				if len(ins.Args) != 1 {
					continue
				}
				srcSSA := ins.Args[0].SSA
				if c, _, ok := constIntVal(m, srcSSA); ok {
					switch ins.TypeRef.Kind {
					case TypeByte:
						turnIntoConstInt(m, ins, int64(int8(c)), false)
						changed = true
						continue
					case TypeChar:
						turnIntoConstInt(m, ins, int64(uint16(c)), false)
						changed = true
						continue
					case TypeShort:
						turnIntoConstInt(m, ins, int64(int16(c)), false)
						changed = true
						continue
					case TypeInt:
						turnIntoConstInt(m, ins, int64(int32(c)), false)
						changed = true
						continue
					case TypeLong:
						turnIntoConstInt(m, ins, c, true)
						changed = true
						continue
					}
				}
				if sv := m.Var(srcSSA); sv != nil && sv.Type.Kind == ins.TypeRef.Kind && sv.Type.Kind != TypeUnknown {
					ins.Dead = true
					setReplace(ins.Dst.SSA, srcSSA)
					changed = true
				}

			case OpCheckCast:
				if len(ins.Args) != 1 {
					continue
				}
				srcSSA := ins.Args[0].SSA
				if sv := m.Var(srcSSA); sv != nil && sv.Type.Desc != "" && sv.Type.Desc == ins.TypeRef.Desc {
					ins.Dead = true
					setReplace(ins.Dst.SSA, srcSSA)
					changed = true
				}

			case OpCmp:
				if len(ins.Args) != 2 {
					continue
				}
				aVal, _, aOK := constIntVal(m, ins.Args[0].SSA)
				bVal, _, bOK := constIntVal(m, ins.Args[1].SSA)
				if aOK && bOK {
					var res int64
					if aVal < bVal {
						res = -1
					} else if aVal > bVal {
						res = 1
					}
					turnIntoConstInt(m, ins, res, false)
					changed = true
				}
			}
		}
	}

	if replace != nil {
		// Resolve transitive replacement chains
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

func constIntVal(m *MethodIR, ssaID int32) (int64, bool, bool) {
	v := m.Var(ssaID)
	if v == nil {
		return 0, false, false
	}
	if v.ConstSet && v.ConstOp == OpConstInt {
		return v.ConstInt, v.Type.Kind == TypeLong, true
	}
	if v.DefInsn != nil && !v.DefInsn.Dead && v.DefInsn.Op == OpConstInt {
		return v.DefInsn.IntLit, v.Type.Kind == TypeLong || v.DefInsn.Dst.Type.Kind == TypeLong, true
	}
	return 0, false, false
}

func isKnownNonNull(m *MethodIR, ssaID int32) bool {
	v := m.Var(ssaID)
	if v == nil {
		return false
	}
	if v.IsThis {
		return true
	}
	if v.DefInsn == nil || v.DefInsn.Dead {
		return false
	}
	switch v.DefInsn.Op {
	case OpConstStr, OpConstClass, OpNewInstance, OpNewArray, OpFilledNewArray, OpConstructor:
		return true
	}
	return false
}

func isKnownNull(m *MethodIR, ssaID int32) bool {
	v := m.Var(ssaID)
	if v == nil || v.DefInsn == nil || v.DefInsn.Dead {
		return false
	}
	return v.DefInsn.Op == OpConstNull
}

func turnIntoConstInt(m *MethodIR, ins *Insn, val int64, isLong bool) {
	ins.Op = OpConstInt
	ins.IntLit = val
	ins.HasLit = false
	ins.Args = nil
	ins.SubOp = ""
	if isLong {
		ins.Dst.Type = TLong
	} else if ins.Dst.Type.Kind == TypeUnknown || ins.Dst.Type.Kind == TypeLong {
		ins.Dst.Type = TInt
	}
	if v := m.Var(ins.Dst.SSA); v != nil {
		v.ConstSet = true
		v.ConstOp = OpConstInt
		v.ConstInt = val
		if isLong {
			v.Type = TLong
		} else if v.Type.Kind == TypeUnknown {
			v.Type = TInt
		}
	}
}

// simplifyBinOpLit returns (constVal, kind) where kind: 0=none, 1=return LHS, 2=return constVal.
func simplifyBinOpLit(op string, lit int64) (int64, int) {
	switch op {
	case "+", "-", "|", "^", "<<", ">>", ">>>":
		if lit == 0 {
			return 0, 1
		}
	case "*", "/":
		if lit == 1 {
			return 0, 1
		}
		if op == "*" && lit == 0 {
			return 0, 2
		}
	case "&":
		if lit == 0 {
			return 0, 2
		}
		if lit == -1 {
			return 0, 1
		}
	}
	return 0, 0
}

func simplifyBinOpLeftLit(op string, lit int64) (int64, int) {
	switch op {
	case "+", "|", "^":
		if lit == 0 {
			return 0, 1
		}
	case "*":
		if lit == 1 {
			return 0, 1
		}
		if lit == 0 {
			return 0, 2
		}
	case "&":
		if lit == 0 {
			return 0, 2
		}
		if lit == -1 {
			return 0, 1
		}
	}
	return 0, 0
}

func evalBinOp(op string, rsub bool, a, b int64, isLong bool) (int64, bool) {
	if rsub {
		a, b = b, a
		op = "-"
	}
	if !isLong {
		x, y := int32(a), int32(b)
		switch op {
		case "+":
			return int64(x + y), true
		case "-":
			return int64(x - y), true
		case "*":
			return int64(x * y), true
		case "/":
			if y == 0 || (x == math.MinInt32 && y == -1) {
				return 0, false
			}
			return int64(x / y), true
		case "%":
			if y == 0 || (x == math.MinInt32 && y == -1) {
				return 0, false
			}
			return int64(x % y), true
		case "&":
			return int64(x & y), true
		case "|":
			return int64(x | y), true
		case "^":
			return int64(x ^ y), true
		case "<<":
			return int64(x << (uint32(y) & 31)), true
		case ">>":
			return int64(x >> (uint32(y) & 31)), true
		case ">>>":
			return int64(int32(uint32(x) >> (uint32(y) & 31))), true
		}
		return 0, false
	}
	switch op {
	case "+":
		return a + b, true
	case "-":
		return a - b, true
	case "*":
		return a * b, true
	case "/":
		if b == 0 || (a == math.MinInt64 && b == -1) {
			return 0, false
		}
		return a / b, true
	case "%":
		if b == 0 || (a == math.MinInt64 && b == -1) {
			return 0, false
		}
		return a % b, true
	case "&":
		return a & b, true
	case "|":
		return a | b, true
	case "^":
		return a ^ b, true
	case "<<":
		return a << (uint64(b) & 63), true
	case ">>":
		return a >> (uint64(b) & 63), true
	case ">>>":
		return int64(uint64(a) >> (uint64(b) & 63)), true
	}
	return 0, false
}

// eliminateOpaquePredicates folds OpIf terminators whose condition is statically
// provable (constant comparison, x==x/x!=x, or non-null/null check) into an unconditional OpGoto.
func eliminateOpaquePredicates(m *MethodIR) bool {
	changed := false
	for _, bb := range m.Blocks {
		if len(bb.Succs) != 2 {
			continue
		}
		last := lastLiveInsn(bb)
		if last == nil || last.Op != OpIf {
			continue
		}
		// Same-target branch: `if (cond) goto X; else goto X;` -> `goto X;`
		if bb.Succs[0] == bb.Succs[1] {
			keepSucc := bb.Succs[0]
			last.Op = OpGoto
			last.Args = nil
			last.HasLit = false
			last.IntLit = int64(m.Blocks[keepSucc].StartPC)
			bb.Succs = []int{keepSucc}
			changed = true
			continue
		}
		taken, known := evalStaticIf(m, last)
		if !known {
			continue
		}
		keepSucc := bb.Succs[1]
		dropSucc := bb.Succs[0]
		if taken {
			keepSucc = bb.Succs[0]
			dropSucc = bb.Succs[1]
		}
		last.Op = OpGoto
		last.Args = nil
		last.HasLit = false
		bb.Succs = []int{keepSucc}
		if dropSucc != keepSucc {
			removePredEdge(m, dropSucc, bb.ID)
		}
		changed = true
	}
	return changed
}

func evalStaticIf(m *MethodIR, ins *Insn) (taken bool, known bool) {
	if ins.HasLit && len(ins.Args) == 1 {
		ssa := ins.Args[0].SSA
		if v, _, ok := constIntVal(m, ssa); ok {
			return evalCond64(ins.Cond, v, 0), true
		}
		if isAlgebraicZero(m, ssa) {
			return evalCond64(ins.Cond, 0, 0), true
		}
		if isAlgebraicNonZero(m, ssa) {
			if ins.Cond == CondEQ {
				return false, true
			}
			if ins.Cond == CondNE {
				return true, true
			}
		}
		if isKnownNull(m, ssa) {
			return evalCond64(ins.Cond, 0, 0), true
		}
		if isKnownNonNull(m, ssa) {
			if ins.Cond == CondEQ {
				return false, true
			}
			if ins.Cond == CondNE {
				return true, true
			}
		}
		return false, false
	}
	if len(ins.Args) == 2 {
		aSSA, bSSA := ins.Args[0].SSA, ins.Args[1].SSA
		if aSSA == bSSA && aSSA > 0 {
			switch ins.Cond {
			case CondEQ, CondGE, CondLE:
				return true, true
			case CondNE, CondLT, CondGT:
				return false, true
			}
		}
		// Known non-null vs null check in 2-arg form (`if (obj == null)`)
		if (isKnownNonNull(m, aSSA) && isKnownNull(m, bSSA)) || (isKnownNull(m, aSSA) && isKnownNonNull(m, bSSA)) {
			if ins.Cond == CondEQ {
				return false, true
			}
			if ins.Cond == CondNE {
				return true, true
			}
		}
		if isKnownNull(m, aSSA) && isKnownNull(m, bSSA) {
			if ins.Cond == CondEQ {
				return true, true
			}
			if ins.Cond == CondNE {
				return false, true
			}
		}
		aVal, _, aOK := constIntVal(m, aSSA)
		bVal, _, bOK := constIntVal(m, bSSA)
		if aOK && bOK {
			return evalCond64(ins.Cond, aVal, bVal), true
		}
		// Algebraic zero compared against a constant (e.g. `((x * (x + 1)) & 1) == 0`)
		if isAlgebraicZero(m, aSSA) && bOK {
			return evalCond64(ins.Cond, 0, bVal), true
		}
		if aOK && isAlgebraicZero(m, bSSA) {
			return evalCond64(ins.Cond, aVal, 0), true
		}
	}
	return false, false
}

func evalCond64(c CondOp, a, b int64) bool {
	switch c {
	case CondEQ:
		return a == b
	case CondNE:
		return a != b
	case CondLT:
		return a < b
	case CondGE:
		return a >= b
	case CondGT:
		return a > b
	case CondLE:
		return a <= b
	}
	return false
}

func removePredEdge(m *MethodIR, targetID, predID int) {
	if targetID < 0 || targetID >= len(m.Blocks) {
		return
	}
	tbb := m.Blocks[targetID]
	newPreds := tbb.Preds[:0]
	for _, p := range tbb.Preds {
		if p != predID {
			newPreds = append(newPreds, p)
		}
	}
	tbb.Preds = newPreds

	// Strip matching predecessor operand from OpPhi nodes in target block
	for _, ins := range tbb.Insns {
		if ins.Dead || ins.Op != OpPhi {
			continue
		}
		var newArgs []VarRef
		var newPhiPreds []int
		for i, p := range ins.PhiPreds {
			if p != predID && i < len(ins.Args) {
				newArgs = append(newArgs, ins.Args[i])
				newPhiPreds = append(newPhiPreds, p)
			}
		}
		ins.Args = newArgs
		ins.PhiPreds = newPhiPreds
	}
}

// pruneUnreachableBlocks marks instructions in blocks unreachable from entry 0
// (or from reachable try handlers) as dead and removes their outgoing edges.
func pruneUnreachableBlocks(m *MethodIR) {
	n := len(m.Blocks)
	if n == 0 {
		return
	}
	reach := make([]bool, n)
	queue := make([]int, 1, n)
	reach[0] = true
	queue[0] = 0

	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		bb := m.Blocks[u]
		for _, v := range bb.Succs {
			if v >= 0 && v < n && !reach[v] {
				reach[v] = true
				queue = append(queue, v)
			}
		}
		// Keep catch handlers of reachable try blocks alive
		for _, tid := range bb.TryIDs {
			if tid < 0 || tid >= len(m.TryGroups) {
				continue
			}
			tg := m.TryGroups[tid]
			for _, h := range tg.Handlers {
				if h.BlockID >= 0 && h.BlockID < n && !reach[h.BlockID] {
					reach[h.BlockID] = true
					queue = append(queue, h.BlockID)
				}
			}
			if tg.CatchAllBB >= 0 && tg.CatchAllBB < n && !reach[tg.CatchAllBB] {
				reach[tg.CatchAllBB] = true
				queue = append(queue, tg.CatchAllBB)
			}
		}
	}

	for id, bb := range m.Blocks {
		if reach[id] {
			continue
		}
		for _, succ := range bb.Succs {
			if succ >= 0 && succ < n && reach[succ] {
				removePredEdge(m, succ, id)
			}
		}
		bb.Succs = nil
		bb.Preds = nil
		for _, ins := range bb.Insns {
			ins.Dead = true
		}
	}
}

// collapseTrampolines redirects predecessors of empty goto-only trampoline blocks
// (commonly inserted by obfuscators to break control flow) directly to the target.
func collapseTrampolines(m *MethodIR) bool {
	changed := false
	for id, bb := range m.Blocks {
		if id == 0 || bb.IsCatch || bb.TryStart >= 0 || len(bb.Succs) != 1 || len(bb.Preds) == 0 {
			continue
		}
		target := bb.Succs[0]
		if target == id || target < 0 || target >= len(m.Blocks) {
			continue
		}
		if !isEmptyGotoBlock(bb) {
			continue
		}
		// Skip if target has Phis that distinguish predecessors (would require phi rewriting)
		if blockHasLivePhi(m.Blocks[target]) {
			continue
		}
		// Skip if any predecessor is a switch block (switch targets map via PC)
		predHasSwitch := false
		for _, pid := range bb.Preds {
			if last := lastLiveInsn(m.Blocks[pid]); last != nil && last.Op == OpSwitch {
				predHasSwitch = true
				break
			}
		}
		if predHasSwitch {
			continue
		}

		// Redirect all predecessors of `id` to `target`
		tbb := m.Blocks[target]
		for _, pid := range bb.Preds {
			pbb := m.Blocks[pid]
			for i, sc := range pbb.Succs {
				if sc == id {
					pbb.Succs[i] = target
				}
			}
			if !hasInt(tbb.Preds, pid) {
				tbb.Preds = append(tbb.Preds, pid)
			}
		}
		removePredEdge(m, target, id)
		bb.Preds = nil
		bb.Succs = nil
		for _, ins := range bb.Insns {
			ins.Dead = true
		}
		changed = true
	}
	return changed
}

func hasInt(slice []int, target int) bool {
	for _, v := range slice {
		if v == target {
			return true
		}
	}
	return false
}

func isEmptyGotoBlock(bb *BasicBlock) bool {
	for _, ins := range bb.Insns {
		if ins.Dead {
			continue
		}
		if ins.Op != OpGoto && ins.Op != OpNop {
			return false
		}
	}
	return true
}

func blockHasLivePhi(bb *BasicBlock) bool {
	for _, ins := range bb.Insns {
		if !ins.Dead && ins.Op == OpPhi {
			return true
		}
	}
	return false
}

// eliminateJunkDCE extends eliminateDeadPure to also remove unused local arrays
// (and their aput stores), unused array-length reads, and dead pure expressions.
func eliminateJunkDCE(m *MethodIR) {
	// First collect any OpNewArray that is never read (only written to by OpArrayPut)
	var deadArrs []int32
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if !ins.Dead && ins.Op == OpNewArray && ins.HasDst && ins.Dst.SSA > 0 {
				deadArrs = append(deadArrs, ins.Dst.SSA)
			}
		}
	}
	if len(deadArrs) > 0 {
		cleanupDeadArrays(m, deadArrs)
	}
	recomputeUseCounts(m)

	changed := true
	for changed {
		changed = false
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.Dead || !ins.HasDst {
					continue
				}
				v := m.Var(ins.Dst.SSA)
				if v == nil || v.UseCount > 0 {
					continue
				}
				switch ins.Op {
				case OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstClass, OpConstNull,
					OpMove, OpUnary, OpBinary, OpCast, OpCmp, OpInstanceOf, OpArrayLen, OpPhi:
					ins.Dead = true
					for _, a := range ins.Args {
						if av := m.Var(a.SSA); av != nil && av.UseCount > 0 {
							av.UseCount--
						}
					}
					changed = true
				case OpInvoke:
					if isPureBoxingValueOf(ins) {
						ins.Dead = true
						for _, a := range ins.Args {
							if av := m.Var(a.SSA); av != nil && av.UseCount > 0 {
								av.UseCount--
							}
						}
						changed = true
					}
				}
			}
		}
	}
}

func isPureBoxingValueOf(ins *Insn) bool {
	if ins.InvokeKind != InvokeStatic || ins.MethodRef.Name != "valueOf" || len(ins.Args) != 1 {
		return false
	}
	switch ins.MethodRef.Class {
	case "Ljava/lang/Integer;", "Ljava/lang/Long;", "Ljava/lang/Boolean;",
		"Ljava/lang/Byte;", "Ljava/lang/Short;", "Ljava/lang/Character;",
		"Ljava/lang/Float;", "Ljava/lang/Double;":
		return len(ins.MethodRef.Params) == 1 && len(ins.MethodRef.Params[0]) == 1
	}
	return false
}
