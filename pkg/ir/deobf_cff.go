package ir

import "sort"

// trySimplifyDoubleUnary simplifies `-(-x) -> x`, `~(~x) -> x`, and `-(~x) -> x + 1`.
// Returns (replaceSSA, turnedIntoAdd1, ok).
func trySimplifyDoubleUnary(m *MethodIR, ins *Insn) (int32, bool) {
	if ins.Op != OpUnary || len(ins.Args) != 1 {
		return 0, false
	}
	innerV := m.Var(ins.Args[0].SSA)
	if innerV == nil || innerV.DefInsn == nil || innerV.DefInsn.Dead || innerV.DefInsn.Op != OpUnary || len(innerV.DefInsn.Args) != 1 {
		return 0, false
	}
	inner := innerV.DefInsn
	if ins.SubOp == inner.SubOp && (ins.SubOp == "-" || ins.SubOp == "~") {
		return inner.Args[0].SSA, true
	}
	// -(~x) == x + 1 (two's complement identity)
	if ins.SubOp == "-" && inner.SubOp == "~" {
		ins.Op = OpBinary
		ins.SubOp = "+"
		ins.HasLit = true
		ins.IntLit = 1
		ins.StrLit = ""
		ins.Args = []VarRef{inner.Args[0]}
		return 0, true
	}
	return 0, false
}

// trySimplifyUnaryAdd simplifies (~x) + 1 -> -x and 1 + (~x) -> -x.
func trySimplifyUnaryAdd(m *MethodIR, ins *Insn) bool {
	if ins.Op != OpBinary || ins.SubOp != "+" || ins.StrLit == "rsub" {
		return false
	}
	var otherSSA int32
	if ins.HasLit && len(ins.Args) == 1 && ins.IntLit == 1 {
		otherSSA = ins.Args[0].SSA
	} else if !ins.HasLit && len(ins.Args) == 2 {
		if v, _, ok := constIntVal(m, ins.Args[1].SSA); ok && v == 1 {
			otherSSA = ins.Args[0].SSA
		} else if v, _, ok := constIntVal(m, ins.Args[0].SSA); ok && v == 1 {
			otherSSA = ins.Args[1].SSA
		}
	}
	if otherSSA <= 0 {
		return false
	}
	ov := m.Var(otherSSA)
	if ov == nil || ov.DefInsn == nil || ov.DefInsn.Dead || ov.DefInsn.Op != OpUnary || ov.DefInsn.SubOp != "~" || len(ov.DefInsn.Args) != 1 {
		return false
	}
	ins.Op = OpUnary
	ins.SubOp = "-"
	ins.HasLit = false
	ins.IntLit = 0
	ins.Args = []VarRef{ov.DefInsn.Args[0]}
	return true
}

// tryReassociateConst folds chained binary constant operations:
//   - (x ^ k1) ^ k2 -> x ^ (k1 ^ k2)  (cancels (x ^ k) ^ k -> x)
//   - (x | k1) | k2 -> x | (k1 | k2)
//   - (x & k1) & k2 -> x & (k1 & k2)
//   - (x +/- k1) +/- k2 -> x +/- (k1 +/- k2)  (cancels (x + k) - k -> x)
//   - (x << k1) << k2 -> x << (k1 + k2) when k1+k2 fits in word width
func tryReassociateConst(m *MethodIR, ins *Insn) (replaceSSA int32, changed bool) {
	if ins.Op != OpBinary || ins.StrLit == "rsub" {
		return 0, false
	}
	var lhsSSA int32
	var k2 int64
	if ins.HasLit && len(ins.Args) == 1 {
		lhsSSA = ins.Args[0].SSA
		k2 = ins.IntLit
	} else if !ins.HasLit && len(ins.Args) == 2 {
		if v, _, ok := constIntVal(m, ins.Args[1].SSA); ok {
			lhsSSA = ins.Args[0].SSA
			k2 = v
		} else if v, _, ok := constIntVal(m, ins.Args[0].SSA); ok && isCommutativeBinOp(ins.SubOp) {
			lhsSSA = ins.Args[1].SSA
			k2 = v
		} else {
			return 0, false
		}
	} else {
		return 0, false
	}

	lhsV := m.Var(lhsSSA)
	if lhsV == nil || lhsV.DefInsn == nil || lhsV.DefInsn.Dead || lhsV.DefInsn.Op != OpBinary || lhsV.DefInsn.StrLit == "rsub" {
		return 0, false
	}
	inner := lhsV.DefInsn
	var xSSA int32
	var k1 int64
	if inner.HasLit && len(inner.Args) == 1 {
		xSSA = inner.Args[0].SSA
		k1 = inner.IntLit
	} else if !inner.HasLit && len(inner.Args) == 2 {
		if v, _, ok := constIntVal(m, inner.Args[1].SSA); ok {
			xSSA = inner.Args[0].SSA
			k1 = v
		} else if v, _, ok := constIntVal(m, inner.Args[0].SSA); ok && isCommutativeBinOp(inner.SubOp) {
			xSSA = inner.Args[1].SSA
			k1 = v
		} else {
			return 0, false
		}
	} else {
		return 0, false
	}
	if xSSA <= 0 {
		return 0, false
	}

	isLong := ins.Dst.Type.Kind == TypeLong || inner.Dst.Type.Kind == TypeLong
	var newOp string
	var newK int64
	switch {
	case (ins.SubOp == "+" || ins.SubOp == "-") && (inner.SubOp == "+" || inner.SubOp == "-"):
		s1 := k1
		if inner.SubOp == "-" {
			s1 = -s1
		}
		s2 := k2
		if ins.SubOp == "-" {
			s2 = -s2
		}
		if isLong {
			newK = s1 + s2
		} else {
			newK = int64(int32(s1) + int32(s2))
		}
		if newK == 0 {
			ins.Dead = true
			return xSSA, true
		}
		newOp = "+"
	case ins.SubOp == "^" && inner.SubOp == "^":
		if isLong {
			newK = k1 ^ k2
		} else {
			newK = int64(int32(k1) ^ int32(k2))
		}
		if newK == 0 {
			ins.Dead = true
			return xSSA, true
		}
		newOp = "^"
	case ins.SubOp == "|" && inner.SubOp == "|":
		if isLong {
			newK = k1 | k2
		} else {
			newK = int64(int32(k1) | int32(k2))
		}
		newOp = "|"
	case ins.SubOp == "&" && inner.SubOp == "&":
		if isLong {
			newK = k1 & k2
		} else {
			newK = int64(int32(k1) & int32(k2))
		}
		if newK == 0 {
			turnIntoConstInt(m, ins, 0, isLong)
			return 0, true
		}
		if (isLong && newK == -1) || (!isLong && int32(newK) == -1) {
			ins.Dead = true
			return xSSA, true
		}
		newOp = "&"
	case (ins.SubOp == "<<" || ins.SubOp == ">>" || ins.SubOp == ">>>") && ins.SubOp == inner.SubOp:
		width := int64(32)
		if isLong {
			width = 64
		}
		mask := width - 1
		s1, s2 := k1&mask, k2&mask
		if s1+s2 >= width {
			return 0, false
		}
		newOp = ins.SubOp
		newK = s1 + s2
	default:
		return 0, false
	}

	// Only rewrite if it actually changes the instruction shape (prevents infinite oscillation)
	if newOp == ins.SubOp && ins.HasLit && ins.IntLit == newK && ins.Args[0].SSA == xSSA {
		return 0, false
	}
	ins.SubOp = newOp
	ins.HasLit = true
	ins.IntLit = newK
	ins.StrLit = ""
	ins.Args = []VarRef{{SSA: xSSA, Reg: inner.Args[0].Reg, Type: inner.Args[0].Type}}
	return 0, true
}

func isCommutativeBinOp(op string) bool {
	return op == "+" || op == "*" || op == "&" || op == "|" || op == "^"
}

// trySimplifyMBA simplifies common Mixed Boolean-Arithmetic (MBA) obfuscation patterns:
//   - (x | y) + (x & y)        -> x + y
//   - (x ^ y) + 2*(x & y)      -> x + y
//   - (x ^ y) + ((x & y) << 1) -> x + y
//   - (x & y) + (x ^ y)        -> x | y  (when same operands without *2)
//   - (x | y) - (x ^ y)        -> x & y
//   - (x | y) - (x & y)        -> x ^ y
func trySimplifyMBA(m *MethodIR, ins *Insn) bool {
	if ins.Op != OpBinary || ins.HasLit || len(ins.Args) != 2 {
		return false
	}
	lv := m.Var(ins.Args[0].SSA)
	rv := m.Var(ins.Args[1].SSA)
	if lv == nil || rv == nil || lv.DefInsn == nil || rv.DefInsn == nil {
		return false
	}
	li, ri := lv.DefInsn, rv.DefInsn
	if li.Dead || ri.Dead || li.Op != OpBinary || ri.Op != OpBinary {
		return false
	}

	matchPair := func(a, b *Insn, opA, opB string) (VarRef, VarRef, bool) {
		if a.HasLit || b.HasLit || len(a.Args) != 2 || len(b.Args) != 2 {
			return VarRef{}, VarRef{}, false
		}
		if a.SubOp == opA && b.SubOp == opB && sameUnorderedPair(a.Args[0].SSA, a.Args[1].SSA, b.Args[0].SSA, b.Args[1].SSA) {
			return a.Args[0], a.Args[1], true
		}
		return VarRef{}, VarRef{}, false
	}

	matchDoubledAnd := func(d *Insn) (int32, int32, VarRef, VarRef, bool) {
		if d.SubOp == "<<" && d.HasLit && len(d.Args) == 1 && d.IntLit == 1 {
			if av := m.Var(d.Args[0].SSA); av != nil && av.DefInsn != nil && !av.DefInsn.Dead &&
				av.DefInsn.Op == OpBinary && !av.DefInsn.HasLit && av.DefInsn.SubOp == "&" && len(av.DefInsn.Args) == 2 {
				return av.DefInsn.Args[0].SSA, av.DefInsn.Args[1].SSA, av.DefInsn.Args[0], av.DefInsn.Args[1], true
			}
		}
		if d.SubOp == "*" && len(d.Args) == 2 && !d.HasLit {
			var andSSA int32
			if v, _, ok := constIntVal(m, d.Args[0].SSA); ok && v == 2 {
				andSSA = d.Args[1].SSA
			} else if v, _, ok := constIntVal(m, d.Args[1].SSA); ok && v == 2 {
				andSSA = d.Args[0].SSA
			}
			if andSSA > 0 {
				if av := m.Var(andSSA); av != nil && av.DefInsn != nil && !av.DefInsn.Dead &&
					av.DefInsn.Op == OpBinary && !av.DefInsn.HasLit && av.DefInsn.SubOp == "&" && len(av.DefInsn.Args) == 2 {
					return av.DefInsn.Args[0].SSA, av.DefInsn.Args[1].SSA, av.DefInsn.Args[0], av.DefInsn.Args[1], true
				}
			}
		}
		if d.SubOp == "*" && d.HasLit && len(d.Args) == 1 && d.IntLit == 2 {
			if av := m.Var(d.Args[0].SSA); av != nil && av.DefInsn != nil && !av.DefInsn.Dead &&
				av.DefInsn.Op == OpBinary && !av.DefInsn.HasLit && av.DefInsn.SubOp == "&" && len(av.DefInsn.Args) == 2 {
				return av.DefInsn.Args[0].SSA, av.DefInsn.Args[1].SSA, av.DefInsn.Args[0], av.DefInsn.Args[1], true
			}
		}
		return 0, 0, VarRef{}, VarRef{}, false
	}

	switch ins.SubOp {
	case "+":
		// (x | y) + (x & y) -> x + y
		if x, y, ok := matchPair(li, ri, "|", "&"); ok {
			ins.Args = []VarRef{x, y}
			return true
		}
		if x, y, ok := matchPair(ri, li, "|", "&"); ok {
			ins.Args = []VarRef{x, y}
			return true
		}
		// (x ^ y) + 2*(x & y) -> x + y
		if !li.HasLit && li.SubOp == "^" && len(li.Args) == 2 {
			if a, b, x, y, ok := matchDoubledAnd(ri); ok && sameUnorderedPair(li.Args[0].SSA, li.Args[1].SSA, a, b) {
				ins.Args = []VarRef{x, y}
				return true
			}
		}
		if !ri.HasLit && ri.SubOp == "^" && len(ri.Args) == 2 {
			if a, b, x, y, ok := matchDoubledAnd(li); ok && sameUnorderedPair(ri.Args[0].SSA, ri.Args[1].SSA, a, b) {
				ins.Args = []VarRef{x, y}
				return true
			}
		}
		// (x & y) + (x ^ y) -> x | y
		if x, y, ok := matchPair(li, ri, "&", "^"); ok {
			ins.SubOp = "|"
			ins.Args = []VarRef{x, y}
			return true
		}
		if x, y, ok := matchPair(ri, li, "&", "^"); ok {
			ins.SubOp = "|"
			ins.Args = []VarRef{x, y}
			return true
		}

	case "-":
		// (x | y) - (x ^ y) -> x & y
		if x, y, ok := matchPair(li, ri, "|", "^"); ok {
			ins.SubOp = "&"
			ins.Args = []VarRef{x, y}
			return true
		}
		// (x | y) - (x & y) -> x ^ y
		if x, y, ok := matchPair(li, ri, "|", "&"); ok {
			ins.SubOp = "^"
			ins.Args = []VarRef{x, y}
			return true
		}
	}
	return false
}

func sameUnorderedPair(a1, a2, b1, b2 int32) bool {
	if a1 <= 0 || a2 <= 0 {
		return false
	}
	return (a1 == b1 && a2 == b2) || (a1 == b2 && a2 == b1)
}

// isAlgebraicZero reports whether ssaID is provably 0 (e.g. (x * (x + 1)) & 1 or (x * (x - 1)) % 2).
func isAlgebraicZero(m *MethodIR, ssaID int32) bool {
	v := m.Var(ssaID)
	if v == nil || v.DefInsn == nil || v.DefInsn.Dead || v.DefInsn.Op != OpBinary {
		return false
	}
	ins := v.DefInsn
	var prodSSA int32
	if ins.SubOp == "&" {
		if ins.HasLit && len(ins.Args) == 1 && ins.IntLit == 1 {
			prodSSA = ins.Args[0].SSA
		} else if !ins.HasLit && len(ins.Args) == 2 {
			if c, _, ok := constIntVal(m, ins.Args[1].SSA); ok && c == 1 {
				prodSSA = ins.Args[0].SSA
			} else if c, _, ok := constIntVal(m, ins.Args[0].SSA); ok && c == 1 {
				prodSSA = ins.Args[1].SSA
			}
		}
	} else if ins.SubOp == "%" {
		if ins.HasLit && len(ins.Args) == 1 && ins.IntLit == 2 {
			prodSSA = ins.Args[0].SSA
		} else if !ins.HasLit && len(ins.Args) == 2 {
			if c, _, ok := constIntVal(m, ins.Args[1].SSA); ok && c == 2 {
				prodSSA = ins.Args[0].SSA
			}
		}
	}
	if prodSSA <= 0 {
		return false
	}
	pv := m.Var(prodSSA)
	if pv == nil || pv.DefInsn == nil || pv.DefInsn.Dead || pv.DefInsn.Op != OpBinary || pv.DefInsn.HasLit ||
		pv.DefInsn.SubOp != "*" || len(pv.DefInsn.Args) != 2 {
		return false
	}
	a, b := pv.DefInsn.Args[0].SSA, pv.DefInsn.Args[1].SSA
	return isPlusOrMinusOneOf(m, a, b) || isPlusOrMinusOneOf(m, b, a)
}

func isPlusOrMinusOneOf(m *MethodIR, cand, base int32) bool {
	if cand <= 0 || base <= 0 {
		return false
	}
	cv := m.Var(cand)
	if cv == nil || cv.DefInsn == nil || cv.DefInsn.Dead || cv.DefInsn.Op != OpBinary {
		return false
	}
	ins := cv.DefInsn
	if ins.SubOp != "+" && ins.SubOp != "-" {
		return false
	}
	if ins.HasLit && len(ins.Args) == 1 && ins.Args[0].SSA == base {
		return ins.IntLit == 1 || ins.IntLit == -1
	}
	if !ins.HasLit && len(ins.Args) == 2 {
		if ins.Args[0].SSA == base {
			if k, _, ok := constIntVal(m, ins.Args[1].SSA); ok && (k == 1 || k == -1) {
				return true
			}
		}
		if ins.SubOp == "+" && ins.Args[1].SSA == base {
			if k, _, ok := constIntVal(m, ins.Args[0].SSA); ok && (k == 1 || k == -1) {
				return true
			}
		}
	}
	return false
}

// isAlgebraicNonZero reports whether ssaID is provably non-zero (e.g. x | nonZeroConst).
func isAlgebraicNonZero(m *MethodIR, ssaID int32) bool {
	v := m.Var(ssaID)
	if v == nil || v.DefInsn == nil || v.DefInsn.Dead || v.DefInsn.Op != OpBinary || v.DefInsn.SubOp != "|" {
		return false
	}
	ins := v.DefInsn
	isLong := ins.Dst.Type.Kind == TypeLong
	nz := func(c int64) bool {
		if isLong {
			return c != 0
		}
		return int32(c) != 0
	}
	if ins.HasLit && len(ins.Args) == 1 {
		return nz(ins.IntLit)
	}
	if !ins.HasLit && len(ins.Args) == 2 {
		if c, _, ok := constIntVal(m, ins.Args[0].SSA); ok && nz(c) {
			return true
		}
		if c, _, ok := constIntVal(m, ins.Args[1].SSA); ok && nz(c) {
			return true
		}
	}
	return false
}

// eliminateOpaqueSwitches folds OpSwitch instructions whose selector is a known constant
// OR where every branch (including fallthrough default) targets the exact same block.
func eliminateOpaqueSwitches(m *MethodIR) bool {
	changed := false
	for _, bb := range m.Blocks {
		last := lastLiveInsn(bb)
		if last == nil || last.Op != OpSwitch || len(last.Args) == 0 {
			continue
		}

		// Determine fallthrough (default) successor if present
		defaultBB := -1
		if bb.ID+1 < len(m.Blocks) {
			for _, sc := range bb.Succs {
				if sc == bb.ID+1 {
					defaultBB = sc
					break
				}
			}
		}

		keepSucc := -1
		if k, _, ok := constIntVal(m, last.Args[0].SSA); ok {
			key32 := int32(k)
			matched := false
			for _, sc := range last.Switch {
				if sc.Key == key32 {
					if bid, ok2 := m.BlockAtPC(sc.Target); ok2 {
						keepSucc = bid
						matched = true
					}
					break
				}
			}
			if !matched {
				if defaultBB >= 0 {
					keepSucc = defaultBB
				} else if len(bb.Succs) == 1 {
					keepSucc = bb.Succs[0]
				}
			}
		} else if len(bb.Succs) == 1 {
			keepSucc = bb.Succs[0]
		}
		if keepSucc < 0 {
			continue
		}

		oldSuccs := append([]int(nil), bb.Succs...)
		last.Op = OpGoto
		last.Args = nil
		last.Switch = nil
		last.IntLit = int64(m.Blocks[keepSucc].StartPC)
		bb.Succs = []int{keepSucc}
		for _, ds := range oldSuccs {
			if ds != keepSucc {
				removePredEdge(m, ds, bb.ID)
			}
		}
		changed = true
	}
	return changed
}

// unflattenCFG detects classic Control-Flow Flattening (CFF) dispatcher loops:
//
//	state = INIT;
//	while (true) {
//	    switch (state) {
//	        case S0: body0(); state = S1; break;
//	        case S1: if (c) state = S2; else state = S3; break;
//	        case S2: return r;
//	    }
//	}
//
// When every predecessor feeding the dispatcher header's state phi passes a known
// constant integer matching a switch target (or default), we rewire those edges
// directly to the target case block, bypassing the flattened switch dispatcher!
func unflattenCFG(m *MethodIR) bool {
	if len(m.Blocks) < 4 {
		return false
	}
	changedAny := false
	for attempt := 0; attempt < 4; attempt++ {
		if !unflattenOneDispatcher(m) {
			break
		}
		changedAny = true
		pruneUnreachableBlocks(m)
		pruneTrivialPhis(m)
		computeDominators(m)
		detectLoops(m)
	}
	return changedAny
}

func unflattenOneDispatcher(m *MethodIR) bool {
	for _, hdr := range m.Blocks {
		if hdr.ID == 0 || !hdr.IsLoopHeader || hdr.TryStart >= 0 || hdr.IsCatch || len(hdr.Preds) < 2 {
			continue
		}
		last := lastLiveInsn(hdr)
		if last == nil || last.Op != OpSwitch || len(last.Args) != 1 || len(last.Switch) == 0 {
			continue
		}
		// Header must be a pure dispatcher (only OpPhi + pure OpConstInt + OpSwitch + OpNop)
		var statePhi *Insn
		var dataPhis []*Insn
		var hdrConsts []*Insn
		pure := true
		for _, ins := range hdr.Insns {
			if ins.Dead || ins.Op == OpNop || ins.Op == OpGoto {
				continue
			}
			if ins.Op == OpPhi {
				if ins.Dst.SSA == last.Args[0].SSA {
					statePhi = ins
				} else {
					dataPhis = append(dataPhis, ins)
				}
				continue
			}
			if ins.Op == OpConstInt || ins.Op == OpConstNull || ins.Op == OpConstFloat || ins.Op == OpConstDouble {
				hdrConsts = append(hdrConsts, ins)
				continue
			}
			if ins == last {
				continue
			}
			pure = false
			break
		}
		if !pure || statePhi == nil || len(statePhi.PhiPreds) != len(hdr.Preds) {
			continue
		}
		// State variable must only be used by the dispatcher switch itself (or an empty default back-edge phi)
		sv := m.Var(statePhi.Dst.SSA)
		if sv == nil || sv.UseCount == 0 {
			continue
		}
		// Verify no side-effecting instruction uses statePhi.Dst.SSA outside the switch
		// (we allow self-references inside pure merge phis from an empty default branch).

		// Build key -> targetBlockID map from the switch
		keyToTarget := make(map[int32]int, len(last.Switch))
		validTargets := true
		for _, sc := range last.Switch {
			bid, ok := m.BlockAtPC(sc.Target)
			if !ok || bid == hdr.ID || m.Blocks[bid].TryStart >= 0 || m.Blocks[bid].IsCatch {
				validTargets = false
				break
			}
			keyToTarget[sc.Key] = bid
		}
		if !validTargets {
			continue
		}
		defaultBB := -1
		if hdr.ID+1 < len(m.Blocks) {
			for _, sc := range hdr.Succs {
				if sc == hdr.ID+1 && sc != hdr.ID {
					defaultBB = sc
					break
				}
			}
		}

		lookupTarget := func(val int64) (int, bool) {
			target, exists := keyToTarget[int32(val)]
			if !exists {
				if defaultBB >= 0 {
					target = defaultBB
				} else {
					return -1, false
				}
			}
			if blockHasLivePhi(m.Blocks[target]) {
				return -1, false
			}
			return target, true
		}

		// Resolve every incoming edge to hdr via statePhi to a constant target block.
		// Also expands single-level merge blocks where `state_m = phi(K1, K2, ...); goto hdr;`
		// (produced by javac/d8 for `if (c) state = K1; else state = K2; break;` or shared tail blocks).
		type rewire = cffRewire
		var rewires []rewire
		// Track per-dataPhi value keyed by actual rewired predID
		dataByPred := make([]map[int]VarRef, len(dataPhis))
		for pi := range dataPhis {
			dataByPred[pi] = make(map[int]VarRef)
		}
		dropSet := make(map[int]bool)

		isEmptyDefaultLoopBack := func(mp int, mArgSSA int32, targetMerge int) bool {
			if mp != defaultBB || mArgSSA != statePhi.Dst.SSA {
				return false
			}
			dbb := m.Blocks[mp]
			if len(dbb.Succs) != 1 || dbb.Succs[0] != targetMerge {
				return false
			}
			return isEmptyGotoBlock(dbb)
		}

		// Recursively resolve an incoming (predID, stateSSA) edge through up to 4 levels
		// of pure merge blocks (handles ternary `state = c ? 2 : 3;` and chained if/else-if!).
		var resolveEdge func(predID, hdrID int, stateSSA int32, depth int, curData []VarRef) bool
		resolveEdge = func(predID, expectSucc int, stateSSA int32, depth int, curData []VarRef) bool {
			if depth > 4 || predID < 0 || predID >= len(m.Blocks) || predID == hdr.ID {
				return false
			}
			pbb := m.Blocks[predID]
			if len(pbb.Succs) != 1 || pbb.Succs[0] != expectSucc {
				return false
			}
			if val, _, ok := constIntVal(m, stateSSA); ok {
				target, ok2 := lookupTarget(val)
				if !ok2 {
					return false
				}
				rewires = append(rewires, rewire{predID: predID, targetID: target, origPred: predID, dropMerge: -1})
				for pi := range dataPhis {
					if pi < len(curData) && curData[pi].SSA > 0 {
						dataByPred[pi][predID] = curData[pi]
					}
				}
				return true
			}
			argV := m.Var(stateSSA)
			if argV == nil || argV.DefBlock != predID || argV.DefInsn == nil || argV.DefInsn.Dead || argV.DefInsn.Op != OpPhi {
				return false
			}
			mergePhi := argV.DefInsn
			// Verify pbb is a pure merge block (only OpPhi + Nop + Goto)
			if !isPurePhiOnlyBlock(m, pbb, mergePhi, curData, predID) || len(mergePhi.PhiPreds) == 0 {
				return false
			}
			dropSet[predID] = true
			for j, mp := range mergePhi.PhiPreds {
				if mp < 0 || mp >= len(m.Blocks) || j >= len(mergePhi.Args) {
					return false
				}
				if isEmptyDefaultLoopBack(mp, mergePhi.Args[j].SSA, predID) {
					dropSet[mp] = true
					continue
				}
				// Map each live dataPhi value through any matching OpPhi inside pbb
				nextData := make([]VarRef, len(dataPhis))
				for pi := range dataPhis {
					if pi >= len(curData) {
						continue
					}
					dRef := curData[pi]
					if dv := m.Var(dRef.SSA); dv != nil && dv.DefBlock == predID && dv.DefInsn != nil && !dv.DefInsn.Dead && dv.DefInsn.Op == OpPhi {
						mpPhi := dv.DefInsn
						for mj, mpp := range mpPhi.PhiPreds {
							if mpp == mp && mj < len(mpPhi.Args) {
								dRef = mpPhi.Args[mj]
								break
							}
						}
					}
					nextData[pi] = dRef
				}
				if !resolveEdge(mp, predID, mergePhi.Args[j].SSA, depth+1, nextData) {
					return false
				}
			}
			return true
		}

		allResolved := true
		for i, predID := range statePhi.PhiPreds {
			if i >= len(statePhi.Args) {
				allResolved = false
				break
			}
			initData := make([]VarRef, len(dataPhis))
			for pi, dp := range dataPhis {
				if i < len(dp.Args) {
					initData[pi] = dp.Args[i]
				}
			}
			if !resolveEdge(predID, hdr.ID, statePhi.Args[i].SSA, 0, initData) {
				allResolved = false
				break
			}
		}
		if !allResolved || len(rewires) == 0 {
			continue
		}

		// Verify statePhi is ONLY referenced by the switch and dropped merge phis
		if !statePhiOnlyUsedByDispatcher(m, statePhi.Dst.SSA, last, statePhi, dropSet, rewires) {
			continue
		}

		// Track targetID -> list of incoming rewires (for relocating dataPhis cleanly)
		targetIn := make(map[int][]rewire, len(rewires))
		dropMerges := dropSet

		// Relocate pure constants hoisted inside hdr into entry block 0 so cases still see them
		if len(hdrConsts) > 0 {
			entry := m.Blocks[0]
			insertAt := len(entry.Insns)
			if insertAt > 0 && entry.Insns[insertAt-1].Op == OpGoto {
				insertAt--
			}
			updated := make([]*Insn, 0, len(entry.Insns)+len(hdrConsts))
			updated = append(updated, entry.Insns[:insertAt]...)
			updated = append(updated, hdrConsts...)
			updated = append(updated, entry.Insns[insertAt:]...)
			entry.Insns = updated
			for _, ci := range hdrConsts {
				if v := m.Var(ci.Dst.SSA); v != nil {
					v.DefBlock = 0
				}
			}
			// Keep only phis/switch in hdr
			kept := hdr.Insns[:0]
			for _, ins := range hdr.Insns {
				isConst := false
				for _, ci := range hdrConsts {
					if ins == ci {
						isConst = true
						break
					}
				}
				if !isConst {
					kept = append(kept, ins)
				}
			}
			hdr.Insns = kept
		}

		// Apply edge rewires directly from each predecessor to its target state block
		for _, rw := range rewires {
			pbb := m.Blocks[rw.predID]
			pbb.Succs[0] = rw.targetID
			if pLast := lastLiveInsn(pbb); pLast != nil && pLast.Op == OpGoto {
				pLast.IntLit = int64(m.Blocks[rw.targetID].StartPC)
			}
			tbb := m.Blocks[rw.targetID]
			if !hasInt(tbb.Preds, rw.predID) {
				tbb.Preds = append(tbb.Preds, rw.predID)
			}
			targetIn[rw.targetID] = append(targetIn[rw.targetID], rw)
			if rw.dropMerge >= 0 {
				dropMerges[rw.dropMerge] = true
			}
		}

		// Detach bypassed pure state-merge blocks, empty default block, and dispatcher header
		for mid := range dropMerges {
			mbb := m.Blocks[mid]
			mbb.Preds = nil
			mbb.Succs = nil
			for _, ins := range mbb.Insns {
				ins.Dead = true
			}
		}
		for _, sc := range hdr.Succs {
			removePredEdge(m, sc, hdr.ID)
		}
		hdr.Succs = nil
		hdr.Preds = nil
		statePhi.Dead = true
		last.Dead = true

		// Relocate each live dataPhi from hdr into every target block that actually receives edges
		if len(dataPhis) > 0 {
			for pi, dp := range dataPhis {
				dp.Dead = true
				oldSSA := dp.Dst.SSA
				var targetOutSSA []struct {
					tid int
					ssa int32
				}
				// Sort target block IDs for deterministic CFG rewriting (never depend on map iteration order)
				targetIDs := make([]int, 0, len(targetIn))
				for tid := range targetIn {
					targetIDs = append(targetIDs, tid)
				}
				sort.Ints(targetIDs)

				for _, tid := range targetIDs {
					inList := targetIn[tid]
					tbb := m.Blocks[tid]
					newID := m.NewSSAVar(dp.Dst.Reg, dp.Dst.Type, tid, nil)
					if dv := m.Var(oldSSA); dv != nil && m.Var(newID) != nil {
						m.Var(newID).Type = dv.Type
					}
					newPhi := &Insn{
						PC:       tbb.StartPC,
						Op:       OpPhi,
						HasDst:   true,
						Dst:      VarRef{Reg: dp.Dst.Reg, SSA: newID, Type: dp.Dst.Type},
						Args:     make([]VarRef, 0, len(inList)),
						PhiPreds: make([]int, 0, len(inList)),
					}
					for _, rw := range inList {
						val, ok := dataByPred[pi][rw.predID]
						if !ok || val.SSA == oldSSA {
							val = VarRef{Reg: dp.Dst.Reg, SSA: newID, Type: dp.Dst.Type}
						}
						newPhi.Args = append(newPhi.Args, val)
						newPhi.PhiPreds = append(newPhi.PhiPreds, rw.predID)
					}
					if v := m.Var(newID); v != nil {
						v.DefInsn = newPhi
					}
					tbb.Insns = append([]*Insn{newPhi}, tbb.Insns...)
					targetOutSSA = append(targetOutSSA, struct {
						tid int
						ssa int32
					}{tid: tid, ssa: newID})
				}

				if len(targetOutSSA) == 1 {
					rep := make([]int32, len(m.SSAVars))
					rep[oldSSA] = targetOutSSA[0].ssa
					applySSAReplacements(m, rep)
				} else {
					computeDominators(m)
					for _, bb := range m.Blocks {
						// Choose the NEAREST (deepest) dominating relocated phi so inner blocks
						// always bind to their own relocated phi instead of an outer ancestor's!
						bestIdx := -1
						for idx, to := range targetOutSSA {
							if !m.Dominates(to.tid, bb.ID) {
								continue
							}
							if bestIdx < 0 || m.Dominates(targetOutSSA[bestIdx].tid, to.tid) {
								bestIdx = idx
							}
						}
						if bestIdx < 0 {
							continue
						}
						matchSSA := targetOutSSA[bestIdx].ssa
						for _, ins := range bb.Insns {
							if ins.Dead {
								continue
							}
							// Never rewrite a relocated OpPhi's own self-referential args
							if ins.Op == OpPhi && ins.Dst.SSA == matchSSA {
								continue
							}
							for ai := range ins.Args {
								if ins.Args[ai].SSA == oldSSA {
									ins.Args[ai].SSA = matchSSA
								}
							}
						}
					}
				}
			}
		}
		return true
	}
	return false
}

func isPurePhiOnlyBlock(m *MethodIR, bb *BasicBlock, statePhi *Insn, curData []VarRef, _ int) bool {
	if bb.TryStart >= 0 || bb.IsCatch {
		return false
	}
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Op == OpNop || ins.Op == OpGoto {
			continue
		}
		if ins == statePhi {
			continue
		}
		if ins.Op == OpPhi {
			isDataPhi := false
			for _, cd := range curData {
				if cd.SSA == ins.Dst.SSA {
					isDataPhi = true
					break
				}
			}
			if isDataPhi || isDeadOrSelfRefPhi(m, ins) {
				continue
			}
		}
		return false
	}
	return true
}

func isDeadOrSelfRefPhi(m *MethodIR, phi *Insn) bool {
	if phi == nil || phi.Op != OpPhi {
		return false
	}
	id := phi.Dst.SSA
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins == phi {
				continue
			}
			for _, a := range ins.Args {
				if a.SSA == id {
					return false
				}
			}
		}
	}
	return true
}

type cffRewire struct {
	predID    int
	targetID  int
	origPred  int
	dropMerge int
}

func statePhiOnlyUsedByDispatcher(m *MethodIR, stateSSA int32, swInsn *Insn, _ *Insn, dropSet map[int]bool, rewires []cffRewire) bool {
	for _, bb := range m.Blocks {
		if dropSet[bb.ID] {
			continue
		}
		isDroppedMerge := false
		for _, rw := range rewires {
			if rw.dropMerge == bb.ID {
				isDroppedMerge = true
				break
			}
		}
		if isDroppedMerge {
			continue
		}
		for _, ins := range bb.Insns {
			if ins.Dead || ins == swInsn {
				continue
			}
			for _, a := range ins.Args {
				if a.SSA == stateSSA {
					return false
				}
			}
		}
	}
	return true
}
