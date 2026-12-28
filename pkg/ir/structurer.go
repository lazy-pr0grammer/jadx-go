package ir

import (
	"fmt"
	"sort"
)

// RegionKind classifies structured control-flow AST nodes.
type RegionKind uint8

const (
	RegSeq RegionKind = iota
	RegBlock
	RegIf
	RegLoop
	RegSwitch
	RegTryCatch
	RegSync
	RegBreak
	RegContinue
)

// LoopKind distinguishes loop shapes.
type LoopKind uint8

const (
	LoopWhile LoopKind = iota
	LoopDoWhile
	LoopInfinite
)

// CondExpr represents a structured boolean condition (supports &&, ||, !, and comparisons).
type CondExpr struct {
	IsCompound bool
	LogicOp    string // "&&" or "||"
	Left       *CondExpr
	Right      *CondExpr

	// Leaf condition from an OpIf instruction:
	IfInsn *Insn
	Negate bool
}

// Negated returns a logically negated copy of c.
func (c *CondExpr) Negated() *CondExpr {
	if c == nil {
		return nil
	}
	if c.IsCompound {
		op := "&&"
		if c.LogicOp == "&&" {
			op = "||"
		}
		return &CondExpr{
			IsCompound: true,
			LogicOp:    op,
			Left:       c.Left.Negated(),
			Right:      c.Right.Negated(),
		}
	}
	cp := *c
	cp.Negate = !cp.Negate
	return &cp
}

// SwitchBranch represents a case group inside a SwitchRegion.
type SwitchBranch struct {
	Keys        []int32
	IsDefault   bool
	Fallthrough bool
	Body        *Region
}

// CatchBranch represents one catch (or multi-catch / finally / Throwable) handler in TryCatchRegion.
type CatchBranch struct {
	TypeDesc   string   // empty for catch (Throwable)
	ExtraTypes []string // additional types for Java 7 multi-catch (`A | B e`)
	ExVar      int32    // SSA ID of caught exception variable (if any)
	Body       *Region
}

// Region is a structured AST node emitted by the CFG structurer.
type Region struct {
	Kind RegionKind

	// RegSeq
	Items []*Region

	// RegBlock
	BlockID int
	// PhiMoves are register assignments inserted at the end of this block
	// when lowering SSA phis back to mutable Java variables.
	PhiMoves []PhiMove

	// RegIf / RegLoop / RegBreak / RegContinue
	Cond     *CondExpr
	Then     *Region
	Else     *Region
	LoopKind LoopKind
	Body     *Region
	Label    string // non-empty for labeled outer loop / labeled break / labeled continue

	// RegSwitch
	SwitchVar VarRef
	Cases     []SwitchBranch

	// RegTryCatch
	TryBody *Region
	Catches []CatchBranch

	// RegSync
	LockVar VarRef
}

// PhiMove represents `DstVar = SrcVar` emitted at the end of a predecessor block.
type PhiMove struct {
	DstSSA int32
	SrcSSA int32
}

// StructureCFG converts the method's CFG into a structured Region AST and lowers
// live Phi nodes into predecessor moves.
func StructureCFG(m *MethodIR) *Region {
	if len(m.Blocks) == 0 {
		return &Region{Kind: RegSeq}
	}

	// Collect phi moves indexed by block ID using a flat slice (avoids map alloc when no phis!)
	var phiMoves [][]PhiMove
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpPhi {
				continue
			}
			for i, predID := range ins.PhiPreds {
				if i < len(ins.Args) && ins.Args[i].SSA > 0 && ins.Args[i].SSA != ins.Dst.SSA {
					if phiMoves == nil {
						phiMoves = make([][]PhiMove, len(m.Blocks))
					}
					if predID >= 0 && predID < len(phiMoves) {
						phiMoves[predID] = append(phiMoves[predID], PhiMove{
							DstSSA: ins.Dst.SSA,
							SrcSSA: ins.Args[i].SSA,
						})
					}
				}
			}
		}
	}

	var tryDone []bool
	if len(m.TryGroups) > 0 {
		tryDone = make([]bool, len(m.TryGroups))
	}
	st := &structurer{
		m:             m,
		phiMoves:      phiMoves,
		visited:       make([]bool, len(m.Blocks)),
		emittedInline: make([]bool, len(m.Blocks)),
		tryDone:       tryDone,
	}
	root := st.buildRegion(0, -1, -1, -1)
	root = st.ensureCompleteRegion(root)
	return simplifyRegion(root)
}

type loopFrame struct {
	hdrBB  int
	exitBB int
	label  string
	region *Region
}

type structurer struct {
	m              *MethodIR
	phiMoves       [][]PhiMove
	visited        []bool
	emittedInline  []bool
	tryDone        []bool
	activeCatchAll map[int]bool // CatchAllBBs owned by enclosing TryGroups (prevents nested monitor-exit wrappers from stealing CatchAllBB)
	loopStack      []*loopFrame // active enclosing loops for labeled break/continue
	switchTargets  map[int]bool // active switch case targets to preserve fallthrough boundaries
}

func (s *structurer) hasLoopDominatedPred(hdrID, targetBB, skipPred int) bool {
	if targetBB < 0 || targetBB >= len(s.m.Blocks) {
		return false
	}
	for _, p := range s.m.Blocks[targetBB].Preds {
		if p != skipPred && s.m.Dominates(hdrID, p) {
			return true
		}
	}
	return false
}

func (s *structurer) extractPureLoopExitSplit(bid int, bodySet map[int]bool) ([]PhiMove, bool) {
	bb := s.m.Blocks[bid]
	if bb.IsCatch || bb.TryStart >= 0 || bb.IsLoopHeader {
		return nil, false
	}
	for _, ins := range bb.Insns {
		if ins.Dead {
			continue
		}
		switch ins.Op {
		case OpNop, OpPhi, OpGoto, OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstNull, OpConstClass:
		default:
			return nil, false
		}
	}
	var constPMs []PhiMove
	if s.phiMoves != nil && bid < len(s.phiMoves) {
		for _, pm := range s.phiMoves[bid] {
			sv := s.m.Var(pm.SrcSSA)
			dv := s.m.Var(pm.DstSSA)
			if sv == nil || dv == nil {
				return nil, false
			}
			if sv.ConstSet {
				for b := range bodySet {
					for _, ins := range s.m.Blocks[b].Insns {
						if ins.Dead {
							continue
						}
						for _, a := range ins.Args {
							if a.SSA == pm.DstSSA {
								return nil, false
							}
						}
					}
				}
				constPMs = append(constPMs, pm)
				continue
			}
			// Allow pass-through phi moves whose source & destination unify to the same Java variable
			if !typesCompatibleForSameVar(dv.Type, sv.Type) {
				return nil, false
			}
		}
	}
	return constPMs, true
}

func (s *structurer) isSmallSharedTail(bid, stopBB int) bool {
	if bid < 0 || bid >= len(s.m.Blocks) {
		return false
	}
	bb := s.m.Blocks[bid]
	if bb.IsLoopHeader || bb.IsCatch || bb.TryStart >= 0 {
		return false
	}
	// Must either terminate (return/throw) or flow straight to stopBB
	if len(bb.Succs) > 1 {
		return false
	}
	if len(bb.Succs) == 1 && bb.Succs[0] != stopBB {
		return false
	}
	liveCnt := 0
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto {
			continue
		}
		if ins.Op == OpIf || ins.Op == OpSwitch || ins.Op == OpMonitorEnter || ins.Op == OpMonitorExit {
			return false
		}
		liveCnt++
		if liveCnt > 6 {
			return false
		}
	}
	return liveCnt > 0
}

func (s *structurer) matchOuterLoopJump(targetBB int, allowContinue bool) (kind RegionKind, label string, ok bool) {
	// Scan outer enclosing loops (skipping innermost frame which is handled unlabeled)
	for i := len(s.loopStack) - 2; i >= 0; i-- {
		f := s.loopStack[i]
		if f.exitBB >= 0 && targetBB == f.exitBB {
			if f.label == "" {
				f.label = fmt.Sprintf("loop%d", i)
				if f.region != nil {
					f.region.Label = f.label
				}
			}
			return RegBreak, f.label, true
		}
		if allowContinue && f.hdrBB >= 0 && targetBB == f.hdrBB {
			if f.label == "" {
				f.label = fmt.Sprintf("loop%d", i)
				if f.region != nil {
					f.region.Label = f.label
				}
			}
			return RegContinue, f.label, true
		}
	}
	return 0, "", false
}

// buildRegion structures control flow starting at startBB until stopBB (exclusive).
// loopHdr and loopExit track enclosing loop context for break/continue emission.
func (s *structurer) buildRegion(startBB, stopBB, loopHdr, loopExit int) *Region {
	seq := &Region{Kind: RegSeq}
	cur := startBB
	steps := 0
	maxSteps := len(s.m.Blocks)*4 + 16

	for cur >= 0 && cur < len(s.m.Blocks) && cur != stopBB && steps < maxSteps {
		steps++
		// Stop before stepping into a sibling switch-case block (preserves switch fallthrough!)
		if steps > 1 && s.switchTargets != nil && s.switchTargets[cur] {
			break
		}
		if loopExit >= 0 && cur == loopExit {
			seq.Items = append(seq.Items, &Region{Kind: RegBreak})
			break
		}
		if loopHdr >= 0 && cur == loopHdr && steps > 1 {
			seq.Items = append(seq.Items, &Region{Kind: RegContinue})
			break
		}
		if len(s.loopStack) >= 2 {
			if jk, lbl, ok := s.matchOuterLoopJump(cur, steps > 1); ok {
				seq.Items = append(seq.Items, &Region{Kind: jk, Label: lbl})
				break
			}
		}
		if s.visited[cur] {
			break
		}

		bb := s.m.Blocks[cur]

		// Structural dominance invariant: when building a sub-region (startBB != 0),
		// never steal a join block (len(Preds) >= 2) that is NOT dominated by startBB,
		// because an outer sibling path also flows into it.
		// Exception: if `cur` is a small straight-line shared tail block (e.g. d8 shared switch tail
		// or shared terminal `return` block), emit it inline here and mark emittedInline[cur] so
		// ensureCompleteRegion won't append a dead copy after return!
		if startBB != 0 && cur != startBB && cur != loopHdr && len(bb.Preds) >= 2 && !s.m.Dominates(startBB, cur) {
			if s.isSmallSharedTail(cur, stopBB) {
				s.emittedInline[cur] = true
				seq.Items = append(seq.Items, s.makeBlockRegion(cur))
			}
			break
		}

		// 1. Check if entering a TryGroup that hasn't been wrapped yet.
		if bb.TryStart >= 0 && bb.TryStart < len(s.m.TryGroups) && !s.tryDone[bb.TryStart] {
			tg := s.m.TryGroups[bb.TryStart]
			if !bb.IsCatch {
				// Skip redundant inner catch-all wrappers whose CatchAllBB is already owned
				// by an enclosing TryGroup (e.g. d8's `monitor-exit; return` try_item inside `synchronized`)!
				if len(tg.Handlers) == 0 && tg.CatchAllBB >= 0 && s.activeCatchAll[tg.CatchAllBB] {
					s.tryDone[bb.TryStart] = true
				} else {
					s.tryDone[bb.TryStart] = true
					tryReg, nextBB := s.buildTryCatch(cur, tg, stopBB, loopHdr, loopExit)
					seq.Items = append(seq.Items, tryReg)
					cur = nextBB
					continue
				}
			}
		}

		// 2. Check if this block is a natural loop header (and not the loop we're already inside).
		if bb.IsLoopHeader && cur != loopHdr {
			loopReg, nextBB := s.buildLoop(cur, stopBB)
			if loopReg.Kind == RegSeq && len(loopReg.Items) == 2 &&
				loopReg.Items[0].Kind == RegBlock && loopReg.Items[1].Kind == RegLoop &&
				len(seq.Items) > 0 && seq.Items[len(seq.Items)-1].Kind == RegBlock {
				prev := seq.Items[len(seq.Items)-1]
				merged := make([]PhiMove, 0, len(loopReg.Items[0].PhiMoves)+len(prev.PhiMoves))
				merged = append(merged, loopReg.Items[0].PhiMoves...)
				merged = append(merged, prev.PhiMoves...)
				prev.PhiMoves = merged
				seq.Items = append(seq.Items, loopReg.Items[1])
			} else {
				seq.Items = append(seq.Items, loopReg)
			}
			cur = nextBB
			continue
		}

		s.visited[cur] = true

		// 3. Inspect block terminator to dispatch Switch / If / Fallthrough.
		last := lastLiveInsn(bb)
		if last != nil && last.Op == OpSwitch {
			// Emit body of current block before the switch
			seq.Items = append(seq.Items, s.makeBlockRegion(cur))
			swReg, nextBB := s.buildSwitch(cur, last, stopBB, loopHdr, loopExit)
			seq.Items = append(seq.Items, swReg)
			cur = nextBB
			continue
		}

		if last != nil && last.Op == OpIf && len(bb.Succs) == 2 {
			// Emit instructions of current block (excluding the OpIf, which becomes the If condition)
			seq.Items = append(seq.Items, s.makeBlockRegion(cur))

			// Check for short-circuit && / || pattern before general if/else
			cond, trueBB, falseBB := s.mergeShortCircuit(cur, last)

			mergeBB := s.findMergePoint(trueBB, falseBB, stopBB, loopHdr, loopExit)

			// Heuristic: in Dalvik, `if (a == b) goto elseBlock` is very common (negated condition),
			// meaning fallthrough (falseBB) is the natural 'then' branch and trueBB is the 'else' or exit!
			// Choose the cleaner polarity so we avoid empty `if (...) {} else { ... }`.
			thenBB, elseBB := trueBB, falseBB
			if thenBB == mergeBB || (thenBB == loopExit && elseBB != loopExit) ||
				(falseBB < trueBB && falseBB != mergeBB && trueBB == mergeBB) {
				cond = cond.Negated()
				thenBB, elseBB = falseBB, trueBB
			} else if falseBB != mergeBB && trueBB != mergeBB && falseBB == cur+1 && trueBB > falseBB {
				// Standard Dalvik pattern: jump forward over 'then' block
				cond = cond.Negated()
				thenBB, elseBB = falseBB, trueBB
			}

			ifReg := &Region{
				Kind: RegIf,
				Cond: cond,
			}
			if thenBB != mergeBB && thenBB != stopBB {
				ifReg.Then = s.buildRegion(thenBB, mergeBB, loopHdr, loopExit)
			} else {
				ifReg.Then = &Region{Kind: RegSeq}
			}
			if elseBB != mergeBB && elseBB != stopBB {
				ifReg.Else = s.buildRegion(elseBB, mergeBB, loopHdr, loopExit)
			}
			seq.Items = append(seq.Items, ifReg)
			cur = mergeBB
			continue
		}

		// Straight-line / goto / return / throw block
		seq.Items = append(seq.Items, s.makeBlockRegion(cur))
		if len(bb.Succs) == 1 {
			next := bb.Succs[0]
			if next == loopHdr {
				// Natural back-edge to enclosing loop header (implicit at end of loop body)
				break
			}
			if next == loopExit {
				seq.Items = append(seq.Items, &Region{Kind: RegBreak})
				break
			}
			if len(s.loopStack) >= 2 {
				if jk, lbl, ok := s.matchOuterLoopJump(next, true); ok {
					seq.Items = append(seq.Items, &Region{Kind: jk, Label: lbl})
					break
				}
			}
			cur = next
		} else {
			break
		}
	}

	return seq
}

// mergeShortCircuit collapses chained single-If blocks sharing a true or false target
// into compound `&&` / `||` CondExprs.
func (s *structurer) mergeShortCircuit(startBB int, firstIf *Insn) (*CondExpr, int, int) {
	bb := s.m.Blocks[startBB]
	cond := &CondExpr{IfInsn: firstIf}
	tBB := bb.Succs[0]
	fBB := bb.Succs[1]

	// Try merging up to 6 chained conditions
	for iter := 0; iter < 6; iter++ {
		// Case 1: false branch is a pure condition block whose true target == tBB => (cond || next)
		if isPureIfBlock(s.m, fBB) && !s.visited[fBB] && len(s.m.Blocks[fBB].Preds) == 1 {
			nb := s.m.Blocks[fBB]
			nIf := lastLiveInsn(nb)
			if len(nb.Succs) == 2 && nb.Succs[0] == tBB {
				s.visited[fBB] = true
				cond = &CondExpr{
					IsCompound: true,
					LogicOp:    "||",
					Left:       cond,
					Right:      &CondExpr{IfInsn: nIf},
				}
				fBB = nb.Succs[1]
				continue
			}
			// False branch shares false target? (!cond && next) -> jump to fBB2 on false
			if len(nb.Succs) == 2 && nb.Succs[1] == tBB {
				s.visited[fBB] = true
				cond = &CondExpr{
					IsCompound: true,
					LogicOp:    "||",
					Left:       cond,
					Right:      &CondExpr{IfInsn: nIf, Negate: true},
				}
				fBB = nb.Succs[0]
				continue
			}
		}
		// Case 2: true branch is a pure condition block whose false target == fBB => (cond && next)
		if isPureIfBlock(s.m, tBB) && !s.visited[tBB] && len(s.m.Blocks[tBB].Preds) == 1 {
			nb := s.m.Blocks[tBB]
			nIf := lastLiveInsn(nb)
			if len(nb.Succs) == 2 && nb.Succs[1] == fBB {
				s.visited[tBB] = true
				cond = &CondExpr{
					IsCompound: true,
					LogicOp:    "&&",
					Left:       cond,
					Right:      &CondExpr{IfInsn: nIf},
				}
				tBB = nb.Succs[0]
				continue
			}
			// True branch shares false target on its true edge => (cond && !next)
			if len(nb.Succs) == 2 && nb.Succs[0] == fBB {
				s.visited[tBB] = true
				cond = &CondExpr{
					IsCompound: true,
					LogicOp:    "&&",
					Left:       cond,
					Right:      &CondExpr{IfInsn: nIf, Negate: true},
				}
				tBB = nb.Succs[1]
				continue
			}
		}
		break
	}
	return cond, tBB, fBB
}

func isPureIfBlock(m *MethodIR, bid int) bool {
	if bid < 0 || bid >= len(m.Blocks) {
		return false
	}
	bb := m.Blocks[bid]
	if bb.IsLoopHeader || bb.IsCatch {
		return false
	}
	liveCount := 0
	var last *Insn
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Op == OpPhi {
			continue
		}
		// Pure constants (like `const/16 v1, 20` right before `if-ge x, v1`) are inlined
		// into the branch condition and do not prevent short-circuit &&/|| merging.
		switch ins.Op {
		case OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstClass, OpConstNull:
			continue
		}
		liveCount++
		last = ins
	}
	return liveCount == 1 && last != nil && last.Op == OpIf
}

func (s *structurer) buildLoop(hdrID int, outerStop int) (*Region, int) {
	bodySet := s.m.CollectLoopBody(hdrID)
	hdr := s.m.Blocks[hdrID]

	// Find exit block(s) outside bodySet
	exitBB := outerStop
	var exits []int
	for bid := range bodySet {
		for _, sc := range s.m.Blocks[bid].Succs {
			if !bodySet[sc] {
				exits = append(exits, sc)
			}
		}
	}
	if len(exits) > 0 {
		sort.Ints(exits)
		exitBB = exits[0]
	}

	// Check for clean while-loop: header ends with OpIf where one succ exits the loop
	// and the other enters the loop body.
	last := lastLiveInsn(hdr)
	if last != nil && last.Op == OpIf && len(hdr.Succs) == 2 {
		tBB, fBB := hdr.Succs[0], hdr.Succs[1]
		tIn := bodySet[tBB]
		fIn := bodySet[fBB]
		if tIn != fIn {
			s.visited[hdrID] = true
			cond := &CondExpr{IfInsn: last}
			bodyStart := tBB
			if !tIn {
				cond = cond.Negated()
				bodyStart = fBB
				exitBB = tBB
			} else {
				exitBB = fBB
			}
			// If header's normal exit `exitBB` is a pure constant/PhiMove edge-split block (e.g. `found = -1; goto postLoop;`)
			// and another block inside the loop breaks directly to `postLoop`, hoist its constant PhiMoves before the loop
			// and use `postLoop` as the true loop exit so `break loop0;` targets `postLoop` cleanly!
			var preLoopExitBlk *Region
			if exitBB >= 0 && exitBB < len(s.m.Blocks) {
				ebb := s.m.Blocks[exitBB]
				if len(ebb.Preds) == 1 && ebb.Preds[0] == hdrID && len(ebb.Succs) == 1 {
					postExit := ebb.Succs[0]
					if !bodySet[postExit] && (hasInt(exits, postExit) || s.hasLoopDominatedPred(hdrID, postExit, exitBB)) {
						if constPMs, ok := s.extractPureLoopExitSplit(exitBB, bodySet); ok {
							s.visited[exitBB] = true
							if len(constPMs) > 0 {
								preLoopExitBlk = &Region{Kind: RegBlock, BlockID: exitBB, PhiMoves: constPMs}
							}
							exitBB = postExit
						}
					}
				}
			}

			// If header has instructions before the OpIf, prepend them inside an infinite loop
			// or emit them right before; for pure header conditions, emit clean `while (cond)`.
			hasHeaderSideEffects := countNonIfInsns(hdr) > 0
			if !hasHeaderSideEffects {
				loopReg := &Region{Kind: RegLoop, LoopKind: LoopWhile, Cond: cond}
				s.loopStack = append(s.loopStack, &loopFrame{hdrBB: hdrID, exitBB: exitBB, region: loopReg})
				loopReg.Body = s.buildRegion(bodyStart, hdrID, hdrID, exitBB)
				s.loopStack = s.loopStack[:len(s.loopStack)-1]
				if preLoopExitBlk != nil {
					return &Region{Kind: RegSeq, Items: []*Region{preLoopExitBlk, loopReg}}, exitBB
				}
				return loopReg, exitBB
			}
			// Header has statements before the exit condition (e.g. `while (true) { x = ...; if (!c) break; ... }`)
			loopReg := &Region{Kind: RegLoop, LoopKind: LoopInfinite}
			bodySeq := &Region{Kind: RegSeq}
			bodySeq.Items = append(bodySeq.Items, s.makeBlockRegion(hdrID))
			bodySeq.Items = append(bodySeq.Items, &Region{
				Kind: RegIf,
				Cond: cond.Negated(),
				Then: &Region{Kind: RegSeq, Items: []*Region{{Kind: RegBreak}}},
			})
			s.loopStack = append(s.loopStack, &loopFrame{hdrBB: hdrID, exitBB: exitBB, region: loopReg})
			rest := s.buildRegion(bodyStart, hdrID, hdrID, exitBB)
			s.loopStack = s.loopStack[:len(s.loopStack)-1]
			bodySeq.Items = append(bodySeq.Items, rest)
			loopReg.Body = bodySeq
			return loopReg, exitBB
		}
	}

	// Check for do-while loop: single back-edge block ends with OpIf jumping back to hdrID
	if len(hdr.LoopBackPred) == 1 {
		latchID := hdr.LoopBackPred[0]
		latch := s.m.Blocks[latchID]
		latchLast := lastLiveInsn(latch)
		if latchID != hdrID && latchLast != nil && latchLast.Op == OpIf && len(latch.Succs) == 2 {
			tBB, fBB := latch.Succs[0], latch.Succs[1]
			if tBB == hdrID || fBB == hdrID {
				cond := &CondExpr{IfInsn: latchLast}
				if fBB == hdrID {
					cond = cond.Negated()
					exitBB = tBB
				} else {
					exitBB = fBB
				}
				loopReg := &Region{Kind: RegLoop, LoopKind: LoopDoWhile, Cond: cond}
				s.loopStack = append(s.loopStack, &loopFrame{hdrBB: hdrID, exitBB: exitBB, region: loopReg})
				bodyReg := s.buildRegion(hdrID, latchID, hdrID, exitBB)
				s.loopStack = s.loopStack[:len(s.loopStack)-1]
				if !s.visited[latchID] {
					s.visited[latchID] = true
					bodyReg.Items = append(bodyReg.Items, s.makeBlockRegion(latchID))
				}
				loopReg.Body = bodyReg
				return loopReg, exitBB
			}
		}
	}

	// General loop fallback: while (true) { ... }
	loopReg := &Region{Kind: RegLoop, LoopKind: LoopInfinite}
	s.loopStack = append(s.loopStack, &loopFrame{hdrBB: hdrID, exitBB: exitBB, region: loopReg})
	loopReg.Body = s.buildRegion(hdrID, exitBB, hdrID, exitBB)
	s.loopStack = s.loopStack[:len(s.loopStack)-1]
	return loopReg, exitBB
}

func (s *structurer) buildSwitch(swBB int, swInsn *Insn, outerStop, loopHdr, loopExit int) (*Region, int) {
	bb := s.m.Blocks[swBB]
	// Group case keys by target block ID
	targetKeys := make(map[int][]int32)
	var targetOrder []int
	for _, sc := range swInsn.Switch {
		if bid, ok := s.m.BlockAtPC(sc.Target); ok {
			if _, exists := targetKeys[bid]; !exists {
				targetOrder = append(targetOrder, bid)
			}
			targetKeys[bid] = append(targetKeys[bid], sc.Key)
		}
	}
	// Default target is the fallthrough block (swBB + 1) if present
	defaultBB := -1
	if swBB+1 < len(s.m.Blocks) {
		for _, sc := range bb.Succs {
			if sc == swBB+1 {
				defaultBB = sc
				break
			}
		}
	}

	// Find common merge block after switch cases
	mergeBB := outerStop
	allTargets := append([]int(nil), targetOrder...)
	if defaultBB >= 0 {
		allTargets = append(allTargets, defaultBB)
	}
	if len(allTargets) >= 2 {
		if mp := s.findMultiMerge(allTargets, outerStop); mp >= 0 {
			mergeBB = mp
		}
	}

	// Track all switch case target blocks so fallthrough between cases stops cleanly at the next case!
	savedTargets := s.switchTargets
	targetSet := make(map[int]bool, len(allTargets))
	for _, tb := range allTargets {
		if tb != mergeBB {
			targetSet[tb] = true
		}
	}
	s.switchTargets = targetSet
	defer func() {
		s.switchTargets = savedTargets
	}()

	swReg := &Region{
		Kind:      RegSwitch,
		SwitchVar: swInsn.Args[0],
	}
	for i, tbid := range targetOrder {
		if tbid == mergeBB {
			continue
		}
		caseBody := s.buildRegion(tbid, mergeBB, loopHdr, mergeBB)
		nextTarget := -1
		if i+1 < len(targetOrder) {
			nextTarget = targetOrder[i+1]
		} else if defaultBB >= 0 && defaultBB != mergeBB {
			nextTarget = defaultBB
		}
		fallthroughNext := false
		if nextTarget >= 0 {
			if lastBid := lastBlockIDInRegion(caseBody); lastBid >= 0 {
				lbb := s.m.Blocks[lastBid]
				if len(lbb.Succs) == 1 && lbb.Succs[0] == nextTarget {
					fallthroughNext = true
				}
			}
		}
		swReg.Cases = append(swReg.Cases, SwitchBranch{
			Keys:        targetKeys[tbid],
			Fallthrough: fallthroughNext,
			Body:        caseBody,
		})
	}
	if defaultBB >= 0 && defaultBB != mergeBB && !s.visited[defaultBB] {
		defBody := s.buildRegion(defaultBB, mergeBB, loopHdr, mergeBB)
		if !isEmptyRegion(defBody) {
			swReg.Cases = append(swReg.Cases, SwitchBranch{
				IsDefault: true,
				Body:      defBody,
			})
		}
	}
	return swReg, mergeBB
}

func lastBlockIDInRegion(r *Region) int {
	if r == nil {
		return -1
	}
	switch r.Kind {
	case RegBlock:
		return r.BlockID
	case RegSeq:
		for i := len(r.Items) - 1; i >= 0; i-- {
			if id := lastBlockIDInRegion(r.Items[i]); id >= 0 {
				return id
			}
		}
	}
	return -1
}

func (s *structurer) buildTryCatch(startBB int, tg TryGroup, outerStop, loopHdr, loopExit int) (*Region, int) {
	// Collect all blocks covered by this TryGroup
	tryEndBB := outerStop
	for i := startBB; i < len(s.m.Blocks); i++ {
		if s.m.Blocks[i].StartPC >= tg.EndPC {
			tryEndBB = i
			break
		}
	}

	// Helper to unwrap empty move-exception trampolines jumping to a shared multi-catch body
	resolveCatchTarget := func(bid int) (effBid int, exVar int32) {
		bb := s.m.Blocks[bid]
		ex := findCatchExceptionVar(bb)
		if len(bb.Succs) == 1 {
			onlyMoveEx := true
			for _, ins := range bb.Insns {
				if ins.Dead || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpGoto || ins.Op == OpMoveException {
					continue
				}
				onlyMoveEx = false
				break
			}
			if onlyMoveEx {
				sbb := s.m.Blocks[bb.Succs[0]]
				for _, ins := range sbb.Insns {
					if !ins.Dead && ins.Op == OpPhi && ins.HasDst {
						for _, a := range ins.Args {
							if a.SSA == ex {
								return bb.Succs[0], ins.Dst.SSA
							}
						}
					}
				}
				return bb.Succs[0], ex
			}
		}
		return bid, ex
	}

	// Find merge point after try & deduplicated effective catch handlers
	var handlerBBs []int
	seenEff := make(map[int]bool, len(tg.Handlers)+1)
	for _, h := range tg.Handlers {
		eff, _ := resolveCatchTarget(h.BlockID)
		if !seenEff[eff] {
			seenEff[eff] = true
			handlerBBs = append(handlerBBs, eff)
		}
	}
	if tg.CatchAllBB >= 0 && !seenEff[tg.CatchAllBB] {
		seenEff[tg.CatchAllBB] = true
		handlerBBs = append(handlerBBs, tg.CatchAllBB)
	}

	// Determine where normal try flow exits to
	tryExit := tryEndBB
	if tryEndBB < 0 || (tryEndBB < len(s.m.Blocks) && (s.m.Blocks[tryEndBB].IsCatch || len(s.m.Blocks[tryEndBB].Preds) == 0)) {
		// Look at normal successor of blocks inside this TryGroup that leaves tg.ID
		searchEnd := len(s.m.Blocks)
		if tryEndBB >= 0 && tryEndBB < searchEnd {
			searchEnd = tryEndBB
		}
		for i := searchEnd - 1; i >= startBB; i-- {
			if !hasIntSlice(s.m.Blocks[i].TryIDs, tg.ID) {
				continue
			}
			for _, sc := range s.m.Blocks[i].Succs {
				if !s.m.Blocks[sc].IsCatch && !hasIntSlice(s.m.Blocks[sc].TryIDs, tg.ID) {
					tryExit = sc
					break
				}
			}
			if tryExit != tryEndBB {
				break
			}
		}
	}

	if tg.CatchAllBB >= 0 {
		if s.activeCatchAll == nil {
			s.activeCatchAll = make(map[int]bool, 4)
		}
		wasActive := s.activeCatchAll[tg.CatchAllBB]
		s.activeCatchAll[tg.CatchAllBB] = true
		defer func() {
			s.activeCatchAll[tg.CatchAllBB] = wasActive
		}()
	}

	tryBody := s.buildRegion(startBB, tryExit, loopHdr, loopExit)

	// Find post-try-catch merge point (never pick a throw-only catch block as mergeBB!)
	mergeBB := outerStop
	if tryExit >= 0 && tryExit < len(s.m.Blocks) && !s.m.Blocks[tryExit].IsCatch {
		mergeBB = tryExit
	} else if len(handlerBBs) >= 2 {
		if mp := s.findMultiMerge(handlerBBs, outerStop); mp >= 0 {
			if last := lastLiveInsn(s.m.Blocks[mp]); last == nil || last.Op != OpThrow {
				mergeBB = mp
			}
		}
	}

	tcReg := &Region{
		Kind:    RegTryCatch,
		TryBody: tryBody,
	}

	seenHandler := make(map[int]int) // effective BlockID -> index in tcReg.Catches
	for _, h := range tg.Handlers {
		effBid, exVar := resolveCatchTarget(h.BlockID)
		if effBid != h.BlockID {
			s.visited[h.BlockID] = true
		}
		if idx, exists := seenHandler[effBid]; exists {
			if h.TypeDesc != "" && h.TypeDesc != tcReg.Catches[idx].TypeDesc {
				tcReg.Catches[idx].ExtraTypes = append(tcReg.Catches[idx].ExtraTypes, h.TypeDesc)
			}
			continue
		}
		cBody := s.buildRegion(effBid, mergeBB, loopHdr, loopExit)
		seenHandler[effBid] = len(tcReg.Catches)
		tcReg.Catches = append(tcReg.Catches, CatchBranch{
			TypeDesc: h.TypeDesc,
			ExVar:    exVar,
			Body:     cBody,
		})
	}
	if tg.CatchAllBB >= 0 {
		effBid, exVar := resolveCatchTarget(tg.CatchAllBB)
		if effBid != tg.CatchAllBB {
			s.visited[tg.CatchAllBB] = true
		}
		if _, exists := seenHandler[effBid]; !exists {
			seenHandler[effBid] = len(tcReg.Catches)
			cBody := s.buildRegion(effBid, mergeBB, loopHdr, loopExit)
			tcReg.Catches = append(tcReg.Catches, CatchBranch{
				TypeDesc: "",
				ExVar:    exVar,
				Body:     cBody,
			})
		}
	}
	return tcReg, mergeBB
}

func findCatchExceptionVar(bb *BasicBlock) int32 {
	for _, ins := range bb.Insns {
		if !ins.Dead && ins.Op == OpMoveException && ins.HasDst {
			return ins.Dst.SSA
		}
	}
	return 0
}

func (s *structurer) makeBlockRegion(bid int) *Region {
	var pm []PhiMove
	if s.phiMoves != nil && bid >= 0 && bid < len(s.phiMoves) {
		pm = s.phiMoves[bid]
	}
	return &Region{
		Kind:     RegBlock,
		BlockID:  bid,
		PhiMoves: pm,
	}
}

// findMergePoint finds the closest post-dominator / merge block reachable from both b1 and b2.
func (s *structurer) findMergePoint(b1, b2, stopBB, loopHdr, loopExit int) int {
	if b1 == b2 {
		return b1
	}
	n := len(s.m.Blocks)
	reach1 := s.reachableWithin(b1, stopBB, loopHdr, loopExit)
	if b2 >= 0 && b2 < n && reach1[b2] {
		return b2
	}
	reach2 := s.reachableWithin(b2, stopBB, loopHdr, loopExit)
	if b1 >= 0 && b1 < n && reach2[b1] {
		return b1
	}
	// BFS from b1 to find nearest node also in reach2
	best := stopBB
	queue := make([]int, 1, 16)
	queue[0] = b1
	seen := make([]bool, n)
	if b1 >= 0 && b1 < n {
		seen[b1] = true
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		if u == stopBB || u == loopExit {
			continue
		}
		if reach2[u] {
			best = u
			break
		}
		for _, v := range s.m.Blocks[u].Succs {
			if !seen[v] && v != loopHdr {
				seen[v] = true
				queue = append(queue, v)
			}
		}
	}
	return best
}

func (s *structurer) findMultiMerge(starts []int, stopBB int) int {
	n := len(s.m.Blocks)
	counts := make([]int, n)
	for _, st := range starts {
		r := s.reachableWithin(st, stopBB, -1, -1)
		for bid := 0; bid < n; bid++ {
			if r[bid] && bid != st {
				counts[bid]++
			}
		}
	}
	best := -1
	bestCnt := 1
	for bid, c := range counts {
		if c > bestCnt {
			best = bid
			bestCnt = c
		}
	}
	return best
}

func (s *structurer) reachableWithin(start, stopBB, loopHdr, loopExit int) []bool {
	n := len(s.m.Blocks)
	res := make([]bool, n)
	if start < 0 || start >= n {
		return res
	}
	stack := make([]int, 1, 16)
	stack[0] = start
	for len(stack) > 0 {
		u := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if res[u] {
			continue
		}
		res[u] = true
		if u == stopBB || u == loopExit {
			continue
		}
		for _, v := range s.m.Blocks[u].Succs {
			if !res[v] && v != loopHdr {
				stack = append(stack, v)
			}
		}
	}
	return res
}

func lastLiveInsn(bb *BasicBlock) *Insn {
	for i := len(bb.Insns) - 1; i >= 0; i-- {
		if !bb.Insns[i].Dead {
			return bb.Insns[i]
		}
	}
	return nil
}

func countNonIfInsns(bb *BasicBlock) int {
	cnt := 0
	for _, ins := range bb.Insns {
		if ins.Dead || ins.Op == OpPhi || ins.Op == OpIf || ins.Op == OpGoto {
			continue
		}
		cnt++
	}
	return cnt
}

func isEmptyRegion(r *Region) bool {
	if r == nil {
		return true
	}
	switch r.Kind {
	case RegSeq:
		for _, it := range r.Items {
			if !isEmptyRegion(it) {
				return false
			}
		}
		return true
	case RegBlock:
		return false
	default:
		return false
	}
}

func simplifyRegion(r *Region) *Region {
	if r == nil {
		return nil
	}
	if r.Kind == RegSeq {
		var flat []*Region
		for _, it := range r.Items {
			it = simplifyRegion(it)
			if it == nil {
				continue
			}
			if it.Kind == RegSeq {
				flat = append(flat, it.Items...)
			} else {
				flat = append(flat, it)
			}
		}
		r.Items = flat
	}
	if r.Then != nil {
		r.Then = simplifyRegion(r.Then)
	}
	if r.Else != nil {
		r.Else = simplifyRegion(r.Else)
	}
	if r.Body != nil {
		r.Body = simplifyRegion(r.Body)
	}
	if r.TryBody != nil {
		r.TryBody = simplifyRegion(r.TryBody)
	}
	for i := range r.Catches {
		r.Catches[i].Body = simplifyRegion(r.Catches[i].Body)
	}
	for i := range r.Cases {
		r.Cases[i].Body = simplifyRegion(r.Cases[i].Body)
	}

	// 1. Fold `while (true) { [empty blocks...] if (cond) { break; } rest... }` into `while (!cond) { rest... }`
	if r.Kind == RegLoop && r.LoopKind == LoopInfinite && r.Body != nil && r.Body.Kind == RegSeq {
		if idx, brkCond := findLeadingBreakIf(r.Body.Items); idx >= 0 {
			r.LoopKind = LoopWhile
			r.Cond = brkCond.Negated()
			r.Body.Items = r.Body.Items[idx+1:]
		}
	}

	// 2. Strip redundant trailing `continue;` at the end of a loop body
	if r.Kind == RegLoop && r.Body != nil {
		stripTrailingContinue(r.Body)
	}

	return r
}

func stripTrailingContinue(body *Region) {
	if body == nil || body.Kind != RegSeq {
		return
	}
	for len(body.Items) > 0 {
		last := body.Items[len(body.Items)-1]
		if last.Kind == RegContinue {
			body.Items = body.Items[:len(body.Items)-1]
			continue
		}
		if last.Kind == RegSeq && len(last.Items) == 0 {
			body.Items = body.Items[:len(body.Items)-1]
			continue
		}
		break
	}
}

func findLeadingBreakIf(items []*Region) (int, *CondExpr) {
	if len(items) > 0 && items[0].Kind == RegIf && items[0].Else == nil && isSingleBreak(items[0].Then) {
		return 0, items[0].Cond
	}
	return -1, nil
}

func isSingleBreak(r *Region) bool {
	if r == nil {
		return false
	}
	if r.Kind == RegBreak {
		return true
	}
	if r.Kind == RegSeq && len(r.Items) == 1 && r.Items[0].Kind == RegBreak {
		return true
	}
	return false
}
