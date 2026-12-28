package ir

import (
	"math"
	"sort"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// BuildCFG translates decoded Dalvik instructions into BasicBlocks, computes
// edges, immediate dominators, dominance frontiers, and natural loops.
func BuildCFG(m *MethodIR, insns []dex.DecodedInsn) {
	if len(insns) == 0 {
		return
	}

	// 1. Identify all basic block leader PCs using a compact slice indexed by PC when small.
	maxPC := insns[len(insns)-1].PC + uint32(insns[len(insns)-1].Size) + 1
	var leaderBits []bool
	var leaderMap map[uint32]bool
	if maxPC <= 4096 {
		leaderBits = make([]bool, maxPC+1)
	} else {
		leaderMap = make(map[uint32]bool, len(insns)/3+4)
	}
	markLeader := func(pc uint32) {
		if leaderBits != nil {
			if int(pc) < len(leaderBits) {
				leaderBits[pc] = true
			}
		} else {
			leaderMap[pc] = true
		}
	}
	isLeader := func(pc uint32) bool {
		if leaderBits != nil {
			return int(pc) < len(leaderBits) && leaderBits[pc]
		}
		return leaderMap[pc]
	}

	markLeader(insns[0].PC)

	// Lazy maps — only allocated if method actually contains switches or tries!
	var switchTables map[uint32][]dex.SwitchCase

	for i, di := range insns {
		nextPC := di.PC + uint32(di.Size)
		switch di.Op {
		case 0x28, 0x29, 0x2a: // goto*
			if di.Target >= 0 {
				markLeader(uint32(di.Target))
			}
			if i+1 < len(insns) {
				markLeader(nextPC)
			}
		case 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, // if-**
			0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d: // if-*z
			if di.Target >= 0 {
				markLeader(uint32(di.Target))
			}
			if i+1 < len(insns) {
				markLeader(nextPC)
			}
		case 0x2b, 0x2c: // packed-switch, sparse-switch
			if di.Target >= 0 {
				cases := m.Dex.ReadSwitchPayload(m.Code, di.PC, uint32(di.Target))
				if switchTables == nil {
					switchTables = make(map[uint32][]dex.SwitchCase, 2)
				}
				switchTables[di.PC] = cases
				for _, c := range cases {
					markLeader(c.Target)
				}
			}
			if i+1 < len(insns) {
				markLeader(nextPC)
			}
		case 0x0e, 0x0f, 0x10, 0x11, 0x1d, 0x27: // return*, monitor-enter, throw
			if i+1 < len(insns) {
				markLeader(nextPC)
			}
		}
	}

	// Try/catch boundaries are also block leaders (lazy allocation when tries exist).
	var catchBlockTypes map[uint32]string
	var isCatchPC map[uint32]bool
	if len(m.Code.Tries) > 0 {
		catchBlockTypes = make(map[uint32]string, len(m.Code.Tries)*2)
		isCatchPC = make(map[uint32]bool, len(m.Code.Tries)*2)
		for _, tr := range m.Code.Tries {
			markLeader(tr.StartAddr)
			markLeader(tr.StartAddr + uint32(tr.InsnCount))
			for _, h := range tr.Handlers {
				markLeader(h.Addr)
				isCatchPC[h.Addr] = true
				if _, exists := catchBlockTypes[h.Addr]; !exists {
					catchBlockTypes[h.Addr] = h.TypeDesc
				}
			}
			if tr.CatchAllAt >= 0 {
				addr := uint32(tr.CatchAllAt)
				markLeader(addr)
				isCatchPC[addr] = true
			}
		}
	}

	// 2. Pre-size slabs once for the whole method (zero per-instruction/per-block heap allocs!)
	m.insnSlab = make([]Insn, 0, len(insns)+4)
	m.blkSlab = make([]BasicBlock, 0, len(insns)/3+4)
	m.Blocks = make([]*BasicBlock, 0, len(insns)/3+4)
	if maxPC <= 4096 {
		m.pcToBlkArr = make([]int32, maxPC+1)
	} else {
		m.pcToBlkMap = make(map[uint32]int, len(insns)/3+4)
	}
	var insnSlabBase *Insn
	var cur *BasicBlock
	var lastPendingResult *Insn

	for _, di := range insns {
		if cur == nil || isLeader(di.PC) {
			id := len(m.blkSlab)
			m.blkSlab = append(m.blkSlab, BasicBlock{
				ID:        id,
				StartPC:   di.PC,
				IDom:      -1,
				TryStart:  -1,
				IsCatch:   isCatchPC != nil && isCatchPC[di.PC],
				CatchType: catchBlockTypes[di.PC],
			})
			bb := &m.blkSlab[id]
			m.Blocks = append(m.Blocks, bb)
			m.SetBlockAtPC(di.PC, id)
			cur = bb
			lastPendingResult = nil
		}
		cur.EndPC = di.PC + uint32(di.Size)

		// Fold move-result* directly into the preceding invoke / filled-new-array!
		if di.Op == 0x0a || di.Op == 0x0b || di.Op == 0x0c {
			if lastPendingResult != nil {
				lastPendingResult.HasDst = true
				resType := TUnknown
				if lastPendingResult.Op == OpInvoke && lastPendingResult.MethodRef.ReturnType != "" {
					resType = TypeFromDesc(lastPendingResult.MethodRef.ReturnType)
				} else if lastPendingResult.Op == OpFilledNewArray {
					resType = lastPendingResult.TypeRef
				} else if di.Op == 0x0b {
					resType = TLong
				}
				lastPendingResult.Dst = VarRef{Reg: di.A, Type: resType}
				lastPendingResult = nil
				continue
			}
		}
		lastPendingResult = nil

		irInsn := translateInsn(m, di, switchTables)
		if irInsn == nil {
			continue
		}
		if insnSlabBase == nil && len(m.insnSlab) > 0 {
			insnSlabBase = &m.insnSlab[0]
		}
		cur.Insns = append(cur.Insns, irInsn)
		if irInsn.Op == OpInvoke || irInsn.Op == OpFilledNewArray {
			lastPendingResult = irInsn
		}
	}
	// Fix block pointers in case blkSlab grew during append
	for i := range m.blkSlab {
		m.Blocks[i] = &m.blkSlab[i]
	}
	// Fix insn pointers only if insnSlab reallocated (rare, since pre-sized to len(insns)+4)
	if len(m.insnSlab) > 0 && &m.insnSlab[0] != insnSlabBase {
		idx := 0
		for _, bb := range m.Blocks {
			for j := range bb.Insns {
				bb.Insns[j] = &m.insnSlab[idx]
				if len(bb.Insns[j].Args) > 0 && len(bb.Insns[j].Args) <= len(bb.Insns[j].inlineArgs) {
					bb.Insns[j].Args = bb.Insns[j].inlineArgs[:len(bb.Insns[j].Args)]
				}
				idx++
			}
		}
	}

	// 3. Build CFG edges.
	addEdge := func(from, to int) {
		if from < 0 || from >= len(m.Blocks) || to < 0 || to >= len(m.Blocks) {
			return
		}
		fb := m.Blocks[from]
		for _, s := range fb.Succs {
			if s == to {
				return
			}
		}
		fb.Succs = append(fb.Succs, to)
		m.Blocks[to].Preds = append(m.Blocks[to].Preds, from)
	}

	// Also build TryGroups mapping blocks to handlers.
	for idx, tr := range m.Code.Tries {
		tg := TryGroup{
			ID:         idx,
			StartPC:    tr.StartAddr,
			EndPC:      tr.StartAddr + uint32(tr.InsnCount),
			CatchAllBB: -1,
		}
		for _, h := range tr.Handlers {
			if bid, ok := m.BlockAtPC(h.Addr); ok {
				tg.Handlers = append(tg.Handlers, CatchLink{TypeDesc: h.TypeDesc, BlockID: bid})
			}
		}
		if tr.CatchAllAt >= 0 {
			if bid, ok := m.BlockAtPC(uint32(tr.CatchAllAt)); ok {
				tg.CatchAllBB = bid
			}
		}
		m.TryGroups = append(m.TryGroups, tg)
	}

	for i, bb := range m.Blocks {
		// Control flow at end of block
		if len(bb.Insns) == 0 {
			if i+1 < len(m.Blocks) {
				addEdge(i, i+1)
			}
			continue
		}
		last := bb.Insns[len(bb.Insns)-1]
		switch last.Op {
		case OpGoto:
			if targetBB, ok := m.BlockAtPC(uint32(last.IntLit)); ok {
				addEdge(i, targetBB)
			}
		case OpIf:
			// [0] = true target, [1] = false fallthrough
			if targetBB, ok := m.BlockAtPC(uint32(last.IntLit)); ok {
				addEdge(i, targetBB)
			}
			if i+1 < len(m.Blocks) {
				addEdge(i, i+1)
			}
		case OpSwitch:
			for _, sc := range last.Switch {
				if targetBB, ok := m.BlockAtPC(sc.Target); ok {
					addEdge(i, targetBB)
				}
			}
			if i+1 < len(m.Blocks) {
				addEdge(i, i+1)
			}
		case OpReturn, OpThrow:
			// No normal outgoing edges
		default:
			if i+1 < len(m.Blocks) {
				addEdge(i, i+1)
			}
		}
	}

	// Merge adjacent/sibling TryGroups split by d8/R8 around non-throwing branches/consts
	if len(m.TryGroups) > 0 {
		assignLogicalTryGroups(m)
	}

	// Add synthetic exception edges from try blocks to their catch blocks for dominator/SSA reachability
	// (kept in a separate check or added when catch blocks have no normal preds).
	// For SSA & dominators, we connect each try block's catch handlers if they are reachable from try blocks.
	// Wait: keeping normal Succs clean is much better for structuring! Instead, during dominator/SSA we
	// include exception edges implicitly when computing reachability and dominance.
	computeDominators(m)
	detectLoops(m)
}

// assignLogicalTryGroups coalesces DEX try_items that d8/R8 split across non-throwing
// instructions (or non-contiguous branches) when they share identical catch handlers,
// assigning per-block logical TryGroup membership without accidentally covering catch blocks.
func assignLogicalTryGroups(m *MethodIR) {
	// 1. Deduplicate identical handler sets into canonical TryGroups
	canonical := make([]TryGroup, 0, len(m.TryGroups))
	oldToNew := make([]int, len(m.TryGroups))
	for i, tg := range m.TryGroups {
		found := -1
		for j := range canonical {
			if sameTryHandlers(canonical[j], tg) {
				found = j
				break
			}
		}
		if found >= 0 {
			oldToNew[i] = found
			if tg.StartPC < canonical[found].StartPC {
				canonical[found].StartPC = tg.StartPC
			}
			if tg.EndPC > canonical[found].EndPC {
				canonical[found].EndPC = tg.EndPC
			}
		} else {
			id := len(canonical)
			tg.ID = id
			canonical = append(canonical, tg)
			oldToNew[i] = id
		}
	}

	// 2. Assign per-block membership from original (non-overlapping) DEX ranges mapped to canonical IDs
	for _, bb := range m.Blocks {
		bb.TryStart = -1
		bb.TryIDs = nil
		if bb.IsCatch {
			continue
		}
		for origIdx, origTG := range m.TryGroups {
			if bb.StartPC >= origTG.StartPC && bb.StartPC < origTG.EndPC {
				cid := oldToNew[origIdx]
				if bb.TryStart == -1 {
					bb.TryStart = cid
				}
				if !hasIntSlice(bb.TryIDs, cid) {
					bb.TryIDs = append(bb.TryIDs, cid)
				}
			}
		}
	}
	m.TryGroups = canonical

	// 3. Pull canonical TryGroup membership backward across pure non-throwing branch blocks
	// whose successors are ALL already inside the same canonical TryGroup (never crossing monitor-enter!)
	for changed := true; changed; {
		changed = false
		for _, bb := range m.Blocks {
			if bb.IsCatch || bb.TryStart >= 0 || len(bb.Succs) == 0 || blockHasMonitorEnter(bb) {
				continue
			}
			if !isNonThrowingBranchBlock(bb) {
				continue
			}
			commonID := -1
			allMatch := true
			for _, sc := range bb.Succs {
				sbb := m.Blocks[sc]
				if sbb.TryStart < 0 {
					allMatch = false
					break
				}
				if commonID == -1 {
					commonID = sbb.TryStart
				} else if sbb.TryStart != commonID {
					allMatch = false
					break
				}
			}
			if allMatch && commonID >= 0 {
				bb.TryStart = commonID
				bb.TryIDs = append(bb.TryIDs, commonID)
				if bb.StartPC < m.TryGroups[commonID].StartPC {
					m.TryGroups[commonID].StartPC = bb.StartPC
				}
				changed = true
			}
		}
	}
}

func hasIntSlice(s []int, target int) bool {
	for _, v := range s {
		if v == target {
			return true
		}
	}
	return false
}

func sameTryHandlers(a, b TryGroup) bool {
	if a.CatchAllBB != b.CatchAllBB || len(a.Handlers) != len(b.Handlers) {
		return false
	}
	for i := range a.Handlers {
		if a.Handlers[i] != b.Handlers[i] {
			return false
		}
	}
	return true
}

func blockHasMonitorEnter(bb *BasicBlock) bool {
	for _, ins := range bb.Insns {
		if !ins.Dead && ins.Op == OpMonitorEnter {
			return true
		}
	}
	return false
}

func isNonThrowingBranchBlock(bb *BasicBlock) bool {
	hasBranch := false
	for _, ins := range bb.Insns {
		if ins.Dead {
			continue
		}
		switch ins.Op {
		case OpNop, OpMove, OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstNull, OpCmp:
		case OpIf, OpGoto:
			hasBranch = true
		default:
			return false
		}
	}
	return hasBranch
}

// computeDominators runs Cooper-Harvey-Kennedy iterative dominators and computes
// dominator trees and dominance frontiers.
func computeDominators(m *MethodIR) {
	n := len(m.Blocks)
	for _, bb := range m.Blocks {
		bb.IDom = -1
		bb.DomChildren = bb.DomChildren[:0]
		bb.DomFrontier = bb.DomFrontier[:0]
	}
	if n <= 1 {
		return
	}

	// Only allocate exception edge tables when TryGroups exist (95%+ of methods have none!)
	hasTries := len(m.TryGroups) > 0
	var excSuccs, excPreds [][]int
	if hasTries {
		excSuccs = make([][]int, n)
		excPreds = make([][]int, n)
		for _, bb := range m.Blocks {
			if len(bb.TryIDs) == 0 {
				continue
			}
			seen := make([]bool, n)
			for _, tid := range bb.TryIDs {
				tg := m.TryGroups[tid]
				for _, h := range tg.Handlers {
					if !seen[h.BlockID] {
						seen[h.BlockID] = true
						excSuccs[bb.ID] = append(excSuccs[bb.ID], h.BlockID)
						excPreds[h.BlockID] = append(excPreds[h.BlockID], bb.ID)
					}
				}
				if tg.CatchAllBB >= 0 && !seen[tg.CatchAllBB] {
					seen[tg.CatchAllBB] = true
					excSuccs[bb.ID] = append(excSuccs[bb.ID], tg.CatchAllBB)
					excPreds[tg.CatchAllBB] = append(excPreds[tg.CatchAllBB], bb.ID)
				}
			}
		}
	}

	visited := make([]bool, n)
	postOrder := make([]int, 0, n)
	var dfs func(u int)
	dfs = func(u int) {
		visited[u] = true
		for _, v := range m.Blocks[u].Succs {
			if !visited[v] {
				dfs(v)
			}
		}
		if hasTries {
			for _, v := range excSuccs[u] {
				if !visited[v] {
					dfs(v)
				}
			}
		}
		postOrder = append(postOrder, u)
	}
	dfs(0)

	// RPO index (0 = entry)
	rpo := make([]int, len(postOrder))
	rpoIdx := make([]int, n)
	for i := range rpoIdx {
		rpoIdx[i] = -1
	}
	for i := range postOrder {
		b := postOrder[len(postOrder)-1-i]
		rpo[i] = b
		rpoIdx[b] = i
	}

	idom := make([]int, n)
	for i := range idom {
		idom[i] = -1
	}
	idom[0] = 0

	intersect := func(b1, b2 int) int {
		f1, f2 := b1, b2
		for f1 != f2 {
			for rpoIdx[f1] > rpoIdx[f2] {
				f1 = idom[f1]
			}
			for rpoIdx[f2] > rpoIdx[f1] {
				f2 = idom[f2]
			}
		}
		return f1
	}

	allPreds := func(b int) []int {
		if !hasTries || len(excPreds[b]) == 0 {
			return m.Blocks[b].Preds
		}
		res := make([]int, 0, len(m.Blocks[b].Preds)+len(excPreds[b]))
		res = append(res, m.Blocks[b].Preds...)
		res = append(res, excPreds[b]...)
		return res
	}

	changed := true
	for changed {
		changed = false
		for _, b := range rpo {
			if b == 0 {
				continue
			}
			newIDom := -1
			for _, p := range allPreds(b) {
				if rpoIdx[p] < 0 || idom[p] < 0 {
					continue
				}
				if newIDom == -1 {
					newIDom = p
				} else {
					newIDom = intersect(p, newIDom)
				}
			}
			if newIDom != -1 && idom[b] != newIDom {
				idom[b] = newIDom
				changed = true
			}
		}
	}

	for i, bb := range m.Blocks {
		if i == 0 {
			bb.IDom = -1
		} else {
			bb.IDom = idom[i]
			if idom[i] >= 0 && idom[i] != i {
				m.Blocks[idom[i]].DomChildren = append(m.Blocks[idom[i]].DomChildren, i)
			}
		}
	}

	// Dominance frontiers
	for _, b := range rpo {
		preds := allPreds(b)
		if len(preds) < 2 {
			continue
		}
		for _, p := range preds {
			if rpoIdx[p] < 0 {
				continue
			}
			runner := p
			for runner != -1 && runner != idom[b] {
				addUnique(&m.Blocks[runner].DomFrontier, b)
				if runner == 0 {
					break
				}
				runner = idom[runner]
			}
		}
	}
}

// Dominates returns true if block a dominates block b.
func (m *MethodIR) Dominates(a, b int) bool {
	if a == b {
		return true
	}
	cur := b
	steps := 0
	for cur >= 0 && steps <= len(m.Blocks) {
		if cur == a {
			return true
		}
		next := m.Blocks[cur].IDom
		if next == cur {
			break
		}
		cur = next
		steps++
	}
	return false
}

func detectLoops(m *MethodIR) {
	for _, bb := range m.Blocks {
		bb.IsLoopHeader = false
		bb.LoopBackPred = bb.LoopBackPred[:0]
	}
	for _, bb := range m.Blocks {
		for _, s := range bb.Succs {
			if m.Dominates(s, bb.ID) {
				hdr := m.Blocks[s]
				hdr.IsLoopHeader = true
				addUnique(&hdr.LoopBackPred, bb.ID)
			}
		}
	}
}

func addUnique(sl *[]int, v int) {
	for _, x := range *sl {
		if x == v {
			return
		}
	}
	*sl = append(*sl, v)
}

// CollectLoopBody finds all block IDs in the natural loop of header h.
func (m *MethodIR) CollectLoopBody(h int) map[int]bool {
	body := map[int]bool{h: true}
	hdr := m.Blocks[h]
	work := append([]int(nil), hdr.LoopBackPred...)
	for len(work) > 0 {
		n := work[len(work)-1]
		work = work[:len(work)-1]
		if !body[n] {
			body[n] = true
			for _, p := range m.Blocks[n].Preds {
				if !body[p] {
					work = append(work, p)
				}
			}
		}
	}
	return body
}

// SortedIntKeys returns sorted keys of a map[int]bool.
func SortedIntKeys(mp map[int]bool) []int {
	res := make([]int, 0, len(mp))
	for k := range mp {
		res = append(res, k)
	}
	sort.Ints(res)
	return res
}

// BitsToFloat32 / BitsToFloat64 helpers used in type inference.
func BitsToFloat32(bits int64) float64 {
	return float64(math.Float32frombits(uint32(bits)))
}

func BitsToFloat64(bits int64) float64 {
	return math.Float64frombits(uint64(bits))
}
