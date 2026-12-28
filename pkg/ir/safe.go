package ir

import (
	"bytes"
	"fmt"
)

// ensureCompleteRegion verifies after CFG structuring that no reachable basic block
// containing visible instructions was silently dropped (e.g. in irreducible multi-entry
// loops or obfuscated control-flow flattening). Any missed reachable blocks are
// structured and appended cleanly so decompilation never loses code.
func (s *structurer) ensureCompleteRegion(root *Region) *Region {
	n := len(s.m.Blocks)
	if n == 0 {
		return root
	}
	// Fast path (zero allocations): if every non-empty block is already visited, nothing was missed!
	hasUnvisited := false
	for bid := 0; bid < n; bid++ {
		if !s.visited[bid] && !s.emittedInline[bid] && blockHasVisibleInsns(s.m.Blocks[bid]) {
			hasUnvisited = true
			break
		}
	}
	if !hasUnvisited {
		return root
	}

	// Compute reachability from entry 0 + reachable try handlers
	reach := make([]bool, n)
	queue := make([]int, 1, n)
	reach[0] = true
	queue[0] = 0
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		bb := s.m.Blocks[u]
		for _, v := range bb.Succs {
			if v >= 0 && v < n && !reach[v] {
				reach[v] = true
				queue = append(queue, v)
			}
		}
		for _, tid := range bb.TryIDs {
			if tid < 0 || tid >= len(s.m.TryGroups) {
				continue
			}
			tg := s.m.TryGroups[tid]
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

	var extra []*Region
	for bid := 0; bid < n; bid++ {
		if !reach[bid] || s.visited[bid] || s.emittedInline[bid] {
			continue
		}
		if !blockHasVisibleInsns(s.m.Blocks[bid]) {
			s.visited[bid] = true
			continue
		}
		sub := s.buildRegion(bid, -1, -1, -1)
		if !isEmptyRegion(sub) {
			extra = append(extra, sub)
		}
	}
	if len(extra) == 0 {
		return root
	}
	if root.Kind != RegSeq {
		root = &Region{Kind: RegSeq, Items: []*Region{root}}
	}
	root.Items = append(root.Items, extra...)
	return root
}

func blockHasVisibleInsns(bb *BasicBlock) bool {
	for _, ins := range bb.Insns {
		if ins.Dead {
			continue
		}
		switch ins.Op {
		case OpNop, OpPhi, OpGoto, OpMonitorExit:
			continue
		default:
			return true
		}
	}
	return false
}

// safeEmitBody runs fn to emit a method body into w, recovering from any unexpected
// panic caused by malformed, truncated, or adversarially obfuscated bytecode so
// decompilation never crashes a class or produces broken syntax.
func safeEmitBody(w *bytes.Buffer, returnDesc string, fn func()) {
	startLen := w.Len()
	defer func() {
		if r := recover(); r != nil {
			w.Truncate(startLen)
			fmt.Fprintf(w, "        // Recovered from malformed/obfuscated bytecode (%v)\n", r)
			emitFallbackReturn(w, returnDesc)
		}
	}()
	fn()
}

func emitFallbackReturn(w *bytes.Buffer, returnDesc string) {
	switch returnDesc {
	case "", "V":
		return
	case "Z":
		w.WriteString("        return false;\n")
	case "B", "S", "C", "I":
		w.WriteString("        return 0;\n")
	case "J":
		w.WriteString("        return 0L;\n")
	case "F":
		w.WriteString("        return 0.0f;\n")
	case "D":
		w.WriteString("        return 0.0d;\n")
	default:
		w.WriteString("        return null;\n")
	}
}
