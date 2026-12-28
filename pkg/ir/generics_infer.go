package ir

import "strings"

// PropagateGenerics propagates generic type signatures from method parameters, class fields,
// and standard JDK collection/map/iterator/optional APIs through SSA variables, removes
// redundant erased check-casts (e.g. `(String) list.get(i)`), and marks diamond constructors (`new ArrayList<>()`).
func PropagateGenerics(
	cg *ClassCodegen,
	m *MethodIR,
	fieldSigs map[string]string,
	methodRetSigs map[string]string,
	paramGenTypes []string,
	retGenType string,
) {
	if m == nil || len(m.Blocks) == 0 {
		return
	}

	// 1. Seed parameter generic types (only parameterized types containing '<')
	for i, pid := range m.Params {
		if i < len(paramGenTypes) && strings.ContainsRune(paramGenTypes[i], '<') {
			if pv := m.Var(pid); pv != nil {
				pv.GenType = paramGenTypes[i]
			}
		}
	}

	// 2. Two-pass forward propagation + redundant check-cast elimination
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

	for pass := 0; pass < 2; pass++ {
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.Dead {
					continue
				}
				switch ins.Op {
				case OpInstanceGet, OpStaticGet:
					if ins.HasDst && ins.Dst.SSA > 0 && ins.FieldRef.Class == m.ClassDesc && fieldSigs != nil {
						if gs := fieldSigs[ins.FieldRef.Name]; strings.ContainsRune(gs, '<') {
							if v := m.Var(ins.Dst.SSA); v != nil && v.GenType == "" {
								v.GenType = gs
							}
						}
					}

				case OpInvoke:
					if !ins.HasDst || ins.Dst.SSA <= 0 {
						continue
					}
					v := m.Var(ins.Dst.SSA)
					if v == nil || v.GenType != "" {
						continue
					}
					if ins.MethodRef.Class == m.ClassDesc && methodRetSigs != nil {
						key := ins.MethodRef.Name + "#" + itoaSmall(len(ins.MethodRef.Params))
						if gs := methodRetSigs[key]; strings.ContainsRune(gs, '<') {
							v.GenType = gs
							continue
						}
					}
					if inferred := inferJDKGenericReturn(cg, m, ins); inferred != "" {
						v.GenType = inferred
					}

				case OpCheckCast:
					if !ins.HasDst || ins.Dst.SSA <= 0 || len(ins.Args) != 1 {
						continue
					}
					srcSSA := ins.Args[0].SSA
					sv := m.Var(srcSSA)
					if sv == nil || sv.GenType == "" {
						continue
					}
					// Only remove check-cast when the inferred generic type's erased base name matches target type
					// and is a concrete non-wildcard type (e.g. "String" or "List<String>").
					if strings.HasPrefix(sv.GenType, "?") {
						continue
					}
					targetName := cg.formatType(ins.TypeRef)
					if erasedBaseType(sv.GenType) == targetName {
						// Verify src came from an actual generic expression (not an untyped Object param)
						if sv.DefInsn != nil && (sv.DefInsn.Op == OpInvoke || sv.DefInsn.Op == OpInstanceGet || sv.DefInsn.Op == OpStaticGet) {
							ins.Dead = true
							setReplace(ins.Dst.SSA, srcSSA)
						}
					}

				case OpInstancePut:
					if ins.FieldRef.Class == m.ClassDesc && len(ins.Args) >= 2 && fieldSigs != nil {
						if gs := fieldSigs[ins.FieldRef.Name]; strings.ContainsRune(gs, '<') {
							markDiamondIfGenericCtor(m, ins.Args[1].SSA)
						}
					}

				case OpStaticPut:
					if ins.FieldRef.Class == m.ClassDesc && len(ins.Args) >= 1 && fieldSigs != nil {
						if gs := fieldSigs[ins.FieldRef.Name]; strings.ContainsRune(gs, '<') {
							markDiamondIfGenericCtor(m, ins.Args[0].SSA)
						}
					}

				case OpReturn:
					if len(ins.Args) == 1 && strings.ContainsRune(retGenType, '<') {
						markDiamondIfGenericCtor(m, ins.Args[0].SSA)
					}
				}
			}
		}
		if replace != nil {
			for k := 1; k < len(replace); k++ {
				if replace[k] == 0 {
					continue
				}
				cur := replace[k]
				for steps := 0; steps < 16 && int(cur) < len(replace) && replace[cur] != 0; steps++ {
					cur = replace[cur]
				}
				replace[k] = cur
			}
			applySSAReplacements(m, replace)
			recomputeUseCounts(m)
			replace = nil
		}
	}
}

func markDiamondIfGenericCtor(m *MethodIR, ssaID int32) {
	v := m.Var(ssaID)
	if v == nil || v.DefInsn == nil || v.DefInsn.Dead || v.DefInsn.Op != OpConstructor {
		return
	}
	if len(v.DefInsn.Args) > 1 {
		return
	}
	switch v.DefInsn.TypeRef.Desc {
	case "Ljava/util/ArrayList;", "Ljava/util/LinkedList;", "Ljava/util/HashSet;",
		"Ljava/util/LinkedHashSet;", "Ljava/util/TreeSet;", "Ljava/util/ArrayDeque;",
		"Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;", "Ljava/util/TreeMap;",
		"Ljava/util/concurrent/ConcurrentHashMap;", "Ljava/util/concurrent/CopyOnWriteArrayList;",
		"Ljava/util/concurrent/atomic/AtomicReference;":
		v.DefInsn.Diamond = true
	}
}

func inferJDKGenericReturn(cg *ClassCodegen, m *MethodIR, ins *Insn) string {
	cls := ins.MethodRef.Class
	name := ins.MethodRef.Name

	// Static factory methods
	if ins.InvokeKind == InvokeStatic {
		if len(ins.Args) == 1 {
			argType := concreteArgTypeName(cg, m, ins.Args[0].SSA)
			if argType != "" {
				switch {
				case (cls == "Ljava/util/Collections;" && name == "singletonList") ||
					(cls == "Ljava/util/List;" && name == "of"):
					return "List<" + argType + ">"
				case (cls == "Ljava/util/Collections;" && name == "singleton") ||
					(cls == "Ljava/util/Set;" && name == "of"):
					return "Set<" + argType + ">"
				case cls == "Ljava/util/Optional;" && (name == "of" || name == "ofNullable"):
					return "Optional<" + argType + ">"
				}
			}
		}
		return ""
	}

	if len(ins.Args) == 0 {
		return ""
	}
	rv := m.Var(ins.Args[0].SSA)
	if rv == nil || rv.GenType == "" {
		return ""
	}
	tArgs := splitTopLevelTypeArgs(rv.GenType)
	if len(tArgs) == 0 {
		return ""
	}

	switch cls {
	case "Ljava/util/List;", "Ljava/util/ArrayList;", "Ljava/util/LinkedList;",
		"Ljava/util/Collection;", "Ljava/lang/Iterable;", "Ljava/util/Set;",
		"Ljava/util/HashSet;", "Ljava/util/LinkedHashSet;", "Ljava/util/TreeSet;",
		"Ljava/util/Queue;", "Ljava/util/Deque;", "Ljava/util/ArrayDeque;":
		elem := tArgs[0]
		switch name {
		case "iterator", "listIterator":
			return "Iterator<" + elem + ">"
		case "get", "remove", "first", "last", "peek", "poll", "pop", "element":
			if ins.MethodRef.ReturnType == "Ljava/lang/Object;" {
				return elem
			}
		case "subList":
			return "List<" + elem + ">"
		}
	case "Ljava/util/Iterator;", "Ljava/util/ListIterator;":
		if name == "next" || name == "previous" {
			return tArgs[0]
		}
	case "Ljava/util/Map;", "Ljava/util/HashMap;", "Ljava/util/LinkedHashMap;",
		"Ljava/util/TreeMap;", "Ljava/util/concurrent/ConcurrentHashMap;":
		if len(tArgs) == 2 {
			k, v := tArgs[0], tArgs[1]
			switch name {
			case "get", "getOrDefault", "put", "remove", "putIfAbsent":
				if ins.MethodRef.ReturnType == "Ljava/lang/Object;" {
					return v
				}
			case "keySet":
				return "Set<" + k + ">"
			case "values":
				return "Collection<" + v + ">"
			case "entrySet":
				return "Set<Map.Entry<" + k + ", " + v + ">>"
			}
		}
	case "Ljava/util/Map$Entry;":
		if len(tArgs) == 2 {
			if name == "getKey" {
				return tArgs[0]
			}
			if name == "getValue" {
				return tArgs[1]
			}
		}
	case "Ljava/util/Optional;":
		if name == "get" || name == "orElse" {
			return tArgs[0]
		}
	}
	return ""
}

func concreteArgTypeName(cg *ClassCodegen, m *MethodIR, ssaID int32) string {
	v := m.Var(ssaID)
	if v == nil {
		return ""
	}
	if v.GenType != "" && !strings.HasPrefix(v.GenType, "?") {
		return v.GenType
	}
	if v.Type.Kind == TypeObject && v.Type.Desc != "" && v.Type.Desc != "Ljava/lang/Object;" {
		return cg.formatTypeDesc(v.Type.Desc)
	}
	return ""
}

// splitTopLevelTypeArgs extracts the top-level generic arguments from e.g. "Map<String, List<Integer>>".
func splitTopLevelTypeArgs(genType string) []string {
	lt := strings.IndexByte(genType, '<')
	gt := strings.LastIndexByte(genType, '>')
	if lt < 0 || gt <= lt+1 {
		return nil
	}
	inner := genType[lt+1 : gt]
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '<':
			depth++
		case '>':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(inner[start:i]))
				start = i + 1
			}
		}
	}
	if start < len(inner) {
		out = append(out, strings.TrimSpace(inner[start:]))
	}
	return out
}

func erasedBaseType(genType string) string {
	if lt := strings.IndexByte(genType, '<'); lt > 0 {
		return strings.TrimSpace(genType[:lt])
	}
	return strings.TrimSpace(genType)
}

func itoaSmall(n int) string {
	if n >= 0 && n <= 9 {
		return string(byte('0' + n))
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// formatVarDeclType returns the best Java declaration type for an SSA variable,
// preferring a propagated generic type when compatible with the variable's erased type.
func (mc *methodCodegen) formatVarDeclType(ssaID int32) string {
	t := TObject
	if v := mc.m.Var(ssaID); v != nil {
		if v.Type.Kind != TypeUnknown {
			t = v.Type
		}
		if v.GenType != "" && strings.ContainsRune(v.GenType, '<') {
			erased := mc.cg.formatType(t)
			if erasedBaseType(v.GenType) == erased {
				return v.GenType
			}
		}
	}
	return mc.cg.formatType(t)
}
