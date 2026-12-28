package ir

import (
	"bytes"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// enumConstEntry represents one reconstructed Java enum constant in <clinit> declaration order.
type enumConstEntry struct {
	Name        string
	Args        []string // formatted user constructor arguments (excluding name & ordinal)
	SubClassIdx int      // >= 0 when this enum constant has a constant-specific anonymous class body
}

// enumClassInfo holds full reconstructed enum metadata extracted from <clinit>.
type enumClassInfo struct {
	Constants      []enumConstEntry
	ConsumedInners map[uint32]bool
	ClinitIR       *MethodIR // non-nil only if <clinit> still has non-enum user statements
	Valid          bool
}

// accessInlineKind classifies synthetic `access$XXX` / `$$Nest$*` helper methods.
type accessInlineKind uint8

const (
	accInlNone accessInlineKind = iota
	accInlIGet
	accInlSGet
	accInlIPut
	accInlSPut
	accInlInvoke
)

type accessInlineInfo struct {
	Kind       accessInlineKind
	FieldRef   dex.FieldID
	MethodRef  dex.MethodID
	InvokeKind InvokeKind
	HasRetVal  bool
}

// analyzeEnumClass inspects an ACC_ENUM class's <clinit> to recover exact constant order,
// custom constructor arguments, constant-specific class bodies, and remaining user static init code.
func (cg *ClassCodegen) analyzeEnumClass(cd dex.ClassDef, cdData dex.ClassData, innerIdx InnerIndex) enumClassInfo {
	info := enumClassInfo{ConsumedInners: make(map[uint32]bool)}

	enumFields := make(map[string]bool)
	for _, sf := range cdData.StaticFields {
		fld := cg.Dex.Field(sf.FieldIdx)
		if sf.AccessFlags&dex.AccEnum != 0 && fld.Type == cg.classDesc {
			enumFields[fld.Name] = true
		}
	}
	if len(enumFields) == 0 {
		return info
	}

	var clinitEM dex.EncodedMethod
	hasClinit := false
	for _, em := range cdData.DirectMethods {
		if cg.Dex.Method(em.MethodIdx).Name == "<clinit>" && em.CodeOff != 0 {
			clinitEM = em
			hasClinit = true
			break
		}
	}
	if !hasClinit {
		return info
	}

	// Map anonymous enum constant subclasses (`Enum$1 extends Enum`) by descriptor
	subByDesc := make(map[string]uint32)
	for _, childIdx := range innerIdx.Children[cd.Index] {
		ccd := cg.Dex.ClassDefAt(childIdx)
		if ccd.SuperclassIdx != dex.NoIndex && cg.Dex.TypeDescriptor(ccd.SuperclassIdx) == cg.classDesc {
			subByDesc[cg.Dex.TypeDescriptor(ccd.ClassIdx)] = childIdx
		}
	}

	mir := cg.buildMethodIR(clinitEM, cg.Dex.Method(clinitEM.MethodIdx), nil)
	if mir == nil || len(mir.Blocks) == 0 {
		return info
	}

	mc := newMethodCodegen(cg, mir, map[string]bool{})
	seenConst := make(map[string]bool, len(enumFields))
	var entries []enumConstEntry
	var synthArrays []int32

	// Walk linear blocks in <clinit> collecting enum constant constructions and $VALUES/$ENTRIES puts
	for _, bb := range mir.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead {
				continue
			}
			if ins.Op == OpStaticPut && ins.FieldRef.Class == cg.classDesc && len(ins.Args) == 1 {
				fname := ins.FieldRef.Name
				if enumFields[fname] && !seenConst[fname] {
					rhsSSA := ins.Args[0].SSA
					rv := mir.Var(rhsSSA)
					if rv == nil || rv.DefInsn == nil || rv.DefInsn.Op != OpConstructor {
						return enumClassInfo{}
					}
					ctor := rv.DefInsn
					subIdx := -1
					if ctor.TypeRef.Desc != cg.classDesc {
						if si, ok := subByDesc[ctor.TypeRef.Desc]; ok {
							subIdx = int(si)
							info.ConsumedInners[si] = true
						} else {
							return enumClassInfo{}
						}
					}
					var userArgs []string
					// Skip first 2 synthetic enum args: (String name, int ordinal)
					if len(ctor.Args) > 2 {
						for ai := 2; ai < len(ctor.Args); ai++ {
							var exp Type
							if ai < len(ctor.MethodRef.Params) {
								exp = TypeFromDesc(ctor.MethodRef.Params[ai])
							}
							// Skip synthetic trailing DefaultConstructorMarker / anonymous marker / d8 -IA null args
							if ai == len(ctor.Args)-1 && exp.Desc != "" &&
								(strings.HasSuffix(exp.Desc, "-IA;") || (subIdx >= 0 && strings.Contains(exp.Desc, "$1;"))) {
								continue
							}
							userArgs = append(userArgs, mc.formatVarTyped(ctor.Args[ai].SSA, 0, exp))
						}
					}
					seenConst[fname] = true
					entries = append(entries, enumConstEntry{
						Name:        fname,
						Args:        userArgs,
						SubClassIdx: subIdx,
					})
					ins.Dead = true
					ctor.Dead = true
					continue
				}
				if fname == "$VALUES" || fname == "ENUM$VALUES" || fname == "$ENTRIES" {
					ins.Dead = true
					if rv := mir.Var(ins.Args[0].SSA); rv != nil && rv.DefInsn != nil {
						switch rv.DefInsn.Op {
						case OpNewArray:
							synthArrays = append(synthArrays, ins.Args[0].SSA)
						case OpFilledNewArray:
							rv.DefInsn.Dead = true
						case OpInvoke:
							// $values() or EnumEntriesKt.enumEntries($VALUES)
							if rv.DefInsn.MethodRef.Name == "$values" || rv.DefInsn.MethodRef.Name == "enumEntries" {
								rv.DefInsn.Dead = true
							}
						}
					}
				}
			}
		}
	}

	if len(entries) != len(enumFields) {
		return enumClassInfo{}
	}

	if len(synthArrays) > 0 {
		cleanupDeadArrays(mir, synthArrays)
	}
	recomputeUseCounts(mir)
	eliminateJunkDCE(mir)

	info.Constants = entries
	info.Valid = true
	if methodIRHasVisibleStmt(mir) {
		info.ClinitIR = mir
	}
	return info
}

func methodIRHasVisibleStmt(m *MethodIR) bool {
	if m == nil {
		return false
	}
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead {
				continue
			}
			switch ins.Op {
			case OpNop, OpPhi, OpGoto, OpReturn:
				continue
			default:
				return true
			}
		}
	}
	return false
}

// isSyntheticEnumField returns true for compiler-generated enum backing arrays/entries.
func isSyntheticEnumField(ef dex.EncodedField, fld dex.FieldID) bool {
	if fld.Name == "$VALUES" || fld.Name == "ENUM$VALUES" || fld.Name == "$ENTRIES" {
		return ef.AccessFlags&dex.AccSynthetic != 0 || fld.Type == "[L"+strings.TrimPrefix(fld.Class, "L") ||
			fld.Type == "Lkotlin/enums/EnumEntries;"
	}
	return false
}

// isTrivialEnumCtor returns true for a 2-arg (String, int) enum constructor whose body only calls super(name, ordinal).
func (cg *ClassCodegen) isTrivialEnumCtor(em dex.EncodedMethod) bool {
	mth := cg.Dex.Method(em.MethodIdx)
	if mth.Name != "<init>" || len(mth.Params) != 2 ||
		mth.Params[0] != "Ljava/lang/String;" || mth.Params[1] != "I" {
		return false
	}
	if em.CodeOff == 0 {
		return true
	}
	ci, ok := cg.Dex.ParseCodeItem(em.CodeOff)
	if !ok || ci.InsnsSize > 8 {
		return false
	}
	insns := cg.Dex.DecodeInstructions(ci, nil)
	if len(insns) != 2 {
		return false
	}
	if insns[0].Op == 0x70 && insns[1].Op == 0x0e {
		cm := cg.Dex.Method(uint32(insns[0].B))
		return cm.Class == "Ljava/lang/Enum;" && cm.Name == "<init>"
	}
	return false
}

// extractStaticFieldInits inspects <clinit> and lifts simple, side-effect-free entry-block
// static field assignments directly onto static field declarations (omitting empty static {} blocks).
func (cg *ClassCodegen) extractStaticFieldInits(cdData dex.ClassData) (inits map[string]string, clinitIR *MethodIR, hideClinit bool) {
	var clinitEM dex.EncodedMethod
	hasClinit := false
	for _, em := range cdData.DirectMethods {
		if cg.Dex.Method(em.MethodIdx).Name == "<clinit>" && em.CodeOff != 0 {
			clinitEM = em
			hasClinit = true
			break
		}
	}
	if !hasClinit || len(cdData.StaticFields) == 0 {
		return nil, nil, false
	}

	mir := cg.buildMethodIR(clinitEM, cg.Dex.Method(clinitEM.MethodIdx), nil)
	if mir == nil || len(mir.Blocks) == 0 {
		return nil, nil, false
	}

	// Count static writes per field across whole <clinit>; only lift fields written exactly once
	writeCnt := make(map[string]int, len(cdData.StaticFields))
	readBefore := make(map[string]bool)
	for _, bb := range mir.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead {
				continue
			}
			if ins.Op == OpStaticPut && ins.FieldRef.Class == cg.classDesc {
				writeCnt[ins.FieldRef.Name]++
			}
		}
	}

	mc := newMethodCodegen(cg, mir, map[string]bool{})
	entry := mir.Blocks[0]
	var lifted bool

	for _, ins := range entry.Insns {
		if ins.Dead {
			continue
		}
		if ins.Op == OpStaticGet && ins.FieldRef.Class == cg.classDesc {
			readBefore[ins.FieldRef.Name] = true
			continue
		}
		if ins.Op == OpIf || ins.Op == OpSwitch || ins.Op == OpThrow || ins.Op == OpMonitorEnter {
			break
		}
		if ins.Op == OpInvoke {
			// Stop lifting past arbitrary side-effecting calls (allow pure valueOf/StringBuilder inside exprs)
			if !isPureInitCall(ins) {
				break
			}
			continue
		}
		if ins.Op == OpStaticPut && ins.FieldRef.Class == cg.classDesc && len(ins.Args) == 1 {
			fname := ins.FieldRef.Name
			if writeCnt[fname] != 1 || readBefore[fname] {
				continue
			}
			rhsSSA := ins.Args[0].SSA
			if !isPureFieldInitExpr(mir, rhsSSA, false, 0) {
				break
			}
			// Ensure rhs array is not mutated by later aput statements
			if isArrayMutated(mir, rhsSSA) {
				break
			}
			expr := mc.formatVarTyped(rhsSSA, 0, TypeFromDesc(ins.FieldRef.Type))
			if inits == nil {
				inits = make(map[string]string, 4)
			}
			inits[fname] = expr
			ins.Dead = true
			killPureInitTree(mir, rhsSSA)
			lifted = true
		}
	}

	if !lifted {
		return nil, nil, false
	}
	recomputeUseCounts(mir)
	eliminateJunkDCE(mir)
	if !methodIRHasVisibleStmt(mir) {
		return inits, nil, true
	}
	return inits, mir, false
}

// extractInstanceFieldInits lifts identical pure instance-field initializers (e.g. `this.lock = new Object()`)
// out of all non-delegating constructors onto the field declarations.
func (cg *ClassCodegen) extractInstanceFieldInits(cdData dex.ClassData) (inits map[string]string) {
	if len(cdData.InstanceFields) == 0 {
		return nil
	}

	var ctors []dex.EncodedMethod
	for _, em := range cdData.DirectMethods {
		mth := cg.Dex.Method(em.MethodIdx)
		if mth.Name == "<init>" && em.CodeOff != 0 {
			ctors = append(ctors, em)
		}
	}
	if len(ctors) == 0 {
		return nil
	}

	// Collect per-constructor pure field init maps from non-delegating constructors
	var nonDelegating []map[string]string
	for _, em := range ctors {
		mth := cg.Dex.Method(em.MethodIdx)
		mir := cg.buildMethodIR(em, mth, nil)
		if mir == nil || len(mir.Blocks) == 0 {
			return nil
		}
		if ctorDelegatesToThis(mir) {
			continue
		}
		cand := cg.collectPureCtorFieldInits(mir)
		if len(cand) == 0 {
			return nil
		}
		nonDelegating = append(nonDelegating, cand)
	}
	if len(nonDelegating) == 0 {
		return nil
	}

	// Keep only fields initialized to the EXACT same pure expression in EVERY non-delegating constructor
	for fldName, expr := range nonDelegating[0] {
		allSame := true
		for i := 1; i < len(nonDelegating); i++ {
			if nonDelegating[i][fldName] != expr {
				allSame = false
				break
			}
		}
		if allSame {
			if inits == nil {
				inits = make(map[string]string, 4)
			}
			inits[fldName] = expr
		}
	}
	return inits
}

func ctorDelegatesToThis(m *MethodIR) bool {
	if len(m.Blocks) == 0 {
		return false
	}
	for _, ins := range m.Blocks[0].Insns {
		if ins.Dead {
			continue
		}
		if ins.Op == OpInvoke && ins.InvokeKind == InvokeDirect && ins.MethodRef.Name == "<init>" &&
			len(ins.Args) >= 1 && ins.Args[0].SSA == m.ThisVar && ins.MethodRef.Class == m.ClassDesc {
			return true
		}
	}
	return false
}

func (cg *ClassCodegen) collectPureCtorFieldInits(mir *MethodIR) map[string]string {
	entry := mir.Blocks[0]
	mc := newMethodCodegen(cg, mir, map[string]bool{})

	// Count total writes to each instance field in this constructor
	writes := make(map[string]int)
	for _, bb := range mir.Blocks {
		for _, ins := range bb.Insns {
			if !ins.Dead && ins.Op == OpInstancePut && ins.FieldRef.Class == cg.classDesc && len(ins.Args) >= 2 && ins.Args[0].SSA == mir.ThisVar {
				writes[ins.FieldRef.Name]++
			}
		}
	}

	seenSuper := false
	readField := make(map[string]bool)
	var out map[string]string
	for _, ins := range entry.Insns {
		if ins.Dead {
			continue
		}
		if ins.Op == OpInvoke && ins.InvokeKind == InvokeDirect && ins.MethodRef.Name == "<init>" &&
			len(ins.Args) >= 1 && ins.Args[0].SSA == mir.ThisVar {
			seenSuper = true
			continue
		}
		if !seenSuper {
			continue
		}
		if ins.Op == OpInstanceGet && ins.FieldRef.Class == cg.classDesc {
			readField[ins.FieldRef.Name] = true
			continue
		}
		if ins.Op == OpIf || ins.Op == OpSwitch || ins.Op == OpThrow || ins.Op == OpMonitorEnter {
			break
		}
		if ins.Op == OpInvoke {
			if !isPureInitCall(ins) {
				break
			}
			continue
		}
		if ins.Op == OpInstancePut && ins.FieldRef.Class == cg.classDesc && len(ins.Args) >= 2 && ins.Args[0].SSA == mir.ThisVar {
			fname := ins.FieldRef.Name
			if writes[fname] != 1 || readField[fname] {
				continue
			}
			rhsSSA := ins.Args[1].SSA
			// Only lift non-default / explicit non-trivial pure inits (or explicit `= new T()` / non-zero consts)
			if !isPureFieldInitExpr(mir, rhsSSA, true, 0) || isArrayMutated(mir, rhsSSA) {
				continue
			}
			// Never lift `= 0` / `= false` / `= null` onto non-final instance fields (Java defaults them anyway and user may have assigned explicitly)
			if isTrivialZeroConst(mir, rhsSSA) {
				continue
			}
			expr := mc.formatVarTyped(rhsSSA, 0, TypeFromDesc(ins.FieldRef.Type))
			if out == nil {
				out = make(map[string]string, 4)
			}
			out[fname] = expr
		}
	}
	return out
}

// stripExtractedCtorFieldInits removes the extracted `this.field = expr;` puts from a non-delegating constructor IR.
func stripExtractedCtorFieldInits(m *MethodIR, extracted map[string]string) {
	if m == nil || len(extracted) == 0 || len(m.Blocks) == 0 || ctorDelegatesToThis(m) {
		return
	}
	entry := m.Blocks[0]
	changed := false
	for _, ins := range entry.Insns {
		if ins.Dead {
			continue
		}
		if ins.Op == OpInstancePut && ins.FieldRef.Class == m.ClassDesc && len(ins.Args) >= 2 && ins.Args[0].SSA == m.ThisVar {
			if _, ok := extracted[ins.FieldRef.Name]; ok {
				ins.Dead = true
				killPureInitTree(m, ins.Args[1].SSA)
				changed = true
			}
		}
	}
	if changed {
		recomputeUseCounts(m)
		eliminateJunkDCE(m)
	}
}

func isTrivialZeroConst(m *MethodIR, ssaID int32) bool {
	v := m.Var(ssaID)
	if v == nil || v.DefInsn == nil {
		return false
	}
	switch v.DefInsn.Op {
	case OpConstNull:
		return true
	case OpConstInt:
		return v.DefInsn.IntLit == 0
	}
	return false
}

func isPureInitCall(ins *Insn) bool {
	if ins.InvokeKind == InvokeStatic {
		if isPureBoxingValueOf(ins) {
			return true
		}
		if ins.MethodRef.Class == "Ljava/lang/String;" && ins.MethodRef.Name == "valueOf" {
			return true
		}
	}
	return false
}

func isPureFieldInitExpr(m *MethodIR, ssaID int32, forbidParams bool, depth int) bool {
	if depth > 8 || ssaID <= 0 {
		return false
	}
	v := m.Var(ssaID)
	if v == nil {
		return false
	}
	if v.IsParam || v.IsThis || v.IsCatch {
		return !forbidParams && !v.IsParam && !v.IsThis
	}
	if v.DefInsn == nil || v.DefInsn.Dead {
		return false
	}
	ins := v.DefInsn
	switch ins.Op {
	case OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstClass, OpConstNull:
		return true
	case OpUnary, OpBinary, OpCast:
		for _, a := range ins.Args {
			if !isPureFieldInitExpr(m, a.SSA, forbidParams, depth+1) {
				return false
			}
		}
		return true
	case OpNewArray:
		if ins.ArrayData.Size > 0 {
			return true
		}
		return len(ins.Args) == 1 && isPureFieldInitExpr(m, ins.Args[0].SSA, forbidParams, depth+1)
	case OpFilledNewArray:
		for _, a := range ins.Args {
			if !isPureFieldInitExpr(m, a.SSA, forbidParams, depth+1) {
				return false
			}
		}
		return true
	case OpConstructor:
		if !isSafePureInitConstructor(ins.TypeRef.Desc) {
			return false
		}
		for _, a := range ins.Args {
			if !isPureFieldInitExpr(m, a.SSA, forbidParams, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

func isSafePureInitConstructor(desc string) bool {
	switch desc {
	case "Ljava/lang/Object;",
		"Ljava/lang/StringBuilder;",
		"Ljava/lang/StringBuffer;",
		"Ljava/util/ArrayList;",
		"Ljava/util/LinkedList;",
		"Ljava/util/HashMap;",
		"Ljava/util/LinkedHashMap;",
		"Ljava/util/HashSet;",
		"Ljava/util/LinkedHashSet;",
		"Ljava/util/TreeMap;",
		"Ljava/util/TreeSet;",
		"Ljava/util/concurrent/ConcurrentHashMap;",
		"Ljava/util/concurrent/CopyOnWriteArrayList;",
		"Ljava/util/concurrent/atomic/AtomicBoolean;",
		"Ljava/util/concurrent/atomic/AtomicInteger;",
		"Ljava/util/concurrent/atomic/AtomicLong;",
		"Ljava/util/concurrent/atomic/AtomicReference;",
		"Ljava/util/concurrent/locks/ReentrantLock;",
		"Ljava/util/Random;":
		return true
	}
	return false
}

func isArrayMutated(m *MethodIR, arrSSA int32) bool {
	v := m.Var(arrSSA)
	if v == nil || v.DefInsn == nil || v.DefInsn.Op != OpNewArray {
		return false
	}
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if !ins.Dead && ins.Op == OpArrayPut && len(ins.Args) == 3 && ins.Args[0].SSA == arrSSA {
				return true
			}
		}
	}
	return false
}

func killPureInitTree(m *MethodIR, ssaID int32) {
	v := m.Var(ssaID)
	if v == nil || v.DefInsn == nil || v.DefInsn.Dead || v.UseCount > 1 {
		return
	}
	ins := v.DefInsn
	switch ins.Op {
	case OpConstInt, OpConstFloat, OpConstDouble, OpConstStr, OpConstClass, OpConstNull,
		OpUnary, OpBinary, OpCast, OpNewArray, OpFilledNewArray, OpConstructor:
		ins.Dead = true
		for _, a := range ins.Args {
			killPureInitTree(m, a.SSA)
		}
	}
}

// shouldSkipBridgeMethod returns true for compiler-generated `ACC_BRIDGE | ACC_SYNTHETIC`
// methods when a concrete non-bridge method with the same name and parameter count exists in the class.
func (cg *ClassCodegen) shouldSkipBridgeMethod(em dex.EncodedMethod, allMethods []dex.EncodedMethod) bool {
	if em.AccessFlags&(dex.AccBridge|dex.AccSynthetic) != (dex.AccBridge | dex.AccSynthetic) {
		return false
	}
	mth := cg.Dex.Method(em.MethodIdx)
	if mth.Name == "<init>" || mth.Name == "<clinit>" {
		return false
	}
	for _, other := range allMethods {
		if other.MethodIdx == em.MethodIdx {
			continue
		}
		if other.AccessFlags&dex.AccBridge != 0 {
			continue
		}
		om := cg.Dex.Method(other.MethodIdx)
		if om.Name == mth.Name && len(om.Params) == len(mth.Params) {
			return true
		}
	}
	return false
}

// collectSyntheticAccessors scans a top-level class and all its nested inner classes for
// `access$*` / `$$Nest$*` synthetic static accessor methods and classifies safely inlinable ones.
func (cg *ClassCodegen) collectSyntheticAccessors(topCD dex.ClassDef, innerIdx InnerIndex) map[string]accessInlineInfo {
	// Fast path: collect all classDefs in this outer+inner compilation unit
	var unitCDs []dex.ClassDef
	var walk func(cd dex.ClassDef)
	walk = func(cd dex.ClassDef) {
		unitCDs = append(unitCDs, cd)
		for _, childIdx := range innerIdx.Children[cd.Index] {
			walk(cg.Dex.ClassDefAt(childIdx))
		}
	}
	walk(topCD)
	if len(unitCDs) <= 1 {
		return nil
	}

	var out map[string]accessInlineInfo
	for _, cd := range unitCDs {
		if cd.ClassDataOff == 0 {
			continue
		}
		clsDesc := cg.Dex.TypeDescriptor(cd.ClassIdx)
		cg.Dex.ForEachDirectMethod(cd, func(mthIdx, flags, codeOff uint32) {
			if codeOff == 0 || flags&(dex.AccStatic|dex.AccSynthetic) != (dex.AccStatic|dex.AccSynthetic) {
				return
			}
			name, _, _ := cg.Dex.MethodQuickMeta(mthIdx)
			if !strings.HasPrefix(name, "access$") && !strings.HasPrefix(name, "$$Nest$") && !strings.HasPrefix(name, "-$$Nest$") {
				return
			}
			mth := cg.Dex.Method(mthIdx)
			ci, ok := cg.Dex.ParseCodeItem(codeOff)
			if !ok || ci.InsnsSize == 0 || ci.InsnsSize > 24 || len(ci.Tries) > 0 {
				return
			}
			info, ok := analyzeSyntheticAccessor(cg.Dex, clsDesc, mth, flags, ci)
			if !ok {
				return
			}
			if out == nil {
				out = make(map[string]accessInlineInfo, 4)
			}
			out[methodSigKey(mth)] = info
		})
	}
	return out
}

func analyzeSyntheticAccessor(df *dex.File, clsDesc string, mth dex.MethodID, flags uint32, ci dex.CodeItem) (accessInlineInfo, bool) {
	insns := df.DecodeInstructions(ci, nil)
	mir := &MethodIR{
		Dex:         df,
		ClassDesc:   clsDesc,
		Method:      mth,
		AccessFlags: flags,
		Code:        ci,
	}
	BuildCFG(mir, insns)
	if len(mir.Blocks) != 1 {
		return accessInlineInfo{}, false
	}
	BuildSSA(mir)
	InferTypes(mir)

	var live []*Insn
	for _, ins := range mir.Blocks[0].Insns {
		if !ins.Dead && ins.Op != OpNop && ins.Op != OpPhi {
			live = append(live, ins)
		}
	}
	if len(live) != 2 || live[1].Op != OpReturn {
		return accessInlineInfo{}, false
	}
	op, ret := live[0], live[1]
	switch op.Op {
	case OpInstanceGet:
		if len(mir.Params) == 1 && len(op.Args) == 1 && op.Args[0].SSA == mir.Params[0] &&
			len(ret.Args) == 1 && ret.Args[0].SSA == op.Dst.SSA {
			return accessInlineInfo{Kind: accInlIGet, FieldRef: op.FieldRef, HasRetVal: true}, true
		}
	case OpStaticGet:
		if len(mir.Params) == 0 && len(ret.Args) == 1 && ret.Args[0].SSA == op.Dst.SSA {
			return accessInlineInfo{Kind: accInlSGet, FieldRef: op.FieldRef, HasRetVal: true}, true
		}
	case OpInstancePut:
		// Only inline void setters (`access$102(obj, val) -> void`) or value-returning when caller ignores result
		if len(mir.Params) == 2 && len(op.Args) == 2 && op.Args[0].SSA == mir.Params[0] && op.Args[1].SSA == mir.Params[1] {
			if len(ret.Args) == 0 {
				return accessInlineInfo{Kind: accInlIPut, FieldRef: op.FieldRef, HasRetVal: false}, true
			}
			if len(ret.Args) == 1 && ret.Args[0].SSA == mir.Params[1] {
				return accessInlineInfo{Kind: accInlIPut, FieldRef: op.FieldRef, HasRetVal: true}, true
			}
		}
	case OpStaticPut:
		if len(mir.Params) == 1 && len(op.Args) == 1 && op.Args[0].SSA == mir.Params[0] {
			if len(ret.Args) == 0 {
				return accessInlineInfo{Kind: accInlSPut, FieldRef: op.FieldRef, HasRetVal: false}, true
			}
			if len(ret.Args) == 1 && ret.Args[0].SSA == mir.Params[0] {
				return accessInlineInfo{Kind: accInlSPut, FieldRef: op.FieldRef, HasRetVal: true}, true
			}
		}
	case OpInvoke:
		if op.MethodRef.Name == "<init>" || op.InvokeKind == InvokeCustom {
			return accessInlineInfo{}, false
		}
		if len(op.Args) != len(mir.Params) {
			return accessInlineInfo{}, false
		}
		for i, a := range op.Args {
			if a.SSA != mir.Params[i] {
				return accessInlineInfo{}, false
			}
		}
		if len(ret.Args) == 0 || (len(ret.Args) == 1 && op.HasDst && ret.Args[0].SSA == op.Dst.SSA) {
			return accessInlineInfo{
				Kind:       accInlInvoke,
				MethodRef:  op.MethodRef,
				InvokeKind: op.InvokeKind,
				HasRetVal:  len(ret.Args) == 1,
			}, true
		}
	}
	return accessInlineInfo{}, false
}

// inlineSyntheticAccessors rewrites calls to synthetic `access$*` / `$$Nest$*` methods in mir.
// Returns any accessor signature keys that could NOT be inlined (e.g. setter whose return value is used).
func inlineSyntheticAccessors(m *MethodIR, accessors map[string]accessInlineInfo, failed map[string]bool) {
	if m == nil || len(accessors) == 0 {
		return
	}
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeStatic {
				continue
			}
			key := methodSigKey(ins.MethodRef)
			info, ok := accessors[key]
			if !ok {
				continue
			}
			switch info.Kind {
			case accInlIGet:
				if len(ins.Args) == 1 && ins.HasDst {
					ins.Op = OpInstanceGet
					ins.FieldRef = info.FieldRef
				}
			case accInlSGet:
				if len(ins.Args) == 0 && ins.HasDst {
					ins.Op = OpStaticGet
					ins.FieldRef = info.FieldRef
				}
			case accInlIPut:
				if len(ins.Args) == 2 {
					if ins.HasDst && ins.Dst.SSA > 0 {
						if v := m.Var(ins.Dst.SSA); v != nil && v.UseCount > 0 {
							failed[key] = true
							continue
						}
					}
					ins.Op = OpInstancePut
					ins.FieldRef = info.FieldRef
					ins.HasDst = false
					ins.Dst = VarRef{}
				}
			case accInlSPut:
				if len(ins.Args) == 1 {
					if ins.HasDst && ins.Dst.SSA > 0 {
						if v := m.Var(ins.Dst.SSA); v != nil && v.UseCount > 0 {
							failed[key] = true
							continue
						}
					}
					ins.Op = OpStaticPut
					ins.FieldRef = info.FieldRef
					ins.HasDst = false
					ins.Dst = VarRef{}
				}
			case accInlInvoke:
				ins.InvokeKind = info.InvokeKind
				ins.MethodRef = info.MethodRef
			}
		}
	}
}

// isEmptySyntheticClass returns true for compiler/d8 empty synthetic marker classes
// (e.g. `Outer$Op-IA`, `Outer$1-IA`, or empty `ACC_SYNTHETIC` marker classes with 0 fields/methods).
func isEmptySyntheticClass(df *dex.File, cd dex.ClassDef, innerIdx InnerIndex) bool {
	if len(innerIdx.Children[cd.Index]) > 0 {
		return false
	}
	desc := df.TypeDescriptor(cd.ClassIdx)
	isIAMarker := strings.HasSuffix(desc, "-IA;")
	if !isIAMarker && cd.AccessFlags&dex.AccSynthetic == 0 {
		return false
	}
	if cd.ClassDataOff == 0 {
		return true
	}
	cdata := df.ParseClassData(cd)
	return len(cdata.StaticFields) == 0 && len(cdata.InstanceFields) == 0 &&
		len(cdata.DirectMethods) == 0 && len(cdata.VirtualMethods) == 0
}

// isPureSwitchMapClass returns true for synthetic anonymous classes (`Outer$1`) that exist
// solely to hold `$SwitchMap$` / `$EnumSwitchMapping$` static int[] lookup tables.
func isPureSwitchMapClass(df *dex.File, cd dex.ClassDef) bool {
	if cd.ClassDataOff == 0 {
		return false
	}
	cdata := df.ParseClassData(cd)
	if len(cdata.VirtualMethods) > 0 || len(cdata.InstanceFields) > 0 || len(cdata.StaticFields) == 0 {
		return false
	}
	for _, em := range cdata.DirectMethods {
		nm := df.Method(em.MethodIdx).Name
		if nm != "<clinit>" && nm != "<init>" {
			return false
		}
	}
	for _, sf := range cdata.StaticFields {
		f := df.Field(sf.FieldIdx)
		if !isSwitchMapField(f.Name) {
			return false
		}
	}
	return true
}

func bodyReferencesSwitchMap(buf *bytes.Buffer) bool {
	b := buf.Bytes()
	return bytes.Contains(b, []byte("$SwitchMap$")) || bytes.Contains(b, []byte("$EnumSwitchMapping$"))
}
