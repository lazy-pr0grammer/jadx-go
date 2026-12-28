package ir

import (
	"bytes"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// anonSuperArg describes one argument forwarded from an anonymous class <init> to super(...).
type anonSuperArg struct {
	FromParam bool
	ParamIdx  int
	Literal   string
}

// anonClassInfo stores pre-analyzed metadata for an inlinable anonymous inner class (`Outer$1`).
type anonClassInfo struct {
	ClassDefIdx    uint32
	ClassDesc      string
	ParentDesc     string
	OuterSimple    string
	CD             dex.ClassDef
	CDData         dex.ClassData
	BaseTypeDesc   string         // interface (if single-interface Object subclass) or superclass
	BaseSigType    string         // optional generic base type from dalvik.annotation.Signature
	FieldToParam   map[string]int // synthetic captured field name -> ctor param index
	OuterThisField string         // synthetic outer-instance field name (e.g. "this$0")
	SuperArgs      []anonSuperArg
}

// collectAnonClasses scans nested inner classes of topCD and identifies anonymous classes
// that can be safely inlined at their `new Outer$N(...)` instantiation sites.
func (cg *ClassCodegen) collectAnonClasses(topCD dex.ClassDef, innerIdx InnerIndex) map[string]*anonClassInfo {
	children := innerIdx.Children[topCD.Index]
	if len(children) == 0 {
		return nil
	}

	// Collect all class defs in this compilation unit for type-reference safety scanning
	var unitCDs []dex.ClassDef
	var walk func(cd dex.ClassDef)
	walk = func(cd dex.ClassDef) {
		unitCDs = append(unitCDs, cd)
		for _, ci := range innerIdx.Children[cd.Index] {
			walk(cg.Dex.ClassDefAt(ci))
		}
	}
	walk(topCD)

	topDesc := cg.Dex.TypeDescriptor(topCD.ClassIdx)
	topIsEnum := topCD.AccessFlags&dex.AccEnum != 0

	var cands map[string]*anonClassInfo
	var inspectChildren func(parentCD dex.ClassDef, parentDesc string, parentIsEnum bool)
	inspectChildren = func(parentCD dex.ClassDef, parentDesc string, parentIsEnum bool) {
		for _, childIdx := range innerIdx.Children[parentCD.Index] {
			childCD := cg.Dex.ClassDefAt(childIdx)
			childDesc := cg.Dex.TypeDescriptor(childCD.ClassIdx)
			if len(innerIdx.Children[childIdx]) > 0 {
				inspectChildren(childCD, childDesc, childCD.AccessFlags&dex.AccEnum != 0)
			}
			// Skip enum constant subclasses (handled by EnumVisitor)
			if parentIsEnum && childCD.SuperclassIdx != dex.NoIndex && cg.Dex.TypeDescriptor(childCD.SuperclassIdx) == parentDesc {
				continue
			}
			if ai := cg.analyzeAnonCandidate(childCD, childDesc, parentDesc, innerIdx); ai != nil {
				if cands == nil {
					cands = make(map[string]*anonClassInfo, 4)
				}
				cands[childDesc] = ai
			}
		}
	}
	inspectChildren(topCD, topDesc, topIsEnum)
	if len(cands) == 0 {
		return nil
	}

	// Safety check: if any class in the compilation unit references a candidate as a field type,
	// method param/return type, check-cast, instance-of, const-class, or new-array, do NOT inline it!
	for _, ucd := range unitCDs {
		udata := cg.Dex.ParseClassData(ucd)
		for _, ef := range append(append([]dex.EncodedField(nil), udata.StaticFields...), udata.InstanceFields...) {
			f := cg.Dex.Field(ef.FieldIdx)
			delete(cands, strings.TrimLeft(f.Type, "["))
		}
		allM := append(append([]dex.EncodedMethod(nil), udata.DirectMethods...), udata.VirtualMethods...)
		for _, em := range allM {
			m := cg.Dex.Method(em.MethodIdx)
			delete(cands, strings.TrimLeft(m.ReturnType, "["))
			for _, p := range m.Params {
				delete(cands, strings.TrimLeft(p, "["))
			}
			if em.CodeOff == 0 || len(cands) == 0 {
				continue
			}
			ci, ok := cg.Dex.ParseCodeItem(em.CodeOff)
			if !ok {
				continue
			}
			insns := cg.Dex.DecodeInstructions(ci, nil)
			for _, di := range insns {
				switch di.Op {
				case 0x1c, 0x1f, 0x20, 0x23, 0x24, 0x25: // const-class, check-cast, instance-of, new-array, filled-new-array
					tDesc := strings.TrimLeft(cg.Dex.TypeDescriptor(uint32(di.B)), "[")
					delete(cands, tDesc)
				}
			}
		}
		if len(cands) == 0 {
			return nil
		}
	}
	return cands
}

func (cg *ClassCodegen) analyzeAnonCandidate(cd dex.ClassDef, clsDesc, parentDesc string, innerIdx InnerIndex) *anonClassInfo {
	if cd.AccessFlags&(dex.AccEnum|dex.AccInterface|dex.AccAnnotation|dex.AccAbstract) != 0 {
		return nil
	}
	if len(innerIdx.Children[cd.Index]) > 0 {
		return nil
	}
	if !isAnonymousClassDesc(clsDesc) {
		return nil
	}
	if isPureSwitchMapClass(cg.Dex, cd) {
		return nil
	}
	cdData := cg.Dex.ParseClassData(cd)
	if len(cdData.StaticFields) > 0 {
		return nil
	}

	// Must have exactly 1 <init>, 0 <clinit>, 0 static methods, and >= 1 non-ctor method
	var ctorEM dex.EncodedMethod
	ctorCnt := 0
	nonCtorCnt := 0
	for _, em := range cdData.DirectMethods {
		m := cg.Dex.Method(em.MethodIdx)
		if m.Name == "<clinit>" || em.AccessFlags&dex.AccStatic != 0 {
			return nil
		}
		if m.Name == "<init>" {
			ctorEM = em
			ctorCnt++
		} else {
			nonCtorCnt++
		}
	}
	nonCtorCnt += len(cdData.VirtualMethods)
	if ctorCnt != 1 || nonCtorCnt == 0 || ctorEM.CodeOff == 0 {
		return nil
	}

	// Build field lookup for synthetic captured fields
	synthFields := make(map[string]string, len(cdData.InstanceFields))
	for _, inf := range cdData.InstanceFields {
		f := cg.Dex.Field(inf.FieldIdx)
		if inf.AccessFlags&dex.AccSynthetic != 0 || f.Name == "this$0" || strings.HasPrefix(f.Name, "val$") || strings.HasPrefix(f.Name, "$") {
			synthFields[f.Name] = f.Type
		}
	}

	// Analyze <init> IR
	ctorMth := cg.Dex.Method(ctorEM.MethodIdx)
	ci, ok := cg.Dex.ParseCodeItem(ctorEM.CodeOff)
	if !ok || ci.InsnsSize > 64 || len(ci.Tries) > 0 {
		return nil
	}
	insns := cg.Dex.DecodeInstructions(ci, nil)
	mir := &MethodIR{
		Dex:         cg.Dex,
		ClassDesc:   clsDesc,
		Method:      ctorMth,
		AccessFlags: ctorEM.AccessFlags,
		Code:        ci,
	}
	BuildCFG(mir, insns)
	if len(mir.Blocks) != 1 {
		return nil
	}
	BuildSSA(mir)
	InferTypes(mir)
	CleanKotlinIntrinsics(mir)

	paramIdxBySSA := make(map[int32]int, len(mir.Params))
	for i, pid := range mir.Params {
		paramIdxBySSA[pid] = i
	}

	fieldToParam := make(map[string]int, len(synthFields))
	outerThisField := ""
	var superArgs []anonSuperArg
	seenSuper := false

	for _, ins := range mir.Blocks[0].Insns {
		if ins.Dead || ins.Op == OpNop || ins.Op == OpPhi || ins.Op == OpReturn {
			continue
		}
		if ins.Op == OpConstInt || ins.Op == OpConstFloat || ins.Op == OpConstDouble ||
			ins.Op == OpConstStr || ins.Op == OpConstNull || ins.Op == OpConstClass {
			continue
		}
		if (ins.Op == OpMove || ins.Op == OpCheckCast) && len(ins.Args) == 1 {
			if ins.Args[0].SSA == mir.ThisVar {
				continue
			}
			if _, ok := resolveAnonCtorParam(mir, ins.Args[0].SSA, paramIdxBySSA); ok {
				continue
			}
			return nil
		}
		// JDK 18+/21 javac inserts `Objects.requireNonNull(this$0)` (or `this$0.getClass()`)
		// inside inner/anonymous class constructors before assigning synthetic `this$0`.
		if ins.Op == OpInvoke && len(ins.Args) == 1 && isAnonCtorNullCheck(ins) {
			if _, ok := resolveAnonCtorParam(mir, ins.Args[0].SSA, paramIdxBySSA); ok {
				continue
			}
			return nil
		}
		if ins.Op == OpInstancePut && ins.FieldRef.Class == clsDesc && len(ins.Args) == 2 && ins.Args[0].SSA == mir.ThisVar {
			fname := ins.FieldRef.Name
			ftype, isSynth := synthFields[fname]
			if !isSynth {
				return nil // non-synthetic field initialization inside <init> -> don't inline
			}
			pIdx, ok := resolveAnonCtorParam(mir, ins.Args[1].SSA, paramIdxBySSA)
			if !ok {
				return nil
			}
			fieldToParam[fname] = pIdx
			if fname == "this$0" || (outerThisField == "" && ftype == parentDesc) {
				outerThisField = fname
			}
			continue
		}
		if ins.Op == OpInvoke && ins.InvokeKind == InvokeDirect && ins.MethodRef.Name == "<init>" &&
			len(ins.Args) >= 1 && ins.Args[0].SSA == mir.ThisVar && !seenSuper {
			seenSuper = true
			for ai := 1; ai < len(ins.Args); ai++ {
				aSSA := ins.Args[ai].SSA
				if pIdx, ok := resolveAnonCtorParam(mir, aSSA, paramIdxBySSA); ok {
					superArgs = append(superArgs, anonSuperArg{FromParam: true, ParamIdx: pIdx})
					continue
				}
				v := mir.Var(aSSA)
				if v == nil || v.DefInsn == nil {
					return nil
				}
				var exp Type
				if ai-1 < len(ins.MethodRef.Params) {
					exp = TypeFromDesc(ins.MethodRef.Params[ai-1])
				}
				mc := newMethodCodegen(cg, mir, map[string]bool{})
				superArgs = append(superArgs, anonSuperArg{Literal: mc.formatVarTyped(aSSA, 0, exp)})
			}
			continue
		}
		// Any other statement in <init> prevents clean anonymous inlining
		return nil
	}
	if !seenSuper {
		return nil
	}

	// Determine base type (single interface or superclass) + optional generic signature
	supDesc := ""
	if cd.SuperclassIdx != dex.NoIndex {
		supDesc = cg.Dex.TypeDescriptor(cd.SuperclassIdx)
	}
	ifaces := cg.Dex.ClassInterfaces(cd)
	baseDesc := supDesc
	if (supDesc == "" || supDesc == "Ljava/lang/Object;") && len(ifaces) == 1 {
		baseDesc = ifaces[0]
	} else if len(ifaces) > 1 {
		return nil // anonymous class in Java can only extend 1 class OR implement 1 interface
	}
	if baseDesc == "" {
		baseDesc = "Ljava/lang/Object;"
	}

	baseSig := ""
	if clsSig, ok := cg.ParseClassSignature(dex.ExtractSignatureAnnotation(cdData.Annotations)); ok {
		if (supDesc == "" || supDesc == "Ljava/lang/Object;") && len(clsSig.Interfaces) == 1 {
			baseSig = clsSig.Interfaces[0]
		} else if clsSig.SuperClass != "" {
			baseSig = clsSig.SuperClass
		}
	}

	outerSimple := ShortClassName(parentDesc)
	if d := strings.LastIndexByte(outerSimple, '$'); d >= 0 && d+1 < len(outerSimple) {
		outerSimple = outerSimple[d+1:]
	}
	if cg.Renamer != nil {
		outerSimple = cg.Renamer.RenameClass(parentDesc, outerSimple)
	}

	return &anonClassInfo{
		ClassDefIdx:    cd.Index,
		ClassDesc:      clsDesc,
		ParentDesc:     parentDesc,
		OuterSimple:    outerSimple,
		CD:             cd,
		CDData:         cdData,
		BaseTypeDesc:   baseDesc,
		BaseSigType:    baseSig,
		FieldToParam:   fieldToParam,
		OuterThisField: outerThisField,
		SuperArgs:      superArgs,
	}
}

func isAnonCtorNullCheck(ins *Insn) bool {
	if ins == nil || ins.Op != OpInvoke || len(ins.Args) != 1 {
		return false
	}
	if ins.InvokeKind == InvokeStatic && ins.MethodRef.Class == "Ljava/util/Objects;" && ins.MethodRef.Name == "requireNonNull" {
		return true
	}
	if ins.InvokeKind == InvokeVirtual && ins.MethodRef.Class == "Ljava/lang/Object;" && ins.MethodRef.Name == "getClass" {
		return true
	}
	return false
}

func resolveAnonCtorParam(mir *MethodIR, ssaID int32, paramIdxBySSA map[int32]int) (int, bool) {
	cur := ssaID
	for depth := 0; depth < 6; depth++ {
		if pIdx, ok := paramIdxBySSA[cur]; ok {
			return pIdx, true
		}
		v := mir.Var(cur)
		if v == nil || v.DefInsn == nil {
			return 0, false
		}
		def := v.DefInsn
		switch {
		case (def.Op == OpMove || def.Op == OpCheckCast) && len(def.Args) == 1:
			cur = def.Args[0].SSA
		case def.Op == OpInvoke && def.InvokeKind == InvokeStatic &&
			def.MethodRef.Class == "Ljava/util/Objects;" && def.MethodRef.Name == "requireNonNull" && len(def.Args) == 1:
			cur = def.Args[0].SSA
		default:
			return 0, false
		}
	}
	return 0, false
}

func isAnonymousClassDesc(desc string) bool {
	d := strings.LastIndexByte(desc, '$')
	if d <= 0 || d+1 >= len(desc)-1 || desc[len(desc)-1] != ';' {
		return false
	}
	suffix := desc[d+1 : len(desc)-1]
	if suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

// formatInlineAnonClass renders `new BaseType(superArgs...) { ... }` at an OpConstructor call site.
func (mc *methodCodegen) formatInlineAnonClass(ins *Insn, ai *anonClassInfo) string {
	// Format caller constructor arguments first in the enclosing method's context
	argExprs := make([]string, len(ins.Args))
	for i, a := range ins.Args {
		var exp Type
		if i < len(ins.MethodRef.Params) {
			exp = TypeFromDesc(ins.MethodRef.Params[i])
		}
		argExprs[i] = mc.formatVarTyped(a.SSA, 0, exp)
	}

	// Build synthetic field replacement map for the anonymous class body
	repl := make(map[string]string, len(ai.FieldToParam))
	for fldName, pIdx := range ai.FieldToParam {
		if pIdx < len(argExprs) {
			if fldName == ai.OuterThisField && argExprs[pIdx] == "this" {
				repl[fldName] = ai.OuterSimple + ".this"
			} else {
				repl[fldName] = argExprs[pIdx]
			}
		}
	}

	// Build super(...) args
	var superArgStrs []string
	for _, sa := range ai.SuperArgs {
		if sa.FromParam {
			if sa.ParamIdx < len(argExprs) {
				superArgStrs = append(superArgStrs, argExprs[sa.ParamIdx])
			} else {
				superArgStrs = append(superArgStrs, "null")
			}
		} else {
			superArgStrs = append(superArgStrs, sa.Literal)
		}
	}

	cg := mc.cg
	baseType := ai.BaseSigType
	if baseType == "" {
		baseType = cg.formatTypeDesc(ai.BaseTypeDesc)
	}

	// Save enclosing method/class codegen state (because emitMethod reuses cg scratch maps/slices!)
	savedDesc := cg.classDesc
	savedName := cg.className
	savedIsEnum := cg.isEnumClass
	savedInstInits := cg.extractedInstInits
	savedOwnFields := cg.ownInstFields
	savedAnonRepl := cg.anonFieldRepl
	savedUsedNames := cg.usedNames
	savedDeclared := cg.declared
	savedLoopDecl := cg.loopDeclared
	savedVarNames := cg.varNames
	savedInlineMap := cg.inlineMap
	savedMethodBuf := append([]byte(nil), cg.methodBuf.Bytes()...)

	cg.classDesc = ai.ClassDesc
	cg.className = "Anonymous"
	cg.isEnumClass = false
	cg.extractedInstInits = nil
	cg.ownInstFields = nil
	cg.anonFieldRepl = repl
	cg.usedNames = nil
	cg.declared = nil
	cg.loopDeclared = nil
	cg.varNames = nil
	cg.inlineMap = nil

	var bodyBuf bytes.Buffer
	// Emit non-synthetic instance fields
	for _, inf := range ai.CDData.InstanceFields {
		f := cg.Dex.Field(inf.FieldIdx)
		if _, captured := ai.FieldToParam[f.Name]; captured {
			continue
		}
		cg.emitField(&bodyBuf, inf, false, nil, nil)
	}
	allM := append(append([]dex.EncodedMethod(nil), ai.CDData.DirectMethods...), ai.CDData.VirtualMethods...)
	emitted := 0
	for _, em := range allM {
		mth := cg.Dex.Method(em.MethodIdx)
		if mth.Name == "<init>" || mth.Name == "<clinit>" {
			continue
		}
		if cg.shouldSkipBridgeMethod(em, allM) {
			continue
		}
		if emitted > 0 {
			bodyBuf.WriteByte('\n')
		}
		_ = cg.emitMethod(&bodyBuf, em, nil)
		emitted++
	}

	// Restore outer class & method codegen scratch state
	cg.classDesc = savedDesc
	cg.className = savedName
	cg.isEnumClass = savedIsEnum
	cg.extractedInstInits = savedInstInits
	cg.ownInstFields = savedOwnFields
	cg.anonFieldRepl = savedAnonRepl
	cg.usedNames = savedUsedNames
	cg.declared = savedDeclared
	cg.loopDeclared = savedLoopDecl
	cg.varNames = savedVarNames
	cg.inlineMap = savedInlineMap
	cg.methodBuf.Reset()
	cg.methodBuf.Write(savedMethodBuf)

	if cg.inlinedAnons != nil {
		cg.inlinedAnons[ai.ClassDefIdx] = true
	}

	var out strings.Builder
	out.WriteString("new ")
	out.WriteString(baseType)
	out.WriteByte('(')
	out.WriteString(strings.Join(superArgStrs, ", "))
	out.WriteString(") {\n")
	for _, line := range strings.Split(strings.TrimSuffix(bodyBuf.String(), "\n"), "\n") {
		if line != "" {
			out.WriteString("        ")
			out.WriteString(line)
		}
		out.WriteByte('\n')
	}
	out.WriteString("        }")
	return out.String()
}
