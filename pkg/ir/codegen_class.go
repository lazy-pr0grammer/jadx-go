package ir

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// ClassCodegen emits clean, idiomatic Java source code for a single DEX class
// directly into a reusable bytes.Buffer. Maps and scratch buffers are reused
// across classes within a worker to minimize heap allocations and GC pressure.
type ClassCodegen struct {
	Dex          *dex.File
	ResLookup    func(uint32) (string, bool)
	Clsp         *clsp.Graph
	Renamer      *deobf.Renamer
	Decryptors   *DecryptorIndex
	EnumSwitches *EnumSwitchIndex

	pkgName    string
	className  string
	classDesc  string
	imports    map[string]string // simpleName -> fullJavaName (for collision-safe shortening)
	importList map[string]bool   // fullJavaName to emit in `import ...;`
	bodyBuf    bytes.Buffer      // reused across classes
	methodBuf  bytes.Buffer      // reused across methods for unused-local pruning

	// Per-compilation-unit & per-class ephemeral pass state (cleared after each top-level class)
	accessInlines      map[string]accessInlineInfo
	accessFailed       map[string]bool
	anonInlines        map[string]*anonClassInfo
	inlinedAnons       map[uint32]bool
	anonFieldRepl      map[string]string
	extractedInstInits map[string]string
	isEnumClass        bool
	ownInstFields      map[string]bool
	curKotlinMeta      *KotlinClassMeta
	curFieldSigs       map[string]string
	curMethodRetSigs   map[string]string

	// Reusable per-method scratch state (cleared before each method)
	usedNames    map[string]bool
	usedIdents   map[string]bool
	declared     map[string]bool
	loopDeclared map[string]bool
	varNames     []string
	inlineMap    []*Insn
}

// EmitClass decompiles one ClassDef (without nested inner classes) into out.
func (cg *ClassCodegen) EmitClass(cd dex.ClassDef, insnBuf []dex.DecodedInsn, out *bytes.Buffer) []dex.DecodedInsn {
	return cg.EmitClassWithInners(cd, InnerIndex{}, insnBuf, out)
}

// EmitClassWithInners decompiles a top-level ClassDef and nests any belonging inner classes
// (`Outer$Inner`) cleanly inside the same `.java` compilation unit.
func (cg *ClassCodegen) EmitClassWithInners(cd dex.ClassDef, innerIdx InnerIndex, insnBuf []dex.DecodedInsn, out *bytes.Buffer) []dex.DecodedInsn {
	cg.classDesc = cg.Dex.TypeDescriptor(cd.ClassIdx)
	fullJava := dex.DescriptorToJava(cg.classDesc)
	if idx := strings.LastIndexByte(fullJava, '.'); idx >= 0 {
		cg.pkgName = fullJava[:idx]
		cg.className = fullJava[idx+1:]
	} else {
		cg.pkgName = ""
		cg.className = fullJava
	}
	if cg.Renamer != nil {
		cg.className = cg.Renamer.RenameClass(cg.classDesc, cg.className)
	}
	if cg.imports == nil {
		cg.imports = make(map[string]string, 16)
		cg.importList = make(map[string]bool, 16)
	} else {
		clear(cg.imports)
		clear(cg.importList)
	}
	cg.imports[cg.className] = fullJava

	// Collect synthetic access$* / $$Nest$* accessors and inlinable anonymous classes across this compilation unit
	cg.accessInlines = cg.collectSyntheticAccessors(cd, innerIdx)
	if len(cg.accessInlines) > 0 {
		cg.accessFailed = make(map[string]bool, len(cg.accessInlines))
	} else {
		cg.accessFailed = nil
	}
	cg.anonInlines = cg.collectAnonClasses(cd, innerIdx)
	if len(cg.anonInlines) > 0 {
		cg.inlinedAnons = make(map[uint32]bool, len(cg.anonInlines))
	} else {
		cg.inlinedAnons = nil
	}
	defer func() {
		cg.accessInlines = nil
		cg.accessFailed = nil
		cg.anonInlines = nil
		cg.inlinedAnons = nil
		cg.anonFieldRepl = nil
		cg.extractedInstInits = nil
		cg.ownInstFields = nil
		cg.isEnumClass = false
	}()

	// Render class body into reusable buffer so we collect all imports first!
	cg.bodyBuf.Reset()
	insnBuf = cg.emitClassBody(&cg.bodyBuf, cd, innerIdx, insnBuf)

	// Assemble final file: package + sorted imports + body
	if cg.pkgName != "" {
		out.WriteString("package ")
		out.WriteString(cg.pkgName)
		out.WriteString(";\n\n")
	}
	if len(cg.importList) > 0 {
		sorted := make([]string, 0, len(cg.importList))
		for imp := range cg.importList {
			sorted = append(sorted, imp)
		}
		sort.Strings(sorted)
		for _, imp := range sorted {
			out.WriteString("import ")
			out.WriteString(imp)
			out.WriteString(";\n")
		}
		out.WriteByte('\n')
	}
	out.Write(cg.bodyBuf.Bytes())
	return insnBuf
}

func (cg *ClassCodegen) emitClassBody(body *bytes.Buffer, cd dex.ClassDef, innerIdx InnerIndex, insnBuf []dex.DecodedInsn) []dex.DecodedInsn {
	cdData := cg.Dex.ParseClassData(cd)

	// Extract Kotlin @Metadata / @SourceDebugExtension SMAP / data-class toString() context (single concise header comment)
	var ktMeta *KotlinClassMeta
	if len(cdData.Annotations) > 0 {
		ktMeta = ExtractKotlinMetadata(cdData.Annotations)
		if ktMeta != nil && ktMeta.Kind == 1 {
			if alias, hints, ok := ParseKotlinDataToString(cg.Dex, cd); ok {
				ktMeta.IsDataCls = true
				if ktMeta.ClassAlias == "" {
					ktMeta.ClassAlias = alias
				}
				ktMeta.FieldHints = hints
			}
		}
		if hdr := formatKotlinComment(ktMeta); hdr != "" {
			body.WriteString(hdr)
		}
	}

	// Class annotations (skip internal dalvik.annotation.* metadata annotations)
	cg.emitAnnotations(body, cdData.Annotations, "")

	// Class header (with generic signature from dalvik.annotation.Signature when present)
	clsSig, hasClsSig := cg.ParseClassSignature(dex.ExtractSignatureAnnotation(cdData.Annotations))
	clsFlags := cd.AccessFlags
	// For nested inner classes, DEX stores the true Java modifiers (e.g. `static`, `public`)
	// inside the `Ldalvik/annotation/InnerClass;` system annotation rather than class_def.access_flags.
	if innerFlags, ok := extractInnerClassAccessFlags(cdData.Annotations); ok {
		clsFlags |= innerFlags
	}
	isEnum := clsFlags&dex.AccEnum != 0

	cg.emitClassModifiers(body, clsFlags)
	if clsFlags&dex.AccAnnotation != 0 {
		body.WriteString("@interface ")
	} else if clsFlags&dex.AccInterface != 0 {
		body.WriteString("interface ")
	} else if isEnum {
		body.WriteString("enum ")
	} else {
		body.WriteString("class ")
	}
	body.WriteString(cg.className)
	if hasClsSig && clsSig.TypeParams != "" {
		body.WriteString(clsSig.TypeParams)
	}

	// Superclass
	if hasClsSig && clsSig.SuperClass != "" && !isEnum {
		body.WriteString(" extends ")
		body.WriteString(clsSig.SuperClass)
	} else if cd.SuperclassIdx != dex.NoIndex {
		supDesc := cg.Dex.TypeDescriptor(cd.SuperclassIdx)
		if supDesc != "" && supDesc != "Ljava/lang/Object;" &&
			!(isEnum && supDesc == "Ljava/lang/Enum;") {
			body.WriteString(" extends ")
			body.WriteString(cg.formatTypeDesc(supDesc))
		}
	}

	// Interfaces
	if hasClsSig && len(clsSig.Interfaces) > 0 && cd.AccessFlags&dex.AccAnnotation == 0 {
		if cd.AccessFlags&dex.AccInterface != 0 {
			body.WriteString(" extends ")
		} else {
			body.WriteString(" implements ")
		}
		body.WriteString(strings.Join(clsSig.Interfaces, ", "))
	} else {
		ifaces := cg.Dex.ClassInterfaces(cd)
		if len(ifaces) > 0 && cd.AccessFlags&dex.AccAnnotation == 0 {
			if cd.AccessFlags&dex.AccInterface != 0 {
				body.WriteString(" extends ")
			} else {
				body.WriteString(" implements ")
			}
			for i, ifc := range ifaces {
				if i > 0 {
					body.WriteString(", ")
				}
				body.WriteString(cg.formatTypeDesc(ifc))
			}
		}
	}
	body.WriteString(" {\n")

	// Save/restore per-class state so nested inner classes never clobber outer class pass state
	savedInstInits := cg.extractedInstInits
	savedIsEnum := cg.isEnumClass
	savedOwnFields := cg.ownInstFields
	savedKotlinMeta := cg.curKotlinMeta
	savedFieldSigs := cg.curFieldSigs
	savedMethodRetSigs := cg.curMethodRetSigs
	cg.curKotlinMeta = ktMeta
	cg.isEnumClass = isEnum
	cg.ownInstFields = nil
	cg.curFieldSigs = nil
	cg.curMethodRetSigs = nil
	if len(cdData.InstanceFields) > 0 {
		cg.ownInstFields = make(map[string]bool, len(cdData.InstanceFields))
		for _, inf := range cdData.InstanceFields {
			cg.ownInstFields[cg.Dex.Field(inf.FieldIdx).Name] = true
		}
	}
	for _, ef := range append(append([]dex.EncodedField(nil), cdData.StaticFields...), cdData.InstanceFields...) {
		if sig := dex.ExtractSignatureAnnotation(ef.Annotations); sig != "" {
			if fSig, ok := cg.ParseFieldSignature(sig); ok && strings.ContainsRune(fSig, '<') {
				if cg.curFieldSigs == nil {
					cg.curFieldSigs = make(map[string]string, 4)
				}
				cg.curFieldSigs[cg.Dex.Field(ef.FieldIdx).Name] = fSig
			}
		}
	}
	for _, em := range append(append([]dex.EncodedMethod(nil), cdData.DirectMethods...), cdData.VirtualMethods...) {
		if sig := dex.ExtractSignatureAnnotation(em.Annotations); sig != "" {
			if ms, ok := cg.ParseMethodSignature(sig); ok && strings.ContainsRune(ms.ReturnType, '<') {
				if cg.curMethodRetSigs == nil {
					cg.curMethodRetSigs = make(map[string]string, 4)
				}
				m := cg.Dex.Method(em.MethodIdx)
				cg.curMethodRetSigs[m.Name+"#"+itoaSmall(len(m.Params))] = ms.ReturnType
			}
		}
	}
	defer func() {
		cg.extractedInstInits = savedInstInits
		cg.isEnumClass = savedIsEnum
		cg.ownInstFields = savedOwnFields
		cg.curKotlinMeta = savedKotlinMeta
		cg.curFieldSigs = savedFieldSigs
		cg.curMethodRetSigs = savedMethodRetSigs
	}()

	// Collect static final fields initialized in <clinit> so we don't emit a conflicting
	// default value on the field declaration (e.g. `static final boolean DEBUG = false; static { DEBUG = ...; }`).
	clinitAssigned := cg.findClinitAssignedStaticFields(cdData.DirectMethods)

	// Run ExtractFieldInit and EnumVisitor passes
	var enumInfo enumClassInfo
	var extractedStaticInits map[string]string
	var prebuiltClinit *MethodIR
	var hideClinit bool
	if isEnum {
		enumInfo = cg.analyzeEnumClass(cd, cdData, innerIdx)
		if enumInfo.Valid {
			prebuiltClinit = enumInfo.ClinitIR
			hideClinit = prebuiltClinit == nil
		}
		cg.extractedInstInits = nil
	} else {
		extractedStaticInits, prebuiltClinit, hideClinit = cg.extractStaticFieldInits(cdData)
		cg.extractedInstInits = cg.extractInstanceFieldInits(cdData)
	}

	// Enum constants (when class is an enum)
	var enumConsts []string
	var nonEnumStaticFields []dex.EncodedField
	if isEnum {
		for _, sf := range cdData.StaticFields {
			fld := cg.Dex.Field(sf.FieldIdx)
			if sf.AccessFlags&dex.AccEnum != 0 && fld.Type == cg.classDesc {
				if !enumInfo.Valid {
					enumConsts = append(enumConsts, sanitizeIdent(fld.Name, "ENUM"))
				}
				continue
			}
			if isSyntheticEnumField(sf, fld) {
				continue
			}
			nonEnumStaticFields = append(nonEnumStaticFields, sf)
		}
		if enumInfo.Valid && len(enumInfo.Constants) > 0 {
			hasBodies := false
			for _, ec := range enumInfo.Constants {
				if ec.SubClassIdx >= 0 || len(ec.Args) > 0 {
					hasBodies = true
					break
				}
			}
			if !hasBodies {
				for _, ec := range enumInfo.Constants {
					enumConsts = append(enumConsts, sanitizeIdent(ec.Name, "ENUM"))
				}
				body.WriteString("    ")
				body.WriteString(strings.Join(enumConsts, ", "))
				body.WriteString(";\n")
			} else {
				for idx, ec := range enumInfo.Constants {
					enumConsts = append(enumConsts, ec.Name)
					body.WriteString("    ")
					body.WriteString(sanitizeIdent(ec.Name, "ENUM"))
					if len(ec.Args) > 0 {
						body.WriteByte('(')
						body.WriteString(strings.Join(ec.Args, ", "))
						body.WriteByte(')')
					}
					if ec.SubClassIdx >= 0 {
						body.WriteString(" {\n")
						subCD := cg.Dex.ClassDefAt(uint32(ec.SubClassIdx))
						insnBuf = cg.emitEnumConstantBody(body, subCD, innerIdx, insnBuf)
						body.WriteString("    }")
					}
					if idx+1 < len(enumInfo.Constants) {
						body.WriteString(",\n")
					} else {
						body.WriteString(";\n")
					}
				}
			}
		} else if len(enumConsts) > 0 {
			body.WriteString("    ")
			body.WriteString(strings.Join(enumConsts, ", "))
			body.WriteString(";\n")
		}
	} else {
		nonEnumStaticFields = cdData.StaticFields
	}

	// Static fields
	for _, sf := range nonEnumStaticFields {
		cg.emitField(body, sf, true, clinitAssigned, extractedStaticInits)
	}
	// Instance fields
	for _, inf := range cdData.InstanceFields {
		cg.emitField(body, inf, false, nil, cg.extractedInstInits)
	}
	if len(enumConsts)+len(nonEnumStaticFields)+len(cdData.InstanceFields) > 0 {
		body.WriteByte('\n')
	}

	// Direct methods (constructors, static, private) + Virtual methods
	allMethods := make([]dex.EncodedMethod, 0, len(cdData.DirectMethods)+len(cdData.VirtualMethods))
	allMethods = append(allMethods, cdData.DirectMethods...)
	allMethods = append(allMethods, cdData.VirtualMethods...)

	// Count explicit constructors so we can suppress the trivial compiler-generated `public Foo() {}`
	ctorCount := 0
	for _, em := range allMethods {
		if cg.Dex.Method(em.MethodIdx).Name == "<init>" {
			ctorCount++
		}
	}

	// Emit outer class methods first so inlinable anonymous classes are recorded in cg.inlinedAnons.
	// Track optimistically skipped synthetic access$* helpers in case an inner class needs fallback emission.
	var skippedAccessors []dex.EncodedMethod
	emittedMth := 0
	for _, em := range allMethods {
		mth := cg.Dex.Method(em.MethodIdx)
		if mth.Name == "<clinit>" {
			if hideClinit {
				continue
			}
			if prebuiltClinit != nil {
				if emittedMth > 0 {
					body.WriteByte('\n')
				}
				body.WriteString("    static {\n")
				safeEmitBody(body, "V", func() {
					region := StructureCFG(prebuiltClinit)
					mc := newMethodCodegen(cg, prebuiltClinit, map[string]bool{})
					mc.emitMethodRegion(body, region)
				})
				body.WriteString("    }\n")
				emittedMth++
				continue
			}
		}
		if isEnum && cg.isSyntheticEnumMethod(em) {
			continue
		}
		if cg.shouldSkipBridgeMethod(em, allMethods) {
			continue
		}
		if len(cg.accessInlines) > 0 && em.AccessFlags&(dex.AccStatic|dex.AccSynthetic) == (dex.AccStatic|dex.AccSynthetic) {
			sigKey := methodSigKey(mth)
			if _, ok := cg.accessInlines[sigKey]; ok {
				skippedAccessors = append(skippedAccessors, em)
				continue
			}
		}
		// Skip lone empty public no-arg constructor (matches javac's implicit default constructor)
		if ctorCount == 1 && !isEnum && cg.isTrivialDefaultCtor(em) {
			continue
		}
		if emittedMth > 0 {
			body.WriteByte('\n')
		}
		insnBuf = cg.emitMethod(body, em, insnBuf)
		emittedMth++
	}

	// Emit nested inner classes (`Outer$Inner`) that were NOT inlined as anonymous classes or enum bodies
	var innerClassesBuf bytes.Buffer
	var deferSwitchMapInners []uint32
	if children := innerIdx.Children[cd.Index]; len(children) > 0 {
		for _, childIdx := range children {
			if enumInfo.ConsumedInners[childIdx] || (cg.inlinedAnons != nil && cg.inlinedAnons[childIdx]) {
				continue
			}
			childCD := cg.Dex.ClassDefAt(childIdx)
			if isEmptySyntheticClass(cg.Dex, childCD, innerIdx) {
				continue
			}
			if isPureSwitchMapClass(cg.Dex, childCD) {
				deferSwitchMapInners = append(deferSwitchMapInners, childIdx)
				continue
			}
			insnBuf = cg.emitNestedInnerClass(&innerClassesBuf, childCD, innerIdx, insnBuf, "    ")
		}
	}

	// Fallback-emit any synthetic access$* helper whose inlining failed at a call site
	for _, em := range skippedAccessors {
		sigKey := methodSigKey(cg.Dex.Method(em.MethodIdx))
		if cg.accessFailed[sigKey] {
			if emittedMth > 0 {
				body.WriteByte('\n')
			}
			insnBuf = cg.emitMethod(body, em, insnBuf)
			emittedMth++
		}
	}

	if innerClassesBuf.Len() > 0 {
		body.Write(innerClassesBuf.Bytes())
	}
	// Only emit synthetic $SwitchMap$ helper classes if still referenced in the rendered outer/inner body!
	for _, childIdx := range deferSwitchMapInners {
		if bodyReferencesSwitchMap(body) {
			childCD := cg.Dex.ClassDefAt(childIdx)
			insnBuf = cg.emitNestedInnerClass(body, childCD, innerIdx, insnBuf, "    ")
		}
	}

	body.WriteString("}\n")
	return insnBuf
}

func (cg *ClassCodegen) findClinitAssignedStaticFields(directMethods []dex.EncodedMethod) map[string]bool {
	var assigned map[string]bool
	for _, em := range directMethods {
		mth := cg.Dex.Method(em.MethodIdx)
		if mth.Name != "<clinit>" || em.CodeOff == 0 {
			continue
		}
		ci, ok := cg.Dex.ParseCodeItem(em.CodeOff)
		if !ok {
			continue
		}
		insns := cg.Dex.DecodeInstructions(ci, nil)
		for _, di := range insns {
			if di.Op >= 0x67 && di.Op <= 0x6d { // sput*
				fld := cg.Dex.Field(uint32(di.B))
				if fld.Class == cg.classDesc {
					if assigned == nil {
						assigned = make(map[string]bool)
					}
					assigned[fld.Name] = true
				}
			}
		}
	}
	return assigned
}

func (cg *ClassCodegen) isTrivialDefaultCtor(em dex.EncodedMethod) bool {
	if em.CodeOff == 0 || len(em.Annotations) > 0 {
		return false
	}
	mth := cg.Dex.Method(em.MethodIdx)
	if mth.Name != "<init>" || len(mth.Params) != 0 {
		return false
	}
	if em.AccessFlags&dex.AccPublic == 0 {
		return false
	}
	ci, ok := cg.Dex.ParseCodeItem(em.CodeOff)
	if !ok || ci.InsnsSize > 6 {
		return false
	}
	insns := cg.Dex.DecodeInstructions(ci, nil)
	if len(insns) != 2 {
		return false
	}
	// Only `invoke-direct {p0}, Ljava/lang/Object;-><init>()V; return-void`
	if insns[0].Op == 0x70 && insns[1].Op == 0x0e {
		cm := cg.Dex.Method(uint32(insns[0].B))
		return cm.Class == "Ljava/lang/Object;" && cm.Name == "<init>" && len(cm.Params) == 0
	}
	return false
}

func (cg *ClassCodegen) isSyntheticEnumMethod(em dex.EncodedMethod) bool {
	mth := cg.Dex.Method(em.MethodIdx)
	if mth.Name == "<clinit>" || mth.Name == "$values" {
		return true
	}
	if mth.Name == "values" && len(mth.Params) == 0 {
		return true
	}
	if mth.Name == "valueOf" && len(mth.Params) == 1 && mth.Params[0] == "Ljava/lang/String;" {
		return true
	}
	if mth.Name == "getEntries" && len(mth.Params) == 0 && mth.ReturnType == "Lkotlin/enums/EnumEntries;" {
		return true
	}
	// Skip synthetic enum constructor bridge taking trailing d8 `-IA` marker parameter
	if mth.Name == "<init>" && len(mth.Params) >= 3 && strings.HasSuffix(mth.Params[len(mth.Params)-1], "-IA;") {
		return true
	}
	return cg.isTrivialEnumCtor(em)
}

func (cg *ClassCodegen) emitField(w *bytes.Buffer, ef dex.EncodedField, isStatic bool, clinitAssigned map[string]bool, extractedInits map[string]string) {
	fld := cg.Dex.Field(ef.FieldIdx)
	cg.emitAnnotations(w, ef.Annotations, "    ")
	w.WriteString("    ")
	cg.emitMemberModifiers(w, ef.AccessFlags, true)
	if fSig, ok := cg.ParseFieldSignature(dex.ExtractSignatureAnnotation(ef.Annotations)); ok {
		w.WriteString(fSig)
	} else {
		w.WriteString(cg.formatTypeDesc(fld.Type))
	}
	w.WriteByte(' ')
	fldName := fld.Name
	if cg.Renamer != nil {
		fldName = cg.Renamer.RenameField(cg.classDesc, fldName)
	}
	w.WriteString(sanitizeIdent(fldName, "field"))
	if initExpr, ok := extractedInits[fld.Name]; ok && initExpr != "" {
		w.WriteString(" = ")
		w.WriteString(initExpr)
	} else {
		skipInit := isStatic && ef.AccessFlags&dex.AccFinal != 0 && clinitAssigned[fld.Name]
		if !skipInit && isStatic && ef.StaticValue != nil && ef.StaticValue.Type != dex.ValueNull {
			w.WriteString(" = ")
			w.WriteString(cg.formatEncodedValue(*ef.StaticValue, fld.Type))
		} else if !skipInit && isStatic && ef.StaticValue != nil && ef.StaticValue.Type == dex.ValueNull && ef.AccessFlags&dex.AccFinal != 0 {
			w.WriteString(" = null")
		}
	}
	w.WriteString(";\n")
}

// buildMethodIR runs the full IR pipeline for a single DEX method (recovering safely on malformed bytecode).
func (cg *ClassCodegen) buildMethodIR(em dex.EncodedMethod, mth dex.MethodID, insnBuf []dex.DecodedInsn) *MethodIR {
	if em.CodeOff == 0 {
		return nil
	}
	ci, ok := cg.Dex.ParseCodeItem(em.CodeOff)
	if !ok {
		return nil
	}
	var mir *MethodIR
	func() {
		defer func() {
			if r := recover(); r != nil {
				mir = nil
			}
		}()
		insns := cg.Dex.DecodeInstructions(ci, insnBuf)
		mir = &MethodIR{
			Dex:         cg.Dex,
			ClassDesc:   cg.classDesc,
			Method:      mth,
			AccessFlags: em.AccessFlags,
			Code:        ci,
			Debug:       cg.Dex.ParseDebugInfo(ci.DebugInfoOff, int(ci.RegistersSize), ci.InsnsSize),
			Signature:   dex.ExtractSignatureAnnotation(em.Annotations),
			Throws:      dex.ExtractThrowsAnnotation(em.Annotations),
			ResLookup:   cg.ResLookup,
			Clsp:        cg.Clsp,
		}
		BuildCFG(mir, insns)
		BuildSSA(mir)
		InferTypes(mir)
		inlineSyntheticAccessors(mir, cg.accessInlines, cg.accessFailed)
		foldConstantsAndAlgebra(mir)
		DecryptStrings(mir, cg.Decryptors)
		DeobfuscateIR(mir)
		CleanKotlinIntrinsics(mir)
	}()
	return mir
}

func (cg *ClassCodegen) emitMethod(w *bytes.Buffer, em dex.EncodedMethod, insnBuf []dex.DecodedInsn) []dex.DecodedInsn {
	mth := cg.Dex.Method(em.MethodIdx)
	cg.emitAnnotations(w, em.Annotations, "    ")

	// Static initializer block
	if mth.Name == "<clinit>" {
		w.WriteString("    static {\n")
		if em.CodeOff != 0 {
			insnBuf = cg.emitMethodBody(w, em, mth, insnBuf)
		}
		w.WriteString("    }\n")
		return insnBuf
	}

	mthSig, hasMthSig := cg.ParseMethodSignature(dex.ExtractSignatureAnnotation(em.Annotations))

	var mir *MethodIR
	var ci dex.CodeItem
	hasCode := false
	var buildPanic any
	if em.CodeOff != 0 {
		if parsed, ok := cg.Dex.ParseCodeItem(em.CodeOff); ok {
			ci = parsed
			hasCode = true
			func() {
				defer func() {
					if r := recover(); r != nil {
						buildPanic = r
						mir = nil
					}
				}()
				insnBuf = cg.Dex.DecodeInstructions(ci, insnBuf)
				mir = &MethodIR{
					Dex:         cg.Dex,
					ClassDesc:   cg.classDesc,
					Method:      mth,
					AccessFlags: em.AccessFlags,
					Code:        ci,
					Debug:       cg.Dex.ParseDebugInfo(ci.DebugInfoOff, int(ci.RegistersSize), ci.InsnsSize),
					Signature:   dex.ExtractSignatureAnnotation(em.Annotations),
					Throws:      dex.ExtractThrowsAnnotation(em.Annotations),
					ResLookup:   cg.ResLookup,
					Clsp:        cg.Clsp,
				}
				BuildCFG(mir, insnBuf)
				BuildSSA(mir)
				InferTypes(mir)
				inlineSyntheticAccessors(mir, cg.accessInlines, cg.accessFailed)
				if hasMthSig || cg.curFieldSigs != nil || cg.curMethodRetSigs != nil {
					PropagateGenerics(cg, mir, cg.curFieldSigs, cg.curMethodRetSigs, mthSig.Params, mthSig.ReturnType)
				}
				foldConstantsAndAlgebra(mir)
				DecryptStrings(mir, cg.Decryptors)
				DeobfuscateIR(mir)
				CleanKotlinIntrinsics(mir)
				if mth.Name == "<init>" && len(cg.extractedInstInits) > 0 {
					stripExtractedCtorFieldInits(mir, cg.extractedInstInits)
				}
				// Apply recovered Kotlin @Metadata parameter names to unnamed parameters
				if cg.curKotlinMeta != nil && len(mir.Params) > 0 {
					if ktParams := cg.curKotlinMeta.LookupParamNames(mth.Name, len(mir.Params)); len(ktParams) == len(mir.Params) {
						for pi, pid := range mir.Params {
							if pv := mir.Var(pid); pv != nil && pv.Name == "" && isValidJavaIdent(ktParams[pi]) {
								pv.Name = ktParams[pi]
							}
						}
					}
				}
			}()
		}
	}

	// Emit @Override when classpath graph confirms a superclass/interface declares this method
	if cg.Clsp != nil && mth.Name != "<init>" && mth.Name != "<clinit>" &&
		em.AccessFlags&(dex.AccStatic|dex.AccPrivate) == 0 &&
		cg.Clsp.IsOverride(cg.classDesc, mth.Name, len(mth.Params)) {
		w.WriteString("    @Override\n")
	}

	// For enum constructors, strip synthetic leading (String name, int ordinal) parameters
	// and strip invalid public/protected modifiers (Java requires enum constructors to be private or package-private).
	isEnumCtor := cg.isEnumClass && mth.Name == "<init>" && len(mth.Params) >= 2 &&
		mth.Params[0] == "Ljava/lang/String;" && mth.Params[1] == "I"
	mthFlags := em.AccessFlags
	if isEnumCtor {
		mthFlags &^= dex.AccPublic | dex.AccProtected
	}

	w.WriteString("    ")
	cg.emitMemberModifiers(w, mthFlags, false)
	if hasMthSig && mthSig.TypeParams != "" {
		w.WriteString(mthSig.TypeParams)
		w.WriteByte(' ')
	}
	if mth.Name == "<init>" {
		w.WriteString(cg.className)
	} else {
		if hasMthSig && mthSig.ReturnType != "" {
			w.WriteString(mthSig.ReturnType)
		} else {
			w.WriteString(cg.formatTypeDesc(mth.ReturnType))
		}
		w.WriteByte(' ')
		mthName := mth.Name
		if cg.Renamer != nil {
			mthName = cg.Renamer.RenameMethod(cg.classDesc, mthName)
		}
		w.WriteString(sanitizeIdent(mthName, "method"))
	}

	// Parameters
	w.WriteByte('(')
	usedParamNames := make(map[string]bool)
	paramStart := 0
	if isEnumCtor {
		paramStart = 2
	}
	emittedParam := 0
	for i, pDesc := range mth.Params {
		if i < paramStart {
			if mir != nil && i < len(mir.Params) {
				if pv := mir.Var(mir.Params[i]); pv != nil {
					pv.Name = fmt.Sprintf("$enum$p%d", i)
					usedParamNames[pv.Name] = true
				}
			}
			continue
		}
		if emittedParam > 0 {
			w.WriteString(", ")
		}
		emittedParam++
		if i < len(em.ParamAnnotations) && len(em.ParamAnnotations[i]) > 0 {
			for _, pa := range em.ParamAnnotations[i] {
				if !strings.HasPrefix(pa.TypeDesc, "Ldalvik/annotation/") {
					w.WriteByte('@')
					w.WriteString(cg.formatTypeDesc(pa.TypeDesc))
					w.WriteByte(' ')
				}
			}
		}
		var pTypeStr string
		if hasMthSig && len(mthSig.Params) == len(mth.Params) {
			pTypeStr = mthSig.Params[i]
		} else if hasMthSig && isEnumCtor && len(mthSig.Params) == len(mth.Params)-2 {
			pTypeStr = mthSig.Params[i-2]
		} else {
			pTypeStr = cg.formatTypeDesc(pDesc)
		}
		if em.AccessFlags&dex.AccVarargs != 0 && i == len(mth.Params)-1 {
			pTypeStr = formatVarargsType(pTypeStr)
		}
		w.WriteString(pTypeStr)
		w.WriteByte(' ')
		pName := ""
		if mir != nil && i < len(mir.Params) {
			if pv := mir.Var(mir.Params[i]); pv != nil {
				pName = pv.Name
			}
		}
		pName = pickUniqueName(pName, TypeFromDesc(pDesc), fmt.Sprintf("p%d", i), usedParamNames)
		if mir != nil && i < len(mir.Params) {
			if pv := mir.Var(mir.Params[i]); pv != nil {
				pv.Name = pName
			}
		}
		w.WriteString(pName)
	}
	w.WriteByte(')')

	throws := dex.ExtractThrowsAnnotation(em.Annotations)
	if len(throws) > 0 {
		w.WriteString(" throws ")
		for i, t := range throws {
			if i > 0 {
				w.WriteString(", ")
			}
			w.WriteString(cg.formatTypeDesc(t))
		}
	}

	if !hasCode || em.AccessFlags&(dex.AccAbstract|dex.AccNative) != 0 {
		w.WriteString(";\n")
		return insnBuf
	}

	w.WriteString(" {\n")
	if buildPanic != nil {
		fmt.Fprintf(w, "        // Recovered from malformed/obfuscated bytecode (%v)\n", buildPanic)
		emitFallbackReturn(w, mth.ReturnType)
	} else if mir != nil {
		safeEmitBody(w, mth.ReturnType, func() {
			region := StructureCFG(mir)
			mc := newMethodCodegen(cg, mir, usedParamNames)
			mc.emitMethodRegion(w, region)
		})
	}
	w.WriteString("    }\n")
	return insnBuf
}

func (cg *ClassCodegen) emitMethodBody(w *bytes.Buffer, em dex.EncodedMethod, mth dex.MethodID, insnBuf []dex.DecodedInsn) []dex.DecodedInsn {
	ci, ok := cg.Dex.ParseCodeItem(em.CodeOff)
	if !ok {
		return insnBuf
	}
	safeEmitBody(w, "V", func() {
		insnBuf = cg.Dex.DecodeInstructions(ci, insnBuf)
		mir := &MethodIR{
			Dex:         cg.Dex,
			ClassDesc:   cg.classDesc,
			Method:      mth,
			AccessFlags: em.AccessFlags,
			Code:        ci,
			Debug:       cg.Dex.ParseDebugInfo(ci.DebugInfoOff, int(ci.RegistersSize), ci.InsnsSize),
			ResLookup:   cg.ResLookup,
			Clsp:        cg.Clsp,
		}
		BuildCFG(mir, insnBuf)
		BuildSSA(mir)
		InferTypes(mir)
		inlineSyntheticAccessors(mir, cg.accessInlines, cg.accessFailed)
		foldConstantsAndAlgebra(mir)
		DecryptStrings(mir, cg.Decryptors)
		DeobfuscateIR(mir)
		CleanKotlinIntrinsics(mir)
		region := StructureCFG(mir)
		mc := newMethodCodegen(cg, mir, map[string]bool{})
		mc.emitMethodRegion(w, region)
	})
	return insnBuf
}

func (cg *ClassCodegen) formatType(t Type) string {
	if t.Desc != "" {
		return cg.formatTypeDesc(t.Desc)
	}
	switch t.Kind {
	case TypeVoid:
		return "void"
	case TypeBoolean:
		return "boolean"
	case TypeByte:
		return "byte"
	case TypeChar:
		return "char"
	case TypeShort:
		return "short"
	case TypeInt:
		return "int"
	case TypeLong:
		return "long"
	case TypeFloat:
		return "float"
	case TypeDouble:
		return "double"
	default:
		return "Object"
	}
}

func (cg *ClassCodegen) formatTypeDesc(desc string) string {
	if desc == "" {
		return "Object"
	}
	dims := 0
	for dims < len(desc) && desc[dims] == '[' {
		dims++
	}
	base := desc[dims:]
	javaName := dex.DescriptorToJava(base)

	// Primitive?
	if len(base) == 1 {
		if dims == 0 {
			return javaName
		}
		return javaName + strings.Repeat("[]", dims)
	}

	// Object type: apply Renamer if enabled, then shorten via import table when safe
	if cg.Renamer != nil {
		if dot := strings.LastIndexByte(javaName, '.'); dot >= 0 {
			renamed := cg.Renamer.RenameClass(base, javaName[dot+1:])
			javaName = javaName[:dot+1] + renamed
		} else {
			javaName = cg.Renamer.RenameClass(base, javaName)
		}
	}
	short := cg.shortenClassName(javaName)
	if dims == 0 {
		return short
	}
	return short + strings.Repeat("[]", dims)
}

func (cg *ClassCodegen) shortenClassName(full string) string {
	idx := strings.LastIndexByte(full, '.')
	if idx < 0 {
		return full
	}
	pkg := full[:idx]
	simple := full[idx+1:]
	// Inner classes use '$' in DEX; shorten if in same package or java.lang,
	// and normalize numeric anonymous names (`Foo$1` -> `Foo.AnonymousClass1`) so javac accepts them.
	if strings.ContainsRune(simple, '$') {
		parts := strings.Split(simple, "$")
		for i := 1; i < len(parts); i++ {
			if len(parts[i]) > 0 && parts[i][0] >= '0' && parts[i][0] <= '9' {
				parts[i] = "AnonymousClass" + parts[i]
			}
		}
		dotted := strings.Join(parts, ".")
		if pkg == cg.pkgName || pkg == "java.lang" {
			return dotted
		}
		return pkg + "." + dotted
	}
	if pkg == "java.lang" || pkg == cg.pkgName {
		if existing, ok := cg.imports[simple]; !ok || existing == full {
			cg.imports[simple] = full
			return simple
		}
		return full
	}
	if existing, ok := cg.imports[simple]; ok {
		if existing == full {
			return simple
		}
		return full // name collision: keep fully-qualified
	}
	cg.imports[simple] = full
	cg.importList[full] = true
	return simple
}

func (cg *ClassCodegen) emitAnnotations(w *bytes.Buffer, anns []dex.Annotation, indent string) {
	for _, a := range anns {
		if isInternalMetadataAnnotation(a.TypeDesc) {
			continue
		}
		w.WriteString(indent)
		w.WriteByte('@')
		w.WriteString(cg.formatTypeDesc(a.TypeDesc))
		if len(a.Elements) > 0 {
			w.WriteByte('(')
			for i, el := range a.Elements {
				if i > 0 {
					w.WriteString(", ")
				}
				if len(a.Elements) > 1 || el.Name != "value" {
					w.WriteString(el.Name)
					w.WriteString(" = ")
				}
				w.WriteString(cg.formatEncodedValue(el.Value, ""))
			}
			w.WriteByte(')')
		}
		w.WriteByte('\n')
	}
}

func (cg *ClassCodegen) formatEncodedValue(v dex.EncodedValue, hintDesc string) string {
	switch v.Type {
	case dex.ValueBoolean:
		if v.BoolVal {
			return "true"
		}
		return "false"
	case dex.ValueByte:
		return fmt.Sprintf("(byte) %d", v.IntVal)
	case dex.ValueShort:
		return fmt.Sprintf("(short) %d", v.IntVal)
	case dex.ValueChar:
		return quoteJavaChar(rune(v.IntVal))
	case dex.ValueInt:
		if hintDesc == "Z" {
			if v.IntVal != 0 {
				return "true"
			}
			return "false"
		}
		return strconv.FormatInt(v.IntVal, 10)
	case dex.ValueLong:
		return strconv.FormatInt(v.IntVal, 10) + "L"
	case dex.ValueFloat:
		return formatFloat32(float32(v.FloatVal))
	case dex.ValueDouble:
		return formatFloat64(v.FloatVal)
	case dex.ValueString:
		return quoteJavaString(v.StrVal)
	case dex.ValueType:
		return cg.formatTypeDesc(v.StrVal) + ".class"
	case dex.ValueField, dex.ValueEnum:
		return cg.formatTypeDesc(v.FieldVal.Class) + "." + v.FieldVal.Name
	case dex.ValueNull:
		return "null"
	case dex.ValueArray:
		var sb strings.Builder
		sb.WriteByte('{')
		for i, item := range v.ArrayVal {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(cg.formatEncodedValue(item, ""))
		}
		sb.WriteByte('}')
		return sb.String()
	default:
		return "null"
	}
}

func (cg *ClassCodegen) emitClassModifiers(w *bytes.Buffer, flags uint32) {
	if flags&dex.AccPublic != 0 {
		w.WriteString("public ")
	} else if flags&dex.AccProtected != 0 {
		w.WriteString("protected ")
	} else if flags&dex.AccPrivate != 0 {
		w.WriteString("private ")
	}
	if flags&dex.AccAbstract != 0 && flags&(dex.AccInterface|dex.AccEnum) == 0 {
		w.WriteString("abstract ")
	}
	if flags&dex.AccStatic != 0 {
		w.WriteString("static ")
	}
	if flags&dex.AccFinal != 0 && flags&dex.AccEnum == 0 {
		w.WriteString("final ")
	}
}

func (cg *ClassCodegen) emitMemberModifiers(w *bytes.Buffer, flags uint32, isField bool) {
	if flags&dex.AccPublic != 0 {
		w.WriteString("public ")
	} else if flags&dex.AccProtected != 0 {
		w.WriteString("protected ")
	} else if flags&dex.AccPrivate != 0 {
		w.WriteString("private ")
	}
	if flags&dex.AccStatic != 0 {
		w.WriteString("static ")
	}
	if flags&dex.AccFinal != 0 {
		w.WriteString("final ")
	}
	if isField {
		if flags&dex.AccVolatile != 0 {
			w.WriteString("volatile ")
		}
		if flags&dex.AccTransient != 0 {
			w.WriteString("transient ")
		}
	} else {
		if flags&dex.AccAbstract != 0 {
			w.WriteString("abstract ")
		}
		if flags&(dex.AccSynchronized|dex.AccDeclaredSynchronized) != 0 {
			w.WriteString("synchronized ")
		}
		if flags&dex.AccNative != 0 {
			w.WriteString("native ")
		}
	}
}
