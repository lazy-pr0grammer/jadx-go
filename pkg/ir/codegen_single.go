package ir

import (
	"bytes"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// MatchMethodSelector matches a method by name (or constructor simple class name),
// optional parameter count (paramCount >= 0), and optional signature string.
//
// Supported wantName forms:
//   - "foo", "<init>", "<clinit>", or classSimpleName (matches "<init>")
//   - "foo(int, String)" or "foo(ILjava/lang/String;)V" (inline signature)
//
// Supported wantSignature forms:
//   - DEX descriptor: "(Ljava/lang/String;I)V" or "(Ljava/lang/String;I)"
//   - Java param list: "(String, int)", "String, int", "java.lang.String, int", or "()"
func MatchMethodSelector(mthName, classSimpleName, retDesc string, paramDescs []string, wantName string, wantParamCount int, wantSignature string) bool {
	wantName = strings.TrimSpace(wantName)
	wantSignature = strings.TrimSpace(wantSignature)

	// Allow inline signature in wantName, e.g. "foo(String, int)" or "foo(I)V"
	if lp := strings.IndexByte(wantName, '('); lp > 0 {
		if wantSignature == "" {
			wantSignature = strings.TrimSpace(wantName[lp:])
		}
		wantName = strings.TrimSpace(wantName[:lp])
	}

	nameMatch := mthName == wantName ||
		(mthName == "<init>" && classSimpleName != "" && (wantName == classSimpleName || strings.HasSuffix(classSimpleName, "$"+wantName)))
	if !nameMatch {
		return false
	}
	if wantParamCount >= 0 && len(paramDescs) != wantParamCount {
		return false
	}
	if wantSignature == "" {
		return true
	}

	// 1. Exact DEX prototype match: "(params)ret" or "(params)"
	dexParams := "(" + strings.Join(paramDescs, "") + ")"
	dexFull := dexParams + retDesc
	if wantSignature == dexFull || wantSignature == dexParams {
		return true
	}

	// 2. Java-style parameter list match: "(String, int)" or "java.lang.String, int"
	sig := wantSignature
	if strings.HasPrefix(sig, "(") {
		if rp := strings.IndexByte(sig, ')'); rp >= 0 {
			retPart := strings.TrimSpace(sig[rp+1:])
			if retPart != "" && retPart != retDesc {
				retJava := dex.DescriptorToJava(retDesc)
				retSimple := simpleJavaTypeName(retJava)
				if retPart != retJava && retPart != retSimple {
					return false
				}
			}
			sig = strings.TrimSpace(sig[1:rp])
		}
	}
	if sig == "" {
		return len(paramDescs) == 0
	}
	wantParts := strings.Split(sig, ",")
	if len(wantParts) != len(paramDescs) {
		return false
	}
	for i, wp := range wantParts {
		wp = strings.TrimSpace(wp)
		pDesc := paramDescs[i]
		pJava := dex.DescriptorToJava(pDesc)
		pSimple := simpleJavaTypeName(pJava)
		if wp != pDesc && wp != pJava && wp != pSimple {
			return false
		}
	}
	return true
}

func simpleJavaTypeName(javaType string) string {
	arrSuffix := ""
	for strings.HasSuffix(javaType, "[]") {
		arrSuffix += "[]"
		javaType = strings.TrimSuffix(javaType, "[]")
	}
	if dot := strings.LastIndexByte(javaType, '.'); dot >= 0 {
		javaType = javaType[dot+1:]
	}
	return javaType + arrSuffix
}

// EmitSingleDexMethod decompiles ONLY the selected EncodedMethod from cd without
// decompiling or emitting unrelated methods in the class.
func (cg *ClassCodegen) EmitSingleDexMethod(cd dex.ClassDef, em dex.EncodedMethod, innerIdx InnerIndex) string {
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

	cdData := cg.Dex.ParseClassData(cd)
	clsFlags := cd.AccessFlags
	if innerFlags, ok := extractInnerClassAccessFlags(cdData.Annotations); ok {
		clsFlags |= innerFlags
	}
	cg.isEnumClass = clsFlags&dex.AccEnum != 0
	if len(cdData.Annotations) > 0 {
		cg.curKotlinMeta = ExtractKotlinMetadata(cdData.Annotations)
	}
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
	for _, m := range append(append([]dex.EncodedMethod(nil), cdData.DirectMethods...), cdData.VirtualMethods...) {
		if sig := dex.ExtractSignatureAnnotation(m.Annotations); sig != "" {
			if ms, ok := cg.ParseMethodSignature(sig); ok && strings.ContainsRune(ms.ReturnType, '<') {
				if cg.curMethodRetSigs == nil {
					cg.curMethodRetSigs = make(map[string]string, 4)
				}
				mid := cg.Dex.Method(m.MethodIdx)
				cg.curMethodRetSigs[mid.Name+"#"+itoaSmall(len(mid.Params))] = ms.ReturnType
			}
		}
	}
	cg.accessInlines = cg.collectSyntheticAccessors(cd, innerIdx)
	if len(cg.accessInlines) > 0 {
		cg.accessFailed = make(map[string]bool, len(cg.accessInlines))
	}
	cg.anonInlines = cg.collectAnonClasses(cd, innerIdx)
	if len(cg.anonInlines) > 0 {
		cg.inlinedAnons = make(map[uint32]bool, len(cg.anonInlines))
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
		cg.curKotlinMeta = nil
		cg.curFieldSigs = nil
		cg.curMethodRetSigs = nil
	}()

	var buf bytes.Buffer
	cg.emitMethod(&buf, em, nil)
	return dedentMethodText(buf.String())
}

// EmitSingleExternalMethod decompiles ONLY cls.Methods[mthIdx] without emitting unrelated methods.
func (cg *ClassCodegen) EmitSingleExternalMethod(cls *ExternalClass, mthIdx int) string {
	if cls == nil || mthIdx < 0 || mthIdx >= len(cls.Methods) {
		return ""
	}
	cg.classDesc = cls.Descriptor
	fullJava := dex.DescriptorToJava(cls.Descriptor)
	if idx := strings.LastIndexByte(fullJava, '.'); idx >= 0 {
		cg.pkgName = fullJava[:idx]
		cg.className = fullJava[idx+1:]
	} else {
		cg.pkgName = ""
		cg.className = fullJava
	}
	if cg.imports == nil {
		cg.imports = make(map[string]string, 16)
		cg.importList = make(map[string]bool, 16)
	} else {
		clear(cg.imports)
		clear(cg.importList)
	}
	cg.imports[cg.className] = fullJava
	cg.isEnumClass = cls.AccessFlags&dex.AccEnum != 0
	defer func() {
		cg.isEnumClass = false
	}()

	var buf bytes.Buffer
	cg.emitExternalMethod(&buf, cls.Methods[mthIdx])
	return dedentMethodText(buf.String())
}

func dedentMethodText(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, ln := range lines {
		lines[i] = strings.TrimPrefix(ln, "    ")
	}
	return strings.Join(lines, "\n")
}
