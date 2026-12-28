package ir

import (
	"bytes"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// InnerIndex maps top-level class indices to their nested inner class indices
// using compact uint32 slices (only ~8-16 bytes per inner class, keeping RSS tiny).
type InnerIndex struct {
	IsInner  []bool              // indexed by classDefIdx
	Children map[uint32][]uint32 // outerClassDefIdx -> []innerClassDefIdx
}

// BuildInnerIndex scans a DEX file's class descriptors once to group `Outer$Inner`
// classes under their enclosing `Outer` class (when `Outer` exists in the same DEX).
// Uses a two-pass needed-prefix filter so DEX files without inner classes allocate near-zero RAM.
func BuildInnerIndex(df *dex.File) InnerIndex {
	n := df.Header.ClassDefsSize
	idx := InnerIndex{}
	if n <= 1 {
		return idx
	}

	type cand struct {
		defIdx     uint32
		parentDesc string
	}
	var cands []cand
	var neededParents map[string]struct{}

	for i := uint32(0); i < n; i++ {
		cd := df.ClassDefAt(i)
		desc := df.TypeDescriptor(cd.ClassIdx)
		if d := strings.LastIndexByte(desc, '$'); d > 1 && d < len(desc)-2 {
			pDesc := desc[:d] + ";"
			if neededParents == nil {
				neededParents = make(map[string]struct{}, 32)
			}
			neededParents[pDesc] = struct{}{}
			cands = append(cands, cand{defIdx: i, parentDesc: pDesc})
		}
	}
	if len(cands) == 0 {
		return idx
	}

	parentToIdx := make(map[string]uint32, len(neededParents))
	for i := uint32(0); i < n; i++ {
		cd := df.ClassDefAt(i)
		desc := df.TypeDescriptor(cd.ClassIdx)
		if _, ok := neededParents[desc]; ok {
			parentToIdx[desc] = i
		}
	}
	if len(parentToIdx) == 0 {
		return idx
	}

	idx.IsInner = make([]bool, n)
	idx.Children = make(map[uint32][]uint32, len(parentToIdx))
	for _, c := range cands {
		if parentIdx, ok := parentToIdx[c.parentDesc]; ok && parentIdx != c.defIdx {
			idx.IsInner[c.defIdx] = true
			idx.Children[parentIdx] = append(idx.Children[parentIdx], c.defIdx)
		}
	}
	return idx
}

// emitNestedInnerClass emits an inner class indented inside its enclosing outer class,
// sharing the outer class's import table so all imports are hoisted cleanly to the top of the file!
func (cg *ClassCodegen) emitNestedInnerClass(
	w *bytes.Buffer,
	cd dex.ClassDef,
	innerIdx InnerIndex,
	insnBuf []dex.DecodedInsn,
	indent string,
) []dex.DecodedInsn {
	desc := cg.Dex.TypeDescriptor(cd.ClassIdx)
	fullJava := dex.DescriptorToJava(desc)
	simpleName := fullJava
	if d := strings.LastIndexByte(simpleName, '$'); d >= 0 {
		simpleName = simpleName[d+1:]
	} else if dot := strings.LastIndexByte(simpleName, '.'); dot >= 0 {
		simpleName = simpleName[dot+1:]
	}
	// Anonymous classes (`Outer$1`) have numeric simple names; make them valid Java identifiers
	isAnonymous := len(simpleName) > 0 && simpleName[0] >= '0' && simpleName[0] <= '9'
	if isAnonymous {
		simpleName = "AnonymousClass" + simpleName
	}

	// Save & restore outer class context while keeping shared imports!
	savedDesc := cg.classDesc
	savedName := cg.className
	cg.classDesc = desc
	cg.className = simpleName
	defer func() {
		cg.classDesc = savedDesc
		cg.className = savedName
	}()

	var innerBuf bytes.Buffer
	insnBuf = cg.emitClassBody(&innerBuf, cd, innerIdx, insnBuf)

	// Indent every non-empty line of the nested class body by `indent`
	w.WriteByte('\n')
	for _, line := range strings.Split(strings.TrimSuffix(innerBuf.String(), "\n"), "\n") {
		if line != "" {
			w.WriteString(indent)
			w.WriteString(line)
		}
		w.WriteByte('\n')
	}
	return insnBuf
}

// emitEnumConstantBody emits the overridden methods/fields of an anonymous enum constant subclass
// (`RED { @Override public String label() { ... } }`) indented inside its parent enum.
func (cg *ClassCodegen) emitEnumConstantBody(
	w *bytes.Buffer,
	subCD dex.ClassDef,
	innerIdx InnerIndex,
	insnBuf []dex.DecodedInsn,
) []dex.DecodedInsn {
	desc := cg.Dex.TypeDescriptor(subCD.ClassIdx)
	savedDesc := cg.classDesc
	savedName := cg.className
	cg.classDesc = desc
	cg.className = ShortClassName(desc)
	defer func() {
		cg.classDesc = savedDesc
		cg.className = savedName
	}()

	cdData := cg.Dex.ParseClassData(subCD)
	var subBuf bytes.Buffer
	for _, inf := range cdData.InstanceFields {
		cg.emitField(&subBuf, inf, false, nil, nil)
	}
	allM := append(append([]dex.EncodedMethod(nil), cdData.DirectMethods...), cdData.VirtualMethods...)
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
			subBuf.WriteByte('\n')
		}
		insnBuf = cg.emitMethod(&subBuf, em, insnBuf)
		emitted++
	}
	for _, line := range strings.Split(strings.TrimSuffix(subBuf.String(), "\n"), "\n") {
		if line != "" {
			w.WriteString("    ")
			w.WriteString(line)
		}
		w.WriteByte('\n')
	}
	return insnBuf
}

// extractInnerClassAccessFlags reads `accessFlags` from `Ldalvik/annotation/InnerClass;`.
func extractInnerClassAccessFlags(anns []dex.Annotation) (uint32, bool) {
	for _, a := range anns {
		if a.TypeDesc == "Ldalvik/annotation/InnerClass;" {
			for _, el := range a.Elements {
				if el.Name == "accessFlags" && el.Value.Type == dex.ValueInt {
					return uint32(el.Value.IntVal), true
				}
			}
		}
	}
	return 0, false
}
