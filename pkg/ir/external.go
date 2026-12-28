package ir

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// ExternalField represents a field provided by a non-DEX frontend (e.g. Smali parser).
type ExternalField struct {
	Name        string
	TypeDesc    string
	AccessFlags uint32
	Signature   string
	InitExpr    string // pre-formatted Java literal initializer (optional)
}

// ExternalMethod represents a method provided by a non-DEX frontend (e.g. Smali parser).
type ExternalMethod struct {
	Name        string
	ReturnDesc  string
	ParamDescs  []string
	ParamNames  []string
	AccessFlags uint32
	Signature   string
	Throws      []string
	HasCode     bool
	IR          *MethodIR // pre-populated CFG + Blocks (before SSA/types/structuring)
}

// ExternalClass represents a parsed class from a non-DEX frontend (e.g. Smali)
// ready to run through the full SSA -> Type Inference -> Structurer -> Java Codegen pipeline.
type ExternalClass struct {
	Descriptor  string
	SuperDesc   string
	Interfaces  []string
	AccessFlags uint32
	Signature   string
	Fields      []ExternalField
	Methods     []ExternalMethod
}

// FinalizeCFG runs dominators + loop detection on a manually constructed MethodIR
// (used by non-DEX frontends like Smali).
func FinalizeCFG(m *MethodIR) {
	computeDominators(m)
	detectLoops(m)
}

// EmitExternalClass runs SSA, type inference, control-flow structuring, and Java codegen
// on an ExternalClass (e.g. from pkg/smali) and writes clean Java source to out.
func (cg *ClassCodegen) EmitExternalClass(cls *ExternalClass, out *bytes.Buffer) {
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

	cg.bodyBuf.Reset()
	body := &cg.bodyBuf

	clsSig, hasClsSig := cg.ParseClassSignature(cls.Signature)
	isEnum := cls.AccessFlags&dex.AccEnum != 0

	cg.emitClassModifiers(body, cls.AccessFlags)
	if cls.AccessFlags&dex.AccAnnotation != 0 {
		body.WriteString("@interface ")
	} else if cls.AccessFlags&dex.AccInterface != 0 {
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

	if hasClsSig && clsSig.SuperClass != "" && !isEnum {
		body.WriteString(" extends ")
		body.WriteString(clsSig.SuperClass)
	} else if cls.SuperDesc != "" && cls.SuperDesc != "Ljava/lang/Object;" &&
		!(isEnum && cls.SuperDesc == "Ljava/lang/Enum;") {
		body.WriteString(" extends ")
		body.WriteString(cg.formatTypeDesc(cls.SuperDesc))
	}

	if hasClsSig && len(clsSig.Interfaces) > 0 && cls.AccessFlags&dex.AccAnnotation == 0 {
		if cls.AccessFlags&dex.AccInterface != 0 {
			body.WriteString(" extends ")
		} else {
			body.WriteString(" implements ")
		}
		body.WriteString(strings.Join(clsSig.Interfaces, ", "))
	} else if len(cls.Interfaces) > 0 && cls.AccessFlags&dex.AccAnnotation == 0 {
		if cls.AccessFlags&dex.AccInterface != 0 {
			body.WriteString(" extends ")
		} else {
			body.WriteString(" implements ")
		}
		for i, ifc := range cls.Interfaces {
			if i > 0 {
				body.WriteString(", ")
			}
			body.WriteString(cg.formatTypeDesc(ifc))
		}
	}
	body.WriteString(" {\n")

	// Fields
	for _, f := range cls.Fields {
		body.WriteString("    ")
		cg.emitMemberModifiers(body, f.AccessFlags, true)
		if fSig, ok := cg.ParseFieldSignature(f.Signature); ok {
			body.WriteString(fSig)
		} else {
			body.WriteString(cg.formatTypeDesc(f.TypeDesc))
		}
		body.WriteByte(' ')
		body.WriteString(sanitizeIdent(f.Name, "field"))
		if f.InitExpr != "" {
			body.WriteString(" = ")
			body.WriteString(f.InitExpr)
		}
		body.WriteString(";\n")
	}
	if len(cls.Fields) > 0 {
		body.WriteByte('\n')
	}

	// Methods
	for i, em := range cls.Methods {
		if i > 0 {
			body.WriteByte('\n')
		}
		cg.emitExternalMethod(body, em)
	}
	body.WriteString("}\n")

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
	out.Write(body.Bytes())
}

func (cg *ClassCodegen) emitExternalMethod(w *bytes.Buffer, em ExternalMethod) {
	if em.Name == "<clinit>" {
		w.WriteString("    static {\n")
		if em.HasCode && em.IR != nil {
			safeEmitBody(w, "V", func() {
				FinalizeCFG(em.IR)
				BuildSSA(em.IR)
				InferTypes(em.IR)
				DeobfuscateIR(em.IR)
				CleanKotlinIntrinsics(em.IR)
				reg := StructureCFG(em.IR)
				mc := newMethodCodegen(cg, em.IR, map[string]bool{})
				mc.emitMethodRegion(w, reg)
			})
		}
		w.WriteString("    }\n")
		return
	}

	mir := em.IR
	var buildPanic any
	if em.HasCode && mir != nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					buildPanic = r
					mir = nil
				}
			}()
			FinalizeCFG(mir)
			BuildSSA(mir)
			InferTypes(mir)
			DeobfuscateIR(mir)
			CleanKotlinIntrinsics(mir)
		}()
	}

	mthSig, hasMthSig := cg.ParseMethodSignature(em.Signature)
	w.WriteString("    ")
	cg.emitMemberModifiers(w, em.AccessFlags, false)
	if hasMthSig && mthSig.TypeParams != "" {
		w.WriteString(mthSig.TypeParams)
		w.WriteByte(' ')
	}
	if em.Name == "<init>" {
		w.WriteString(cg.className)
	} else {
		if hasMthSig && mthSig.ReturnType != "" {
			w.WriteString(mthSig.ReturnType)
		} else {
			w.WriteString(cg.formatTypeDesc(em.ReturnDesc))
		}
		w.WriteByte(' ')
		w.WriteString(sanitizeIdent(em.Name, "method"))
	}

	w.WriteByte('(')
	usedParamNames := make(map[string]bool, len(em.ParamDescs))
	for i, pDesc := range em.ParamDescs {
		if i > 0 {
			w.WriteString(", ")
		}
		var pTypeStr string
		if hasMthSig && len(mthSig.Params) == len(em.ParamDescs) {
			pTypeStr = mthSig.Params[i]
		} else {
			pTypeStr = cg.formatTypeDesc(pDesc)
		}
		if em.AccessFlags&dex.AccVarargs != 0 && i == len(em.ParamDescs)-1 {
			pTypeStr = formatVarargsType(pTypeStr)
		}
		w.WriteString(pTypeStr)
		w.WriteByte(' ')
		pName := ""
		if i < len(em.ParamNames) {
			pName = em.ParamNames[i]
		}
		if pName == "" && mir != nil && i < len(mir.Params) {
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

	if len(em.Throws) > 0 {
		w.WriteString(" throws ")
		for i, t := range em.Throws {
			if i > 0 {
				w.WriteString(", ")
			}
			w.WriteString(cg.formatTypeDesc(t))
		}
	}

	if !em.HasCode || (mir == nil && buildPanic == nil) || em.AccessFlags&(dex.AccAbstract|dex.AccNative) != 0 {
		w.WriteString(";\n")
		return
	}

	w.WriteString(" {\n")
	if buildPanic != nil {
		fmt.Fprintf(w, "        // Recovered from malformed/obfuscated bytecode (%v)\n", buildPanic)
		emitFallbackReturn(w, em.ReturnDesc)
	} else {
		safeEmitBody(w, em.ReturnDesc, func() {
			reg := StructureCFG(mir)
			mc := newMethodCodegen(cg, mir, usedParamNames)
			mc.emitMethodRegion(w, reg)
		})
	}
	w.WriteString("    }\n")
}
