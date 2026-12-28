package ir

import (
	"fmt"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// KotlinClassMeta holds decoded information from Lkotlin/Metadata; and data-class toString().
type KotlinClassMeta struct {
	Kind          int // 1=Class, 2=FileFacade, 3=SyntheticClass, 4=MultiFileClassFacade, 5=MultiFileClassPart
	MV            []int
	HasD1         bool
	D1            []string
	D2            []string
	FQName        string
	SourceFile    string
	ClassAlias    string
	CompanionName string
	FieldHints    map[string]string // obfuscatedField -> recoveredName
	Constructors  [][]string
	Functions     []KotlinFuncMeta
	Properties    []string
	IsDataCls     bool
	IsObject      bool
	IsSealed      bool
	HasComp       bool
}

// KindName returns a human-readable Kotlin metadata class kind.
func (km *KotlinClassMeta) KindName() string {
	switch km.Kind {
	case 1:
		return "class"
	case 2:
		return "file facade"
	case 3:
		return "synthetic class"
	case 4:
		return "multi-file facade"
	case 5:
		return "multi-file part"
	default:
		return "unknown"
	}
}

// ExtractKotlinMetadata parses Lkotlin/Metadata; and optional @SourceDebugExtension SMAP
// from class annotations (ported from jadx-kotlin-metadata + jadx-kotlin-source-debug-extension).
func ExtractKotlinMetadata(anns []dex.Annotation) *KotlinClassMeta {
	var meta *KotlinClassMeta
	for _, a := range anns {
		if a.TypeDesc != "Lkotlin/Metadata;" {
			continue
		}
		meta = &KotlinClassMeta{}
		for _, el := range a.Elements {
			switch el.Name {
			case "k":
				meta.Kind = int(el.Value.IntVal)
			case "mv":
				if el.Value.Type == dex.ValueArray {
					for _, it := range el.Value.ArrayVal {
						meta.MV = append(meta.MV, int(it.IntVal))
					}
				}
			case "d1":
				if el.Value.Type == dex.ValueArray && len(el.Value.ArrayVal) > 0 {
					meta.HasD1 = true
					for _, it := range el.Value.ArrayVal {
						meta.D1 = append(meta.D1, it.StrVal)
					}
				}
			case "d2":
				if el.Value.Type == dex.ValueArray {
					for _, it := range el.Value.ArrayVal {
						meta.D2 = append(meta.D2, it.StrVal)
					}
				}
			}
		}
		decodeKotlinMetadataProto(meta.D1, meta.D2, meta)
		break
	}

	if smap := ParseSMAP(ExtractSourceDebugExtension(anns)); smap != nil {
		if fp, alias := smap.PrimarySourceAlias(); fp != "" || alias != "" {
			if meta == nil {
				meta = &KotlinClassMeta{}
			}
			meta.SourceFile = fp
			if alias != "" {
				meta.ClassAlias = alias
			}
		}
	}

	// Infer Companion / object signals from d2 symbol table when present
	if meta != nil && len(meta.D2) > 0 {
		for _, s := range meta.D2 {
			if s == "Companion" {
				meta.HasComp = true
			}
		}
	}
	return meta
}

// ParseKotlinDataToString inspects a class's toString() method IR for the canonical
// Kotlin data-class pattern `new StringBuilder().append("User(name=").append(this.a).append(", age=").append(this.b).append(')').toString()`
// and recovers (classAlias, fieldNameMap) (ported from jadx-kotlin-metadata ToStringParser.kt).
func ParseKotlinDataToString(df *dex.File, cd dex.ClassDef) (clsAlias string, fieldHints map[string]string, ok bool) {
	if df == nil || cd.ClassDataOff == 0 {
		return "", nil, false
	}
	clsDesc := df.TypeDescriptor(cd.ClassIdx)
	var toStrCode uint32
	cdata := df.ParseClassData(cd)
	for _, em := range cdata.VirtualMethods {
		m := df.Method(em.MethodIdx)
		if m.Name == "toString" && len(m.Params) == 0 && m.ReturnType == "Ljava/lang/String;" && em.CodeOff != 0 {
			toStrCode = em.CodeOff
			break
		}
	}
	if toStrCode == 0 {
		return "", nil, false
	}
	ci, okParse := df.ParseCodeItem(toStrCode)
	if !okParse || ci.InsnsSize == 0 || ci.InsnsSize > 512 {
		return "", nil, false
	}
	insns := df.DecodeInstructions(ci, nil)

	// Lightweight linear register state matching Kotlin's data-class toString bytecode
	regStr := make([]string, ci.RegistersSize)
	regField := make([]string, ci.RegistersSize)
	regIsSB := make([]bool, ci.RegistersSize)
	started := false
	finished := false
	firstStr := false
	pendingAlias := ""

	handleStr := func(s string) {
		if !firstStr {
			firstStr = true
			paren := strings.IndexByte(s, '(')
			if paren < 0 {
				return
			}
			candCls := s[:paren]
			if candCls != "" {
				clsAlias = candCls
			}
			rest := s[paren+1:]
			if eq := strings.LastIndexByte(rest, '='); eq > 0 {
				pendingAlias = strings.TrimSpace(rest[:eq])
			}
			return
		}
		if eq := strings.LastIndexByte(s, '='); eq > 0 {
			rest := s
			if comma := strings.Index(rest, ", "); comma >= 0 {
				rest = rest[comma+2:]
			}
			if eq2 := strings.LastIndexByte(rest, '='); eq2 > 0 {
				pendingAlias = strings.TrimSpace(rest[:eq2])
			}
		}
	}

	for _, di := range insns {
		switch di.Op {
		case 0x22: // new-instance
			t := df.TypeDescriptor(uint32(di.B))
			if t == "Ljava/lang/StringBuilder;" && di.A >= 0 && int(di.A) < len(regIsSB) {
				regIsSB[di.A] = true
				started = true
			}
		case 0x1a, 0x1b: // const-string
			if di.A >= 0 && int(di.A) < len(regStr) {
				regStr[di.A] = df.String(uint32(di.B))
				regField[di.A] = ""
			}
		case 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58: // iget*
			f := df.Field(uint32(di.C))
			if f.Class == clsDesc && di.A >= 0 && int(di.A) < len(regField) {
				regField[di.A] = f.Name
				regStr[di.A] = ""
			}
		case 0x6e, 0x74: // invoke-virtual
			if !started || di.ArgCnt < 1 {
				continue
			}
			cm := df.Method(uint32(di.B))
			if cm.Class != "Ljava/lang/StringBuilder;" {
				continue
			}
			recv := int(di.ArgRegs[0])
			if recv < 0 || recv >= len(regIsSB) || !regIsSB[recv] {
				continue
			}
			if cm.Name == "append" && di.ArgCnt >= 2 {
				arg := int(di.ArgRegs[1])
				if arg >= 0 && arg < len(regStr) {
					if regStr[arg] != "" {
						handleStr(regStr[arg])
					} else if regField[arg] != "" && pendingAlias != "" && isValidJavaIdent(pendingAlias) {
						if fieldHints == nil {
							fieldHints = make(map[string]string, 4)
						}
						fieldHints[regField[arg]] = pendingAlias
						pendingAlias = ""
					}
				}
			} else if cm.Name == "toString" {
				finished = true
			}
		case 0x71: // invoke-static (e.g. Arrays.toString(this.arr))
			if di.ArgCnt == 1 {
				arg := int(di.ArgRegs[0])
				if arg >= 0 && arg < len(regField) && regField[arg] != "" {
					lastArrField := regField[arg]
					_ = lastArrField
				}
			}
		case 0x0c: // move-result-object (keep SB flag on returned StringBuilder from append)
			if started && !finished && di.A >= 0 && int(di.A) < len(regIsSB) {
				regIsSB[di.A] = true
			}
		}
	}

	if started && finished && (clsAlias != "" || len(fieldHints) > 0) {
		return clsAlias, fieldHints, true
	}
	return "", nil, false
}

// formatKotlinComment emits a clean single-line header comment when Kotlin metadata/SMAP
// provides useful reverse-engineering context (e.g. original source file, data class fields).
func formatKotlinComment(meta *KotlinClassMeta) string {
	if meta == nil {
		return ""
	}
	var parts []string
	if meta.Kind > 0 {
		ver := ""
		if len(meta.MV) >= 2 {
			ver = fmt.Sprintf(" %d.%d", meta.MV[0], meta.MV[1])
		}
		label := "Kotlin" + ver + " " + meta.KindName()
		if meta.IsDataCls {
			label = "Kotlin" + ver + " data class"
		}
		parts = append(parts, label)
	}
	if meta.SourceFile != "" {
		parts = append(parts, "source: "+meta.SourceFile)
	}
	if meta.ClassAlias != "" {
		parts = append(parts, "alias: "+meta.ClassAlias)
	}
	if len(meta.FieldHints) > 0 {
		keys := make([]string, 0, len(meta.FieldHints))
		for k := range meta.FieldHints {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, k+"="+meta.FieldHints[k])
		}
		parts = append(parts, "fields: "+strings.Join(pairs, ", "))
	}
	if len(parts) == 0 {
		return ""
	}
	return "// " + strings.Join(parts, " | ") + "\n"
}

// cleanKotlinCloseFinally simplifies `CloseableKt.closeFinally(res, th)` void calls inside
// Kotlin-generated code into idiomatic `res.close()` when th is null (or keeps concise comment).
func cleanKotlinCloseFinally(m *MethodIR) {
	if m == nil {
		return
	}
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeStatic {
				continue
			}
			if ins.MethodRef.Class == "Lkotlin/io/CloseableKt;" && ins.MethodRef.Name == "closeFinally" && len(ins.Args) == 2 {
				if isKnownNull(m, ins.Args[1].SSA) {
					ins.InvokeKind = InvokeInterface
					ins.MethodRef = dex.MethodID{
						Class:      "Ljava/io/Closeable;",
						Name:       "close",
						ReturnType: "V",
					}
					ins.Args = ins.Args[:1]
				}
			}
		}
	}
}
