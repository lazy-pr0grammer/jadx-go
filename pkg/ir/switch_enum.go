package ir

import (
	"bytes"
	"strings"
	"sync"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// EnumSwitchIndex lazily parses javac/d8 `$SwitchMap$` and Kotlin `WhenMappings`
// `<clinit>` tables AND enum `<clinit>` ordinal tables inside a DEX file so both
// `switch (Map[e.ordinal()]) { case 1: }` and JDK 21+/R8 direct
// `switch (e.ordinal()) { case 0: }` reconstruct cleanly as `switch (e) { case ENUM_CONST: }`.
type EnumSwitchIndex struct {
	df       *dex.File
	mu       sync.RWMutex
	cache    map[string]map[int32]string // "LCls;->fieldName" -> {1: "RED", 2: "BLUE"}
	ordCache map[string]map[int32]string // "LEnum;" -> {0: "RED", 1: "GREEN", 2: "BLUE"}
}

// BuildEnumSwitchIndex constructs a zero-allocation lazy index for a DEX file.
func BuildEnumSwitchIndex(df *dex.File) *EnumSwitchIndex {
	return &EnumSwitchIndex{
		df:       df,
		cache:    make(map[string]map[int32]string, 4),
		ordCache: make(map[string]map[int32]string, 4),
	}
}

func isSwitchMapField(name string) bool {
	return strings.HasPrefix(name, "$SwitchMap$") || strings.HasPrefix(name, "$EnumSwitchMapping$")
}

func (idx *EnumSwitchIndex) lookup(clsDesc, fldName string) (map[int32]string, bool) {
	if idx == nil || idx.df == nil || !isSwitchMapField(fldName) {
		return nil, false
	}
	key := clsDesc + "->" + fldName
	idx.mu.RLock()
	mp, ok := idx.cache[key]
	idx.mu.RUnlock()
	if ok {
		return mp, len(mp) > 0
	}

	mp = idx.parseSwitchMapClinit(clsDesc, fldName)
	idx.mu.Lock()
	if len(idx.cache) >= 512 {
		clear(idx.cache)
	}
	idx.cache[key] = mp
	idx.mu.Unlock()
	return mp, len(mp) > 0
}

// lookupEnumOrdinals resolves an enum class's 0-based ordinal -> constant name map
// from its `<clinit>` bytecode (used for JDK 21+ / R8 direct `switch (e.ordinal())`).
func (idx *EnumSwitchIndex) lookupEnumOrdinals(enumDesc string) (map[int32]string, bool) {
	if idx == nil || idx.df == nil || enumDesc == "" || enumDesc == "Ljava/lang/Enum;" {
		return nil, false
	}
	idx.mu.RLock()
	mp, ok := idx.ordCache[enumDesc]
	idx.mu.RUnlock()
	if ok {
		return mp, len(mp) > 0
	}

	mp = idx.parseEnumOrdinalClinit(enumDesc)
	idx.mu.Lock()
	if len(idx.ordCache) >= 512 {
		clear(idx.ordCache)
	}
	idx.ordCache[enumDesc] = mp
	idx.mu.Unlock()
	return mp, len(mp) > 0
}

func (idx *EnumSwitchIndex) parseEnumOrdinalClinit(enumDesc string) map[int32]string {
	var targetCD dex.ClassDef
	found := false
	subDescs := map[string]bool{}
	for i := uint32(0); i < idx.df.Header.ClassDefsSize; i++ {
		cd := idx.df.ClassDefAt(i)
		desc := idx.df.TypeDescriptor(cd.ClassIdx)
		if desc == enumDesc {
			if cd.AccessFlags&dex.AccEnum == 0 {
				return nil
			}
			targetCD = cd
			found = true
		} else if cd.SuperclassIdx != dex.NoIndex && idx.df.TypeDescriptor(cd.SuperclassIdx) == enumDesc {
			subDescs[desc] = true
		}
	}
	if !found {
		return nil
	}

	cdData := idx.df.ParseClassData(targetCD)
	enumFields := make(map[string]bool, len(cdData.StaticFields))
	for _, sf := range cdData.StaticFields {
		fld := idx.df.Field(sf.FieldIdx)
		if sf.AccessFlags&dex.AccEnum != 0 && fld.Type == enumDesc {
			enumFields[fld.Name] = true
		}
	}
	if len(enumFields) == 0 {
		return nil
	}

	var clinitOff uint32
	for _, em := range cdData.DirectMethods {
		if em.CodeOff != 0 && em.AccessFlags&dex.AccStatic != 0 {
			if nm, _, _ := idx.df.MethodQuickMeta(em.MethodIdx); nm == "<clinit>" {
				clinitOff = em.CodeOff
				break
			}
		}
	}
	if clinitOff == 0 {
		return nil
	}
	ci, ok := idx.df.ParseCodeItem(clinitOff)
	if !ok || ci.InsnsSize == 0 || ci.InsnsSize > 8192 {
		return nil
	}
	insns := idx.df.DecodeInstructions(ci, nil)

	regInt := make([]int32, ci.RegistersSize)
	regHasInt := make([]bool, ci.RegistersSize)
	regObjOrd := make(map[int]int32, len(enumFields))
	out := make(map[int32]string, len(enumFields))

	for _, di := range insns {
		switch di.Op {
		case 0x12, 0x13, 0x14: // const/4, const/16, const
			if di.A >= 0 && int(di.A) < len(regInt) {
				regInt[di.A] = di.B
				regHasInt[di.A] = true
				delete(regObjOrd, int(di.A))
			}

		case 0x01, 0x02, 0x03: // move
			if di.A >= 0 && int(di.A) < len(regInt) && di.B >= 0 && int(di.B) < len(regInt) {
				regInt[di.A] = regInt[di.B]
				regHasInt[di.A] = regHasInt[di.B]
			}

		case 0x07, 0x08, 0x09: // move-object
			if ord, has := regObjOrd[int(di.B)]; has {
				regObjOrd[int(di.A)] = ord
			} else {
				delete(regObjOrd, int(di.A))
			}

		case 0x70, 0x76: // invoke-direct, invoke-direct/range
			if di.ArgCnt < 3 {
				continue
			}
			cm := idx.df.Method(uint32(di.B))
			if cm.Name != "<init>" || (cm.Class != enumDesc && !subDescs[cm.Class]) {
				continue
			}
			if len(cm.Params) < 2 || cm.Params[0] != "Ljava/lang/String;" || cm.Params[1] != "I" {
				continue
			}
			objReg := int(di.ArgRegs[0])
			ordReg := int(di.ArgRegs[2])
			if di.Op == 0x76 {
				ordReg = objReg + 2
			}
			if ordReg >= 0 && ordReg < len(regHasInt) && regHasInt[ordReg] {
				regObjOrd[objReg] = regInt[ordReg]
			}

		case 0x69: // sput-object
			f := idx.df.Field(uint32(di.B))
			if f.Class == enumDesc && enumFields[f.Name] {
				if ord, has := regObjOrd[int(di.A)]; has {
					out[ord] = f.Name
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseSwitchMapClinit scans the `<clinit>` bytecode of clsDesc for:
//
//	new-array vArr, vLen, [I / sput-object vArr, clsDesc->fldName:[I
//	sget-object vArr, clsDesc->fldName:[I
//	sget-object vEnum, LEnum;->CONST:LEnum;
//	invoke-virtual {vEnum}, LEnum;->ordinal()I
//	move-result vOrd
//	const vVal, K
//	aput vVal, vArr, vOrd
func (idx *EnumSwitchIndex) parseSwitchMapClinit(clsDesc, fldName string) map[int32]string {
	var clinitOff uint32
	for i := uint32(0); i < idx.df.Header.ClassDefsSize; i++ {
		cd := idx.df.ClassDefAt(i)
		if idx.df.TypeDescriptor(cd.ClassIdx) != clsDesc {
			continue
		}
		idx.df.ForEachDirectMethod(cd, func(mthIdx, flags, codeOff uint32) {
			if codeOff != 0 && flags&dex.AccStatic != 0 {
				if nm, _, _ := idx.df.MethodQuickMeta(mthIdx); nm == "<clinit>" {
					clinitOff = codeOff
				}
			}
		})
		break
	}
	if clinitOff == 0 {
		return nil
	}
	ci, ok := idx.df.ParseCodeItem(clinitOff)
	if !ok || ci.InsnsSize == 0 || ci.InsnsSize > 4096 {
		return nil
	}
	insns := idx.df.DecodeInstructions(ci, nil)

	regIsMap := make([]bool, ci.RegistersSize)
	regEnumConst := make([]string, ci.RegistersSize)
	regOrdConst := make([]string, ci.RegistersSize)
	regInt := make([]int32, ci.RegistersSize)
	regHasInt := make([]bool, ci.RegistersSize)
	var lastOrdEnum string
	var out map[int32]string

	for _, di := range insns {
		switch di.Op {
		case 0x01, 0x02, 0x03: // move
			if di.A >= 0 && int(di.A) < len(regInt) && di.B >= 0 && int(di.B) < len(regInt) {
				regOrdConst[di.A] = regOrdConst[di.B]
				regInt[di.A] = regInt[di.B]
				regHasInt[di.A] = regHasInt[di.B]
			}

		case 0x07, 0x08, 0x09: // move-object
			if di.A >= 0 && int(di.A) < len(regIsMap) && di.B >= 0 && int(di.B) < len(regIsMap) {
				regIsMap[di.A] = regIsMap[di.B]
				regEnumConst[di.A] = regEnumConst[di.B]
			}

		case 0x62: // sget-object
			if di.A < 0 || int(di.A) >= len(regIsMap) {
				continue
			}
			f := idx.df.Field(uint32(di.B))
			if f.Class == clsDesc && f.Name == fldName && f.Type == "[I" {
				regIsMap[di.A] = true
				regEnumConst[di.A] = ""
				regOrdConst[di.A] = ""
			} else {
				regIsMap[di.A] = false
				regEnumConst[di.A] = f.Name
				regOrdConst[di.A] = ""
			}
			regHasInt[di.A] = false

		case 0x69: // sput-object (d8 34.0.0 stores new int[] to $SwitchMap$ then immediately aputs into that register)
			if di.A < 0 || int(di.A) >= len(regIsMap) {
				continue
			}
			f := idx.df.Field(uint32(di.B))
			if f.Class == clsDesc && f.Name == fldName && f.Type == "[I" {
				regIsMap[di.A] = true
			}

		case 0x6e: // invoke-virtual
			cm := idx.df.Method(uint32(di.B))
			if cm.Name == "ordinal" && len(cm.Params) == 0 && di.ArgCnt >= 1 {
				r := int(di.ArgRegs[0])
				if r >= 0 && r < len(regEnumConst) {
					lastOrdEnum = regEnumConst[r]
				}
			}

		case 0x0a: // move-result
			if di.A >= 0 && int(di.A) < len(regOrdConst) && lastOrdEnum != "" {
				regOrdConst[di.A] = lastOrdEnum
				regIsMap[di.A] = false
				regHasInt[di.A] = false
				lastOrdEnum = ""
			}

		case 0x12, 0x13, 0x14: // const/4, const/16, const
			if di.A >= 0 && int(di.A) < len(regInt) {
				regInt[di.A] = di.B
				regHasInt[di.A] = true
				regIsMap[di.A] = false
				regOrdConst[di.A] = ""
			}

		case 0x4b: // aput (int)
			valReg, arrReg, idxReg := int(di.A), int(di.B), int(di.C)
			if arrReg >= 0 && arrReg < len(regIsMap) && regIsMap[arrReg] &&
				idxReg >= 0 && idxReg < len(regOrdConst) && regOrdConst[idxReg] != "" &&
				valReg >= 0 && valReg < len(regHasInt) && regHasInt[valReg] {
				if out == nil {
					out = make(map[int32]string, 8)
				}
				out[regInt[valReg]] = regOrdConst[idxReg]
			}
		}
	}
	return out
}

// tryEmitSwitchOverEnum recognizes both:
//  1. `switch ($SwitchMap[enumVar.ordinal()])` (javac <= 20 / cross-file / Kotlin WhenMappings)
//  2. `switch (enumVar.ordinal())` (JDK 21+ same-compilation-unit / R8 optimized)
//
// and emits clean `switch (enumVar) { case CONST_A: ... }`.
func (mc *methodCodegen) tryEmitSwitchOverEnum(w *bytes.Buffer, prevReg, sw *Region, indent string) bool {
	if sw == nil || sw.Kind != RegSwitch || mc.cg.EnumSwitches == nil {
		return false
	}
	swDef := mc.getInline(sw.SwitchVar.SSA)
	if swDef == nil {
		if v := mc.m.Var(sw.SwitchVar.SSA); v != nil {
			swDef = v.DefInsn
		}
	}
	if swDef == nil {
		return false
	}

	var ordDef *Insn
	var mapDef *Insn
	var mapSSA int32
	var keyMap map[int32]string
	var ok bool

	switch {
	case swDef.Op == OpArrayGet && len(swDef.Args) == 2:
		mapSSA = swDef.Args[0].SSA
		mapDef = mc.getInline(mapSSA)
		if mapDef == nil {
			if v := mc.m.Var(mapSSA); v != nil {
				mapDef = v.DefInsn
			}
		}
		if mapDef == nil || mapDef.Op != OpStaticGet {
			return false
		}
		ordDef = mc.getInline(swDef.Args[1].SSA)
		if ordDef == nil {
			if v := mc.m.Var(swDef.Args[1].SSA); v != nil {
				ordDef = v.DefInsn
			}
		}
		if ordDef == nil || ordDef.Op != OpInvoke || ordDef.MethodRef.Name != "ordinal" || len(ordDef.Args) != 1 {
			return false
		}
		keyMap, ok = mc.cg.EnumSwitches.lookup(mapDef.FieldRef.Class, mapDef.FieldRef.Name)

	case swDef.Op == OpInvoke && swDef.MethodRef.Name == "ordinal" && len(swDef.MethodRef.Params) == 0 && len(swDef.Args) == 1:
		ordDef = swDef
		enumDesc := ordDef.MethodRef.Class
		if enumDesc == "" || enumDesc == "Ljava/lang/Enum;" {
			if ev := mc.m.Var(ordDef.Args[0].SSA); ev != nil && ev.Type.Desc != "" {
				enumDesc = ev.Type.Desc
			}
		}
		keyMap, ok = mc.cg.EnumSwitches.lookupEnumOrdinals(enumDesc)

	default:
		return false
	}

	if !ok || len(keyMap) == 0 {
		return false
	}

	// Verify every non-default case key resolves to a real enum constant name
	for _, c := range sw.Cases {
		if c.IsDefault {
			continue
		}
		for _, k := range c.Keys {
			if _, exists := keyMap[k]; !exists {
				return false
			}
		}
	}

	// Suppress single-use synthetic `int[] arr = Outer.1.$SwitchMap$...;` or `int ord = e.ordinal();` in prevReg
	if mapDef != nil {
		if mv := mc.m.Var(mapSSA); mv != nil && mv.UseCount <= 1 {
			mapDef.Dead = true
		}
	} else if sv := mc.m.Var(sw.SwitchVar.SSA); sv != nil && sv.UseCount <= 1 {
		ordDef.Dead = true
	}
	if prevReg != nil && !mc.isVisuallyEmpty(prevReg) {
		mc.emitRegion(w, prevReg, indent, false)
	}

	enumExpr := mc.formatVar(ordDef.Args[0].SSA, 0)
	w.WriteString(indent)
	w.WriteString("switch (")
	w.WriteString(enumExpr)
	w.WriteString(") {\n")
	for _, c := range sw.Cases {
		if c.IsDefault && mc.isVisuallyEmpty(c.Body) {
			continue
		}
		if c.IsDefault {
			w.WriteString(indent)
			w.WriteString("    default:\n")
		} else {
			for _, k := range c.Keys {
				w.WriteString(indent)
				w.WriteString("    case ")
				w.WriteString(sanitizeIdent(keyMap[k], "ENUM"))
				w.WriteString(":\n")
			}
		}
		mc.emitRegion(w, c.Body, indent+"        ", false)
		if !mc.endsWithJump(c.Body) {
			w.WriteString(indent)
			w.WriteString("        break;\n")
		}
	}
	w.WriteString(indent)
	w.WriteString("}\n")
	return true
}
