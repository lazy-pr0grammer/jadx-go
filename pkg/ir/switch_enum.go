package ir

import (
	"bytes"
	"strings"
	"sync"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// EnumSwitchIndex lazily parses javac/d8 `$SwitchMap$` and Kotlin `WhenMappings`
// `<clinit>` tables inside a DEX file so `switch (Map[e.ordinal()]) { case 1: }`
// reconstructs cleanly as `switch (e) { case ENUM_CONST: }`.
type EnumSwitchIndex struct {
	df    *dex.File
	mu    sync.RWMutex
	cache map[string]map[int32]string // "LCls;->fieldName" -> {1: "RED", 2: "BLUE"}
}

// BuildEnumSwitchIndex constructs a zero-allocation lazy index for a DEX file.
func BuildEnumSwitchIndex(df *dex.File) *EnumSwitchIndex {
	return &EnumSwitchIndex{
		df:    df,
		cache: make(map[string]map[int32]string, 4),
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

// parseSwitchMapClinit scans the `<clinit>` bytecode of clsDesc for:
//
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

// tryEmitSwitchOverEnum recognizes `switch ($SwitchMap[enumVar.ordinal()])` and
// emits clean `switch (enumVar) { case CONST_A: ... }`.
// When prevReg is non-nil and holds the `int[] arr = ...$SwitchMap$...;` sget, it is also
// stripped cleanly so no dangling synthetic reference remains.
func (mc *methodCodegen) tryEmitSwitchOverEnum(w *bytes.Buffer, prevReg, sw *Region, indent string) bool {
	if sw == nil || sw.Kind != RegSwitch || mc.cg.EnumSwitches == nil {
		return false
	}
	agetDef := mc.getInline(sw.SwitchVar.SSA)
	if agetDef == nil {
		if v := mc.m.Var(sw.SwitchVar.SSA); v != nil {
			agetDef = v.DefInsn
		}
	}
	if agetDef == nil || agetDef.Op != OpArrayGet || len(agetDef.Args) != 2 {
		return false
	}
	mapDef := mc.getInline(agetDef.Args[0].SSA)
	if mapDef == nil {
		if v := mc.m.Var(agetDef.Args[0].SSA); v != nil {
			mapDef = v.DefInsn
		}
	}
	if mapDef == nil || mapDef.Op != OpStaticGet {
		return false
	}
	ordDef := mc.getInline(agetDef.Args[1].SSA)
	if ordDef == nil {
		if v := mc.m.Var(agetDef.Args[1].SSA); v != nil {
			ordDef = v.DefInsn
		}
	}
	if ordDef == nil || ordDef.Op != OpInvoke || ordDef.MethodRef.Name != "ordinal" || len(ordDef.Args) != 1 {
		return false
	}

	keyMap, ok := mc.cg.EnumSwitches.lookup(mapDef.FieldRef.Class, mapDef.FieldRef.Name)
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

	// Suppress single-use synthetic `int[] arr = Outer.1.$SwitchMap$...;` in prevReg
	if mv := mc.m.Var(agetDef.Args[0].SSA); mv != nil && mv.UseCount <= 1 {
		mapDef.Dead = true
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
