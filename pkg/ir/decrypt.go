package ir

import (
	"fmt"
	"sync"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

type decryptorEntry struct {
	classDefIdx uint32
	codeOff     uint32
	accessFlags uint32
	clinitOff   uint32
}

// DecryptorIndex indexes static String-returning methods in a DEX file and caches
// evaluated decrypted strings (bounded to 16384 entries to stay well within the 50 MiB budget).
type DecryptorIndex struct {
	df *dex.File

	// Key: "Lpkg/Cls;->name(Params)Ljava/lang/String;" -> decryptorEntry
	methods map[string]decryptorEntry

	mu          sync.RWMutex
	cache       map[string]string
	classFields map[uint32]map[string]vmVal // lazily populated per decryptor class
}

// BuildDecryptorIndex scans a DEX file's class definitions once using zero-allocation
// ULEB128 streaming for potential static String decryptor methods (static methods
// returning Ljava/lang/String; with 0..4 primitive/String/array args).
func BuildDecryptorIndex(df *dex.File) *DecryptorIndex {
	idx := &DecryptorIndex{
		df:          df,
		methods:     make(map[string]decryptorEntry, 16),
		cache:       make(map[string]string, 32),
		classFields: make(map[uint32]map[string]vmVal, 4),
	}
	if df == nil {
		return idx
	}
	for i := uint32(0); i < df.Header.ClassDefsSize; i++ {
		cd := df.ClassDefAt(i)
		if cd.ClassDataOff == 0 {
			continue
		}
		var clinitOff uint32
		type cand struct {
			mthIdx uint32
			flags  uint32
			code   uint32
		}
		var cands []cand
		df.ForEachDirectMethod(cd, func(mthIdx, flags, codeOff uint32) {
			if codeOff == 0 || flags&dex.AccStatic == 0 {
				return
			}
			mName, retType, paramCount := df.MethodQuickMeta(mthIdx)
			if mName == "<clinit>" {
				clinitOff = codeOff
				return
			}
			if retType != "Ljava/lang/String;" || paramCount > 4 {
				return
			}
			mth := df.Method(mthIdx)
			if !allDecryptorParamTypes(mth.Params) {
				return
			}
			cands = append(cands, cand{mthIdx: mthIdx, flags: flags, code: codeOff})
		})
		for _, c := range cands {
			mth := df.Method(c.mthIdx)
			idx.methods[methodSigKey(mth)] = decryptorEntry{
				classDefIdx: i,
				codeOff:     c.code,
				accessFlags: c.flags,
				clinitOff:   clinitOff,
			}
		}
	}
	// Reset string cache immediately so indexing never inflates RSS on large APKs
	df.ResetCache()
	return idx
}

func allDecryptorParamTypes(params []string) bool {
	for _, p := range params {
		switch p {
		case "I", "J", "S", "B", "C", "Z", "Ljava/lang/String;", "[B", "[C", "[I":
		default:
			return false
		}
	}
	return true
}

func methodSigKey(m dex.MethodID) string {
	key := m.Class + "->" + m.Name + "("
	for _, p := range m.Params {
		key += p
	}
	return key + ")" + m.ReturnType
}

func (dIdx *DecryptorIndex) getStaticFields(classDefIdx, clinitOff uint32) map[string]vmVal {
	dIdx.mu.RLock()
	f, ok := dIdx.classFields[classDefIdx]
	dIdx.mu.RUnlock()
	if ok {
		return f
	}

	cd := dIdx.df.ClassDefAt(classDefIdx)
	clsDesc := dIdx.df.TypeDescriptor(cd.ClassIdx)
	fields := make(map[string]vmVal, 4)

	// Extract constant static_values (String, int, long, byte, char, short)
	if cd.StaticValuesOff != 0 {
		cdata := dIdx.df.ParseClassData(cd)
		for _, sf := range cdata.StaticFields {
			if sf.StaticValue == nil {
				continue
			}
			fld := dIdx.df.Field(sf.FieldIdx)
			key := clsDesc + "->" + fld.Name
			switch sf.StaticValue.Type {
			case dex.ValueString:
				fields[key] = vmVal{kind: vmStr, str: sf.StaticValue.StrVal}
			case dex.ValueInt, dex.ValueByte, dex.ValueShort, dex.ValueChar:
				fields[key] = vmVal{kind: vmInt, i64: sf.StaticValue.IntVal}
			case dex.ValueLong:
				fields[key] = vmVal{kind: vmLong, i64: sf.StaticValue.IntVal}
			}
		}
	}

	// Execute pure <clinit> to extract static final byte[]/char[]/int[]/String[] pools
	if clinitOff != 0 {
		if ci, ok := dIdx.df.ParseCodeItem(clinitOff); ok {
			fields = evalClinitStaticFields(dIdx.df, ci, fields)
		}
	}

	dIdx.mu.Lock()
	if len(dIdx.classFields) >= 1024 {
		clear(dIdx.classFields)
	}
	dIdx.classFields[classDefIdx] = fields
	dIdx.mu.Unlock()
	return fields
}

// DecryptStrings finds calls to static String decryptors with constant arguments
// (strings, ints, or constant byte[]/char[]/int[] arrays) and replaces them directly
// with OpConstStr containing the decrypted plaintext, cleaning up dead array initializers.
func DecryptStrings(m *MethodIR, dIdx *DecryptorIndex) {
	if m == nil || dIdx == nil || len(dIdx.methods) == 0 {
		return
	}
	changed := false
	var candidateDeadArrays []int32

	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpInvoke || ins.InvokeKind != InvokeStatic || !ins.HasDst {
				continue
			}
			if ins.MethodRef.ReturnType != "Ljava/lang/String;" {
				continue
			}
			sigKey := methodSigKey(ins.MethodRef)
			entry, ok := dIdx.methods[sigKey]
			if !ok {
				continue
			}

			// Avoid accidentally inlining public 0-arg getters (e.g. `getVersion()` returning a plain string);
			// allow 0-arg decryptors only when the method actually performs computation (loops/arrays/calls).
			if len(ins.Args) == 0 {
				if !isComputedZeroArgDecryptor(dIdx.df, entry.codeOff) {
					continue
				}
			}

			vmArgs, cacheKey, argArrays, ok := extractConstVMArgs(m, ins)
			if !ok {
				continue
			}

			fullKey := sigKey + "|" + cacheKey
			dIdx.mu.RLock()
			plain, cached := dIdx.cache[fullKey]
			dIdx.mu.RUnlock()

			if !cached {
				ci, ok := dIdx.df.ParseCodeItem(entry.codeOff)
				if !ok {
					continue
				}
				staticFields := dIdx.getStaticFields(entry.classDefIdx, entry.clinitOff)
				var evalOK bool
				plain, evalOK = evalStaticStringMethod(dIdx.df, ci, vmArgs, true, ins.MethodRef.Params, staticFields)
				if !evalOK {
					continue
				}
				dIdx.mu.Lock()
				if len(dIdx.cache) >= 16384 {
					clear(dIdx.cache)
				}
				dIdx.cache[fullKey] = plain
				dIdx.mu.Unlock()
			}

			// Replace decryptor call with decrypted string literal!
			ins.Op = OpConstStr
			ins.StrLit = plain
			ins.Args = nil
			ins.Dst.Type = TString
			if v := m.Var(ins.Dst.SSA); v != nil {
				v.Type = TString
				v.ConstSet = true
				v.ConstOp = OpConstStr
				v.ConstStr = plain
			}
			candidateDeadArrays = append(candidateDeadArrays, argArrays...)
			changed = true
		}
	}
	if changed {
		cleanupDeadArrays(m, candidateDeadArrays)
		recomputeUseCounts(m)
		eliminateDeadPure(m)
	}
}

func isComputedZeroArgDecryptor(df *dex.File, codeOff uint32) bool {
	ci, ok := df.ParseCodeItem(codeOff)
	if !ok || ci.InsnsSize < 5 || ci.InsnsSize > 4096 {
		return false
	}
	insns := df.DecodeInstructions(ci, nil)
	for _, di := range insns {
		// Presence of array/string-builder/Base64/arithmetic/loop indicates real decryption logic
		switch di.Op {
		case 0x23, 0x26, 0x6e, 0x70, 0x71, 0x72, 0x90, 0x97, 0xb7, 0xd7, 0xdf:
			return true
		}
	}
	return false
}

// cleanupDeadArrays removes OpNewArray + its OpArrayPut stores when the array is no longer
// read anywhere after its consuming decryptor call was folded into a constant String.
func cleanupDeadArrays(m *MethodIR, arrSSAs []int32) {
	if len(arrSSAs) == 0 {
		return
	}
	for _, arrID := range arrSSAs {
		stillRead := false
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if ins.Dead {
					continue
				}
				// Ignore OpArrayPut into arrID itself; any other use keeps the array alive
				if ins.Op == OpArrayPut && len(ins.Args) == 3 && ins.Args[0].SSA == arrID {
					continue
				}
				for _, a := range ins.Args {
					if a.SSA == arrID {
						stillRead = true
						break
					}
				}
				if stillRead {
					break
				}
			}
			if stillRead {
				break
			}
		}
		if stillRead {
			continue
		}
		// Mark array allocation and all its OpArrayPut stores dead!
		if v := m.Var(arrID); v != nil && v.DefInsn != nil {
			v.DefInsn.Dead = true
		}
		for _, bb := range m.Blocks {
			for _, ins := range bb.Insns {
				if !ins.Dead && ins.Op == OpArrayPut && len(ins.Args) == 3 && ins.Args[0].SSA == arrID {
					ins.Dead = true
				}
			}
		}
	}
}

func extractConstVMArgs(m *MethodIR, ins *Insn) ([]vmVal, string, []int32, bool) {
	vals := make([]vmVal, len(ins.Args))
	var key string
	var arrSSAs []int32
	for i, a := range ins.Args {
		v := m.Var(a.SSA)
		if v == nil || v.DefInsn == nil {
			return nil, "", nil, false
		}
		def := v.DefInsn
		switch def.Op {
		case OpConstInt:
			if i < len(ins.MethodRef.Params) && ins.MethodRef.Params[i] == "J" {
				vals[i] = vmVal{kind: vmLong, i64: def.IntLit}
			} else {
				vals[i] = vmVal{kind: vmInt, i64: def.IntLit}
			}
			key += fmt.Sprintf("i:%d;", def.IntLit)
		case OpConstStr:
			vals[i] = vmVal{kind: vmStr, str: def.StrLit}
			key += fmt.Sprintf("s:%q;", def.StrLit)
		case OpNewArray:
			arrVal, arrKey, ok := extractConstArray(m, a.SSA, def)
			if !ok {
				return nil, "", nil, false
			}
			vals[i] = arrVal
			key += arrKey
			arrSSAs = append(arrSSAs, a.SSA)
		default:
			return nil, "", nil, false
		}
	}
	return vals, key, arrSSAs, true
}

func extractConstArray(m *MethodIR, arrSSA int32, def *Insn) (vmVal, string, bool) {
	// Case 1: fill-array-data already attached to OpNewArray
	if def.ArrayData.Size > 0 && int(def.ArrayData.Size) <= vmMaxArraySize {
		n := int(def.ArrayData.Size)
		switch def.TypeRef.Desc {
		case "[B":
			b := make([]byte, n)
			for i := 0; i < n; i++ {
				b[i] = byte(def.ArrayData.ElementAsInt64(i))
			}
			return vmVal{kind: vmBytes, bytes: b}, fmt.Sprintf("b:%x;", b), true
		case "[C":
			c := make([]uint16, n)
			for i := 0; i < n; i++ {
				c[i] = uint16(def.ArrayData.ElementAsInt64(i))
			}
			return vmVal{kind: vmChars, chars: c}, fmt.Sprintf("c:%v;", c), true
		case "[I":
			arr := make([]int32, n)
			for i := 0; i < n; i++ {
				arr[i] = int32(def.ArrayData.ElementAsInt64(i))
			}
			return vmVal{kind: vmInts, ints: arr}, fmt.Sprintf("ia:%v;", arr), true
		}
	}

	// Case 2: Small array populated by constant aput instructions
	if len(def.Args) != 1 {
		return vmVal{}, "", false
	}
	szVar := m.Var(def.Args[0].SSA)
	if szVar == nil || !szVar.ConstSet || szVar.ConstOp != OpConstInt || szVar.ConstInt <= 0 || szVar.ConstInt > 1024 {
		return vmVal{}, "", false
	}
	n := int(szVar.ConstInt)
	var b []byte
	var c []uint16
	var ia []int32
	switch def.TypeRef.Desc {
	case "[B":
		b = make([]byte, n)
	case "[C":
		c = make([]uint16, n)
	case "[I":
		ia = make([]int32, n)
	default:
		return vmVal{}, "", false
	}

	filled := 0
	for _, bb := range m.Blocks {
		for _, ins := range bb.Insns {
			if ins.Dead || ins.Op != OpArrayPut || len(ins.Args) != 3 || ins.Args[0].SSA != arrSSA {
				continue
			}
			idxV := m.Var(ins.Args[1].SSA)
			valV := m.Var(ins.Args[2].SSA)
			if idxV == nil || !idxV.ConstSet || valV == nil || !valV.ConstSet {
				return vmVal{}, "", false
			}
			idx := int(idxV.ConstInt)
			if idx < 0 || idx >= n {
				return vmVal{}, "", false
			}
			if b != nil {
				b[idx] = byte(valV.ConstInt)
			} else if c != nil {
				c[idx] = uint16(valV.ConstInt)
			} else {
				ia[idx] = int32(valV.ConstInt)
			}
			filled++
		}
	}
	if filled == 0 {
		return vmVal{}, "", false
	}
	if b != nil {
		return vmVal{kind: vmBytes, bytes: b}, fmt.Sprintf("b:%x;", b), true
	}
	if c != nil {
		return vmVal{kind: vmChars, chars: c}, fmt.Sprintf("c:%v;", c), true
	}
	return vmVal{kind: vmInts, ints: ia}, fmt.Sprintf("ia:%v;", ia), true
}
