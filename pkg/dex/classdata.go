package dex

import (
	"encoding/binary"
	"math"
	"strings"
)

// Access flags
const (
	AccPublic               uint32 = 0x00001
	AccPrivate              uint32 = 0x00002
	AccProtected            uint32 = 0x00004
	AccStatic               uint32 = 0x00008
	AccFinal                uint32 = 0x00010
	AccSynchronized         uint32 = 0x00020
	AccVolatile             uint32 = 0x00040
	AccBridge               uint32 = 0x00040
	AccTransient            uint32 = 0x00080
	AccVarargs              uint32 = 0x00080
	AccNative               uint32 = 0x00100
	AccInterface            uint32 = 0x00200
	AccAbstract             uint32 = 0x00400
	AccStrict               uint32 = 0x00800
	AccSynthetic            uint32 = 0x01000
	AccAnnotation           uint32 = 0x02000
	AccEnum                 uint32 = 0x04000
	AccConstructor          uint32 = 0x10000
	AccDeclaredSynchronized uint32 = 0x20000
)

// ClassDef holds the raw header of a class_def_item (only ~64 bytes!).
type ClassDef struct {
	Index           uint32
	ClassIdx        uint32
	AccessFlags     uint32
	SuperclassIdx   uint32
	InterfacesOff   uint32
	SourceFileIdx   uint32
	AnnotationsOff  uint32
	ClassDataOff    uint32
	StaticValuesOff uint32
}

// EncodedField represents a field in class_data_item.
type EncodedField struct {
	FieldIdx    uint32
	AccessFlags uint32
	StaticValue *EncodedValue
	Annotations []Annotation
}

// EncodedMethod represents a method in class_data_item.
type EncodedMethod struct {
	MethodIdx        uint32
	AccessFlags      uint32
	CodeOff          uint32
	IsDirect         bool
	Annotations      []Annotation
	ParamAnnotations [][]Annotation
}

// ClassData holds decoded class members on demand (ephemeral per-class!).
type ClassData struct {
	StaticFields   []EncodedField
	InstanceFields []EncodedField
	DirectMethods  []EncodedMethod
	VirtualMethods []EncodedMethod
	Annotations    []Annotation
}

// TryItem describes a try block range and its catch handlers.
type TryItem struct {
	StartAddr  uint32
	InsnCount  uint16
	Handlers   []CatchHandler
	CatchAllAt int32 // -1 if none
}

// CatchHandler maps an exception type descriptor to a handler code unit offset.
type CatchHandler struct {
	TypeDesc string // empty for catch-all
	Addr     uint32
}

// CodeItem holds a method's bytecode header, raw code units, try/catch blocks, and debug info offset.
type CodeItem struct {
	RegistersSize uint16
	InsSize       uint16
	OutsSize      uint16
	TriesSize     uint16
	DebugInfoOff  uint32
	InsnsOff      uint32
	InsnsSize     uint32
	Tries         []TryItem
}

// DebugInfo holds decoded parameter names, local variable ranges, and line number mappings.
type DebugInfo struct {
	ParamNames []string
	Locals     []LocalVar
	Lines      map[uint32]uint32 // code unit offset -> line number
}

// LocalVar describes a debug local variable scope.
type LocalVar struct {
	Reg       int
	Name      string
	TypeDesc  string
	Signature string
	StartPC   uint32
	EndPC     uint32
}

// EncodedValue types
const (
	ValueByte         byte = 0x00
	ValueShort        byte = 0x02
	ValueChar         byte = 0x03
	ValueInt          byte = 0x04
	ValueLong         byte = 0x06
	ValueFloat        byte = 0x10
	ValueDouble       byte = 0x11
	ValueMethodType   byte = 0x15
	ValueMethodHandle byte = 0x16
	ValueString       byte = 0x17
	ValueType         byte = 0x18
	ValueField        byte = 0x19
	ValueMethod       byte = 0x1a
	ValueEnum         byte = 0x1b
	ValueArray        byte = 0x1c
	ValueAnnotation   byte = 0x1d
	ValueNull         byte = 0x1e
	ValueBoolean      byte = 0x1f
)

// EncodedValue holds a decoded DEX constant or annotation value.
type EncodedValue struct {
	Type       byte
	IntVal     int64
	FloatVal   float64
	StrVal     string
	BoolVal    bool
	FieldVal   FieldID
	MethodVal  MethodID
	ArrayVal   []EncodedValue
	Annotation *Annotation
}

// Annotation represents a DEX annotation_item.
type Annotation struct {
	Visibility byte // 0=BUILD, 1=RUNTIME, 2=SYSTEM
	TypeDesc   string
	Elements   []AnnotationElement
}

// AnnotationElement is a name=value pair inside an Annotation.
type AnnotationElement struct {
	Name  string
	Value EncodedValue
}

// ClassDefAt reads the i-th class_def_item without allocating strings or member lists.
func (f *File) ClassDefAt(idx uint32) ClassDef {
	off := f.Header.ClassDefsOff + idx*32
	return ClassDef{
		Index:           idx,
		ClassIdx:        f.u32(off),
		AccessFlags:     f.u32(off + 4),
		SuperclassIdx:   f.u32(off + 8),
		InterfacesOff:   f.u32(off + 12),
		SourceFileIdx:   f.u32(off + 16),
		AnnotationsOff:  f.u32(off + 20),
		ClassDataOff:    f.u32(off + 24),
		StaticValuesOff: f.u32(off + 28),
	}
}

// ClassInterfaces reads the interface type descriptors implemented by cd.
func (f *File) ClassInterfaces(cd ClassDef) []string {
	if cd.InterfacesOff == 0 || uint64(cd.InterfacesOff)+4 > uint64(len(f.Data)) {
		return nil
	}
	size := f.u32(cd.InterfacesOff)
	if size == 0 || uint64(cd.InterfacesOff)+4+uint64(size)*2 > uint64(len(f.Data)) {
		return nil
	}
	res := make([]string, size)
	for i := uint32(0); i < size; i++ {
		tIdx := uint32(f.u16(cd.InterfacesOff + 4 + i*2))
		res[i] = f.TypeDescriptor(tIdx)
	}
	return res
}

// ClassInterfaceTypeIdxs returns raw DEX type indices of implemented interfaces without string decoding.
func (f *File) ClassInterfaceTypeIdxs(cd ClassDef) []uint32 {
	if cd.InterfacesOff == 0 || uint64(cd.InterfacesOff)+4 > uint64(len(f.Data)) {
		return nil
	}
	size := f.u32(cd.InterfacesOff)
	if size == 0 || uint64(cd.InterfacesOff)+4+uint64(size)*2 > uint64(len(f.Data)) {
		return nil
	}
	res := make([]uint32, size)
	for i := uint32(0); i < size; i++ {
		res[i] = uint32(f.u16(cd.InterfacesOff + 4 + i*2))
	}
	return res
}

// ForEachDirectMethod streams direct_methods in cd without allocating fields,
// virtual methods, static values, or annotations (zero heap allocations).
func (f *File) ForEachDirectMethod(cd ClassDef, fn func(methodIdx, accessFlags, codeOff uint32)) {
	if cd.ClassDataOff == 0 || int(cd.ClassDataOff) >= len(f.Data) {
		return
	}
	pos := int(cd.ClassDataOff)
	staticFieldsSize, pos := ReadULEB128(f.Data, pos)
	instFieldsSize, pos := ReadULEB128(f.Data, pos)
	directMethodsSize, pos := ReadULEB128(f.Data, pos)
	_, pos = ReadULEB128(f.Data, pos) // virtualMethodsSize

	// Skip static_fields + instance_fields (2 ULEB128 each)
	skipFields := staticFieldsSize + instFieldsSize
	for i := uint32(0); i < skipFields; i++ {
		_, pos = ReadULEB128(f.Data, pos)
		_, pos = ReadULEB128(f.Data, pos)
	}
	var mthIdx uint32
	for i := uint32(0); i < directMethodsSize; i++ {
		diff, p := ReadULEB128(f.Data, pos)
		flags, p := ReadULEB128(f.Data, p)
		codeOff, p := ReadULEB128(f.Data, p)
		pos = p
		mthIdx += diff
		fn(mthIdx, flags, codeOff)
	}
}

// ParseClassData decodes fields, methods, static initializers, and annotations for a single class.
func (f *File) ParseClassData(cd ClassDef) ClassData {
	var data ClassData

	var fieldAnnMap map[uint32][]Annotation
	var mthAnnMap map[uint32][]Annotation
	var paramAnnMap map[uint32][][]Annotation
	if cd.AnnotationsOff != 0 {
		data.Annotations, fieldAnnMap, mthAnnMap, paramAnnMap = f.parseAnnotationsDirectory(cd.AnnotationsOff)
	}

	var staticVals []EncodedValue
	if cd.StaticValuesOff != 0 {
		staticVals, _ = f.parseEncodedArray(int(cd.StaticValuesOff))
	}

	if cd.ClassDataOff == 0 || int(cd.ClassDataOff) >= len(f.Data) {
		return data
	}

	pos := int(cd.ClassDataOff)
	staticFieldsSize, pos := ReadULEB128(f.Data, pos)
	instFieldsSize, pos := ReadULEB128(f.Data, pos)
	directMethodsSize, pos := ReadULEB128(f.Data, pos)
	virtualMethodsSize, pos := ReadULEB128(f.Data, pos)

	// Guard against malicious/corrupt counts causing multi-GiB slice allocations.
	remBytes := uint32(0)
	if pos < len(f.Data) {
		remBytes = uint32(len(f.Data) - pos)
	}
	maxFields := remBytes / 2
	maxMethods := remBytes / 3
	if staticFieldsSize > maxFields {
		staticFieldsSize = maxFields
	}
	if instFieldsSize > maxFields {
		instFieldsSize = maxFields
	}
	if directMethodsSize > maxMethods {
		directMethodsSize = maxMethods
	}
	if virtualMethodsSize > maxMethods {
		virtualMethodsSize = maxMethods
	}

	if staticFieldsSize > 0 {
		data.StaticFields = make([]EncodedField, 0, staticFieldsSize)
		var fieldIdx uint32
		for i := uint32(0); i < staticFieldsSize && pos < len(f.Data); i++ {
			diff, p := ReadULEB128(f.Data, pos)
			flags, p := ReadULEB128(f.Data, p)
			pos = p
			fieldIdx += diff
			ef := EncodedField{FieldIdx: fieldIdx, AccessFlags: flags}
			if int(i) < len(staticVals) {
				v := staticVals[i]
				ef.StaticValue = &v
			}
			if fieldAnnMap != nil {
				ef.Annotations = fieldAnnMap[fieldIdx]
			}
			data.StaticFields = append(data.StaticFields, ef)
		}
	}

	if instFieldsSize > 0 {
		data.InstanceFields = make([]EncodedField, 0, instFieldsSize)
		var fieldIdx uint32
		for i := uint32(0); i < instFieldsSize && pos < len(f.Data); i++ {
			diff, p := ReadULEB128(f.Data, pos)
			flags, p := ReadULEB128(f.Data, p)
			pos = p
			fieldIdx += diff
			ef := EncodedField{FieldIdx: fieldIdx, AccessFlags: flags}
			if fieldAnnMap != nil {
				ef.Annotations = fieldAnnMap[fieldIdx]
			}
			data.InstanceFields = append(data.InstanceFields, ef)
		}
	}

	if directMethodsSize > 0 {
		data.DirectMethods = make([]EncodedMethod, 0, directMethodsSize)
		var mthIdx uint32
		for i := uint32(0); i < directMethodsSize && pos < len(f.Data); i++ {
			diff, p := ReadULEB128(f.Data, pos)
			flags, p := ReadULEB128(f.Data, p)
			codeOff, p := ReadULEB128(f.Data, p)
			pos = p
			mthIdx += diff
			em := EncodedMethod{MethodIdx: mthIdx, AccessFlags: flags, CodeOff: codeOff, IsDirect: true}
			if mthAnnMap != nil {
				em.Annotations = mthAnnMap[mthIdx]
			}
			if paramAnnMap != nil {
				em.ParamAnnotations = paramAnnMap[mthIdx]
			}
			data.DirectMethods = append(data.DirectMethods, em)
		}
	}

	if virtualMethodsSize > 0 {
		data.VirtualMethods = make([]EncodedMethod, 0, virtualMethodsSize)
		var mthIdx uint32
		for i := uint32(0); i < virtualMethodsSize && pos < len(f.Data); i++ {
			diff, p := ReadULEB128(f.Data, pos)
			flags, p := ReadULEB128(f.Data, p)
			codeOff, p := ReadULEB128(f.Data, p)
			pos = p
			mthIdx += diff
			em := EncodedMethod{MethodIdx: mthIdx, AccessFlags: flags, CodeOff: codeOff, IsDirect: false}
			if mthAnnMap != nil {
				em.Annotations = mthAnnMap[mthIdx]
			}
			if paramAnnMap != nil {
				em.ParamAnnotations = paramAnnMap[mthIdx]
			}
			data.VirtualMethods = append(data.VirtualMethods, em)
		}
	}

	return data
}

// ParseCodeItem decodes a method's code_item at codeOff.
func (f *File) ParseCodeItem(codeOff uint32) (CodeItem, bool) {
	if codeOff == 0 || uint64(codeOff)+16 > uint64(len(f.Data)) {
		return CodeItem{}, false
	}
	ci := CodeItem{
		RegistersSize: f.u16(codeOff),
		InsSize:       f.u16(codeOff + 2),
		OutsSize:      f.u16(codeOff + 4),
		TriesSize:     f.u16(codeOff + 6),
		DebugInfoOff:  f.u32(codeOff + 8),
		InsnsSize:     f.u32(codeOff + 12),
		InsnsOff:      codeOff + 16,
	}
	if uint64(ci.InsnsOff)+uint64(ci.InsnsSize)*2 > uint64(len(f.Data)) {
		return CodeItem{}, false
	}

	if ci.TriesSize > 0 {
		triesOff := uint64(ci.InsnsOff) + uint64(ci.InsnsSize)*2
		if ci.InsnsSize%2 == 1 {
			triesOff += 2 // 4-byte alignment padding
		}
		handlersBase := triesOff + uint64(ci.TriesSize)*8
		if handlersBase <= uint64(len(f.Data)) {
			ci.Tries = make([]TryItem, 0, ci.TriesSize)
			for i := uint16(0); i < ci.TriesSize; i++ {
				tOff := uint32(triesOff) + uint32(i)*8
				startAddr := f.u32(tOff)
				insnCount := f.u16(tOff + 4)
				handlerRelOff := f.u16(tOff + 6)
				ti := TryItem{
					StartAddr:  startAddr,
					InsnCount:  insnCount,
					CatchAllAt: -1,
				}
				hPos := handlersBase + uint64(handlerRelOff)
				if hPos < uint64(len(f.Data)) {
					size, p := ReadSLEB128(f.Data, int(hPos))
					absSize := int64(size)
					if absSize < 0 {
						absSize = -absSize
					}
					if absSize > int64(len(f.Data)-p) {
						absSize = int64(len(f.Data) - p)
					}
					for j := int64(0); j < absSize && p < len(f.Data); j++ {
						typeIdx, p2 := ReadULEB128(f.Data, p)
						addr, p3 := ReadULEB128(f.Data, p2)
						p = p3
						ti.Handlers = append(ti.Handlers, CatchHandler{
							TypeDesc: f.TypeDescriptor(typeIdx),
							Addr:     addr,
						})
					}
					if size <= 0 && p < len(f.Data) {
						catchAll, _ := ReadULEB128(f.Data, p)
						ti.CatchAllAt = int32(catchAll)
					}
				}
				ci.Tries = append(ci.Tries, ti)
			}
		}
	}
	return ci, true
}

// ParseDebugInfo decodes parameter names, local variable scopes, and line numbers.
func (f *File) ParseDebugInfo(debugOff uint32, regsSize int, insnsSize uint32) DebugInfo {
	if debugOff == 0 || int(debugOff) >= len(f.Data) {
		return DebugInfo{}
	}
	di := DebugInfo{Lines: make(map[uint32]uint32)}
	pos := int(debugOff)
	lineReg, pos := ReadULEB128(f.Data, pos)
	paramCount, pos := ReadULEB128(f.Data, pos)
	if paramCount > 0 && paramCount < 256 {
		di.ParamNames = make([]string, paramCount)
		for i := uint32(0); i < paramCount && pos < len(f.Data); i++ {
			nameIdx, p := ReadULEB128p1(f.Data, pos)
			pos = p
			if nameIdx >= 0 {
				di.ParamNames[i] = f.String(uint32(nameIdx))
			}
		}
	}

	if regsSize < 0 || regsSize > 65536 {
		regsSize = 0
	}
	activeLocals := make([]*LocalVar, regsSize)
	var addr uint32
	line := int32(lineReg)

	for pos < len(f.Data) {
		op := f.Data[pos]
		pos++
		switch op {
		case 0x00: // DBG_END_SEQUENCE
			for r := range activeLocals {
				if activeLocals[r] != nil {
					activeLocals[r].EndPC = insnsSize
					di.Locals = append(di.Locals, *activeLocals[r])
					activeLocals[r] = nil
				}
			}
			return di
		case 0x01: // DBG_ADVANCE_PC
			diff, p := ReadULEB128(f.Data, pos)
			pos = p
			addr += diff
		case 0x02: // DBG_ADVANCE_LINE
			diff, p := ReadSLEB128(f.Data, pos)
			pos = p
			line += diff
		case 0x03: // DBG_START_LOCAL
			reg, p := ReadULEB128(f.Data, pos)
			nameIdx, p := ReadULEB128p1(f.Data, p)
			typeIdx, p := ReadULEB128p1(f.Data, p)
			pos = p
			if int(reg) < len(activeLocals) {
				if activeLocals[reg] != nil {
					activeLocals[reg].EndPC = addr
					di.Locals = append(di.Locals, *activeLocals[reg])
				}
				var nm, tp string
				if nameIdx >= 0 {
					nm = f.String(uint32(nameIdx))
				}
				if typeIdx >= 0 {
					tp = f.TypeDescriptor(uint32(typeIdx))
				}
				activeLocals[reg] = &LocalVar{Reg: int(reg), Name: nm, TypeDesc: tp, StartPC: addr, EndPC: insnsSize}
			}
		case 0x04: // DBG_START_LOCAL_EXTENDED
			reg, p := ReadULEB128(f.Data, pos)
			nameIdx, p := ReadULEB128p1(f.Data, p)
			typeIdx, p := ReadULEB128p1(f.Data, p)
			sigIdx, p := ReadULEB128p1(f.Data, p)
			pos = p
			if int(reg) < len(activeLocals) {
				if activeLocals[reg] != nil {
					activeLocals[reg].EndPC = addr
					di.Locals = append(di.Locals, *activeLocals[reg])
				}
				var nm, tp, sig string
				if nameIdx >= 0 {
					nm = f.String(uint32(nameIdx))
				}
				if typeIdx >= 0 {
					tp = f.TypeDescriptor(uint32(typeIdx))
				}
				if sigIdx >= 0 {
					sig = f.String(uint32(sigIdx))
				}
				activeLocals[reg] = &LocalVar{Reg: int(reg), Name: nm, TypeDesc: tp, Signature: sig, StartPC: addr, EndPC: insnsSize}
			}
		case 0x05: // DBG_END_LOCAL
			reg, p := ReadULEB128(f.Data, pos)
			pos = p
			if int(reg) < len(activeLocals) && activeLocals[reg] != nil {
				activeLocals[reg].EndPC = addr
				di.Locals = append(di.Locals, *activeLocals[reg])
				activeLocals[reg] = nil
			}
		case 0x06: // DBG_RESTART_LOCAL
			_, p := ReadULEB128(f.Data, pos)
			pos = p
		case 0x07, 0x08: // DBG_SET_PROLOGUE_END, DBG_SET_EPILOGUE_BEGIN
		case 0x09: // DBG_SET_FILE
			_, p := ReadULEB128p1(f.Data, pos)
			pos = p
		default:
			// Special opcode: adjusted = op - 0x0a
			adj := int32(op) - 0x0a
			line += -4 + (adj % 15)
			addr += uint32(adj / 15)
			if line > 0 {
				di.Lines[addr] = uint32(line)
			}
		}
	}
	return di
}

func (f *File) parseAnnotationsDirectory(off uint32) ([]Annotation, map[uint32][]Annotation, map[uint32][]Annotation, map[uint32][][]Annotation) {
	if int(off)+16 > len(f.Data) {
		return nil, nil, nil, nil
	}
	clsAnnOff := f.u32(off)
	fieldsSize := f.u32(off + 4)
	methodsSize := f.u32(off + 8)
	paramsSize := f.u32(off + 12)
	pos := off + 16

	var clsAnns []Annotation
	if clsAnnOff != 0 {
		clsAnns = f.parseAnnotationSet(clsAnnOff)
	}
	var fieldAnns map[uint32][]Annotation
	if fieldsSize > 0 {
		fieldAnns = make(map[uint32][]Annotation, fieldsSize)
		for i := uint32(0); i < fieldsSize && int(pos)+8 <= len(f.Data); i++ {
			fIdx := f.u32(pos)
			setOff := f.u32(pos + 4)
			pos += 8
			if setOff != 0 {
				fieldAnns[fIdx] = f.parseAnnotationSet(setOff)
			}
		}
	}
	var mthAnns map[uint32][]Annotation
	if methodsSize > 0 {
		mthAnns = make(map[uint32][]Annotation, methodsSize)
		for i := uint32(0); i < methodsSize && int(pos)+8 <= len(f.Data); i++ {
			mIdx := f.u32(pos)
			setOff := f.u32(pos + 4)
			pos += 8
			if setOff != 0 {
				mthAnns[mIdx] = f.parseAnnotationSet(setOff)
			}
		}
	}
	var paramAnns map[uint32][][]Annotation
	if paramsSize > 0 {
		paramAnns = make(map[uint32][][]Annotation, paramsSize)
		for i := uint32(0); i < paramsSize && int(pos)+8 <= len(f.Data); i++ {
			mIdx := f.u32(pos)
			refListOff := f.u32(pos + 4)
			pos += 8
			if refListOff != 0 && int(refListOff)+4 <= len(f.Data) {
				cnt := f.u32(refListOff)
				list := make([][]Annotation, cnt)
				for j := uint32(0); j < cnt && int(refListOff)+4+int(j+1)*4 <= len(f.Data); j++ {
					sOff := f.u32(refListOff + 4 + j*4)
					if sOff != 0 {
						list[j] = f.parseAnnotationSet(sOff)
					}
				}
				paramAnns[mIdx] = list
			}
		}
	}
	return clsAnns, fieldAnns, mthAnns, paramAnns
}

func (f *File) parseAnnotationSet(off uint32) []Annotation {
	if int(off)+4 > len(f.Data) {
		return nil
	}
	size := f.u32(off)
	if size == 0 || size > 4096 || int(off)+4+int(size)*4 > len(f.Data) {
		return nil
	}
	res := make([]Annotation, 0, size)
	for i := uint32(0); i < size; i++ {
		itemOff := f.u32(off + 4 + i*4)
		if int(itemOff)+1 < len(f.Data) {
			vis := f.Data[itemOff]
			ann, _ := f.parseEncodedAnnotation(int(itemOff) + 1)
			ann.Visibility = vis
			res = append(res, ann)
		}
	}
	return res
}

func (f *File) parseEncodedAnnotation(pos int) (Annotation, int) {
	typeIdx, pos := ReadULEB128(f.Data, pos)
	size, pos := ReadULEB128(f.Data, pos)
	ann := Annotation{
		TypeDesc: f.TypeDescriptor(typeIdx),
	}
	if size > 0 && size < 4096 {
		ann.Elements = make([]AnnotationElement, 0, size)
		for i := uint32(0); i < size && pos < len(f.Data); i++ {
			nameIdx, p := ReadULEB128(f.Data, pos)
			val, p := f.parseEncodedValue(p)
			pos = p
			ann.Elements = append(ann.Elements, AnnotationElement{
				Name:  f.String(nameIdx),
				Value: val,
			})
		}
	}
	return ann, pos
}

func (f *File) parseEncodedArray(pos int) ([]EncodedValue, int) {
	size, pos := ReadULEB128(f.Data, pos)
	if size == 0 || size > 65536 {
		return nil, pos
	}
	vals := make([]EncodedValue, 0, size)
	for i := uint32(0); i < size && pos < len(f.Data); i++ {
		v, p := f.parseEncodedValue(pos)
		pos = p
		vals = append(vals, v)
	}
	return vals, pos
}

func (f *File) parseEncodedValue(pos int) (EncodedValue, int) {
	if pos >= len(f.Data) {
		return EncodedValue{Type: ValueNull}, pos
	}
	header := f.Data[pos]
	pos++
	valType := header & 0x1f
	valArg := int(header >> 5)
	size := valArg + 1

	readSigned := func(n int) int64 {
		var u uint64
		for i := 0; i < n && pos < len(f.Data); i++ {
			u |= uint64(f.Data[pos]) << (8 * i)
			pos++
		}
		shift := uint(64 - 8*n)
		return int64(u<<shift) >> shift
	}
	readUnsigned := func(n int) uint64 {
		var u uint64
		for i := 0; i < n && pos < len(f.Data); i++ {
			u |= uint64(f.Data[pos]) << (8 * i)
			pos++
		}
		return u
	}

	switch valType {
	case ValueByte, ValueShort, ValueInt, ValueLong:
		return EncodedValue{Type: valType, IntVal: readSigned(size)}, pos
	case ValueChar:
		return EncodedValue{Type: valType, IntVal: int64(readUnsigned(size))}, pos
	case ValueFloat:
		var raw [4]byte
		for i := 0; i < size && i < 4 && pos < len(f.Data); i++ {
			raw[4-size+i] = f.Data[pos]
			pos++
		}
		bits := binary.LittleEndian.Uint32(raw[:])
		return EncodedValue{Type: valType, FloatVal: float64(math.Float32frombits(bits))}, pos
	case ValueDouble:
		var raw [8]byte
		for i := 0; i < size && i < 8 && pos < len(f.Data); i++ {
			raw[8-size+i] = f.Data[pos]
			pos++
		}
		bits := binary.LittleEndian.Uint64(raw[:])
		return EncodedValue{Type: valType, FloatVal: math.Float64frombits(bits)}, pos
	case ValueString:
		idx := uint32(readUnsigned(size))
		return EncodedValue{Type: valType, StrVal: f.String(idx)}, pos
	case ValueType:
		idx := uint32(readUnsigned(size))
		return EncodedValue{Type: valType, StrVal: f.TypeDescriptor(idx)}, pos
	case ValueField, ValueEnum:
		idx := uint32(readUnsigned(size))
		return EncodedValue{Type: valType, FieldVal: f.Field(idx)}, pos
	case ValueMethod:
		idx := uint32(readUnsigned(size))
		return EncodedValue{Type: valType, MethodVal: f.Method(idx)}, pos
	case ValueMethodType, ValueMethodHandle:
		idx := readUnsigned(size)
		return EncodedValue{Type: valType, IntVal: int64(idx)}, pos
	case ValueArray:
		arr, next := f.parseEncodedArray(pos)
		return EncodedValue{Type: valType, ArrayVal: arr}, next
	case ValueAnnotation:
		ann, next := f.parseEncodedAnnotation(pos)
		return EncodedValue{Type: valType, Annotation: &ann}, next
	case ValueNull:
		return EncodedValue{Type: ValueNull}, pos
	case ValueBoolean:
		return EncodedValue{Type: ValueBoolean, BoolVal: valArg != 0}, pos
	default:
		pos += size
		return EncodedValue{Type: valType}, pos
	}
}

// ExtractSignatureAnnotation returns the joined generic signature string if a
// dalvik.annotation.Signature annotation is present.
func ExtractSignatureAnnotation(anns []Annotation) string {
	for _, a := range anns {
		if a.TypeDesc == "Ldalvik/annotation/Signature;" {
			for _, el := range a.Elements {
				if el.Name == "value" && el.Value.Type == ValueArray {
					var sb strings.Builder
					for _, item := range el.Value.ArrayVal {
						sb.WriteString(item.StrVal)
					}
					return sb.String()
				}
			}
		}
	}
	return ""
}

// ExtractThrowsAnnotation returns thrown exception descriptors from dalvik.annotation.Throws.
func ExtractThrowsAnnotation(anns []Annotation) []string {
	for _, a := range anns {
		if a.TypeDesc == "Ldalvik/annotation/Throws;" {
			for _, el := range a.Elements {
				if el.Name == "value" && el.Value.Type == ValueArray {
					res := make([]string, 0, len(el.Value.ArrayVal))
					for _, item := range el.Value.ArrayVal {
						if item.StrVal != "" {
							res = append(res, item.StrVal)
						}
					}
					return res
				}
			}
		}
	}
	return nil
}
