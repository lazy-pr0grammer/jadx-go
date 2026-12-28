package bench

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"os"
	"sort"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// BuildSyntheticDex constructs a spec-compliant DEX v035 file containing numClasses classes,
// each with 4 methods exercising branches, loops, arithmetic, field ops, and returns.
// If uniqueCode is true, every method gets its own distinct code_item + string payload so
// the raw DEX image is realistically multi-megabyte (testing mmap paging & unmap behavior).
//
// Strings:
//
//	0: "I"
//	1: "II" (shorty for int(int))
//	2: "III" (shorty for int(int, int))
//	3: "Ljava/lang/Object;"
//	4: "V"
//	5: "compute"
//	6: "count"
//	7: "loopSum"
//	8: "maxVal"
//	9: "<init>"
//
// 10..10+numClasses-1: "Lcom/bench/d%02d/Cls%05d;"
func BuildSyntheticDex(dexIndex, numClasses int, uniqueCode bool) []byte {
	stringsList := []string{
		"I",
		"II",
		"III",
		"Ljava/lang/Object;",
		"V",
		"compute",
		"count",
		"loopSum",
		"maxVal",
		"<init>",
	}
	for i := 0; i < numClasses; i++ {
		stringsList = append(stringsList, fmt.Sprintf("Lcom/bench/d%02d/Cls%05d;", dexIndex, i))
	}

	// Types:
	// 0: I (str 0)
	// 1: Ljava/lang/Object; (str 3)
	// 2: V (str 4)
	// 3..3+numClasses-1: class descriptors (str 10+i)
	typeStrIdxs := []uint32{0, 3, 4}
	for i := 0; i < numClasses; i++ {
		typeStrIdxs = append(typeStrIdxs, uint32(10+i))
	}

	// Protos:
	// 0: ()V  (shorty=str 4, ret=type 2, params=none)
	// 1: (I)I (shorty=str 1, ret=type 0, params=[type 0])
	// 2: (II)I (shorty=str 2, ret=type 0, params=[type 0, type 0])
	type protoSpec struct {
		shorty uint32
		ret    uint32
		params []uint32
	}
	protos := []protoSpec{
		{shorty: 4, ret: 2},
		{shorty: 1, ret: 0, params: []uint32{0}},
		{shorty: 2, ret: 0, params: []uint32{0, 0}},
	}

	// Fields: 1 field ("count": I) per class
	type fieldSpec struct{ cls, typ, name uint32 }
	fields := make([]fieldSpec, numClasses)
	for i := 0; i < numClasses; i++ {
		fields[i] = fieldSpec{cls: uint32(3 + i), typ: 0, name: 6}
	}

	// Methods: 4 methods per class (<init>, compute(I)I, loopSum(I)I, maxVal(II)I)
	// + 1 Object.<init>()V at index 0
	type methodSpec struct{ cls, proto, name uint32 }
	methods := make([]methodSpec, 0, 1+numClasses*4)
	methods = append(methods, methodSpec{cls: 1, proto: 0, name: 9}) // Object.<init>
	for i := 0; i < numClasses; i++ {
		c := uint32(3 + i)
		methods = append(methods,
			methodSpec{cls: c, proto: 0, name: 9}, // <init>()V
			methodSpec{cls: c, proto: 1, name: 5}, // compute(I)I
			methodSpec{cls: c, proto: 1, name: 7}, // loopSum(I)I
			methodSpec{cls: c, proto: 2, name: 8}, // maxVal(II)I
		)
	}

	// Layout sections after 112-byte header:
	headerSize := uint32(112)
	strIDsOff := headerSize
	typeIDsOff := strIDsOff + uint32(len(stringsList))*4
	protoIDsOff := typeIDsOff + uint32(len(typeStrIdxs))*4
	fieldIDsOff := protoIDsOff + uint32(len(protos))*12
	methodIDsOff := fieldIDsOff + uint32(len(fields))*8
	classDefsOff := methodIDsOff + uint32(len(methods))*8
	dataOff := classDefsOff + uint32(numClasses)*32

	var data bytes.Buffer
	align4 := func() {
		for data.Len()%4 != 0 {
			data.WriteByte(0)
		}
	}
	curOff := func() uint32 { return dataOff + uint32(data.Len()) }

	// 1. Write string_data_items
	strDataOffs := make([]uint32, len(stringsList))
	for i, s := range stringsList {
		strDataOffs[i] = curOff()
		writeULEB128(&data, uint32(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}

	// 2. Write proto type_lists
	protoParamOffs := make([]uint32, len(protos))
	for i, p := range protos {
		if len(p.params) == 0 {
			continue
		}
		align4()
		protoParamOffs[i] = curOff()
		_ = binary.Write(&data, binary.LittleEndian, uint32(len(p.params)))
		for _, t := range p.params {
			_ = binary.Write(&data, binary.LittleEndian, uint16(t))
		}
	}

	// 3. Write shared reusable code_items (one for each method shape);
	// offsets are collected for the map_list section.
	var codeItemOffs []uint32
	writeCode := func(regs, ins, outs uint16, units []uint16) uint32 {
		align4()
		off := curOff()
		codeItemOffs = append(codeItemOffs, off)
		_ = binary.Write(&data, binary.LittleEndian, regs)
		_ = binary.Write(&data, binary.LittleEndian, ins)
		_ = binary.Write(&data, binary.LittleEndian, outs)
		_ = binary.Write(&data, binary.LittleEndian, uint16(0)) // tries
		_ = binary.Write(&data, binary.LittleEndian, uint32(0)) // debug_info_off
		_ = binary.Write(&data, binary.LittleEndian, uint32(len(units)))
		for _, u := range units {
			_ = binary.Write(&data, binary.LittleEndian, u)
		}
		return off
	}

	// <init>: invoke-direct {v0}, Object.<init>()V; return-void
	codeInit := writeCode(1, 1, 1, []uint16{
		0x1070, 0x0000, 0x0000, // invoke-direct {v0}, method@0
		0x000e, // return-void
	})

	// compute(int a): return (a * 3 + 7) ^ 0x55
	// v0 = result, v1 = this, v2 = a
	codeCompute := writeCode(3, 2, 0, []uint16{
		0x00da, 0x0302, // mul-int/lit8 v0, v2, 3
		0x00d8, 0x0700, // add-int/lit8 v0, v0, 7
		0x00df, 0x5500, // xor-int/lit8 v0, v0, 0x55
		0x000f, // return v0
	})

	// loopSum(int n): sum=0; i=0; while (i < n) { if (i > 0) sum += i; i++; } return sum;
	// v0=sum, v1=i, v2=this, v3=n
	codeLoopSum := writeCode(4, 2, 0, []uint16{
		0x0012,         // PC 0: const/4 v0, 0
		0x0112,         // PC 1: const/4 v1, 0
		0x3135, 0x0008, // PC 2: if-ge v1, v3, +8 (-> PC 10)
		0x013d, 0x0003, // PC 4: if-lez v1, +3 (-> PC 7)
		0x10b0,         // PC 6: add-int/2addr v0, v1
		0x01d8, 0x0101, // PC 7: add-int/lit8 v1, v1, 1
		0xf928, // PC 9: goto -7 (-> PC 2)
		0x000f, // PC 10: return v0
	})

	// maxVal(int a, int b): if (a >= b) return a; else return b;
	// v0=this, v1=a, v2=b
	codeMaxVal := writeCode(3, 3, 0, []uint16{
		0x2134, 0x0003, // PC 0: if-lt v1, v2, +3 (-> PC 3)
		0x010f, // PC 2: return v1
		0x020f, // PC 3: return v2
	})

	// 4. Write class_data_item for each class
	classDataOffs := make([]uint32, numClasses)
	for i := 0; i < numClasses; i++ {
		cInit, cComp, cLoop, cMax := codeInit, codeCompute, codeLoopSum, codeMaxVal
		if uniqueCode {
			cInit = writeCode(1, 1, 1, []uint16{0x1070, 0x0000, 0x0000, 0x000e})
			cComp = writeCode(3, 2, 0, []uint16{0x00da, 0x0302, 0x00d8, 0x0700, 0x00df, 0x5500, 0x000f})
			cLoop = writeCode(4, 2, 0, []uint16{0x0012, 0x0112, 0x3135, 0x0008, 0x013d, 0x0003, 0x10b0, 0x01d8, 0x0101, 0xf928, 0x000f})
			cMax = writeCode(3, 3, 0, []uint16{0x2134, 0x0003, 0x010f, 0x020f})
		}
		classDataOffs[i] = curOff()
		writeULEB128(&data, 0) // static_fields
		writeULEB128(&data, 1) // instance_fields
		writeULEB128(&data, 1) // direct_methods (<init>)
		writeULEB128(&data, 3) // virtual_methods (compute, loopSum, maxVal)

		// instance field
		writeULEB128(&data, uint32(i))
		writeULEB128(&data, dex.AccPrivate)

		// direct method: <init>
		baseMth := uint32(1 + i*4)
		writeULEB128(&data, baseMth)
		writeULEB128(&data, dex.AccPublic|dex.AccConstructor)
		writeULEB128(&data, cInit)

		// virtual methods: compute, loopSum, maxVal
		writeULEB128(&data, baseMth+1)
		writeULEB128(&data, dex.AccPublic)
		writeULEB128(&data, cComp)

		writeULEB128(&data, 1) // diff
		writeULEB128(&data, dex.AccPublic)
		writeULEB128(&data, cLoop)

		writeULEB128(&data, 1) // diff
		writeULEB128(&data, dex.AccPublic)
		writeULEB128(&data, cMax)
	}
	align4()

	// 5. Append the spec-required map_list. Java JADX rejects DEX files whose
	// map_off is missing/invalid, even though jadx-go's reader tolerates it.
	mapOff := curOff()
	type mapItem struct {
		typ    uint16
		unused uint16
		size   uint32
		offset uint32
	}
	items := []mapItem{
		{typ: 0x0000, size: 1, offset: 0}, // header_item
		{typ: 0x0001, size: uint32(len(stringsList)), offset: strIDsOff},
		{typ: 0x0002, size: uint32(len(typeStrIdxs)), offset: typeIDsOff},
		{typ: 0x0003, size: uint32(len(protos)), offset: protoIDsOff},
		{typ: 0x0004, size: uint32(len(fields)), offset: fieldIDsOff},
		{typ: 0x0005, size: uint32(len(methods)), offset: methodIDsOff},
		{typ: 0x0006, size: uint32(numClasses), offset: classDefsOff},
		{typ: 0x1000, size: 1, offset: mapOff}, // map_list
	}
	var typeListCount uint32
	var firstTypeListOff uint32
	for _, off := range protoParamOffs {
		if off != 0 {
			if firstTypeListOff == 0 || off < firstTypeListOff {
				firstTypeListOff = off
			}
			typeListCount++
		}
	}
	if typeListCount > 0 {
		items = append(items, mapItem{typ: 0x1001, size: typeListCount, offset: firstTypeListOff})
	}
	if len(classDataOffs) > 0 {
		items = append(items, mapItem{typ: 0x2000, size: uint32(numClasses), offset: classDataOffs[0]})
	}
	if len(strDataOffs) > 0 {
		items = append(items, mapItem{typ: 0x2002, size: uint32(len(strDataOffs)), offset: strDataOffs[0]})
	}
	if len(codeItemOffs) > 0 {
		items = append(items, mapItem{typ: 0x2003, size: uint32(len(codeItemOffs)), offset: codeItemOffs[0]})
	}
	// The spec requires map items to be sorted by initial offset.
	sort.SliceStable(items, func(i, j int) bool { return items[i].offset < items[j].offset })
	_ = binary.Write(&data, binary.LittleEndian, uint32(len(items)))
	for _, it := range items {
		_ = binary.Write(&data, binary.LittleEndian, it.typ)
		_ = binary.Write(&data, binary.LittleEndian, it.unused)
		_ = binary.Write(&data, binary.LittleEndian, it.size)
		_ = binary.Write(&data, binary.LittleEndian, it.offset)
	}

	fileSize := dataOff + uint32(data.Len())
	out := make([]byte, fileSize)
	le := binary.LittleEndian

	// Header
	copy(out[0:8], []byte("dex\n035\x00"))
	le.PutUint32(out[32:36], fileSize)
	le.PutUint32(out[36:40], headerSize)
	le.PutUint32(out[40:44], dex.EndianConstant)
	le.PutUint32(out[52:56], mapOff)
	le.PutUint32(out[56:60], uint32(len(stringsList)))
	le.PutUint32(out[60:64], strIDsOff)
	le.PutUint32(out[64:68], uint32(len(typeStrIdxs)))
	le.PutUint32(out[68:72], typeIDsOff)
	le.PutUint32(out[72:76], uint32(len(protos)))
	le.PutUint32(out[76:80], protoIDsOff)
	le.PutUint32(out[80:84], uint32(len(fields)))
	le.PutUint32(out[84:88], fieldIDsOff)
	le.PutUint32(out[88:92], uint32(len(methods)))
	le.PutUint32(out[92:96], methodIDsOff)
	le.PutUint32(out[96:100], uint32(numClasses))
	le.PutUint32(out[100:104], classDefsOff)
	le.PutUint32(out[104:108], uint32(data.Len()))
	le.PutUint32(out[108:112], dataOff)

	// Tables
	for i, off := range strDataOffs {
		le.PutUint32(out[strIDsOff+uint32(i)*4:], off)
	}
	for i, si := range typeStrIdxs {
		le.PutUint32(out[typeIDsOff+uint32(i)*4:], si)
	}
	for i, p := range protos {
		o := protoIDsOff + uint32(i)*12
		le.PutUint32(out[o:], p.shorty)
		le.PutUint32(out[o+4:], p.ret)
		le.PutUint32(out[o+8:], protoParamOffs[i])
	}
	for i, fld := range fields {
		o := fieldIDsOff + uint32(i)*8
		le.PutUint16(out[o:], uint16(fld.cls))
		le.PutUint16(out[o+2:], uint16(fld.typ))
		le.PutUint32(out[o+4:], fld.name)
	}
	for i, m := range methods {
		o := methodIDsOff + uint32(i)*8
		le.PutUint16(out[o:], uint16(m.cls))
		le.PutUint16(out[o+2:], uint16(m.proto))
		le.PutUint32(out[o+4:], m.name)
	}
	for i := 0; i < numClasses; i++ {
		o := classDefsOff + uint32(i)*32
		le.PutUint32(out[o:], uint32(3+i))         // class_idx
		le.PutUint32(out[o+4:], dex.AccPublic)     // access_flags
		le.PutUint32(out[o+8:], 1)                 // superclass_idx (Object)
		le.PutUint32(out[o+12:], 0)                // interfaces_off
		le.PutUint32(out[o+16:], dex.NoIndex)      // source_file_idx
		le.PutUint32(out[o+20:], 0)                // annotations_off
		le.PutUint32(out[o+24:], classDataOffs[i]) // class_data_off
		le.PutUint32(out[o+28:], 0)                // static_values_off
	}
	copy(out[dataOff:], data.Bytes())

	// Update Adler32 checksum
	le.PutUint32(out[8:12], adler32.Checksum(out[12:]))
	return out
}

func writeULEB128(buf *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			break
		}
	}
}

// BuildLargeMultiDexAPK writes a ZIP/APK containing numDex synthetic DEX files
// (classes.dex, classes2.dex, ...) with classesPerDex classes each, and returns
// the total size in bytes of the uncompressed DEX payloads.
func BuildLargeMultiDexAPK(apkPath string, numDex, classesPerDex int, uniqueCode bool) (int64, error) {
	f, err := os.Create(apkPath)
	if err != nil {
		return 0, fmt.Errorf("create apk: %w", err)
	}
	zw := zip.NewWriter(f)
	var totalRaw int64
	for d := 0; d < numDex; d++ {
		name := "classes.dex"
		if d > 0 {
			name = fmt.Sprintf("classes%d.dex", d+1)
		}
		dexBytes := BuildSyntheticDex(d+1, classesPerDex, uniqueCode)
		totalRaw += int64(len(dexBytes))
		w, err := zw.Create(name)
		if err != nil {
			_ = f.Close()
			return 0, fmt.Errorf("zip create %s: %w", name, err)
		}
		if _, err := w.Write(dexBytes); err != nil {
			_ = f.Close()
			return 0, fmt.Errorf("zip write %s: %w", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("zip close: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("file close: %w", err)
	}
	return totalRaw, nil
}
