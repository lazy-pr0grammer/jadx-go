package dex

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf16"
)

const (
	EndianConstant = 0x12345678
	NoIndex        = 0xffffffff
)

// Header holds parsed DEX header fields.
type Header struct {
	Version       string
	Checksum      uint32
	FileSize      uint32
	HeaderSize    uint32
	EndianTag     uint32
	MapOff        uint32
	StringIDsSize uint32
	StringIDsOff  uint32
	TypeIDsSize   uint32
	TypeIDsOff    uint32
	ProtoIDsSize  uint32
	ProtoIDsOff   uint32
	FieldIDsSize  uint32
	FieldIDsOff   uint32
	MethodIDsSize uint32
	MethodIDsOff  uint32
	ClassDefsSize uint32
	ClassDefsOff  uint32
	DataSize      uint32
	DataOff       uint32
	// Optional DEX v038+ sections from map_list
	CallSiteIDsSize  uint32
	CallSiteIDsOff   uint32
	MethodHandlesSz  uint32
	MethodHandlesOff uint32
	// DEX v041 container fields
	ContainerSize uint32
	HeaderOffset  uint32
}

// ProtoID represents a method prototype.
type ProtoID struct {
	Shorty     string
	ReturnType string
	Params     []string
}

// FieldID represents a field reference in the DEX pool.
type FieldID struct {
	Class string
	Type  string
	Name  string
}

// MethodID represents a method reference in the DEX pool.
type MethodID struct {
	Class      string
	Name       string
	ProtoIdx   uint16
	ReturnType string
	Params     []string
}

type strShard struct {
	mu    sync.RWMutex
	cache map[uint32]string
}

// File is a low-memory, zero-copy DEX file reader backed by an mmap or byte slice.
// Pools are accessed lazily via direct byte offsets so we do NOT allocate millions
// of Go strings or structs on load. A 16-way sharded bounded cache avoids lock
// contention across workers while keeping heap memory strictly bounded.
type File struct {
	Name   string
	Data   []byte
	Base   uint32 // non-zero for DEX v041 sub-DEXes
	Header Header
	mapped *MappedFile // owned if non-nil

	shards      [16]strShard
	maxPerShard int
}

// ParseAll parses one or more DEX images (supporting DEX v041 containers) from data.
func ParseAll(name string, data []byte, mapped *MappedFile) ([]*File, error) {
	if len(data) < 112 {
		return nil, fmt.Errorf("%s: file too small for DEX header (%d bytes)", name, len(data))
	}
	if string(data[0:4]) != "dex\n" || data[7] != 0 {
		return nil, fmt.Errorf("%s: invalid DEX magic %q", name, data[0:8])
	}

	var files []*File
	offset := uint32(0)
	for int(offset)+112 <= len(data) {
		f, err := parseAt(name, data, offset)
		if err != nil {
			if len(files) == 0 {
				return nil, err
			}
			break
		}
		if len(files) == 0 {
			// Attach mapped owner only to the first sub-DEX so Close unmaps once.
			f.mapped = mapped
		}
		files = append(files, f)

		// Check DEX v041 container multi-DEX layout
		if f.Header.HeaderSize >= 120 && f.Header.ContainerSize > 0 {
			next := offset + f.Header.FileSize
			if next <= offset || next >= f.Header.ContainerSize || int(next)+112 > len(data) {
				break
			}
			offset = next
		} else {
			break
		}
	}
	return files, nil
}

// OpenFile mmaps a standalone .dex file and parses all DEX headers in it.
func OpenFile(path string) ([]*File, error) {
	mf, err := OpenMapped(path)
	if err != nil {
		return nil, err
	}
	files, err := ParseAll(path, mf.Data(), mf)
	if err != nil {
		_ = mf.Close()
		return nil, err
	}
	return files, nil
}

func parseAt(name string, data []byte, base uint32) (*File, error) {
	b := data[base:]
	if len(b) < 112 {
		return nil, errors.New("truncated DEX header")
	}
	if string(b[0:4]) != "dex\n" || b[7] != 0 {
		return nil, fmt.Errorf("invalid DEX magic at offset %d", base)
	}
	le := binary.LittleEndian
	endian := le.Uint32(b[40:44])
	if endian != EndianConstant {
		return nil, fmt.Errorf("unsupported DEX endian tag: 0x%x", endian)
	}
	h := Header{
		Version:       string(b[4:7]),
		Checksum:      le.Uint32(b[8:12]),
		FileSize:      le.Uint32(b[32:36]),
		HeaderSize:    le.Uint32(b[36:40]),
		EndianTag:     endian,
		MapOff:        le.Uint32(b[52:56]),
		StringIDsSize: le.Uint32(b[56:60]),
		StringIDsOff:  le.Uint32(b[60:64]),
		TypeIDsSize:   le.Uint32(b[64:68]),
		TypeIDsOff:    le.Uint32(b[68:72]),
		ProtoIDsSize:  le.Uint32(b[72:76]),
		ProtoIDsOff:   le.Uint32(b[76:80]),
		FieldIDsSize:  le.Uint32(b[80:84]),
		FieldIDsOff:   le.Uint32(b[84:88]),
		MethodIDsSize: le.Uint32(b[88:92]),
		MethodIDsOff:  le.Uint32(b[92:96]),
		ClassDefsSize: le.Uint32(b[96:100]),
		ClassDefsOff:  le.Uint32(b[100:104]),
		DataSize:      le.Uint32(b[104:108]),
		DataOff:       le.Uint32(b[108:112]),
	}
	if h.HeaderSize >= 120 && len(b) >= 120 {
		h.ContainerSize = le.Uint32(b[112:116])
		h.HeaderOffset = le.Uint32(b[116:120])
	}
	f := &File{
		Name:        name,
		Data:        data,
		Base:        base,
		Header:      h,
		maxPerShard: 64, // 16 * 64 = 1024 hot entries (~64 KB cap per DEX for 20 MiB budget)
	}
	for i := range f.shards {
		f.shards[i].cache = make(map[uint32]string, 32)
	}
	f.parseMapList()
	return f, nil
}

// Close releases the underlying mmap/file if owned.
func (f *File) Close() error {
	for i := range f.shards {
		f.shards[i].mu.Lock()
		f.shards[i].cache = nil
		f.shards[i].mu.Unlock()
	}
	if f.mapped != nil {
		err := f.mapped.Close()
		f.mapped = nil
		f.Data = nil
		return err
	}
	return nil
}

// ResetCache clears the bounded string cache to free memory immediately.
func (f *File) ResetCache() {
	for i := range f.shards {
		f.shards[i].mu.Lock()
		clear(f.shards[i].cache)
		f.shards[i].mu.Unlock()
	}
}

func (f *File) u16(off uint32) uint16 {
	if int(off)+2 > len(f.Data) {
		return 0
	}
	return binary.LittleEndian.Uint16(f.Data[off : off+2])
}

func (f *File) u32(off uint32) uint32 {
	if int(off)+4 > len(f.Data) {
		return 0
	}
	return binary.LittleEndian.Uint32(f.Data[off : off+4])
}

// ReadULEB128 decodes an unsigned LEB128 integer at off, returning (value, newOff).
func ReadULEB128(data []byte, off int) (uint32, int) {
	var result uint32
	var shift uint
	for off < len(data) && shift < 35 {
		b := data[off]
		off++
		result |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
	}
	return result, off
}

// ReadULEB128p1 decodes ULEB128p1 (returns -1 for 0).
func ReadULEB128p1(data []byte, off int) (int32, int) {
	v, next := ReadULEB128(data, off)
	return int32(v) - 1, next
}

// ReadSLEB128 decodes a signed LEB128 integer at off.
func ReadSLEB128(data []byte, off int) (int32, int) {
	var result int32
	var shift uint
	var b byte
	for off < len(data) && shift < 35 {
		b = data[off]
		off++
		result |= int32(b&0x7f) << shift
		shift += 7
		if b&0x80 == 0 {
			break
		}
	}
	if shift < 32 && (b&0x40) != 0 {
		result |= -(1 << shift)
	}
	return result, off
}

// DecodeMUTF8 decodes a DEX Modified UTF-8 NUL-terminated string starting at off.
func DecodeMUTF8(data []byte, off int) string {
	// Skip utf16_size uleb128
	utf16Len, pos := ReadULEB128(data, off)
	if pos >= len(data) || utf16Len == 0 {
		return ""
	}
	// Fast path: pure ASCII
	start := pos
	ascii := true
	for pos < len(data) && data[pos] != 0 {
		if data[pos] >= 0x80 {
			ascii = false
			break
		}
		pos++
	}
	if ascii {
		return string(data[start:pos])
	}

	// Slow path: decode MUTF-8 into UTF-16 code units, then convert to Go UTF-8 string.
	var u16s []uint16
	if utf16Len < 65536 {
		u16s = make([]uint16, 0, utf16Len)
	}
	pos = start
	for pos < len(data) {
		a := data[pos]
		if a == 0 {
			break
		}
		pos++
		if a < 0x80 {
			u16s = append(u16s, uint16(a))
		} else if a&0xe0 == 0xc0 {
			if pos >= len(data) {
				break
			}
			b := data[pos]
			pos++
			u16s = append(u16s, (uint16(a&0x1f)<<6)|uint16(b&0x3f))
		} else if a&0xf0 == 0xe0 {
			if pos+1 >= len(data) {
				break
			}
			b := data[pos]
			c := data[pos+1]
			pos += 2
			u16s = append(u16s, (uint16(a&0x0f)<<12)|(uint16(b&0x3f)<<6)|uint16(c&0x3f))
		} else {
			u16s = append(u16s, uint16(a))
		}
	}
	return string(utf16.Decode(u16s))
}

// String returns the string at string_ids[idx].
func (f *File) String(idx uint32) string {
	if idx == NoIndex || idx >= f.Header.StringIDsSize {
		return ""
	}
	sh := &f.shards[idx&15]
	sh.mu.RLock()
	if s, ok := sh.cache[idx]; ok {
		sh.mu.RUnlock()
		return s
	}
	sh.mu.RUnlock()

	strDataOff := f.u32(f.Header.StringIDsOff + idx*4)
	if int(strDataOff) >= len(f.Data) {
		return ""
	}
	s := DecodeMUTF8(f.Data, int(strDataOff))

	sh.mu.Lock()
	if sh.cache != nil {
		if len(sh.cache) >= f.maxPerShard {
			clear(sh.cache)
		}
		sh.cache[idx] = s
	}
	sh.mu.Unlock()
	return s
}

// TypeDescriptor returns the raw DEX type descriptor (e.g. "Ljava/lang/String;", "[I", "V").
func (f *File) TypeDescriptor(idx uint32) string {
	if idx == NoIndex || idx >= f.Header.TypeIDsSize {
		return ""
	}
	strIdx := f.u32(f.Header.TypeIDsOff + idx*4)
	return f.String(strIdx)
}

// Proto returns the ProtoID at proto_ids[idx].
func (f *File) Proto(idx uint32) ProtoID {
	if idx >= f.Header.ProtoIDsSize {
		return ProtoID{}
	}
	off := f.Header.ProtoIDsOff + idx*12
	shortyIdx := f.u32(off)
	retTypeIdx := f.u32(off + 4)
	paramsOff := f.u32(off + 8)
	p := ProtoID{
		Shorty:     f.String(shortyIdx),
		ReturnType: f.TypeDescriptor(retTypeIdx),
	}
	if paramsOff != 0 && int(paramsOff)+4 <= len(f.Data) {
		size := f.u32(paramsOff)
		if size > 0 && int(paramsOff)+4+int(size)*2 <= len(f.Data) {
			p.Params = make([]string, size)
			for i := uint32(0); i < size; i++ {
				tIdx := uint32(f.u16(paramsOff + 4 + i*2))
				p.Params[i] = f.TypeDescriptor(tIdx)
			}
		}
	}
	return p
}

// Field returns the FieldID at field_ids[idx].
func (f *File) Field(idx uint32) FieldID {
	if idx >= f.Header.FieldIDsSize {
		return FieldID{}
	}
	off := f.Header.FieldIDsOff + idx*8
	classIdx := uint32(f.u16(off))
	typeIdx := uint32(f.u16(off + 2))
	nameIdx := f.u32(off + 4)
	return FieldID{
		Class: f.TypeDescriptor(classIdx),
		Type:  f.TypeDescriptor(typeIdx),
		Name:  f.String(nameIdx),
	}
}

// MethodQuickMeta returns the method's name, return type descriptor, and parameter count
// without allocating a Params slice or decoding the class descriptor.
func (f *File) MethodQuickMeta(idx uint32) (name string, retType string, paramCount uint32) {
	if idx >= f.Header.MethodIDsSize {
		return "", "", 0
	}
	off := f.Header.MethodIDsOff + idx*8
	protoIdx := uint32(f.u16(off + 2))
	nameIdx := f.u32(off + 4)
	if protoIdx >= f.Header.ProtoIDsSize {
		return f.String(nameIdx), "", 0
	}
	pOff := f.Header.ProtoIDsOff + protoIdx*12
	retTypeIdx := f.u32(pOff + 4)
	paramsOff := f.u32(pOff + 8)
	if paramsOff != 0 && int(paramsOff)+4 <= len(f.Data) {
		paramCount = f.u32(paramsOff)
	}
	return f.String(nameIdx), f.TypeDescriptor(retTypeIdx), paramCount
}

// Method returns the MethodID at method_ids[idx].
func (f *File) Method(idx uint32) MethodID {
	if idx >= f.Header.MethodIDsSize {
		return MethodID{}
	}
	off := f.Header.MethodIDsOff + idx*8
	classIdx := uint32(f.u16(off))
	protoIdx := f.u16(off + 2)
	nameIdx := f.u32(off + 4)
	proto := f.Proto(uint32(protoIdx))
	return MethodID{
		Class:      f.TypeDescriptor(classIdx),
		Name:       f.String(nameIdx),
		ProtoIdx:   protoIdx,
		ReturnType: proto.ReturnType,
		Params:     proto.Params,
	}
}

// DescriptorToJava converts a DEX descriptor ("Lcom/foo/Bar;", "[I", "Z") to Java dotted name.
func DescriptorToJava(desc string) string {
	if desc == "" {
		return "Object"
	}
	dims := 0
	for dims < len(desc) && desc[dims] == '[' {
		dims++
	}
	base := desc[dims:]
	var name string
	switch base {
	case "V":
		name = "void"
	case "Z":
		name = "boolean"
	case "B":
		name = "byte"
	case "S":
		name = "short"
	case "C":
		name = "char"
	case "I":
		name = "int"
	case "J":
		name = "long"
	case "F":
		name = "float"
	case "D":
		name = "double"
	default:
		if len(base) >= 2 && base[0] == 'L' && base[len(base)-1] == ';' {
			name = strings.ReplaceAll(base[1:len(base)-1], "/", ".")
		} else {
			name = base
		}
	}
	if dims == 0 {
		return name
	}
	return name + strings.Repeat("[]", dims)
}

// IsWideDescriptor returns true if the DEX type occupies 2 Dalvik registers (J or D).
func IsWideDescriptor(desc string) bool {
	return desc == "J" || desc == "D"
}
