package axml

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Android Resource Chunk Types (from AOSP ResourceTypes.h)
const (
	ResNullType              uint16 = 0x0000
	ResStringPoolType        uint16 = 0x0001
	ResTableType             uint16 = 0x0002
	ResXMLType               uint16 = 0x0003
	ResXMLStartNamespaceType uint16 = 0x0100
	ResXMLEndNamespaceType   uint16 = 0x0101
	ResXMLStartElementType   uint16 = 0x0102
	ResXMLEndElementType     uint16 = 0x0103
	ResXMLCDATAType          uint16 = 0x0104
	ResXMLResourceMapType    uint16 = 0x0180
	ResTablePackageType      uint16 = 0x0200
	ResTableTypeType         uint16 = 0x0201
	ResTableTypeSpecType     uint16 = 0x0202
	ResTableTypeLibrary      uint16 = 0x0203
)

const (
	StringPoolUTF8Flag uint32 = 1 << 8
)

// StringPool parses an Android RES_STRING_POOL_TYPE chunk lazily from raw bytes
// without duplicating every string into Go heap unless requested.
type StringPool struct {
	data         []byte
	stringCount  uint32
	flags        uint32
	stringsStart uint32
	offsetsOff   int
	isUTF8       bool
}

// ParseStringPool parses a RES_STRING_POOL_TYPE chunk starting at offset 0 of chunkBytes.
func ParseStringPool(chunk []byte) (*StringPool, error) {
	if len(chunk) < 28 {
		return nil, fmt.Errorf("string pool header too short (%d bytes)", len(chunk))
	}
	le := binary.LittleEndian
	chunkType := le.Uint16(chunk[0:2])
	if chunkType != ResStringPoolType {
		return nil, fmt.Errorf("expected RES_STRING_POOL_TYPE (0x0001), got 0x%04x", chunkType)
	}
	headerSize := int(le.Uint16(chunk[2:4]))
	if headerSize < 28 || headerSize > len(chunk) {
		return nil, fmt.Errorf("invalid string pool header size %d", headerSize)
	}
	strCount := le.Uint32(chunk[8:12])
	flags := le.Uint32(chunk[16:20])
	stringsStart := le.Uint32(chunk[20:24])

	return &StringPool{
		data:         chunk,
		stringCount:  strCount,
		flags:        flags,
		stringsStart: stringsStart,
		offsetsOff:   headerSize,
		isUTF8:       (flags & StringPoolUTF8Flag) != 0,
	}, nil
}

// Len returns the number of strings in the pool.
func (sp *StringPool) Len() int {
	if sp == nil {
		return 0
	}
	return int(sp.stringCount)
}

// Get decodes and returns the idx-th string on demand.
func (sp *StringPool) Get(idx uint32) string {
	if sp == nil || idx >= sp.stringCount {
		return ""
	}
	offPos64 := uint64(sp.offsetsOff) + uint64(idx)*4
	if offPos64+4 > uint64(len(sp.data)) {
		return ""
	}
	offPos := int(offPos64)
	relOff := binary.LittleEndian.Uint32(sp.data[offPos : offPos+4])
	pos64 := uint64(sp.stringsStart) + uint64(relOff)
	if pos64 >= uint64(len(sp.data)) {
		return ""
	}
	pos := int(pos64)

	if sp.isUTF8 {
		// UTF-8 string pool entry: utf16Len (1-2 bytes), utf8Len (1-2 bytes), bytes..., 0x00
		_, pos = readLen8(sp.data, pos)
		byteLen, pos := readLen8(sp.data, pos)
		if pos+byteLen > len(sp.data) {
			byteLen = len(sp.data) - pos
		}
		if byteLen <= 0 {
			return ""
		}
		return string(sp.data[pos : pos+byteLen])
	}

	// UTF-16LE string pool entry: charLen (2-4 bytes), utf16 code units..., 0x0000
	charLen, pos := readLen16(sp.data, pos)
	if charLen <= 0 || pos+charLen*2 > len(sp.data) {
		if pos >= len(sp.data) {
			return ""
		}
		charLen = (len(sp.data) - pos) / 2
	}
	u16 := make([]uint16, charLen)
	for i := 0; i < charLen; i++ {
		u16[i] = binary.LittleEndian.Uint16(sp.data[pos+i*2 : pos+i*2+2])
	}
	return string(utf16.Decode(u16))
}

func readLen8(b []byte, pos int) (int, int) {
	if pos >= len(b) {
		return 0, pos
	}
	v := int(b[pos])
	pos++
	if v&0x80 != 0 && pos < len(b) {
		v = ((v & 0x7f) << 8) | int(b[pos])
		pos++
	}
	return v, pos
}

func readLen16(b []byte, pos int) (int, int) {
	if pos+2 > len(b) {
		return 0, pos
	}
	v := int(binary.LittleEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if v&0x8000 != 0 && pos+2 <= len(b) {
		lo := int(binary.LittleEndian.Uint16(b[pos : pos+2]))
		v = ((v & 0x7fff) << 16) | lo
		pos += 2
	}
	return v, pos
}

// DecodeUTF16Fixed decodes a NUL-terminated fixed-size UTF-16LE buffer (e.g. package name).
func DecodeUTF16Fixed(b []byte) string {
	n := len(b) / 2
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		c := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if c == 0 {
			break
		}
		u16 = append(u16, c)
	}
	return string(utf16.Decode(u16))
}
