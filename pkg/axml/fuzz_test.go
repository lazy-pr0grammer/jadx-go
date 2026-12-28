package axml

import (
	"encoding/binary"
	"testing"
)

func FuzzDecodeBinaryXML(f *testing.F) {
	// Valid minimal binary XML header + empty string pool + resource map edge cases
	var seed1 [16]byte
	binary.LittleEndian.PutUint16(seed1[0:2], ResXMLType)
	binary.LittleEndian.PutUint16(seed1[2:4], 8)
	binary.LittleEndian.PutUint32(seed1[4:8], 16)
	binary.LittleEndian.PutUint16(seed1[8:10], ResXMLResourceMapType)
	binary.LittleEndian.PutUint16(seed1[10:12], 8)
	binary.LittleEndian.PutUint32(seed1[12:16], 8)
	f.Add(seed1[:])

	// Malformed cHeaderSize > cSize (regression seed for negative slice panic)
	var seed2 [16]byte
	binary.LittleEndian.PutUint16(seed2[0:2], ResXMLType)
	binary.LittleEndian.PutUint16(seed2[2:4], 8)
	binary.LittleEndian.PutUint32(seed2[4:8], 16)
	binary.LittleEndian.PutUint16(seed2[8:10], ResXMLResourceMapType)
	binary.LittleEndian.PutUint16(seed2[10:12], 32)
	binary.LittleEndian.PutUint32(seed2[12:16], 8)
	f.Add(seed2[:])

	f.Add([]byte{})
	f.Add([]byte{0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeBinaryXML(data, nil)
	})
}

func FuzzParseARSC(f *testing.F) {
	var seed [12]byte
	binary.LittleEndian.PutUint16(seed[0:2], ResTableType)
	binary.LittleEndian.PutUint16(seed[2:4], 12)
	binary.LittleEndian.PutUint32(seed[4:8], 12)
	binary.LittleEndian.PutUint32(seed[8:12], 0)
	f.Add(seed[:])
	f.Add([]byte{})
	f.Add([]byte{0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		rt, err := ParseARSC(data)
		if err == nil && rt != nil {
			_, _ = rt.ResolveJavaR(0x7f010000)
		}
	})
}
