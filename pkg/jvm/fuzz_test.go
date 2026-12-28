package jvm

import (
	"encoding/binary"
	"testing"
)

func FuzzDecompileClass(f *testing.F) {
	// Seed with minimal JVM class header
	seed := make([]byte, 32)
	binary.BigEndian.PutUint32(seed[0:4], 0xCAFEBABE)
	binary.BigEndian.PutUint16(seed[4:6], 0)
	binary.BigEndian.PutUint16(seed[6:8], 55) // Java 11
	binary.BigEndian.PutUint16(seed[8:10], 1) // cp_count = 1 (0 entries)
	f.Add(seed)
	f.Add([]byte{0xCA, 0xFE, 0xBA, 0xBE})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = DecompileClass(data, nil)
	})
}
