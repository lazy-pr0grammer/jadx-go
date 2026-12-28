package dex

import (
	"encoding/binary"
	"testing"
)

func FuzzParseDEX(f *testing.F) {
	// Seed with a valid minimal DEX v035 header
	seed := make([]byte, 112)
	copy(seed[0:8], []byte("dex\n035\x00"))
	binary.LittleEndian.PutUint32(seed[32:36], 112)
	binary.LittleEndian.PutUint32(seed[36:40], 112)
	binary.LittleEndian.PutUint32(seed[40:44], EndianConstant)
	f.Add(seed)
	f.Add([]byte("dex\n041\x00"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := ParseAll("fuzz.dex", data, nil)
		if err != nil {
			return
		}
		var insns []DecodedInsn
		for _, df := range files {
			limit := df.Header.ClassDefsSize
			if limit > 32 {
				limit = 32
			}
			for i := uint32(0); i < limit; i++ {
				cd := df.ClassDefAt(i)
				_ = df.TypeDescriptor(cd.ClassIdx)
				_ = df.ClassInterfaces(cd)
				_ = df.ClassInterfaceTypeIdxs(cd)
				cdata := df.ParseClassData(cd)
				for j, em := range cdata.DirectMethods {
					if j >= 16 {
						break
					}
					if ci, ok := df.ParseCodeItem(em.CodeOff); ok {
						_ = df.ParseDebugInfo(ci.DebugInfoOff, int(ci.RegistersSize), ci.InsnsSize)
						insns = df.DecodeInstructions(ci, insns[:0])
					}
				}
				for j, em := range cdata.VirtualMethods {
					if j >= 16 {
						break
					}
					if ci, ok := df.ParseCodeItem(em.CodeOff); ok {
						_ = df.ParseDebugInfo(ci.DebugInfoOff, int(ci.RegistersSize), ci.InsnsSize)
						insns = df.DecodeInstructions(ci, insns[:0])
					}
				}
			}
		}
	})
}
