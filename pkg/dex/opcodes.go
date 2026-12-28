package dex

import "encoding/binary"

// DecodedInsn is a compact value-type representation of one Dalvik bytecode instruction.
// Stored contiguously in a pooled slice to minimize heap pointers and GC scanning.
type DecodedInsn struct {
	PC      uint32 // offset in 16-bit code units
	Size    uint16 // length in 16-bit code units
	Op      byte   // Dalvik opcode (0x00..0xff)
	A       int32  // destination or first register / count
	B       int32  // second register / literal / index / branch offset
	C       int32  // third register / literal / index
	WideLit int64  // 64-bit literal for const-wide
	Target  int32  // resolved branch / payload target PC (when applicable)
	ArgRegs [5]uint16
	ArgCnt  uint8
	IsRange bool // true for invoke-*/range and filled-new-array/range
	Proto   uint32
}

// SwitchCase maps a case key to a target PC.
type SwitchCase struct {
	Key    int32
	Target uint32
}

// ArrayPayload holds decoded fill-array-data payload bytes.
type ArrayPayload struct {
	ElementWidth uint16
	Size         uint32
	Raw          []byte
}

// DecodeInstructions decodes all Dalvik instructions in a CodeItem into dst (reusing its backing array).
func (f *File) DecodeInstructions(ci CodeItem, dst []DecodedInsn) []DecodedInsn {
	dst = dst[:0]
	insnsSize := ci.InsnsSize
	baseOff := ci.InsnsOff
	readUnit := func(pc uint32) uint16 {
		return f.u16(baseOff + pc*2)
	}

	var pc uint32
	for pc < insnsSize {
		u0 := readUnit(pc)
		op := byte(u0 & 0xff)
		hi := int32(u0 >> 8)

		// Pseudo-instruction payloads (packed-switch 0x0100, sparse-switch 0x0200, fill-array-data 0x0300)
		if op == 0x00 && u0 != 0x0000 {
			switch u0 {
			case 0x0100: // packed-switch-payload
				if pc+1 < insnsSize {
					cnt := uint32(readUnit(pc + 1))
					pc += 4 + cnt*2
				} else {
					pc++
				}
				continue
			case 0x0200: // sparse-switch-payload
				if pc+1 < insnsSize {
					cnt := uint32(readUnit(pc + 1))
					pc += 2 + cnt*4
				} else {
					pc++
				}
				continue
			case 0x0300: // fill-array-data-payload
				if pc+3 < insnsSize {
					ew := uint32(readUnit(pc + 1))
					sz := uint32(readUnit(pc+2)) | (uint32(readUnit(pc+3)) << 16)
					byteLen := ew * sz
					units := (byteLen + 1) / 2
					pc += 4 + units
				} else {
					pc++
				}
				continue
			}
		}

		ins := DecodedInsn{PC: pc, Op: op, Size: 1, Target: -1}

		switch op {
		// 10x: op
		case 0x00, 0x0e: // nop, return-void
			ins.Size = 1

		// 12x: op vA, vB
		case 0x01, 0x04, 0x07, // move, move-wide, move-object
			0x21,                   // array-length
			0x7b, 0x7c, 0x7d, 0x7e, // neg-int, not-int, neg-long, not-long
			0x7f, 0x80, // neg-float, neg-double
			0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, // conversions
			0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, // int 2addr
			0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, // long 2addr
			0xc6, 0xc7, 0xc8, 0xc9, 0xca, // float 2addr
			0xcb, 0xcc, 0xcd, 0xce, 0xcf: // double 2addr
			ins.Size = 1
			ins.A = hi & 0x0f
			ins.B = (hi >> 4) & 0x0f

		// 11n: op vA, #+B (4-bit signed)
		case 0x12: // const/4
			ins.Size = 1
			ins.A = hi & 0x0f
			lit := (hi >> 4) & 0x0f
			if lit >= 8 {
				lit -= 16
			}
			ins.B = lit

		// 11x: op vAA
		case 0x0a, 0x0b, 0x0c, 0x0d, // move-result*, move-exception
			0x0f, 0x10, 0x11, // return, return-wide, return-object
			0x1d, 0x1e, // monitor-enter, monitor-exit
			0x27: // throw
			ins.Size = 1
			ins.A = hi

		// 10t: goto +AA
		case 0x28:
			ins.Size = 1
			off := int32(int8(hi))
			ins.B = off
			ins.Target = int32(pc) + off

		// 20t: goto/16 +AAAA
		case 0x29:
			ins.Size = 2
			if pc+1 < insnsSize {
				off := int32(int16(readUnit(pc + 1)))
				ins.B = off
				ins.Target = int32(pc) + off
			}

		// 30t: goto/32 +AAAAAAAA
		case 0x2a:
			ins.Size = 3
			if pc+2 < insnsSize {
				off := int32(uint32(readUnit(pc+1)) | (uint32(readUnit(pc+2)) << 16))
				ins.B = off
				ins.Target = int32(pc) + off
			}

		// 22x: op vAA, vBBBB
		case 0x02, 0x05, 0x08: // move/from16, move-wide/from16, move-object/from16
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				ins.B = int32(readUnit(pc + 1))
			}

		// 32x: op vAAAA, vBBBB
		case 0x03, 0x06, 0x09: // move/16, move-wide/16, move-object/16
			ins.Size = 3
			if pc+2 < insnsSize {
				ins.A = int32(readUnit(pc + 1))
				ins.B = int32(readUnit(pc + 2))
			}

		// 21s: op vAA, #+BBBB (signed 16-bit)
		case 0x13, 0x16: // const/16, const-wide/16
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				v := int32(int16(readUnit(pc + 1)))
				ins.B = v
				ins.WideLit = int64(v)
			}

		// 21h: op vAA, #+BBBB0000 / #+BBBB000000000000
		case 0x15: // const/high16
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				ins.B = int32(uint32(readUnit(pc+1)) << 16)
			}
		case 0x19: // const-wide/high16
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				ins.WideLit = int64(uint64(readUnit(pc+1)) << 48)
			}

		// 31i: op vAA, #+BBBBBBBB
		case 0x14, 0x17: // const, const-wide/32
			ins.Size = 3
			ins.A = hi
			if pc+2 < insnsSize {
				v := int32(uint32(readUnit(pc+1)) | (uint32(readUnit(pc+2)) << 16))
				ins.B = v
				ins.WideLit = int64(v)
			}

		// 51l: const-wide vAA, #+BBBBBBBBBBBBBBBB
		case 0x18:
			ins.Size = 5
			ins.A = hi
			if pc+4 < insnsSize {
				lo := uint64(readUnit(pc+1)) | (uint64(readUnit(pc+2)) << 16)
				h := uint64(readUnit(pc+3)) | (uint64(readUnit(pc+4)) << 16)
				ins.WideLit = int64(lo | (h << 32))
			}

		// 21c: op vAA, kind@BBBB
		case 0x1a, 0x1c, 0x1f, 0x22, // const-string, const-class, check-cast, new-instance
			0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, // sget*
			0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, // sput*
			0xfe, 0xff: // const-method-handle, const-method-type
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				ins.B = int32(readUnit(pc + 1))
			}

		// 31c: const-string/jumbo vAA, string@BBBBBBBB
		case 0x1b:
			ins.Size = 3
			ins.A = hi
			if pc+2 < insnsSize {
				ins.B = int32(uint32(readUnit(pc+1)) | (uint32(readUnit(pc+2)) << 16))
			}

		// 22c: op vA, vB, kind@CCCC
		case 0x20, 0x23, // instance-of, new-array
			0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, // iget*
			0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f: // iput*
			ins.Size = 2
			ins.A = hi & 0x0f
			ins.B = (hi >> 4) & 0x0f
			if pc+1 < insnsSize {
				ins.C = int32(readUnit(pc + 1))
			}

		// 31t: fill-array-data, packed-switch, sparse-switch
		case 0x26, 0x2b, 0x2c:
			ins.Size = 3
			ins.A = hi
			if pc+2 < insnsSize {
				off := int32(uint32(readUnit(pc+1)) | (uint32(readUnit(pc+2)) << 16))
				ins.B = off
				ins.Target = int32(pc) + off
			}

		// 23x: op vAA, vBB, vCC
		case 0x2d, 0x2e, 0x2f, 0x30, 0x31, // cmpl/cmpg/cmp
			0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, // aget*
			0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, // aput*
			0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, // int binop
			0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, // long binop
			0xa6, 0xa7, 0xa8, 0xa9, 0xaa, // float binop
			0xab, 0xac, 0xad, 0xae, 0xaf: // double binop
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				u1 := readUnit(pc + 1)
				ins.B = int32(u1 & 0xff)
				ins.C = int32(u1 >> 8)
			}

		// 22t: if-eq, if-ne, if-lt, if-ge, if-gt, if-le
		case 0x32, 0x33, 0x34, 0x35, 0x36, 0x37:
			ins.Size = 2
			ins.A = hi & 0x0f
			ins.B = (hi >> 4) & 0x0f
			if pc+1 < insnsSize {
				off := int32(int16(readUnit(pc + 1)))
				ins.C = off
				ins.Target = int32(pc) + off
			}

		// 21t: if-eqz, if-nez, if-ltz, if-gez, if-gtz, if-lez
		case 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d:
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				off := int32(int16(readUnit(pc + 1)))
				ins.B = off
				ins.Target = int32(pc) + off
			}

		// 35c: filled-new-array, invoke-{virtual,super,direct,static,interface}, invoke-custom
		case 0x24, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc:
			ins.Size = 3
			cnt := uint8((hi >> 4) & 0x0f)
			g := uint16(hi & 0x0f)
			ins.ArgCnt = cnt
			if pc+2 < insnsSize {
				ins.B = int32(readUnit(pc + 1)) // type/method/callsite idx
				u2 := readUnit(pc + 2)
				ins.ArgRegs[0] = u2 & 0x0f
				ins.ArgRegs[1] = (u2 >> 4) & 0x0f
				ins.ArgRegs[2] = (u2 >> 8) & 0x0f
				ins.ArgRegs[3] = (u2 >> 12) & 0x0f
				ins.ArgRegs[4] = g
			}

		// 3rc: filled-new-array/range, invoke-*/range, invoke-custom/range
		case 0x25, 0x74, 0x75, 0x76, 0x77, 0x78, 0xfd:
			ins.Size = 3
			ins.IsRange = true
			ins.A = hi // arg count
			if pc+2 < insnsSize {
				ins.B = int32(readUnit(pc + 1)) // type/method idx
				ins.C = int32(readUnit(pc + 2)) // first register CCCC
			}

		// 45cc: invoke-polymorphic
		case 0xfa:
			ins.Size = 4
			cnt := uint8((hi >> 4) & 0x0f)
			g := uint16(hi & 0x0f)
			ins.ArgCnt = cnt
			if pc+3 < insnsSize {
				ins.B = int32(readUnit(pc + 1))
				u2 := readUnit(pc + 2)
				ins.ArgRegs[0] = u2 & 0x0f
				ins.ArgRegs[1] = (u2 >> 4) & 0x0f
				ins.ArgRegs[2] = (u2 >> 8) & 0x0f
				ins.ArgRegs[3] = (u2 >> 12) & 0x0f
				ins.ArgRegs[4] = g
				ins.Proto = uint32(readUnit(pc + 3))
			}

		// 4rcc: invoke-polymorphic/range
		case 0xfb:
			ins.Size = 4
			ins.IsRange = true
			ins.A = hi
			if pc+3 < insnsSize {
				ins.B = int32(readUnit(pc + 1))
				ins.C = int32(readUnit(pc + 2))
				ins.Proto = uint32(readUnit(pc + 3))
			}

		// 22s: lit16 binops
		case 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7:
			ins.Size = 2
			ins.A = hi & 0x0f
			ins.B = (hi >> 4) & 0x0f
			if pc+1 < insnsSize {
				ins.C = int32(int16(readUnit(pc + 1)))
			}

		// 22b: lit8 binops
		case 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2:
			ins.Size = 2
			ins.A = hi
			if pc+1 < insnsSize {
				u1 := readUnit(pc + 1)
				ins.B = int32(u1 & 0xff)
				ins.C = int32(int8(u1 >> 8))
			}

		default:
			ins.Size = 1
		}

		dst = append(dst, ins)
		pc += uint32(ins.Size)
	}
	return dst
}

// ReadSwitchPayload decodes a packed-switch or sparse-switch payload at payloadPC.
func (f *File) ReadSwitchPayload(ci CodeItem, switchPC uint32, payloadPC uint32) []SwitchCase {
	if payloadPC >= ci.InsnsSize {
		return nil
	}
	off := ci.InsnsOff + payloadPC*2
	ident := f.u16(off)
	size := f.u16(off + 2)
	if size == 0 || size > 16384 {
		return nil
	}
	cases := make([]SwitchCase, 0, size)
	switch ident {
	case 0x0100: // packed-switch
		if int(off)+8+int(size)*4 > len(f.Data) {
			return nil
		}
		firstKey := int32(f.u32(off + 4))
		for i := uint16(0); i < size; i++ {
			rel := int32(f.u32(off + 8 + uint32(i)*4))
			cases = append(cases, SwitchCase{
				Key:    firstKey + int32(i),
				Target: uint32(int32(switchPC) + rel),
			})
		}
	case 0x0200: // sparse-switch
		if int(off)+4+int(size)*8 > len(f.Data) {
			return nil
		}
		keysOff := off + 4
		targetsOff := keysOff + uint32(size)*4
		for i := uint16(0); i < size; i++ {
			k := int32(f.u32(keysOff + uint32(i)*4))
			rel := int32(f.u32(targetsOff + uint32(i)*4))
			cases = append(cases, SwitchCase{
				Key:    k,
				Target: uint32(int32(switchPC) + rel),
			})
		}
	}
	return cases
}

// ReadArrayPayload decodes a fill-array-data-payload at payloadPC.
func (f *File) ReadArrayPayload(ci CodeItem, payloadPC uint32) (ArrayPayload, bool) {
	if payloadPC+4 > ci.InsnsSize {
		return ArrayPayload{}, false
	}
	off := ci.InsnsOff + payloadPC*2
	if f.u16(off) != 0x0300 {
		return ArrayPayload{}, false
	}
	ew := f.u16(off + 2)
	sz := f.u32(off + 4)
	byteLen := uint64(ew) * uint64(sz)
	dataStart := uint64(off + 8)
	if dataStart+byteLen > uint64(len(f.Data)) {
		return ArrayPayload{}, false
	}
	return ArrayPayload{
		ElementWidth: ew,
		Size:         sz,
		Raw:          f.Data[dataStart : dataStart+byteLen],
	}, true
}

// ElementAsInt64 extracts the i-th integer element from an ArrayPayload.
func (ap ArrayPayload) ElementAsInt64(i int) int64 {
	off := i * int(ap.ElementWidth)
	if off+int(ap.ElementWidth) > len(ap.Raw) {
		return 0
	}
	switch ap.ElementWidth {
	case 1:
		return int64(int8(ap.Raw[off]))
	case 2:
		return int64(int16(binary.LittleEndian.Uint16(ap.Raw[off : off+2])))
	case 4:
		return int64(int32(binary.LittleEndian.Uint32(ap.Raw[off : off+4])))
	case 8:
		return int64(binary.LittleEndian.Uint64(ap.Raw[off : off+8]))
	default:
		return 0
	}
}
