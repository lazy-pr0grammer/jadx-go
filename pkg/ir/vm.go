package ir

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// vmValKind is a compact tagged value kind inside the sandboxed Dalvik micro-VM.
type vmValKind uint8

const (
	vmNull vmValKind = iota
	vmInt
	vmLong
	vmStr
	vmBytes
	vmChars
	vmInts
	vmStrs
	vmStrBuilder
	vmBase64Dec // java.util.Base64$Decoder (i64: 0=std, 1=url, 2=mime)
	vmCharset   // java.nio.charset.Charset (str: charset name)
)

type vmVal struct {
	kind  vmValKind
	i64   int64
	str   string
	bytes []byte
	chars []uint16
	ints  []int32
	strs  []string
	sb    *strings.Builder
}

const (
	vmMaxSteps     = 8192 // hard instruction budget to prevent infinite loops in obfuscated decryptors
	vmMaxArraySize = 16384
	vmMaxStrLen    = 16384
)

// evalStaticStringMethod executes a pure static DEX method inside a strictly bounded,
// side-effect-free micro-VM (zero I/O, zero reflection, hard step & size limits).
// staticFields provides optional read-only static constants from the decryptor's class.
// Returns (decryptedString, true) only if the method terminates cleanly with a valid UTF-8 String.
func evalStaticStringMethod(df *dex.File, code dex.CodeItem, args []vmVal, isStatic bool, paramDescs []string, staticFields map[string]vmVal) (string, bool) {
	if df == nil || !isStatic || code.InsnsSize == 0 || code.InsnsSize > 4096 || code.RegistersSize > 128 {
		return "", false
	}

	insns := df.DecodeInstructions(code, nil)
	if len(insns) == 0 {
		return "", false
	}
	res, ok := runMicroVM(df, code, insns, args, paramDescs, staticFields, nil)
	if !ok || res.kind != vmStr {
		return "", false
	}
	if len(res.str) > vmMaxStrLen || !utf8.ValidString(res.str) {
		return "", false
	}
	return res.str, true
}

// evalClinitStaticFields executes a pure <clinit> method inside the micro-VM to
// extract constant encrypted tables (byte[], char[], int[], String[], String, int)
// stored in static fields of a decryptor class.
func evalClinitStaticFields(df *dex.File, code dex.CodeItem, seed map[string]vmVal) map[string]vmVal {
	if df == nil || code.InsnsSize == 0 || code.InsnsSize > 4096 || code.RegistersSize > 128 {
		return seed
	}
	insns := df.DecodeInstructions(code, nil)
	if len(insns) == 0 {
		return seed
	}
	out := make(map[string]vmVal, len(seed)+4)
	for k, v := range seed {
		out[k] = v
	}
	_, _ = runMicroVM(df, code, insns, nil, nil, out, out)
	return out
}

func runMicroVM(df *dex.File, code dex.CodeItem, insns []dex.DecodedInsn, args []vmVal, paramDescs []string, readFields, writeFields map[string]vmVal) (vmVal, bool) {
	pcToIdx := make(map[uint32]int, len(insns))
	for i, di := range insns {
		pcToIdx[di.PC] = i
	}

	regs := make([]vmVal, code.RegistersSize)
	paramStart := int(code.RegistersSize) - int(code.InsSize)
	if paramStart < 0 {
		return vmVal{}, false
	}
	curReg := paramStart
	for i, pDesc := range paramDescs {
		if i >= len(args) || curReg >= len(regs) {
			break
		}
		// Copy mutable slices so cached static arrays are never mutated across evaluations
		arg := cloneVMVal(args[i])
		regs[curReg] = arg
		if dex.IsWideDescriptor(pDesc) {
			curReg += 2
		} else {
			curReg++
		}
	}

	var lastResult vmVal
	ip := 0
	for steps := 0; steps < vmMaxSteps && ip >= 0 && ip < len(insns); steps++ {
		di := insns[ip]
		nextIP := ip + 1

		switch di.Op {
		case 0x00: // nop
		case 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09: // move*
			if int(di.A) < len(regs) && int(di.B) < len(regs) {
				regs[di.A] = regs[di.B]
			}
		case 0x0a, 0x0b, 0x0c: // move-result*
			if int(di.A) < len(regs) {
				regs[di.A] = lastResult
			}
		case 0x0e: // return-void
			if writeFields != nil {
				return vmVal{}, true
			}
			return vmVal{}, false
		case 0x11: // return-object
			if int(di.A) < len(regs) {
				return regs[di.A], true
			}
			return vmVal{}, false

		// Constants
		case 0x12, 0x13, 0x14, 0x15: // const/4, const/16, const, const/high16
			if int(di.A) < len(regs) {
				regs[di.A] = vmVal{kind: vmInt, i64: int64(di.B)}
			}
		case 0x16, 0x17, 0x18, 0x19: // const-wide*
			if int(di.A) < len(regs) {
				regs[di.A] = vmVal{kind: vmLong, i64: di.WideLit}
			}
		case 0x1a, 0x1b: // const-string*
			if int(di.A) < len(regs) {
				regs[di.A] = vmVal{kind: vmStr, str: df.String(uint32(di.B))}
			}
		case 0x1f: // check-cast (transparent in micro-VM)

		// Allocations & arrays
		case 0x21: // array-length
			if int(di.A) < len(regs) && int(di.B) < len(regs) {
				src := regs[di.B]
				var l int64
				switch src.kind {
				case vmBytes:
					l = int64(len(src.bytes))
				case vmChars:
					l = int64(len(src.chars))
				case vmInts:
					l = int64(len(src.ints))
				case vmStrs:
					l = int64(len(src.strs))
				default:
					return vmVal{}, false
				}
				regs[di.A] = vmVal{kind: vmInt, i64: l}
			}
		case 0x22: // new-instance
			if int(di.A) < len(regs) {
				td := df.TypeDescriptor(uint32(di.B))
				switch td {
				case "Ljava/lang/String;":
					regs[di.A] = vmVal{kind: vmStr}
				case "Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;":
					regs[di.A] = vmVal{kind: vmStrBuilder, sb: &strings.Builder{}}
				default:
					return vmVal{}, false
				}
			}
		case 0x23: // new-array
			if int(di.A) < len(regs) && int(di.B) < len(regs) {
				sz := int(regs[di.B].i64)
				if sz < 0 || sz > vmMaxArraySize {
					return vmVal{}, false
				}
				td := df.TypeDescriptor(uint32(di.C))
				switch td {
				case "[B":
					regs[di.A] = vmVal{kind: vmBytes, bytes: make([]byte, sz)}
				case "[C":
					regs[di.A] = vmVal{kind: vmChars, chars: make([]uint16, sz)}
				case "[I":
					regs[di.A] = vmVal{kind: vmInts, ints: make([]int32, sz)}
				case "[Ljava/lang/String;":
					regs[di.A] = vmVal{kind: vmStrs, strs: make([]string, sz)}
				default:
					return vmVal{}, false
				}
			}
		case 0x26: // fill-array-data
			if int(di.A) < len(regs) && di.Target >= 0 {
				ap, ok := df.ReadArrayPayload(code, uint32(di.Target))
				if !ok || int(ap.Size) > vmMaxArraySize {
					return vmVal{}, false
				}
				dst := &regs[di.A]
				switch dst.kind {
				case vmBytes:
					for i := 0; i < int(ap.Size) && i < len(dst.bytes); i++ {
						dst.bytes[i] = byte(ap.ElementAsInt64(i))
					}
				case vmChars:
					for i := 0; i < int(ap.Size) && i < len(dst.chars); i++ {
						dst.chars[i] = uint16(ap.ElementAsInt64(i))
					}
				case vmInts:
					for i := 0; i < int(ap.Size) && i < len(dst.ints); i++ {
						dst.ints[i] = int32(ap.ElementAsInt64(i))
					}
				default:
					return vmVal{}, false
				}
			}

		// Branches & switches
		case 0x28, 0x29, 0x2a: // goto*
			tgt, ok := pcToIdx[uint32(di.Target)]
			if !ok {
				return vmVal{}, false
			}
			nextIP = tgt
		case 0x2b, 0x2c: // packed-switch, sparse-switch
			if int(di.A) >= len(regs) || di.Target < 0 {
				return vmVal{}, false
			}
			cases := df.ReadSwitchPayload(code, di.PC, uint32(di.Target))
			key := int32(regs[di.A].i64)
			for _, sc := range cases {
				if sc.Key == key {
					if tgt, ok := pcToIdx[sc.Target]; ok {
						nextIP = tgt
					} else {
						return vmVal{}, false
					}
					break
				}
			}
		case 0x31: // cmp-long
			if int(di.A) >= len(regs) || int(di.B) >= len(regs) || int(di.C) >= len(regs) {
				return vmVal{}, false
			}
			a, b := regs[di.B].i64, regs[di.C].i64
			var r int64
			if a < b {
				r = -1
			} else if a > b {
				r = 1
			}
			regs[di.A] = vmVal{kind: vmInt, i64: r}
		case 0x32, 0x33, 0x34, 0x35, 0x36, 0x37: // if-**
			if int(di.A) >= len(regs) || int(di.B) >= len(regs) {
				return vmVal{}, false
			}
			a, b := int32(regs[di.A].i64), int32(regs[di.B].i64)
			if evalCond32(di.Op-0x32, a, b) {
				tgt, ok := pcToIdx[uint32(di.Target)]
				if !ok {
					return vmVal{}, false
				}
				nextIP = tgt
			}
		case 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d: // if-*z
			if int(di.A) >= len(regs) {
				return vmVal{}, false
			}
			a := int32(regs[di.A].i64)
			if regs[di.A].kind == vmNull {
				a = 0
			} else if regs[di.A].kind != vmInt && regs[di.A].kind != vmLong {
				a = 1 // non-null ref
			}
			if evalCond32(di.Op-0x38, a, 0) {
				tgt, ok := pcToIdx[uint32(di.Target)]
				if !ok {
					return vmVal{}, false
				}
				nextIP = tgt
			}

		// Array get / put
		case 0x44, 0x46, 0x47, 0x48, 0x49, 0x4a: // aget, aget-object, aget-boolean/byte/char/short
			if int(di.A) >= len(regs) || int(di.B) >= len(regs) || int(di.C) >= len(regs) {
				return vmVal{}, false
			}
			arr := regs[di.B]
			idx := int(regs[di.C].i64)
			switch arr.kind {
			case vmBytes:
				if idx < 0 || idx >= len(arr.bytes) {
					return vmVal{}, false
				}
				regs[di.A] = vmVal{kind: vmInt, i64: int64(int8(arr.bytes[idx]))}
			case vmChars:
				if idx < 0 || idx >= len(arr.chars) {
					return vmVal{}, false
				}
				regs[di.A] = vmVal{kind: vmInt, i64: int64(arr.chars[idx])}
			case vmInts:
				if idx < 0 || idx >= len(arr.ints) {
					return vmVal{}, false
				}
				regs[di.A] = vmVal{kind: vmInt, i64: int64(arr.ints[idx])}
			case vmStrs:
				if idx < 0 || idx >= len(arr.strs) {
					return vmVal{}, false
				}
				regs[di.A] = vmVal{kind: vmStr, str: arr.strs[idx]}
			default:
				return vmVal{}, false
			}
		case 0x4b, 0x4d, 0x4e, 0x4f, 0x50, 0x51: // aput, aput-object, aput-boolean/byte/char/short
			if int(di.A) >= len(regs) || int(di.B) >= len(regs) || int(di.C) >= len(regs) {
				return vmVal{}, false
			}
			arr := regs[di.B]
			idx := int(regs[di.C].i64)
			val := regs[di.A]
			switch arr.kind {
			case vmBytes:
				if idx < 0 || idx >= len(arr.bytes) {
					return vmVal{}, false
				}
				arr.bytes[idx] = byte(val.i64)
			case vmChars:
				if idx < 0 || idx >= len(arr.chars) {
					return vmVal{}, false
				}
				arr.chars[idx] = uint16(val.i64)
			case vmInts:
				if idx < 0 || idx >= len(arr.ints) {
					return vmVal{}, false
				}
				arr.ints[idx] = int32(val.i64)
			case vmStrs:
				if idx < 0 || idx >= len(arr.strs) || val.kind != vmStr {
					return vmVal{}, false
				}
				arr.strs[idx] = val.str
			default:
				return vmVal{}, false
			}

		// Static field get (StandardCharsets + read-only class constant pools)
		case 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66: // sget*
			if int(di.A) >= len(regs) {
				return vmVal{}, false
			}
			fld := df.Field(uint32(di.B))
			if fld.Class == "Ljava/nio/charset/StandardCharsets;" {
				regs[di.A] = vmVal{kind: vmCharset, str: fld.Name}
				break
			}
			if readFields != nil {
				if v, ok := readFields[fld.Class+"->"+fld.Name]; ok {
					regs[di.A] = cloneVMVal(v)
					break
				}
			}
			return vmVal{}, false

		// Static field put (allowed ONLY when extracting pure <clinit> tables!)
		case 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d: // sput*
			if writeFields == nil || int(di.A) >= len(regs) {
				return vmVal{}, false
			}
			fld := df.Field(uint32(di.B))
			writeFields[fld.Class+"->"+fld.Name] = cloneVMVal(regs[di.A])

		// Safe stdlib method intrinsics (String, StringBuilder, Base64)
		case 0x6e, 0x70, 0x71, 0x72, 0x74, 0x76, 0x77, 0x78:
			mth := df.Method(uint32(di.B))
			callArgs := extractVMRawArgs(di, regs)
			res, ok := evalVMIntrinsic(mth, regs, callArgs)
			if !ok {
				return vmVal{}, false
			}
			lastResult = res

		// Unary ops & primitive casts
		case 0x7b: // neg-int
			regs[di.A] = vmVal{kind: vmInt, i64: int64(-int32(regs[di.B].i64))}
		case 0x7c: // not-int
			regs[di.A] = vmVal{kind: vmInt, i64: int64(^int32(regs[di.B].i64))}
		case 0x7d: // neg-long
			regs[di.A] = vmVal{kind: vmLong, i64: -regs[di.B].i64}
		case 0x7e: // not-long
			regs[di.A] = vmVal{kind: vmLong, i64: ^regs[di.B].i64}
		case 0x81: // int-to-long
			regs[di.A] = vmVal{kind: vmLong, i64: int64(int32(regs[di.B].i64))}
		case 0x84: // long-to-int
			regs[di.A] = vmVal{kind: vmInt, i64: int64(int32(regs[di.B].i64))}
		case 0x8d: // int-to-byte
			regs[di.A] = vmVal{kind: vmInt, i64: int64(int8(regs[di.B].i64))}
		case 0x8e: // int-to-char
			regs[di.A] = vmVal{kind: vmInt, i64: int64(uint16(regs[di.B].i64))}
		case 0x8f: // int-to-short
			regs[di.A] = vmVal{kind: vmInt, i64: int64(int16(regs[di.B].i64))}

		// Int 3-reg / 2addr / lit16 / lit8 arithmetic & bitwise
		case 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a:
			v, ok := evalIntBinop(di.Op-0x90, int32(regs[di.B].i64), int32(regs[di.C].i64))
			if !ok {
				return vmVal{}, false
			}
			regs[di.A] = vmVal{kind: vmInt, i64: int64(v)}
		case 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5: // long 3-reg
			v, ok := evalLongBinop(di.Op-0x9b, regs[di.B].i64, regs[di.C].i64)
			if !ok {
				return vmVal{}, false
			}
			regs[di.A] = vmVal{kind: vmLong, i64: v}
		case 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba:
			v, ok := evalIntBinop(di.Op-0xb0, int32(regs[di.A].i64), int32(regs[di.B].i64))
			if !ok {
				return vmVal{}, false
			}
			regs[di.A] = vmVal{kind: vmInt, i64: int64(v)}
		case 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5: // long 2addr
			v, ok := evalLongBinop(di.Op-0xbb, regs[di.A].i64, regs[di.B].i64)
			if !ok {
				return vmVal{}, false
			}
			regs[di.A] = vmVal{kind: vmLong, i64: v}
		case 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7: // lit16
			a := int32(regs[di.B].i64)
			c := di.C
			var v int32
			var ok bool
			if di.Op == 0xd1 { // rsub-int
				v, ok = c-a, true
			} else {
				v, ok = evalIntBinop(di.Op-0xd0, a, c)
			}
			if !ok {
				return vmVal{}, false
			}
			regs[di.A] = vmVal{kind: vmInt, i64: int64(v)}
		case 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0xe0, 0xe1, 0xe2: // lit8
			a := int32(regs[di.B].i64)
			c := di.C
			var v int32
			var ok bool
			if di.Op == 0xd9 { // rsub-int/lit8
				v, ok = c-a, true
			} else {
				v, ok = evalIntBinop(di.Op-0xd8, a, c)
			}
			if !ok {
				return vmVal{}, false
			}
			regs[di.A] = vmVal{kind: vmInt, i64: int64(v)}

		default:
			// Unknown/side-effecting opcode -> abort safely!
			return vmVal{}, false
		}
		ip = nextIP
	}
	return vmVal{}, false
}

func cloneVMVal(v vmVal) vmVal {
	switch v.kind {
	case vmBytes:
		cp := make([]byte, len(v.bytes))
		copy(cp, v.bytes)
		return vmVal{kind: vmBytes, bytes: cp}
	case vmChars:
		cp := make([]uint16, len(v.chars))
		copy(cp, v.chars)
		return vmVal{kind: vmChars, chars: cp}
	case vmInts:
		cp := make([]int32, len(v.ints))
		copy(cp, v.ints)
		return vmVal{kind: vmInts, ints: cp}
	case vmStrs:
		cp := make([]string, len(v.strs))
		copy(cp, v.strs)
		return vmVal{kind: vmStrs, strs: cp}
	default:
		return v
	}
}

func evalCond32(cond byte, a, b int32) bool {
	switch cond {
	case 0:
		return a == b
	case 1:
		return a != b
	case 2:
		return a < b
	case 3:
		return a >= b
	case 4:
		return a > b
	case 5:
		return a <= b
	}
	return false
}

func evalIntBinop(op byte, a, b int32) (int32, bool) {
	switch op {
	case 0:
		return a + b, true
	case 1:
		return a - b, true
	case 2:
		return a * b, true
	case 3:
		if b == 0 {
			return 0, false
		}
		return a / b, true
	case 4:
		if b == 0 {
			return 0, false
		}
		return a % b, true
	case 5:
		return a & b, true
	case 6:
		return a | b, true
	case 7:
		return a ^ b, true
	case 8:
		return a << (uint32(b) & 31), true
	case 9:
		return a >> (uint32(b) & 31), true
	case 10:
		return int32(uint32(a) >> (uint32(b) & 31)), true
	}
	return 0, false
}

func evalLongBinop(op byte, a, b int64) (int64, bool) {
	switch op {
	case 0:
		return a + b, true
	case 1:
		return a - b, true
	case 2:
		return a * b, true
	case 3:
		if b == 0 {
			return 0, false
		}
		return a / b, true
	case 4:
		if b == 0 {
			return 0, false
		}
		return a % b, true
	case 5:
		return a & b, true
	case 6:
		return a | b, true
	case 7:
		return a ^ b, true
	case 8:
		return a << (uint64(b) & 63), true
	case 9:
		return a >> (uint64(b) & 63), true
	case 10:
		return int64(uint64(a) >> (uint64(b) & 63)), true
	}
	return 0, false
}

func extractVMRawArgs(di dex.DecodedInsn, regs []vmVal) []int {
	if di.IsRange {
		cnt := int(di.A)
		out := make([]int, 0, cnt)
		for i := 0; i < cnt; i++ {
			r := int(di.C) + i
			if r >= 0 && r < len(regs) {
				out = append(out, r)
			}
		}
		return out
	}
	cnt := int(di.ArgCnt)
	if cnt > 5 {
		cnt = 5
	}
	out := make([]int, 0, cnt)
	for i := 0; i < cnt; i++ {
		r := int(di.ArgRegs[i])
		if r >= 0 && r < len(regs) {
			out = append(out, r)
		}
	}
	return out
}

func evalVMIntrinsic(mth dex.MethodID, regs []vmVal, argRegs []int) (vmVal, bool) {
	switch mth.Class {
	case "Ljava/lang/String;":
		switch mth.Name {
		case "<init>":
			if len(argRegs) >= 2 {
				src := regs[argRegs[1]]
				if src.kind == vmBytes {
					b := src.bytes
					if len(argRegs) >= 4 && len(mth.Params) >= 3 && mth.Params[1] == "I" && mth.Params[2] == "I" {
						off := int(regs[argRegs[2]].i64)
						cnt := int(regs[argRegs[3]].i64)
						if off < 0 || cnt < 0 || off+cnt > len(b) {
							return vmVal{}, false
						}
						b = b[off : off+cnt]
					}
					regs[argRegs[0]] = vmVal{kind: vmStr, str: string(b)}
					return vmVal{}, true
				}
				if src.kind == vmChars {
					ch := src.chars
					if len(argRegs) >= 4 && len(mth.Params) >= 3 && mth.Params[1] == "I" && mth.Params[2] == "I" {
						off := int(regs[argRegs[2]].i64)
						cnt := int(regs[argRegs[3]].i64)
						if off < 0 || cnt < 0 || off+cnt > len(ch) {
							return vmVal{}, false
						}
						ch = ch[off : off+cnt]
					}
					var sb strings.Builder
					for _, c := range ch {
						sb.WriteRune(rune(c))
					}
					regs[argRegs[0]] = vmVal{kind: vmStr, str: sb.String()}
					return vmVal{}, true
				}
			}
		case "valueOf":
			if len(argRegs) == 1 && len(mth.Params) == 1 {
				a := regs[argRegs[0]]
				switch mth.Params[0] {
				case "[C":
					if a.kind == vmChars {
						var sb strings.Builder
						for _, c := range a.chars {
							sb.WriteRune(rune(c))
						}
						return vmVal{kind: vmStr, str: sb.String()}, true
					}
				case "C":
					return vmVal{kind: vmStr, str: string(rune(uint16(a.i64)))}, true
				case "I":
					return vmVal{kind: vmStr, str: strconv.FormatInt(int64(int32(a.i64)), 10)}, true
				case "J":
					return vmVal{kind: vmStr, str: strconv.FormatInt(a.i64, 10)}, true
				}
			}
		case "concat":
			if len(argRegs) == 2 && regs[argRegs[0]].kind == vmStr && regs[argRegs[1]].kind == vmStr {
				s := regs[argRegs[0]].str + regs[argRegs[1]].str
				if len(s) > vmMaxStrLen {
					return vmVal{}, false
				}
				return vmVal{kind: vmStr, str: s}, true
			}
		case "length":
			if len(argRegs) == 1 && regs[argRegs[0]].kind == vmStr {
				return vmVal{kind: vmInt, i64: int64(len(regs[argRegs[0]].str))}, true
			}
		case "charAt":
			if len(argRegs) == 2 && regs[argRegs[0]].kind == vmStr {
				s := regs[argRegs[0]].str
				idx := int(regs[argRegs[1]].i64)
				if idx < 0 || idx >= len(s) {
					return vmVal{}, false
				}
				return vmVal{kind: vmInt, i64: int64(s[idx])}, true
			}
		case "toCharArray":
			if len(argRegs) == 1 && regs[argRegs[0]].kind == vmStr {
				s := regs[argRegs[0]].str
				ch := make([]uint16, 0, len(s))
				for _, r := range s {
					ch = append(ch, uint16(r))
				}
				return vmVal{kind: vmChars, chars: ch}, true
			}
		case "getBytes":
			if len(argRegs) >= 1 && regs[argRegs[0]].kind == vmStr {
				return vmVal{kind: vmBytes, bytes: []byte(regs[argRegs[0]].str)}, true
			}
		case "substring":
			if len(argRegs) >= 2 && regs[argRegs[0]].kind == vmStr {
				s := regs[argRegs[0]].str
				st := int(regs[argRegs[1]].i64)
				en := len(s)
				if len(argRegs) >= 3 {
					en = int(regs[argRegs[2]].i64)
				}
				if st < 0 || en < st || en > len(s) {
					return vmVal{}, false
				}
				return vmVal{kind: vmStr, str: s[st:en]}, true
			}
		}

	case "Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;":
		if len(argRegs) < 1 {
			return vmVal{}, false
		}
		recv := regs[argRegs[0]]
		if recv.kind != vmStrBuilder || recv.sb == nil {
			if mth.Name == "<init>" {
				regs[argRegs[0]] = vmVal{kind: vmStrBuilder, sb: &strings.Builder{}}
				recv = regs[argRegs[0]]
			} else {
				return vmVal{}, false
			}
		}
		switch mth.Name {
		case "<init>":
			if len(argRegs) >= 2 && regs[argRegs[1]].kind == vmStr {
				recv.sb.WriteString(regs[argRegs[1]].str)
			}
			return vmVal{}, true
		case "append":
			if len(argRegs) >= 2 && recv.sb.Len() < vmMaxStrLen {
				a := regs[argRegs[1]]
				if len(mth.Params) == 1 {
					switch mth.Params[0] {
					case "C":
						recv.sb.WriteRune(rune(uint16(a.i64)))
						return recv, true
					case "I":
						recv.sb.WriteString(strconv.FormatInt(int64(int32(a.i64)), 10))
						return recv, true
					case "J":
						recv.sb.WriteString(strconv.FormatInt(a.i64, 10))
						return recv, true
					case "[C":
						if a.kind == vmChars {
							for _, c := range a.chars {
								recv.sb.WriteRune(rune(c))
							}
							return recv, true
						}
					}
				}
				if a.kind == vmStr {
					recv.sb.WriteString(a.str)
					return recv, true
				}
				return vmVal{}, false
			}
		case "reverse":
			runes := []rune(recv.sb.String())
			for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
				runes[i], runes[j] = runes[j], runes[i]
			}
			recv.sb.Reset()
			recv.sb.WriteString(string(runes))
			return recv, true
		case "toString":
			return vmVal{kind: vmStr, str: recv.sb.String()}, true
		}

	case "Ljava/util/Base64;":
		switch mth.Name {
		case "getDecoder":
			return vmVal{kind: vmBase64Dec, i64: 0}, true
		case "getUrlDecoder":
			return vmVal{kind: vmBase64Dec, i64: 1}, true
		case "getMimeDecoder":
			return vmVal{kind: vmBase64Dec, i64: 2}, true
		}

	case "Landroid/util/Base64;":
		if mth.Name == "decode" && len(argRegs) >= 1 {
			var src string
			if regs[argRegs[0]].kind == vmStr {
				src = regs[argRegs[0]].str
			} else if regs[argRegs[0]].kind == vmBytes {
				src = string(regs[argRegs[0]].bytes)
			} else {
				return vmVal{}, false
			}
			decoded, err := decodeBase64Flexible(src)
			if err != nil {
				return vmVal{}, false
			}
			return vmVal{kind: vmBytes, bytes: decoded}, true
		}

	case "Ljava/util/Base64$Decoder;":
		if mth.Name == "decode" && len(argRegs) >= 2 {
			var src string
			if regs[argRegs[1]].kind == vmStr {
				src = regs[argRegs[1]].str
			} else if regs[argRegs[1]].kind == vmBytes {
				src = string(regs[argRegs[1]].bytes)
			} else {
				return vmVal{}, false
			}
			decoded, err := decodeBase64Flexible(src)
			if err != nil {
				return vmVal{}, false
			}
			return vmVal{kind: vmBytes, bytes: decoded}, true
		}
	}
	return vmVal{}, false
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
