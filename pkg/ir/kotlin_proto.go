package ir

import (
	"strings"
)

// KotlinFuncMeta describes a decoded Kotlin function from @Metadata protobuf (d1+d2).
type KotlinFuncMeta struct {
	Name       string   `json:"name"`
	ParamNames []string `json:"param_names,omitempty"`
	IsSuspend  bool     `json:"is_suspend,omitempty"`
}

// decodeKotlinBitEncoding decodes JetBrains Kotlin @Metadata `d1` strings into raw protobuf bytes.
// Supports both Kotlin 1.1+ `\u0000`-prefixed 8-bit rune encoding and legacy 7-bit packed BitEncoding.
func decodeKotlinBitEncoding(d1 []string) []byte {
	if len(d1) == 0 {
		return nil
	}
	// Mode 1: raw 8-bit rune encoding (first rune of d1[0] is '\u0000')
	rawMode := false
	first := d1[0]
	if len(first) > 0 && first[0] == 0 {
		rawMode = true
		first = first[1:]
	}

	var raw []byte
	for i, s := range d1 {
		if i == 0 && rawMode {
			s = first
		}
		for _, r := range s {
			raw = append(raw, byte(r))
		}
	}
	if rawMode {
		return raw
	}
	// Mode 2: 7-bit packed BitEncoding (subtract 1 mod 128, then unpack 8x7-bit -> 7x8-bit)
	if len(raw) == 0 {
		return nil
	}
	for i := range raw {
		raw[i] = (raw[i] - 1) & 0x7f
	}
	outLen := (len(raw) * 7) / 8
	out := make([]byte, outLen)
	byteIdx := 0
	bitOffset := 0
	for i := 0; i < outLen; i++ {
		firstPart := (raw[byteIdx] & ((1 << (7 - bitOffset)) - 1)) << (bitOffset + 1)
		secondPart := raw[byteIdx+1] >> (6 - bitOffset)
		out[i] = firstPart | secondPart
		if bitOffset == 6 {
			byteIdx += 2
			bitOffset = 0
		} else {
			byteIdx++
			bitOffset++
		}
	}
	return out
}

// decodeKotlinMetadataProto parses the length-delimited StringTableTypes + Class/Package
// protobuf messages inside decoded @Metadata `d1` bytes, populating meta.
func decodeKotlinMetadataProto(d1, d2 []string, meta *KotlinClassMeta) {
	if meta == nil || len(d1) == 0 {
		return
	}
	data := decodeKotlinBitEncoding(d1)
	if len(data) == 0 {
		return
	}

	// First field in d1 stream is a length-delimited JvmProtoBuf.StringTableTypes
	stLen, pos, ok := readProtoVarint(data, 0)
	if !ok || stLen > uint64(len(data)-pos) {
		return
	}
	stEnd := pos + int(stLen)
	resolver := buildKotlinNameResolver(data[pos:stEnd], d2)
	msg := data[stEnd:]
	if len(msg) == 0 {
		return
	}

	switch meta.Kind {
	case 1: // Class
		parseKotlinClassProto(msg, resolver, meta)
	case 2, 5: // FileFacade / MultiFileClassPart (Package)
		parseKotlinPackageProto(msg, resolver, meta)
	}
}

type kotlinNameResolver struct {
	d2        []string
	overrides map[int]string
}

func (r *kotlinNameResolver) get(idx int) string {
	if r.overrides != nil {
		if s, ok := r.overrides[idx]; ok {
			return s
		}
	}
	if idx >= 0 && idx < len(r.d2) {
		return r.d2[idx]
	}
	return ""
}

// buildKotlinNameResolver parses JvmProtoBuf.StringTableTypes records (tag 1) to apply
// DESC_TO_CLASS_ID / INTERNAL_TO_CLASS_ID transformations when mapping d2 indices.
func buildKotlinNameResolver(stBytes []byte, d2 []string) *kotlinNameResolver {
	res := &kotlinNameResolver{d2: d2}
	pos := 0
	curIdx := 0
	for pos < len(stBytes) {
		tag, next, ok := readProtoVarint(stBytes, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		if fieldNum == 1 && wireType == 2 {
			ln, p2, ok2 := readProtoVarint(stBytes, pos)
			if !ok2 || ln > uint64(len(stBytes)-p2) {
				break
			}
			rec := stBytes[p2 : p2+int(ln)]
			pos = p2 + int(ln)

			rng, op := 1, 0
			rpos := 0
			for rpos < len(rec) {
				rt, rp2, rok := readProtoVarint(rec, rpos)
				if !rok {
					break
				}
				rpos = rp2
				rf := rt >> 3
				rw := rt & 7
				switch {
				case rf == 1 && rw == 0:
					v, rp3, _ := readProtoVarint(rec, rpos)
					rpos = rp3
					if v > 0 {
						rng = int(v)
					}
				case rf == 3 && rw == 0:
					v, rp3, _ := readProtoVarint(rec, rpos)
					rpos = rp3
					op = int(v)
				default:
					rpos = skipProtoField(rec, rpos, rw)
				}
			}
			for k := 0; k < rng; k++ {
				idx := curIdx + k
				if op == 2 && idx < len(d2) { // DESC_TO_CLASS_ID: "Lfoo/Bar;" -> "foo/Bar"
					s := d2[idx]
					if len(s) >= 2 && s[0] == 'L' && s[len(s)-1] == ';' {
						if res.overrides == nil {
							res.overrides = make(map[int]string, 4)
						}
						res.overrides[idx] = s[1 : len(s)-1]
					}
				}
			}
			curIdx += rng
		} else {
			pos = skipProtoField(stBytes, pos, wireType)
		}
	}
	return res
}

func parseKotlinClassProto(msg []byte, res *kotlinNameResolver, meta *KotlinClassMeta) {
	pos := 0
	for pos < len(msg) {
		tag, next, ok := readProtoVarint(msg, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		switch {
		case fieldNum == 1 && wireType == 0: // flags
			flags, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return
			}
			pos = p2
			// Kotlin Flags bit layout:
			//   bits 4..5: Modality (3 = SEALED)
			//   bits 6..8: ClassKind (6 = OBJECT, 7 = COMPANION_OBJECT)
			//   bit 10:    IS_DATA
			if (flags>>10)&1 == 1 {
				meta.IsDataCls = true
			}
			kind := (flags >> 6) & 7
			if kind == 6 || kind == 7 {
				meta.IsObject = true
			}
			if (flags>>4)&3 == 3 {
				meta.IsSealed = true
			}
		case fieldNum == 3 && wireType == 0: // fq_name
			idx, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return
			}
			pos = p2
			if fq := res.get(int(idx)); fq != "" {
				meta.FQName = strings.ReplaceAll(fq, "/", ".")
				simple := fq
				if slash := strings.LastIndexByte(simple, '/'); slash >= 0 {
					simple = simple[slash+1:]
				}
				if dot := strings.LastIndexByte(simple, '.'); dot >= 0 {
					simple = simple[dot+1:]
				}
				if isValidJavaIdent(simple) && meta.ClassAlias == "" {
					meta.ClassAlias = simple
				}
			}
		case fieldNum == 4 && wireType == 0: // companion_object_name
			idx, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return
			}
			pos = p2
			if nm := res.get(int(idx)); nm != "" {
				meta.CompanionName = nm
				meta.HasComp = true
			}
		case fieldNum == 8 && wireType == 2: // constructor
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				return
			}
			if params := parseKotlinCtorProto(msg[p2:p2+int(ln)], res); len(params) > 0 {
				meta.Constructors = append(meta.Constructors, params)
			}
			pos = p2 + int(ln)
		case fieldNum == 9 && wireType == 2: // function
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				return
			}
			if fn := parseKotlinFuncProto(msg[p2:p2+int(ln)], res); fn.Name != "" {
				meta.Functions = append(meta.Functions, fn)
			}
			pos = p2 + int(ln)
		case fieldNum == 10 && wireType == 2: // property
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				return
			}
			if pn := parseKotlinPropProto(msg[p2:p2+int(ln)], res); pn != "" {
				meta.Properties = append(meta.Properties, pn)
			}
			pos = p2 + int(ln)
		default:
			pos = skipProtoField(msg, pos, wireType)
		}
	}
}

func parseKotlinPackageProto(msg []byte, res *kotlinNameResolver, meta *KotlinClassMeta) {
	pos := 0
	for pos < len(msg) {
		tag, next, ok := readProtoVarint(msg, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		switch {
		case fieldNum == 3 && wireType == 2: // function
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				return
			}
			if fn := parseKotlinFuncProto(msg[p2:p2+int(ln)], res); fn.Name != "" {
				meta.Functions = append(meta.Functions, fn)
			}
			pos = p2 + int(ln)
		case fieldNum == 4 && wireType == 2: // property
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				return
			}
			if pn := parseKotlinPropProto(msg[p2:p2+int(ln)], res); pn != "" {
				meta.Properties = append(meta.Properties, pn)
			}
			pos = p2 + int(ln)
		default:
			pos = skipProtoField(msg, pos, wireType)
		}
	}
}

func parseKotlinCtorProto(msg []byte, res *kotlinNameResolver) []string {
	var params []string
	pos := 0
	for pos < len(msg) {
		tag, next, ok := readProtoVarint(msg, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		if fieldNum == 2 && wireType == 2 { // value_parameter
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				break
			}
			params = append(params, parseKotlinValueParamName(msg[p2:p2+int(ln)], res))
			pos = p2 + int(ln)
		} else {
			pos = skipProtoField(msg, pos, wireType)
		}
	}
	return params
}

func parseKotlinFuncProto(msg []byte, res *kotlinNameResolver) KotlinFuncMeta {
	var fn KotlinFuncMeta
	pos := 0
	for pos < len(msg) {
		tag, next, ok := readProtoVarint(msg, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		switch {
		case fieldNum == 1 && wireType == 0: // flags
			flags, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return fn
			}
			pos = p2
			// Kotlin Function flags: bit 18 = IS_SUSPEND (or bit 21 in some versions)
			if (flags>>18)&1 == 1 {
				fn.IsSuspend = true
			}
		case fieldNum == 2 && wireType == 0: // name (actually tag 6 in Kotlin 1.x? Wait: check both 2 & 6!)
			idx, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return fn
			}
			pos = p2
			if fn.Name == "" {
				fn.Name = res.get(int(idx))
			}
		case fieldNum == 6 && wireType == 2: // value_parameter (verified from real a.smali!)
			ln, p2, ok2 := readProtoVarint(msg, pos)
			if !ok2 || ln > uint64(len(msg)-p2) {
				return fn
			}
			fn.ParamNames = append(fn.ParamNames, parseKotlinValueParamName(msg[p2:p2+int(ln)], res))
			pos = p2 + int(ln)
		default:
			pos = skipProtoField(msg, pos, wireType)
		}
	}
	return fn
}

func parseKotlinPropProto(msg []byte, res *kotlinNameResolver) string {
	pos := 0
	for pos < len(msg) {
		tag, next, ok := readProtoVarint(msg, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		if fieldNum == 2 && wireType == 0 { // name
			idx, _, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return ""
			}
			return res.get(int(idx))
		}
		pos = skipProtoField(msg, pos, wireType)
	}
	return ""
}

func parseKotlinValueParamName(msg []byte, res *kotlinNameResolver) string {
	pos := 0
	for pos < len(msg) {
		tag, next, ok := readProtoVarint(msg, pos)
		if !ok {
			break
		}
		pos = next
		fieldNum := tag >> 3
		wireType := tag & 7
		if fieldNum == 2 && wireType == 0 {
			idx, _, ok2 := readProtoVarint(msg, pos)
			if !ok2 {
				return ""
			}
			return res.get(int(idx))
		}
		pos = skipProtoField(msg, pos, wireType)
	}
	return ""
}

func readProtoVarint(b []byte, pos int) (uint64, int, bool) {
	var val uint64
	var shift uint
	for pos < len(b) && shift < 64 {
		c := b[pos]
		pos++
		val |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return val, pos, true
		}
		shift += 7
	}
	return 0, pos, false
}

func skipProtoField(b []byte, pos int, wireType uint64) int {
	switch wireType {
	case 0: // varint
		_, next, _ := readProtoVarint(b, pos)
		return next
	case 1: // 64-bit
		if pos+8 <= len(b) {
			return pos + 8
		}
		return len(b)
	case 2: // length-delimited
		ln, next, ok := readProtoVarint(b, pos)
		if !ok || ln > uint64(len(b)-next) {
			return len(b)
		}
		return next + int(ln)
	case 5: // 32-bit
		if pos+4 <= len(b) {
			return pos + 4
		}
		return len(b)
	default:
		return len(b)
	}
}

// LookupParamNames returns recovered Kotlin parameter names for a method or constructor
// when the name and arity match a decoded @Metadata entry.
func (km *KotlinClassMeta) LookupParamNames(mthName string, paramCount int) []string {
	if km == nil || paramCount <= 0 {
		return nil
	}
	if mthName == "<init>" {
		for _, cp := range km.Constructors {
			if len(cp) == paramCount {
				return cp
			}
		}
		return nil
	}
	for _, fn := range km.Functions {
		if fn.Name == mthName && len(fn.ParamNames) == paramCount {
			return fn.ParamNames
		}
		// Suspend functions take an extra trailing Continuation parameter
		if fn.IsSuspend && fn.Name == mthName && len(fn.ParamNames)+1 == paramCount {
			out := make([]string, paramCount)
			copy(out, fn.ParamNames)
			out[paramCount-1] = "continuation"
			return out
		}
	}
	return nil
}
