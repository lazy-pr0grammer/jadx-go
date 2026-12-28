package smali

import (
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// stripComment removes trailing `# ...` comments outside quoted strings and char literals.
func stripComment(line string) string {
	inStr := false
	inChar := false
	esc := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' && (inStr || inChar) {
			esc = true
			continue
		}
		if c == '"' && !inChar {
			inStr = !inStr
		} else if c == '\'' && !inStr {
			inChar = !inChar
		} else if c == '#' && !inStr && !inChar {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

// parseAccessFlags converts Smali modifier tokens into DEX access flag bits.
func parseAccessFlags(tokens []string) (uint32, []string) {
	var flags uint32
	i := 0
	for i < len(tokens) {
		switch tokens[i] {
		case "public":
			flags |= dex.AccPublic
		case "private":
			flags |= dex.AccPrivate
		case "protected":
			flags |= dex.AccProtected
		case "static":
			flags |= dex.AccStatic
		case "final":
			flags |= dex.AccFinal
		case "synchronized":
			flags |= dex.AccSynchronized
		case "volatile":
			flags |= dex.AccVolatile
		case "bridge":
			flags |= dex.AccBridge
		case "transient":
			flags |= dex.AccTransient
		case "varargs":
			flags |= dex.AccVarargs
		case "native":
			flags |= dex.AccNative
		case "interface":
			flags |= dex.AccInterface
		case "abstract":
			flags |= dex.AccAbstract
		case "strictfp":
			flags |= dex.AccStrict
		case "synthetic":
			flags |= dex.AccSynthetic
		case "annotation":
			flags |= dex.AccAnnotation
		case "enum":
			flags |= dex.AccEnum
		case "constructor":
			flags |= dex.AccConstructor
		case "declared-synchronized":
			flags |= dex.AccDeclaredSynchronized
		default:
			return flags, tokens[i:]
		}
		i++
	}
	return flags, nil
}

// parseMethodProto splits `name(ParamDescs)RetDesc` into (name, params, ret).
func parseMethodProto(sig string) (name string, params []string, ret string) {
	lpar := strings.IndexByte(sig, '(')
	rpar := strings.IndexByte(sig, ')')
	if lpar < 0 || rpar < lpar {
		return sig, nil, "V"
	}
	name = sig[:lpar]
	ret = sig[rpar+1:]
	paramStr := sig[lpar+1 : rpar]
	params = splitTypeList(paramStr)
	return name, params, ret
}

// splitTypeList splits a packed DEX descriptor list like "Landroid/view/View;[IJ" into individual descriptors.
func splitTypeList(s string) []string {
	var res []string
	i := 0
	for i < len(s) {
		start := i
		for i < len(s) && s[i] == '[' {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == 'L' {
			semi := strings.IndexByte(s[i:], ';')
			if semi < 0 {
				res = append(res, s[start:])
				break
			}
			i += semi + 1
			res = append(res, s[start:i])
		} else {
			i++
			res = append(res, s[start:i])
		}
	}
	return res
}

// parseFieldRef parses `Lpkg/Cls;->name:TypeDesc`.
func parseFieldRef(ref string) dex.FieldID {
	ref = strings.TrimSpace(ref)
	arrow := strings.Index(ref, "->")
	if arrow < 0 {
		return dex.FieldID{Name: ref}
	}
	cls := ref[:arrow]
	rest := ref[arrow+2:]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 {
		return dex.FieldID{Class: cls, Name: rest}
	}
	return dex.FieldID{
		Class: cls,
		Name:  rest[:colon],
		Type:  rest[colon+1:],
	}
}

// parseMethodRef parses `Lpkg/Cls;->name(Params)Ret`.
func parseMethodRef(ref string) dex.MethodID {
	ref = strings.TrimSpace(ref)
	arrow := strings.Index(ref, "->")
	if arrow < 0 {
		return dex.MethodID{Name: ref}
	}
	cls := ref[:arrow]
	name, params, ret := parseMethodProto(ref[arrow+2:])
	return dex.MethodID{
		Class:      cls,
		Name:       name,
		ReturnType: ret,
		Params:     params,
	}
}

// splitOperands splits comma-separated Smali operands while respecting `{...}` and `"..."`.
func splitOperands(s string) []string {
	var parts []string
	var cur strings.Builder
	depth := 0
	inStr := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			cur.WriteByte(c)
			esc = false
			continue
		}
		if c == '\\' && inStr {
			cur.WriteByte(c)
			esc = true
			continue
		}
		if c == '"' {
			inStr = !inStr
			cur.WriteByte(c)
			continue
		}
		if !inStr {
			if c == '{' {
				depth++
			} else if c == '}' && depth > 0 {
				depth--
			} else if c == ',' && depth == 0 {
				parts = append(parts, strings.TrimSpace(cur.String()))
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(c)
	}
	if tail := strings.TrimSpace(cur.String()); tail != "" {
		parts = append(parts, tail)
	}
	return parts
}

// resolveReg converts a Smali register token (`v0`, `p1`) to a 0-based Dalvik register index.
func resolveReg(tok string, localsCount int) int32 {
	tok = strings.TrimSpace(tok)
	if len(tok) < 2 {
		return -1
	}
	n, err := strconv.Atoi(tok[1:])
	if err != nil {
		return -1
	}
	switch tok[0] {
	case 'v':
		return int32(n)
	case 'p':
		return int32(localsCount + n)
	default:
		return -1
	}
}

// parseRegList parses `{v0, p1, v2}` or `{v0 .. v4}` into resolved register indices.
func parseRegList(tok string, localsCount int) []int32 {
	tok = strings.TrimSpace(tok)
	if strings.HasPrefix(tok, "{") && strings.HasSuffix(tok, "}") {
		tok = strings.TrimSpace(tok[1 : len(tok)-1])
	}
	if tok == "" {
		return nil
	}
	if dots := strings.Index(tok, ".."); dots >= 0 {
		startTok := strings.TrimSpace(tok[:dots])
		endTok := strings.TrimSpace(tok[dots+2:])
		r0 := resolveReg(startTok, localsCount)
		r1 := resolveReg(endTok, localsCount)
		if r0 < 0 || r1 < r0 {
			return nil
		}
		out := make([]int32, 0, r1-r0+1)
		for r := r0; r <= r1; r++ {
			out = append(out, r)
		}
		return out
	}
	items := strings.Split(tok, ",")
	out := make([]int32, 0, len(items))
	for _, it := range items {
		if r := resolveReg(it, localsCount); r >= 0 {
			out = append(out, r)
		}
	}
	return out
}

// parseSmaliInt parses Smali integer literals like `0xa`, `-0x10`, `42`, `0x1234L`, `0x7ft`, `0x12s`.
func parseSmaliInt(tok string) int64 {
	tok = strings.TrimSpace(tok)
	// Strip type suffix (`L`, `l`, `t` for byte, `s` for short)
	if len(tok) > 1 {
		last := tok[len(tok)-1]
		if last == 'L' || last == 'l' || last == 't' || last == 's' {
			tok = tok[:len(tok)-1]
		}
	}
	if strings.HasPrefix(tok, "-0x") || strings.HasPrefix(tok, "-0X") {
		if u, err := strconv.ParseUint(tok[3:], 16, 64); err == nil {
			return -int64(u)
		}
	}
	if strings.HasPrefix(tok, "0x") || strings.HasPrefix(tok, "0X") {
		if u, err := strconv.ParseUint(tok[2:], 16, 64); err == nil {
			return int64(u)
		}
	}
	if v, err := strconv.ParseInt(tok, 0, 64); err == nil {
		return v
	}
	if u, err := strconv.ParseUint(tok, 0, 64); err == nil {
		return int64(u)
	}
	return 0
}

// unquoteSmaliString decodes a Smali `"..."` string literal.
func unquoteSmaliString(tok string) string {
	tok = strings.TrimSpace(tok)
	if len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"' {
		if u, err := strconv.Unquote(tok); err == nil {
			return u
		}
		return tok[1 : len(tok)-1]
	}
	return tok
}
