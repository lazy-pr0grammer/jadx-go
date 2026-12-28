package ir

import "strings"

// Generic signature parser for JVM/DEX `dalvik.annotation.Signature` strings.
// Spec: JVMS §4.7.9.1 (ClassSignature, MethodSignature, FieldSignature).

type sigParser struct {
	s   string
	pos int
	cg  *ClassCodegen
}

// ClassSig holds parsed generic class header components.
type ClassSig struct {
	TypeParams string // e.g. "<T extends Comparable<T>, K>"
	SuperClass string // e.g. "Base<T>" (empty if Object)
	Interfaces []string
}

// MethodSig holds parsed generic method signature components.
type MethodSig struct {
	TypeParams string   // e.g. "<T, K>"
	Params     []string // formatted Java parameter types
	ReturnType string   // formatted Java return type
}

// ParseClassSignature parses a DEX class Signature annotation.
func (cg *ClassCodegen) ParseClassSignature(sig string) (ClassSig, bool) {
	if sig == "" {
		return ClassSig{}, false
	}
	p := &sigParser{s: sig, cg: cg}
	var res ClassSig
	if p.peek() == '<' {
		res.TypeParams = p.parseFormalTypeParams()
	}
	if p.pos >= len(p.s) {
		return ClassSig{}, false
	}
	sup := p.parseFieldType()
	if sup == "" {
		return ClassSig{}, false
	}
	if sup != "Object" && sup != "java.lang.Object" {
		res.SuperClass = sup
	}
	for p.pos < len(p.s) {
		ifc := p.parseFieldType()
		if ifc == "" {
			break
		}
		res.Interfaces = append(res.Interfaces, ifc)
	}
	return res, true
}

// ParseMethodSignature parses a DEX method Signature annotation.
func (cg *ClassCodegen) ParseMethodSignature(sig string) (MethodSig, bool) {
	if sig == "" {
		return MethodSig{}, false
	}
	p := &sigParser{s: sig, cg: cg}
	var res MethodSig
	if p.peek() == '<' {
		res.TypeParams = p.parseFormalTypeParams()
	}
	if p.peek() != '(' {
		return MethodSig{}, false
	}
	p.pos++ // skip '('
	for p.pos < len(p.s) && p.peek() != ')' {
		pt := p.parseJavaType()
		if pt == "" {
			return MethodSig{}, false
		}
		res.Params = append(res.Params, pt)
	}
	if p.peek() != ')' {
		return MethodSig{}, false
	}
	p.pos++ // skip ')'
	if p.peek() == 'V' {
		p.pos++
		res.ReturnType = "void"
	} else {
		ret := p.parseJavaType()
		if ret == "" {
			return MethodSig{}, false
		}
		res.ReturnType = ret
	}
	return res, true
}

// ParseFieldSignature parses a DEX field Signature annotation.
func (cg *ClassCodegen) ParseFieldSignature(sig string) (string, bool) {
	if sig == "" {
		return "", false
	}
	p := &sigParser{s: sig, cg: cg}
	t := p.parseJavaType()
	if t == "" {
		return "", false
	}
	return t, true
}

func (p *sigParser) peek() byte {
	if p.pos >= len(p.s) {
		return 0
	}
	return p.s[p.pos]
}

func (p *sigParser) parseFormalTypeParams() string {
	if p.peek() != '<' {
		return ""
	}
	p.pos++ // skip '<'
	var sb strings.Builder
	sb.WriteByte('<')
	first := true
	for p.pos < len(p.s) && p.peek() != '>' {
		if !first {
			sb.WriteString(", ")
		}
		first = false
		colon := strings.IndexByte(p.s[p.pos:], ':')
		if colon < 0 {
			break
		}
		name := p.s[p.pos : p.pos+colon]
		p.pos += colon
		sb.WriteString(name)

		var bounds []string
		// ClassBound (optional after first ':')
		if p.peek() == ':' {
			p.pos++
			if p.peek() != ':' && p.peek() != '>' && p.pos < len(p.s) {
				b := p.parseFieldType()
				if b != "" && b != "Object" && b != "java.lang.Object" {
					bounds = append(bounds, b)
				}
			}
		}
		// InterfaceBounds (zero or more ':FieldType')
		for p.peek() == ':' {
			p.pos++
			b := p.parseFieldType()
			if b != "" {
				bounds = append(bounds, b)
			}
		}
		if len(bounds) > 0 {
			sb.WriteString(" extends ")
			sb.WriteString(strings.Join(bounds, " & "))
		}
	}
	if p.peek() == '>' {
		p.pos++
	}
	sb.WriteByte('>')
	return sb.String()
}

func (p *sigParser) parseJavaType() string {
	switch p.peek() {
	case 'Z':
		p.pos++
		return "boolean"
	case 'B':
		p.pos++
		return "byte"
	case 'C':
		p.pos++
		return "char"
	case 'S':
		p.pos++
		return "short"
	case 'I':
		p.pos++
		return "int"
	case 'J':
		p.pos++
		return "long"
	case 'F':
		p.pos++
		return "float"
	case 'D':
		p.pos++
		return "double"
	case 'V':
		p.pos++
		return "void"
	default:
		return p.parseFieldType()
	}
}

func (p *sigParser) parseFieldType() string {
	switch p.peek() {
	case '[':
		dims := 0
		for p.peek() == '[' {
			p.pos++
			dims++
		}
		elem := p.parseJavaType()
		if elem == "" {
			return ""
		}
		return elem + strings.Repeat("[]", dims)
	case 'T':
		p.pos++ // skip 'T'
		semi := strings.IndexByte(p.s[p.pos:], ';')
		if semi < 0 {
			return ""
		}
		tv := p.s[p.pos : p.pos+semi]
		p.pos += semi + 1
		return tv
	case 'L':
		return p.parseClassType()
	default:
		return ""
	}
}

func (p *sigParser) parseClassType() string {
	if p.peek() != 'L' {
		return ""
	}
	p.pos++ // skip 'L'
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == ';' || c == '<' || c == '.' {
			break
		}
		p.pos++
	}
	rawName := p.s[start:p.pos]
	javaName := strings.ReplaceAll(rawName, "/", ".")
	var sb strings.Builder
	sb.WriteString(p.cg.shortenClassName(javaName))

	if p.peek() == '<' {
		sb.WriteString(p.parseTypeArgs())
	}
	// Handle inner class suffixes: `.Inner<...>`
	for p.peek() == '.' {
		p.pos++
		sb.WriteByte('.')
		iStart := p.pos
		for p.pos < len(p.s) {
			c := p.s[p.pos]
			if c == ';' || c == '<' || c == '.' {
				break
			}
			p.pos++
		}
		sb.WriteString(p.s[iStart:p.pos])
		if p.peek() == '<' {
			sb.WriteString(p.parseTypeArgs())
		}
	}
	if p.peek() == ';' {
		p.pos++
	}
	return sb.String()
}

func (p *sigParser) parseTypeArgs() string {
	if p.peek() != '<' {
		return ""
	}
	p.pos++ // skip '<'
	var sb strings.Builder
	sb.WriteByte('<')
	first := true
	for p.pos < len(p.s) && p.peek() != '>' {
		if !first {
			sb.WriteString(", ")
		}
		first = false
		switch p.peek() {
		case '*':
			p.pos++
			sb.WriteByte('?')
		case '+':
			p.pos++
			sb.WriteString("? extends ")
			sb.WriteString(p.parseFieldType())
		case '-':
			p.pos++
			sb.WriteString("? super ")
			sb.WriteString(p.parseFieldType())
		default:
			sb.WriteString(p.parseFieldType())
		}
	}
	if p.peek() == '>' {
		p.pos++
	}
	sb.WriteByte('>')
	return sb.String()
}
