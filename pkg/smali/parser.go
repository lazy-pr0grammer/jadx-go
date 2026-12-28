package smali

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// ParseFile reads and parses a .smali file from disk.
func ParseFile(path string) (*Class, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Parse(f)
}

// ParseString parses Smali source text from a string.
func ParseString(src string) (*Class, error) {
	return Parse(strings.NewReader(src))
}

// Parse parses a Smali class definition from r.
func Parse(r io.Reader) (*Class, error) {
	sc := bufio.NewScanner(r)
	// Support long lines (e.g. giant const-string or annotation lines)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	cls := &Class{SuperDesc: "Ljava/lang/Object;"}
	var curMth *Method
	var curField *Field

	// Annotation state (for extracting dalvik.annotation.Signature & Throws)
	inAnn := false
	annTarget := "" // "class", "field", "method"
	annType := ""
	var annStrings []string

	// Payload states inside a method
	inPacked := false
	inSparse := false
	inArray := false
	payloadLabel := ""
	var packedCur PackedSwitch
	var sparseCur []SparseEntry
	var arrayWidth uint16
	var arrayVals []int64
	var pendingLabels []string

	for sc.Scan() {
		line := stripComment(sc.Text())
		if line == "" {
			continue
		}

		// Handle multi-line .annotation blocks
		if inAnn {
			if line == ".end annotation" {
				if annType == "Ldalvik/annotation/Signature;" && len(annStrings) > 0 {
					joined := strings.Join(annStrings, "")
					switch annTarget {
					case "class":
						cls.Signature = joined
					case "field":
						if curField != nil {
							curField.Signature = joined
						}
					case "method":
						if curMth != nil {
							curMth.Signature = joined
						}
					}
				} else if annType == "Ldalvik/annotation/Throws;" && curMth != nil {
					curMth.Throws = append(curMth.Throws, annStrings...)
				}
				inAnn = false
				annStrings = nil
				continue
			}
			// Extract quoted string entries (for Signature) or L...; class refs (for Throws)
			if annType == "Ldalvik/annotation/Signature;" {
				collectQuotedStrings(line, &annStrings)
			} else if annType == "Ldalvik/annotation/Throws;" {
				for _, tok := range strings.Fields(strings.TrimRight(line, ",")) {
					tok = strings.Trim(tok, ",{}")
					if strings.HasPrefix(tok, "L") && strings.HasSuffix(tok, ";") {
						annStrings = append(annStrings, tok)
					}
				}
			}
			continue
		}

		// Handle multi-line switch/array payloads inside methods
		if inPacked {
			if line == ".end packed-switch" {
				if curMth != nil && payloadLabel != "" {
					curMth.PackedSwitches[payloadLabel] = packedCur
				}
				inPacked = false
				continue
			}
			if strings.HasPrefix(line, ":") {
				packedCur.Targets = append(packedCur.Targets, strings.Fields(line)[0])
			}
			continue
		}
		if inSparse {
			if line == ".end sparse-switch" {
				if curMth != nil && payloadLabel != "" {
					curMth.SparseSwitches[payloadLabel] = sparseCur
				}
				inSparse = false
				continue
			}
			if arrow := strings.Index(line, "->"); arrow >= 0 {
				k := int32(parseSmaliInt(line[:arrow]))
				tgt := strings.TrimSpace(line[arrow+2:])
				sparseCur = append(sparseCur, SparseEntry{Key: k, Target: tgt})
			}
			continue
		}
		if inArray {
			if line == ".end array-data" {
				if curMth != nil && payloadLabel != "" {
					curMth.ArrayPayloads[payloadLabel] = buildArrayPayload(arrayWidth, arrayVals)
				}
				inArray = false
				continue
			}
			for _, tok := range strings.Fields(line) {
				arrayVals = append(arrayVals, parseSmaliInt(tok))
			}
			continue
		}

		// Top-level directives (outside methods)
		if curMth == nil {
			if strings.HasPrefix(line, ".class ") {
				flags, rest := parseAccessFlags(strings.Fields(line[len(".class "):]))
				cls.AccessFlags = flags
				if len(rest) > 0 {
					cls.Descriptor = rest[0]
				}
				continue
			}
			if strings.HasPrefix(line, ".super ") {
				cls.SuperDesc = strings.TrimSpace(line[len(".super "):])
				continue
			}
			if strings.HasPrefix(line, ".implements ") {
				cls.Interfaces = append(cls.Interfaces, strings.TrimSpace(line[len(".implements "):]))
				continue
			}
			if strings.HasPrefix(line, ".source ") {
				cls.SourceFile = unquoteSmaliString(line[len(".source "):])
				continue
			}
			if strings.HasPrefix(line, ".field ") {
				f := parseFieldDirective(line[len(".field "):])
				cls.Fields = append(cls.Fields, f)
				curField = &cls.Fields[len(cls.Fields)-1]
				continue
			}
			if line == ".end field" {
				curField = nil
				continue
			}
			if strings.HasPrefix(line, ".annotation ") {
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					inAnn = true
					annType = fields[2]
					annStrings = nil
					if curField != nil {
						annTarget = "field"
					} else {
						annTarget = "class"
					}
				}
				continue
			}
			if strings.HasPrefix(line, ".method ") {
				curField = nil
				m := parseMethodDirective(line[len(".method "):])
				cls.Methods = append(cls.Methods, m)
				curMth = &cls.Methods[len(cls.Methods)-1]
				pendingLabels = nil
				continue
			}
			continue
		}

		// Inside a method body
		if line == ".end method" {
			// Bind any trailing labels to end-of-method index
			for _, lbl := range pendingLabels {
				curMth.Labels[lbl] = len(curMth.Insns)
			}
			pendingLabels = nil
			curMth = nil
			continue
		}
		if strings.HasPrefix(line, ".annotation ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				inAnn = true
				annType = fields[2]
				annTarget = "method"
				annStrings = nil
			}
			continue
		}
		if strings.HasPrefix(line, ".registers ") {
			if n, err := strconv.Atoi(strings.TrimSpace(line[len(".registers "):])); err == nil {
				curMth.HasRegisters = true
				curMth.Registers = n
			}
			continue
		}
		if strings.HasPrefix(line, ".locals ") {
			if n, err := strconv.Atoi(strings.TrimSpace(line[len(".locals "):])); err == nil {
				curMth.HasLocals = true
				curMth.Locals = n
			}
			continue
		}
		if strings.HasPrefix(line, ".param ") {
			parseParamDirective(line[len(".param "):], curMth)
			continue
		}
		if strings.HasPrefix(line, ".local ") {
			parseLocalDirective(line[len(".local "):], curMth)
			continue
		}
		if strings.HasPrefix(line, ".catch ") || strings.HasPrefix(line, ".catchall ") {
			parseCatchDirective(line, curMth)
			continue
		}
		if strings.HasPrefix(line, ".packed-switch ") {
			inPacked = true
			payloadLabel = ""
			if len(pendingLabels) > 0 {
				payloadLabel = pendingLabels[len(pendingLabels)-1]
				pendingLabels = pendingLabels[:len(pendingLabels)-1]
			}
			packedCur = PackedSwitch{
				FirstKey: int32(parseSmaliInt(line[len(".packed-switch "):])),
			}
			continue
		}
		if line == ".sparse-switch" {
			inSparse = true
			payloadLabel = ""
			if len(pendingLabels) > 0 {
				payloadLabel = pendingLabels[len(pendingLabels)-1]
				pendingLabels = pendingLabels[:len(pendingLabels)-1]
			}
			sparseCur = nil
			continue
		}
		if strings.HasPrefix(line, ".array-data ") {
			inArray = true
			payloadLabel = ""
			if len(pendingLabels) > 0 {
				payloadLabel = pendingLabels[len(pendingLabels)-1]
				pendingLabels = pendingLabels[:len(pendingLabels)-1]
			}
			arrayWidth = uint16(parseSmaliInt(line[len(".array-data "):]))
			arrayVals = nil
			continue
		}
		// Skip non-semantic metadata directives
		if strings.HasPrefix(line, ".") {
			continue
		}
		// Label line (`:cond_0`)
		if strings.HasPrefix(line, ":") {
			lbl := strings.Fields(line)[0]
			pendingLabels = append(pendingLabels, lbl)
			continue
		}

		// Instruction line! Bind any pending labels to this instruction index.
		idx := len(curMth.Insns)
		for _, lbl := range pendingLabels {
			curMth.Labels[lbl] = idx
		}
		pendingLabels = nil

		op, operands := splitOpAndOperands(line)
		curMth.Insns = append(curMth.Insns, RawInsn{
			Index:    idx,
			Opcode:   op,
			Operands: operands,
		})
	}

	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cls.Descriptor == "" {
		return nil, fmt.Errorf("missing .class directive in smali input")
	}
	return cls, nil
}

func splitOpAndOperands(line string) (string, string) {
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' || line[i] == '\t' {
			return line[:i], strings.TrimSpace(line[i+1:])
		}
	}
	return line, ""
}

func parseFieldDirective(rest string) Field {
	var initExpr string
	if eq := strings.Index(rest, "="); eq >= 0 {
		initExpr = formatSmaliInitValue(strings.TrimSpace(rest[eq+1:]))
		rest = strings.TrimSpace(rest[:eq])
	}
	flags, rem := parseAccessFlags(strings.Fields(rest))
	f := Field{AccessFlags: flags, InitExpr: initExpr}
	if len(rem) > 0 {
		spec := rem[0]
		if colon := strings.IndexByte(spec, ':'); colon >= 0 {
			f.Name = spec[:colon]
			f.TypeDesc = spec[colon+1:]
		} else {
			f.Name = spec
		}
	}
	return f
}

func formatSmaliInitValue(val string) string {
	if val == "true" || val == "false" || val == "null" {
		return val
	}
	if strings.HasPrefix(val, "\"") {
		return val
	}
	if strings.HasPrefix(val, "'") {
		return val
	}
	if strings.HasSuffix(val, "f") || strings.HasSuffix(val, "d") {
		return val
	}
	if strings.HasSuffix(val, "L") || strings.HasSuffix(val, "l") {
		return strconv.FormatInt(parseSmaliInt(val), 10) + "L"
	}
	return strconv.FormatInt(parseSmaliInt(val), 10)
}

func parseMethodDirective(rest string) Method {
	flags, rem := parseAccessFlags(strings.Fields(rest))
	m := Method{
		AccessFlags:    flags,
		ParamNames:     make(map[int]string),
		Labels:         make(map[string]int),
		PackedSwitches: make(map[string]PackedSwitch),
		SparseSwitches: make(map[string][]SparseEntry),
		ArrayPayloads:  make(map[string]dex.ArrayPayload),
	}
	if len(rem) > 0 {
		m.Name, m.ParamDescs, m.ReturnDesc = parseMethodProto(rem[0])
	}
	return m
}

func parseParamDirective(rest string, m *Method) {
	// Format: `p2, "arg1"`
	parts := splitOperands(rest)
	if len(parts) < 2 {
		return
	}
	regTok := parts[0]
	if strings.HasPrefix(regTok, "p") {
		if idx, err := strconv.Atoi(regTok[1:]); err == nil {
			m.ParamNames[idx] = unquoteSmaliString(parts[1])
		}
	}
}

func parseLocalDirective(rest string, m *Method) {
	// Format: `v0, "colorString":Ljava/lang/String;`
	parts := splitOperands(rest)
	if len(parts) < 2 {
		return
	}
	regTok := parts[0]
	nameType := parts[1]
	colon := strings.IndexByte(nameType, ':')
	if colon < 0 {
		return
	}
	name := unquoteSmaliString(nameType[:colon])
	typ := strings.TrimSpace(nameType[colon+1:])
	m.LocalHints = append(m.LocalHints, LocalHint{
		RegToken: regTok,
		Name:     name,
		TypeDesc: typ,
		StartIdx: len(m.Insns),
	})
}

func parseCatchDirective(line string, m *Method) {
	// `.catch LEx; {:try_start .. :try_end} :handler`
	// `.catchall {:try_start .. :try_end} :handler`
	lbrace := strings.IndexByte(line, '{')
	rbrace := strings.IndexByte(line, '}')
	if lbrace < 0 || rbrace < lbrace {
		return
	}
	cs := CatchSpec{}
	if strings.HasPrefix(line, ".catch ") {
		cs.TypeDesc = strings.TrimSpace(line[len(".catch "):lbrace])
	}
	inner := line[lbrace+1 : rbrace]
	if dots := strings.Index(inner, ".."); dots >= 0 {
		cs.StartLbl = strings.TrimSpace(inner[:dots])
		cs.EndLbl = strings.TrimSpace(inner[dots+2:])
	}
	cs.HandLbl = strings.TrimSpace(line[rbrace+1:])
	if cs.StartLbl != "" && cs.EndLbl != "" && cs.HandLbl != "" {
		m.Catches = append(m.Catches, cs)
	}
}

func collectQuotedStrings(line string, out *[]string) {
	i := 0
	for i < len(line) {
		if line[i] != '"' {
			i++
			continue
		}
		start := i
		i++
		for i < len(line) {
			if line[i] == '\\' {
				i += 2
				continue
			}
			if line[i] == '"' {
				i++
				*out = append(*out, unquoteSmaliString(line[start:i]))
				break
			}
			i++
		}
	}
}

func buildArrayPayload(width uint16, vals []int64) dex.ArrayPayload {
	if width == 0 {
		width = 4
	}
	raw := make([]byte, len(vals)*int(width))
	for i, v := range vals {
		off := i * int(width)
		switch width {
		case 1:
			raw[off] = byte(v)
		case 2:
			binary.LittleEndian.PutUint16(raw[off:], uint16(v))
		case 4:
			binary.LittleEndian.PutUint32(raw[off:], uint32(v))
		case 8:
			binary.LittleEndian.PutUint64(raw[off:], uint64(v))
		}
	}
	return dex.ArrayPayload{
		ElementWidth: width,
		Size:         uint32(len(vals)),
		Raw:          raw,
	}
}
