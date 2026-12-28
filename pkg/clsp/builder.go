package clsp

import (
	"bufio"
	"encoding/binary"
	"io"
	"sort"
	"strings"
)

// ClspClassInput describes one class to encode into a JADX v6 .jcst classpath set.
type ClspClassInput struct {
	Name        string   // dotted Java name, e.g. "java.lang.String"
	AccessFlags uint32   // JVM access flags
	SuperName   string   // dotted Java name (empty for java.lang.Object)
	Interfaces  []string // dotted Java names
	Methods     []ClspMethodInput
}

// ClspMethodInput describes one method entry inside a .jcst classpath set.
type ClspMethodInput struct {
	Name        string
	ParamDescs  []string // JVM descriptors, e.g. "I", "Ljava/lang/String;", "[B"
	ReturnDesc  string   // JVM descriptor, e.g. "V", "Ljava/lang/String;"
	AccessFlags uint32
}

// BuildFromInputs writes a spec-compliant JADX v6 .jcst classpath archive to w.
// The output is readable by both jadx-go's pkg/clsp.Load and legacy Java jadx-core ClsSet.
func BuildFromInputs(w io.Writer, apiLevel, fullAPILevel int, classes []ClspClassInput) error {
	// Deduplicate and sort deterministically by class name
	seen := make(map[string]bool, len(classes))
	dedup := make([]ClspClassInput, 0, len(classes))
	for _, c := range classes {
		if c.Name == "" || len(c.Name) > 255 || seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		dedup = append(dedup, c)
	}
	sort.Slice(dedup, func(i, j int) bool {
		return dedup[i].Name < dedup[j].Name
	})

	idMap := make(map[string]int32, len(dedup))
	for i, c := range dedup {
		idMap[c.Name] = int32(i)
	}

	bw := bufio.NewWriterSize(w, 32*1024)
	if _, err := bw.WriteString(jcstMagic); err != nil {
		return err
	}
	if err := bw.WriteByte(jcstVersion); err != nil {
		return err
	}
	if err := binary.Write(bw, binary.BigEndian, int32(apiLevel)); err != nil {
		return err
	}
	if err := binary.Write(bw, binary.BigEndian, int32(fullAPILevel)); err != nil {
		return err
	}
	if err := binary.Write(bw, binary.BigEndian, int32(len(dedup))); err != nil {
		return err
	}

	// Pass 1: class headers
	for _, c := range dedup {
		if err := binary.Write(bw, binary.BigEndian, int32(c.AccessFlags)); err != nil {
			return err
		}
		if err := bw.WriteByte(0); err != nil { // ClspClassSource ordinal (0 = CORE)
			return err
		}
		if err := writeU8String(bw, c.Name); err != nil {
			return err
		}
	}

	// Pass 2: parents, class type parameters, methods
	for _, c := range dedup {
		if err := writeParents(bw, c, idMap); err != nil {
			return err
		}
		// Class type parameters (empty list)
		if err := bw.WriteByte(0); err != nil {
			return err
		}

		// Filter out private (0x02), synthetic (0x1000), bridge (0x40), and oversized names
		methods := make([]ClspMethodInput, 0, len(c.Methods))
		for _, m := range c.Methods {
			if m.Name == "" || len(m.Name) > 255 || len(m.ParamDescs) > 255 {
				continue
			}
			if m.AccessFlags&(0x0002|0x1000|0x0040) != 0 {
				continue
			}
			methods = append(methods, m)
		}
		if len(methods) > 32767 {
			methods = methods[:32767]
		}
		sort.Slice(methods, func(i, j int) bool {
			if methods[i].Name != methods[j].Name {
				return methods[i].Name < methods[j].Name
			}
			return len(methods[i].ParamDescs) < len(methods[j].ParamDescs)
		})

		if err := binary.Write(bw, binary.BigEndian, int16(len(methods))); err != nil {
			return err
		}
		for _, m := range methods {
			if err := writeU8String(bw, m.Name); err != nil {
				return err
			}
			// argTypes
			if err := writeDescList(bw, m.ParamDescs, idMap); err != nil {
				return err
			}
			// retType
			if err := writeDescType(bw, m.ReturnDesc, idMap); err != nil {
				return err
			}
			// genericArgTypes (empty)
			if err := bw.WriteByte(0); err != nil {
				return err
			}
			// genericRetType (null)
			if err := bw.WriteByte(0xff); err != nil {
				return err
			}
			// typeParameters (empty)
			if err := bw.WriteByte(0); err != nil {
				return err
			}
			if err := binary.Write(bw, binary.BigEndian, int32(m.AccessFlags)); err != nil {
				return err
			}
			// throws (empty)
			if err := bw.WriteByte(0); err != nil {
				return err
			}
		}
	}
	return bw.Flush()
}

func writeU8String(bw *bufio.Writer, s string) error {
	if len(s) > 255 {
		s = s[:255]
	}
	if err := bw.WriteByte(byte(len(s))); err != nil {
		return err
	}
	_, err := bw.WriteString(s)
	return err
}

func writeParents(bw *bufio.Writer, c ClspClassInput, idMap map[string]int32) error {
	if c.SuperName == "" {
		return bw.WriteByte(0) // java.lang.Object
	}
	if len(c.Interfaces) == 0 && c.SuperName == "java.lang.Object" {
		return bw.WriteByte(0xfe) // -2 sentinel for OBJECT_ARGTYPE_ARRAY
	}
	var parentIDs []int32
	if id, ok := idMap[c.SuperName]; ok {
		parentIDs = append(parentIDs, id)
	}
	for _, ifc := range c.Interfaces {
		if id, ok := idMap[ifc]; ok {
			parentIDs = append(parentIDs, id)
		}
	}
	if len(parentIDs) > 127 {
		parentIDs = parentIDs[:127]
	}
	if err := bw.WriteByte(byte(len(parentIDs))); err != nil {
		return err
	}
	for _, id := range parentIDs {
		if err := bw.WriteByte(typeObject); err != nil {
			return err
		}
		if err := binary.Write(bw, binary.BigEndian, id); err != nil {
			return err
		}
	}
	return nil
}

func writeDescList(bw *bufio.Writer, descs []string, idMap map[string]int32) error {
	if err := bw.WriteByte(byte(len(descs))); err != nil {
		return err
	}
	for _, d := range descs {
		if err := writeDescType(bw, d, idMap); err != nil {
			return err
		}
	}
	return nil
}

func writeDescType(bw *bufio.Writer, desc string, idMap map[string]int32) error {
	if desc == "" {
		return bw.WriteByte(0xff)
	}
	if desc[0] == '[' {
		if err := bw.WriteByte(typeArray); err != nil {
			return err
		}
		return writeDescType(bw, desc[1:], idMap)
	}
	if len(desc) == 1 {
		if err := bw.WriteByte(typePrimitive); err != nil {
			return err
		}
		return bw.WriteByte(desc[0])
	}
	if desc[0] == 'L' && desc[len(desc)-1] == ';' {
		name := strings.ReplaceAll(desc[1:len(desc)-1], "/", ".")
		if id, ok := idMap[name]; ok {
			if err := bw.WriteByte(typeObject); err != nil {
				return err
			}
			return binary.Write(bw, binary.BigEndian, id)
		}
	}
	// Unknown external class reference encoded safely as null ArgType (-1)
	return bw.WriteByte(0xff)
}
