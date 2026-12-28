package smali

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
)

// ClassEntry maps a Java class name to its .smali file path.
type ClassEntry struct {
	ClassName string
	Desc      string
	FilePath  string
}

// ListClassesInTarget scans a single .smali file or directory and returns all class entries.
func ListClassesInTarget(targetPath string) ([]ClassEntry, error) {
	fi, err := os.Stat(targetPath)
	if err != nil {
		return nil, err
	}
	var files []string
	if fi.IsDir() {
		err = filepath.WalkDir(targetPath, func(p string, d os.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".smali") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else {
		files = []string{targetPath}
	}

	entries := make([]ClassEntry, 0, len(files))
	for _, f := range files {
		desc, err := peekSmaliClassDescriptor(f)
		if err != nil || desc == "" {
			continue
		}
		entries = append(entries, ClassEntry{
			ClassName: dex.DescriptorToJava(desc),
			Desc:      desc,
			FilePath:  f,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ClassName < entries[j].ClassName
	})
	return entries, nil
}

// LoadClassFromTarget locates and parses ONLY the matching .smali file in targetPath.
func LoadClassFromTarget(targetPath, classQuery string) (*Class, error) {
	fi, err := os.Stat(targetPath)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return ParseFile(targetPath)
	}
	entries, err := ListClassesInTarget(targetPath)
	if err != nil {
		return nil, err
	}
	nq := strings.TrimSpace(classQuery)
	nq = strings.TrimPrefix(nq, "L")
	nq = strings.TrimSuffix(nq, ";")
	nq = strings.TrimSuffix(nq, ".java")
	nq = strings.TrimSuffix(nq, ".smali")
	nq = strings.ReplaceAll(nq, "/", ".")
	lnq := strings.ToLower(nq)

	var fallback *ClassEntry
	for i := range entries {
		e := &entries[i]
		if e.ClassName == nq {
			return ParseFile(e.FilePath)
		}
		if fallback == nil && (strings.HasSuffix(e.ClassName, "."+nq) || strings.ToLower(e.ClassName) == lnq) {
			fallback = e
		}
	}
	if fallback != nil {
		return ParseFile(fallback.FilePath)
	}
	return nil, fmt.Errorf("class not found in Smali target: %s", classQuery)
}

// ToExternalClassFiltered lowers a parsed Smali Class into ir.ExternalClass,
// lowering ONLY methods accepted by keepMethod (or all methods when keepMethod is nil).
func ToExternalClassFiltered(cls *Class, keepMethod func(m *Method) bool) *ir.ExternalClass {
	ext := &ir.ExternalClass{
		Descriptor:  cls.Descriptor,
		SuperDesc:   cls.SuperDesc,
		Interfaces:  cls.Interfaces,
		AccessFlags: cls.AccessFlags,
		Signature:   cls.Signature,
		Fields:      make([]ir.ExternalField, len(cls.Fields)),
	}
	for i, f := range cls.Fields {
		ext.Fields[i] = ir.ExternalField{
			Name:        f.Name,
			TypeDesc:    f.TypeDesc,
			AccessFlags: f.AccessFlags,
			Signature:   f.Signature,
			InitExpr:    f.InitExpr,
		}
	}
	for i := range cls.Methods {
		if keepMethod == nil || keepMethod(&cls.Methods[i]) {
			ext.Methods = append(ext.Methods, lowerMethod(cls, &cls.Methods[i]))
		}
	}
	return ext
}

func peekSmaliClassDescriptor(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for i := 0; i < 64 && sc.Scan(); i++ {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, ".class ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[len(fields)-1], nil
			}
		}
	}
	return "", sc.Err()
}
