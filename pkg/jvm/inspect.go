package jvm

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
	"github.com/skylot/jadx/jadx-go/pkg/security"
)

// ListClassesInTarget returns all dotted Java class names in a .class, .jar, or .aar target.
// Nested AAR JARs are streamed via a temp file to avoid allocating large slices in heap.
func ListClassesInTarget(targetPath string) ([]string, error) {
	lower := strings.ToLower(targetPath)
	if strings.HasSuffix(lower, ".class") {
		data, err := os.ReadFile(targetPath)
		if err != nil {
			return nil, err
		}
		cf, err := ParseClassFile(data)
		if err != nil {
			return nil, err
		}
		return []string{strings.ReplaceAll(cf.ThisClass, "/", ".")}, nil
	}
	if strings.HasSuffix(lower, ".jar") {
		zr, err := zip.OpenReader(targetPath)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		if err := security.ValidateZipReader(&zr.Reader); err != nil {
			return nil, err
		}
		var out []string
		for _, zf := range zr.File {
			if !zf.FileInfo().IsDir() && strings.HasSuffix(zf.Name, ".class") {
				out = append(out, strings.ReplaceAll(strings.TrimSuffix(zf.Name, ".class"), "/", "."))
			}
		}
		sort.Strings(out)
		return out, nil
	}
	if strings.HasSuffix(lower, ".aar") {
		var out []string
		err := forEachAARJar(targetPath, func(innerZR *zip.Reader) error {
			for _, zf := range innerZR.File {
				if !zf.FileInfo().IsDir() && strings.HasSuffix(zf.Name, ".class") {
					out = append(out, strings.ReplaceAll(strings.TrimSuffix(zf.Name, ".class"), "/", "."))
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(out)
		return out, nil
	}
	return nil, fmt.Errorf("unsupported JVM target: %s", targetPath)
}

// LoadClassFromTarget locates and parses ONLY the requested class from a .class, .jar, or .aar target.
func LoadClassFromTarget(targetPath, classQuery string, maxResBytes int64) (*ClassFile, error) {
	if maxResBytes <= 0 {
		maxResBytes = security.MaxInMemoryResourceBytes()
	}
	nq := normalizeJVMClassQuery(classQuery)
	lnq := strings.ToLower(nq)

	lower := strings.ToLower(targetPath)
	if strings.HasSuffix(lower, ".class") {
		data, err := os.ReadFile(targetPath)
		if err != nil {
			return nil, err
		}
		cf, err := ParseClassFile(data)
		if err != nil {
			return nil, err
		}
		clsName := strings.ReplaceAll(cf.ThisClass, "/", ".")
		if nq != "" && clsName != nq && !strings.HasSuffix(clsName, "."+nq) && strings.ToLower(clsName) != lnq {
			return nil, fmt.Errorf("class %q not found in %s (contains %s)", classQuery, filepath.Base(targetPath), clsName)
		}
		return cf, nil
	}

	findInZip := func(zr *zip.Reader) (*zip.File, error) {
		if err := security.ValidateZipReader(zr); err != nil {
			return nil, err
		}
		var fallback *zip.File
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() || !strings.HasSuffix(zf.Name, ".class") {
				continue
			}
			clsName := strings.ReplaceAll(strings.TrimSuffix(zf.Name, ".class"), "/", ".")
			if clsName == nq {
				return zf, nil
			}
			if fallback == nil && (strings.HasSuffix(clsName, "."+nq) || strings.ToLower(clsName) == lnq) {
				fallback = zf
			}
		}
		return fallback, nil
	}

	if strings.HasSuffix(lower, ".jar") {
		zr, err := zip.OpenReader(targetPath)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		zf, err := findInZip(&zr.Reader)
		if err != nil {
			return nil, err
		}
		if zf == nil {
			return nil, fmt.Errorf("class not found in JAR: %s", classQuery)
		}
		data, _, err := security.ReadBoundedZipEntry(zf, maxResBytes)
		if err != nil {
			return nil, err
		}
		return ParseClassFile(data)
	}

	if strings.HasSuffix(lower, ".aar") {
		var matched *ClassFile
		err := forEachAARJar(targetPath, func(innerZR *zip.Reader) error {
			if matched != nil {
				return nil
			}
			zf, err := findInZip(innerZR)
			if err != nil || zf == nil {
				return err
			}
			data, _, err := security.ReadBoundedZipEntry(zf, maxResBytes)
			if err != nil {
				return err
			}
			cf, err := ParseClassFile(data)
			if err != nil {
				return err
			}
			matched = cf
			return nil
		})
		if err != nil {
			return nil, err
		}
		if matched == nil {
			return nil, fmt.Errorf("class not found in AAR: %s", classQuery)
		}
		return matched, nil
	}

	return nil, fmt.Errorf("unsupported JVM target: %s", targetPath)
}

// ToExternalClassFiltered converts a parsed ClassFile into ir.ExternalClass, lowering
// ONLY methods accepted by keepMethod (or all methods when keepMethod is nil).
func (cf *ClassFile) ToExternalClassFiltered(graph *clsp.Graph, keepMethod func(m *MethodInfo) bool) *ir.ExternalClass {
	if keepMethod == nil {
		return cf.ToExternalClass(graph)
	}
	ext := &ir.ExternalClass{
		Descriptor:  internalToDesc(cf.ThisClass),
		SuperDesc:   internalToDesc(cf.SuperClass),
		AccessFlags: uint32(cf.AccessFlags),
		Signature:   cf.Signature,
		Fields:      make([]ir.ExternalField, len(cf.Fields)),
	}
	for _, ifc := range cf.Interfaces {
		ext.Interfaces = append(ext.Interfaces, internalToDesc(ifc))
	}
	for i, f := range cf.Fields {
		ext.Fields[i] = ir.ExternalField{
			Name:        f.Name,
			TypeDesc:    f.Desc,
			AccessFlags: uint32(f.AccessFlags),
			Signature:   f.Signature,
			InitExpr:    cf.formatConstValue(f.ConstIdx, f.Desc),
		}
	}
	for i := range cf.Methods {
		if keepMethod(&cf.Methods[i]) {
			ext.Methods = append(ext.Methods, cf.lowerMethod(&cf.Methods[i], graph))
		}
	}
	return ext
}

// ParseMethodDescriptor exposes JVM method descriptor parsing (`(Ljava/lang/String;I)V`) for callers.
func ParseMethodDescriptor(desc string) ([]string, string) {
	return parseMethodDesc(desc)
}

func normalizeJVMClassQuery(q string) string {
	q = strings.TrimSpace(q)
	q = strings.TrimPrefix(q, "L")
	q = strings.TrimSuffix(q, ";")
	q = strings.TrimSuffix(q, ".class")
	q = strings.TrimSuffix(q, ".java")
	return strings.ReplaceAll(q, "/", ".")
}

func forEachAARJar(aarPath string, fn func(innerZR *zip.Reader) error) error {
	zr, err := zip.OpenReader(aarPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	if err := security.ValidateZipReader(&zr.Reader); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "jadx-go-aar-inspect-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	copyBuf := make([]byte, 32*1024)
	for idx, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Name != "classes.jar" && !(strings.HasPrefix(zf.Name, "libs/") && strings.HasSuffix(zf.Name, ".jar")) {
			continue
		}
		tmpJar := filepath.Join(tmpDir, fmt.Sprintf("inner_%d.jar", idx))
		rc, err := security.OpenSafeZipFile(zf, security.DefaultMaxSingleEntryBytes)
		if err != nil {
			return fmt.Errorf("opening %s: %w", zf.Name, err)
		}
		outF, err := os.Create(tmpJar)
		if err != nil {
			_ = rc.Close()
			return err
		}
		nBytes, copyErr := io.CopyBuffer(outF, rc, copyBuf)
		_ = rc.Close()
		closeErr := outF.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(tmpJar)
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		}
		jf, err := os.Open(tmpJar)
		if err != nil {
			_ = os.Remove(tmpJar)
			return err
		}
		innerZR, err := zip.NewReader(jf, nBytes)
		if err != nil {
			_ = jf.Close()
			_ = os.Remove(tmpJar)
			return fmt.Errorf("invalid nested jar %s: %w", zf.Name, err)
		}
		callErr := fn(innerZR)
		_ = jf.Close()
		_ = os.Remove(tmpJar)
		if callErr != nil {
			return callErr
		}
	}
	return nil
}
