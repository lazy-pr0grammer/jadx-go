package jvm

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
)

// BuildCLSTFromJars scans .jar, .jmod, .class files or directories (e.g. Android SDK android.jar)
// and writes a JADX v6 .jcst classpath archive readable by both jadx-go and legacy jadx-core.
func BuildCLSTFromJars(outPath string, apiLevel, fullAPILevel int, inputs []string) (int, error) {
	var classes []clsp.ClspClassInput
	for _, in := range inputs {
		fi, err := os.Stat(in)
		if err != nil {
			return 0, err
		}
		if fi.IsDir() {
			err = filepath.WalkDir(in, func(p string, d os.DirEntry, werr error) error {
				if werr != nil || d.IsDir() {
					return nil
				}
				lp := strings.ToLower(p)
				if strings.HasSuffix(lp, ".class") {
					if data, rerr := os.ReadFile(p); rerr == nil {
						if ci, ok := parseClassForCLSP(data); ok {
							classes = append(classes, ci)
						}
					}
				} else if strings.HasSuffix(lp, ".jar") || strings.HasSuffix(lp, ".jmod") {
					cs, _ := readClassesFromJar(p)
					classes = append(classes, cs...)
				}
				return nil
			})
			if err != nil {
				return 0, err
			}
			continue
		}
		lp := strings.ToLower(in)
		switch {
		case strings.HasSuffix(lp, ".class"):
			data, err := os.ReadFile(in)
			if err != nil {
				return 0, err
			}
			if ci, ok := parseClassForCLSP(data); ok {
				classes = append(classes, ci)
			}
		case strings.HasSuffix(lp, ".jar"), strings.HasSuffix(lp, ".jmod"):
			cs, err := readClassesFromJar(in)
			if err != nil {
				return 0, err
			}
			classes = append(classes, cs...)
		default:
			return 0, fmt.Errorf("unsupported classpath input %s (expected .jar, .jmod, .class, or dir)", in)
		}
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return 0, err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	if err := clsp.BuildFromInputs(f, apiLevel, fullAPILevel, classes); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	return len(classes), nil
}

func readClassesFromJar(path string) ([]clsp.ClspClassInput, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	var out []clsp.ClspClassInput
	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || !strings.HasSuffix(zf.Name, ".class") {
			continue
		}
		if strings.HasPrefix(zf.Name, "META-INF/") || strings.HasSuffix(zf.Name, "module-info.class") {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		data, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			continue
		}
		if ci, ok := parseClassForCLSP(data); ok {
			out = append(out, ci)
		}
	}
	return out, nil
}

func parseClassForCLSP(data []byte) (clsp.ClspClassInput, bool) {
	cf, err := ParseClassFile(data)
	if err != nil || cf.ThisClass == "" {
		return clsp.ClspClassInput{}, false
	}
	ci := clsp.ClspClassInput{
		Name:        strings.ReplaceAll(cf.ThisClass, "/", "."),
		AccessFlags: uint32(cf.AccessFlags),
		SuperName:   strings.ReplaceAll(cf.SuperClass, "/", "."),
	}
	for _, ifc := range cf.Interfaces {
		ci.Interfaces = append(ci.Interfaces, strings.ReplaceAll(ifc, "/", "."))
	}
	for _, m := range cf.Methods {
		params, ret := splitJVMDesc(m.Desc)
		ci.Methods = append(ci.Methods, clsp.ClspMethodInput{
			Name:        m.Name,
			ParamDescs:  params,
			ReturnDesc:  ret,
			AccessFlags: uint32(m.AccessFlags),
		})
	}
	return ci, true
}

func splitJVMDesc(desc string) ([]string, string) {
	if len(desc) < 3 || desc[0] != '(' {
		return nil, "V"
	}
	var params []string
	i := 1
	for i < len(desc) && desc[i] != ')' {
		start := i
		for i < len(desc) && desc[i] == '[' {
			i++
		}
		if i < len(desc) && desc[i] == 'L' {
			semi := strings.IndexByte(desc[i:], ';')
			if semi < 0 {
				break
			}
			i += semi + 1
		} else if i < len(desc) {
			i++
		}
		params = append(params, desc[start:i])
	}
	if i < len(desc) && desc[i] == ')' {
		return params, desc[i+1:]
	}
	return params, "V"
}
