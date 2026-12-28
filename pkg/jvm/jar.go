package jvm

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/ir"
	"github.com/skylot/jadx/jadx-go/pkg/security"
)

// EntryError records a failed class, nested JAR, or resource entry inside a JVM archive.
type EntryError struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Stats reports counts and diagnostics for JVM .class / .jar / .aar decompilation.
type Stats struct {
	Classes        int          `json:"classes"`
	Resources      int          `json:"resources"`
	SkippedEntries int          `json:"skipped_entries"`
	Failed         []EntryError `json:"failed,omitempty"`
	BytesOut       int64        `json:"bytes_out"`
}

// DecompilePath handles a single .class file, a .jar archive, or an Android .aar archive
// (extracting classes.jar, AndroidManifest.xml, and res/ cleanly with low peak RSS).
func DecompilePath(inputPath, outDir string, graph *clsp.Graph) (Stats, error) {
	return DecompilePathWithOptions(inputPath, outDir, DecompileOptions{Clsp: graph})
}

// DecompilePathWithOptions handles .class/.jar/.aar inputs using opts.
func DecompilePathWithOptions(inputPath, outDir string, opts DecompileOptions) (Stats, error) {
	lower := strings.ToLower(inputPath)
	srcOut := opts.OutDirSrc
	if srcOut == "" {
		srcOut = filepath.Join(outDir, "sources")
	}
	resOut := opts.OutDirRes
	if resOut == "" {
		resOut = filepath.Join(outDir, "resources")
	}

	if strings.HasSuffix(lower, ".class") {
		data, err := os.ReadFile(inputPath)
		if err != nil {
			return Stats{}, err
		}
		clsDesc, code, err := DecompileClassWithOptions(data, opts)
		if err != nil {
			return Stats{}, err
		}
		relPath := security.SanitizeRelPath(ir.ClassDescToFilePath(clsDesc))
		dest, err := security.SafeJoin(srcOut, relPath)
		if err != nil {
			return Stats{}, err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return Stats{}, err
		}
		if err := os.WriteFile(dest, code, 0o644); err != nil {
			return Stats{}, err
		}
		return Stats{Classes: 1, BytesOut: int64(len(code))}, nil
	}

	if strings.HasSuffix(lower, ".jar") {
		return decompileJarFile(inputPath, srcOut, opts)
	}

	if strings.HasSuffix(lower, ".aar") {
		return decompileAARFile(inputPath, srcOut, resOut, opts)
	}

	return Stats{}, fmt.Errorf("unsupported JVM input: %s", inputPath)
}

func decompileJarFile(jarPath, srcOut string, opts DecompileOptions) (Stats, error) {
	zr, err := zip.OpenReader(jarPath)
	if err != nil {
		return Stats{}, err
	}
	defer zr.Close()
	if err := security.ValidateZipReader(&zr.Reader); err != nil {
		return Stats{}, err
	}
	st, err := decompileJarReader(&zr.Reader, "", srcOut, opts)
	if err != nil {
		return st, err
	}
	if len(st.Failed) > 0 && !opts.BestEffort {
		return st, fmt.Errorf("%d class entry failure(s), first: %s (%s)", len(st.Failed), st.Failed[0].Entry, st.Failed[0].Reason)
	}
	if st.Classes == 0 {
		if len(st.Failed) > 0 {
			return st, fmt.Errorf("no usable .class entries (%d failed, first: %s: %s)", len(st.Failed), st.Failed[0].Entry, st.Failed[0].Reason)
		}
		return st, fmt.Errorf("no .class entries found in %s", jarPath)
	}
	return st, nil
}

func decompileJarReader(zr *zip.Reader, entryPrefix, srcOut string, opts DecompileOptions) (Stats, error) {
	if err := security.ValidateZipReader(zr); err != nil {
		return Stats{}, err
	}
	maxRes := opts.MaxResBytes
	if maxRes <= 0 {
		maxRes = security.MaxInMemoryResourceBytes()
	}
	var stats Stats
	recordFail := func(name string, err error) {
		if entryPrefix != "" {
			name = entryPrefix + "!" + name
		}
		stats.Failed = append(stats.Failed, EntryError{Entry: name, Reason: err.Error()})
	}

	for _, zf := range zr.File {
		if zf.FileInfo().IsDir() || !strings.HasSuffix(zf.Name, ".class") {
			continue
		}
		data, _, err := security.ReadBoundedZipEntry(zf, maxRes)
		if err != nil {
			recordFail(zf.Name, err)
			if !opts.BestEffort {
				return stats, fmt.Errorf("reading %s: %w", zf.Name, err)
			}
			continue
		}
		clsDesc, code, err := DecompileClassWithOptions(data, opts)
		if err != nil {
			recordFail(zf.Name, err)
			if !opts.BestEffort {
				return stats, fmt.Errorf("decompiling %s: %w", zf.Name, err)
			}
			continue
		}
		relPath := security.SanitizeRelPath(ir.ClassDescToFilePath(clsDesc))
		dest, err := security.SafeJoin(srcOut, relPath)
		if err != nil {
			recordFail(zf.Name, err)
			if !opts.BestEffort {
				return stats, fmt.Errorf("unsafe output path for %s: %w", zf.Name, err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			recordFail(zf.Name, err)
			return stats, err
		}
		if err := os.WriteFile(dest, code, 0o644); err != nil {
			recordFail(zf.Name, err)
			return stats, err
		}
		stats.Classes++
		stats.BytesOut += int64(len(code))
	}
	return stats, nil
}

func decompileAARFile(aarPath, srcOut, resOut string, opts DecompileOptions) (Stats, error) {
	zr, err := zip.OpenReader(aarPath)
	if err != nil {
		return Stats{}, err
	}
	defer zr.Close()
	if err := security.ValidateZipReader(&zr.Reader); err != nil {
		return Stats{}, err
	}

	tmpDir, err := os.MkdirTemp("", "jadx-go-aar-*")
	if err != nil {
		return Stats{}, err
	}
	defer os.RemoveAll(tmpDir)

	copyBuf := make([]byte, 32*1024)
	var stats Stats
	recordFail := func(entry string, err error) {
		stats.Failed = append(stats.Failed, EntryError{Entry: entry, Reason: err.Error()})
	}

	for idx, zf := range zr.File {
		if zf.FileInfo().IsDir() {
			continue
		}
		if zf.Name == "classes.jar" || (strings.HasPrefix(zf.Name, "libs/") && strings.HasSuffix(zf.Name, ".jar")) {
			// Stream nested JAR to a temp file so large AARs never allocate a multi-hundred-MiB slice!
			tmpJar := filepath.Join(tmpDir, fmt.Sprintf("inner_%d_%s", idx, security.SanitizeRelPath(filepath.Base(zf.Name))))
			rc, err := security.OpenSafeZipFile(zf, security.DefaultMaxSingleEntryBytes)
			if err != nil {
				recordFail(zf.Name, err)
				if !opts.BestEffort {
					return stats, fmt.Errorf("opening nested jar %s: %w", zf.Name, err)
				}
				continue
			}
			outF, err := os.Create(tmpJar)
			if err != nil {
				_ = rc.Close()
				recordFail(zf.Name, err)
				return stats, err
			}
			nBytes, copyErr := io.CopyBuffer(outF, rc, copyBuf)
			_ = rc.Close()
			closeErr := outF.Close()
			if copyErr != nil || closeErr != nil {
				_ = os.Remove(tmpJar)
				e := copyErr
				if e == nil {
					e = closeErr
				}
				recordFail(zf.Name, e)
				if !opts.BestEffort {
					return stats, fmt.Errorf("extracting nested jar %s: %w", zf.Name, e)
				}
				continue
			}
			jarFile, err := os.Open(tmpJar)
			if err != nil {
				_ = os.Remove(tmpJar)
				recordFail(zf.Name, err)
				return stats, err
			}
			innerZR, err := zip.NewReader(jarFile, nBytes)
			if err != nil {
				_ = jarFile.Close()
				_ = os.Remove(tmpJar)
				recordFail(zf.Name, err)
				if !opts.BestEffort {
					return stats, fmt.Errorf("reading nested jar %s: %w", zf.Name, err)
				}
				continue
			}
			st, err := decompileJarReader(innerZR, zf.Name, srcOut, opts)
			_ = jarFile.Close()
			_ = os.Remove(tmpJar)
			stats.Classes += st.Classes
			stats.BytesOut += st.BytesOut
			stats.Failed = append(stats.Failed, st.Failed...)
			if err != nil && !opts.BestEffort {
				return stats, err
			}
			continue
		}
		// Stream AndroidManifest.xml and res/* out of .aar safely with checked writes
		if zf.Name == "AndroidManifest.xml" || strings.HasPrefix(zf.Name, "res/") {
			dest, err := security.SafeJoin(resOut, security.SanitizeRelPath(zf.Name))
			if err != nil {
				recordFail(zf.Name, err)
				if !opts.BestEffort {
					return stats, fmt.Errorf("unsafe AAR resource path %s: %w", zf.Name, err)
				}
				continue
			}
			rc, err := security.OpenSafeZipFile(zf, security.DefaultMaxSingleEntryBytes)
			if err != nil {
				recordFail(zf.Name, err)
				if !opts.BestEffort {
					return stats, fmt.Errorf("opening AAR resource %s: %w", zf.Name, err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				_ = rc.Close()
				recordFail(zf.Name, err)
				return stats, err
			}
			outF, err := os.Create(dest)
			if err != nil {
				_ = rc.Close()
				recordFail(zf.Name, err)
				return stats, err
			}
			_, copyErr := io.CopyBuffer(outF, rc, copyBuf)
			_ = rc.Close()
			closeErr := outF.Close()
			if copyErr != nil || closeErr != nil {
				_ = os.Remove(dest)
				e := copyErr
				if e == nil {
					e = closeErr
				}
				recordFail(zf.Name, e)
				if !opts.BestEffort {
					return stats, fmt.Errorf("writing AAR resource %s: %w", zf.Name, e)
				}
				continue
			}
			stats.Resources++
		}
	}
	if len(stats.Failed) > 0 && !opts.BestEffort {
		return stats, fmt.Errorf("%d AAR entry failure(s), first: %s (%s)", len(stats.Failed), stats.Failed[0].Entry, stats.Failed[0].Reason)
	}
	if stats.Classes == 0 && stats.Resources == 0 {
		if len(stats.Failed) > 0 {
			return stats, fmt.Errorf("no usable classes or resources in %s (%d failed, first: %s: %s)", aarPath, len(stats.Failed), stats.Failed[0].Entry, stats.Failed[0].Reason)
		}
		return stats, fmt.Errorf("no classes or resources found in %s", aarPath)
	}
	return stats, nil
}
