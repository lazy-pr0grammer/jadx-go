package dex

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/security"
)

// EntryIssue records a skipped or failed entry encountered while iterating an InputBundle.
type EntryIssue struct {
	Entry  string `json:"entry"`
	Kind   string `json:"kind"` // "skipped" | "failed"
	Reason string `json:"reason"`
}

// BundleReport summarizes DEX entries processed, skipped, and failed in an InputBundle pass.
type BundleReport struct {
	ProcessedDex int          `json:"processed_dex"`
	Skipped      []EntryIssue `json:"skipped,omitempty"`
	Failed       []EntryIssue `json:"failed,omitempty"`
}

// InputBundle represents an opened DEX or multi-DEX APK/ZIP input.
// For APKs, DEX entries are streamed out to temp files and mmapped (or kept
// as bounded slices only for tiny <256KB entries) so opening a 100MB+ APK with
// 10+ classes*.dex files does NOT allocate 100MB of Go heap!
type InputBundle struct {
	Path       string
	IsZip      bool
	BestEffort bool
	zipReader  *zip.ReadCloser
	dexFiles   []*zip.File // DEX entries inside zip (including AAB base/dex/*.dex)
	nestedAPKs []*zip.File // split .apk entries inside .apkm/.apks/.xapk bundles
	standalone *File       // set when input is a single .dex file
	allDex     []*File     // for standalone .dex (including v041 multi-dex)
	tmpDir     string
	lastReport BundleReport
}

// OpenInput opens a .dex, .apk, .jar, or .zip file with minimal heap allocation.
func OpenInput(path string) (*InputBundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var magic [8]byte
	n, _ := io.ReadFull(f, magic[:])
	_ = f.Close()

	// Check DEX magic
	if n >= 8 && string(magic[0:4]) == "dex\n" && magic[7] == 0 {
		files, err := OpenFile(path)
		if err != nil {
			return nil, err
		}
		b := &InputBundle{Path: path, IsZip: false, allDex: files}
		if len(files) > 0 {
			b.standalone = files[0]
		}
		return b, nil
	}

	// Check ZIP/APK/AAB/APKM/APKS/XAPK magic ("PK\x03\x04" or known bundle extensions)
	lowerPath := strings.ToLower(path)
	if (n >= 4 && magic[0] == 'P' && magic[1] == 'K') ||
		strings.HasSuffix(lowerPath, ".apk") ||
		strings.HasSuffix(lowerPath, ".aab") ||
		strings.HasSuffix(lowerPath, ".apkm") ||
		strings.HasSuffix(lowerPath, ".apks") ||
		strings.HasSuffix(lowerPath, ".xapk") ||
		strings.HasSuffix(lowerPath, ".zip") {
		zr, err := zip.OpenReader(path)
		if err != nil {
			return nil, fmt.Errorf("open zip %s: %w", path, err)
		}
		if err := security.ValidateZipReader(&zr.Reader); err != nil {
			_ = zr.Close()
			return nil, fmt.Errorf("open zip %s: %w", path, err)
		}
		var dexEntries []*zip.File
		var nestedAPKs []*zip.File
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			ln := strings.ToLower(zf.Name)
			// Standard APK (classes*.dex) and AAB (base/dex/classes*.dex, */dex/*.dex)
			if strings.HasSuffix(ln, ".dex") {
				dexEntries = append(dexEntries, zf)
			} else if strings.HasSuffix(ln, ".apk") {
				nestedAPKs = append(nestedAPKs, zf)
			}
		}
		sort.Slice(dexEntries, func(i, j int) bool {
			return dexEntries[i].Name < dexEntries[j].Name
		})
		sort.Slice(nestedAPKs, func(i, j int) bool {
			return nestedAPKs[i].Name < nestedAPKs[j].Name
		})
		return &InputBundle{
			Path:       path,
			IsZip:      true,
			zipReader:  zr,
			dexFiles:   dexEntries,
			nestedAPKs: nestedAPKs,
		}, nil
	}

	return nil, fmt.Errorf("unsupported input format: %s", path)
}

// DexCount returns the number of DEX streams available in this bundle.
func (b *InputBundle) DexCount() int {
	if b.IsZip {
		return len(b.dexFiles)
	}
	return len(b.allDex)
}

// HasCodeEntries reports whether this bundle declares any DEX or nested split-APK entries.
func (b *InputBundle) HasCodeEntries() bool {
	if !b.IsZip {
		return len(b.allDex) > 0
	}
	return len(b.dexFiles) > 0 || len(b.nestedAPKs) > 0
}

// LastReport returns the BundleReport from the most recent ForEachDex / ForEachDexReport call.
func (b *InputBundle) LastReport() BundleReport {
	return b.lastReport
}

func isExpectedDexEntryPath(name string) bool {
	norm := strings.ToLower(strings.ReplaceAll(name, "\\", "/"))
	if !strings.HasSuffix(norm, ".dex") {
		return false
	}
	// Top-level classes*.dex (standard APK)
	if !strings.Contains(norm, "/") {
		return strings.HasPrefix(norm, "classes")
	}
	// AAB layout: base/dex/classes*.dex, <feature>/dex/classes*.dex, or dex/*.dex
	parts := strings.Split(norm, "/")
	if len(parts) == 2 && parts[0] == "dex" {
		return true
	}
	if len(parts) == 3 && parts[1] == "dex" && strings.HasPrefix(parts[2], "classes") {
		return true
	}
	return false
}

func zipEntryStartsWithDexMagic(zf *zip.File) bool {
	rc, err := security.OpenSafeZipFile(zf, 16)
	if err != nil {
		return false
	}
	defer rc.Close()
	var hdr [8]byte
	n, _ := io.ReadFull(rc, hdr[:])
	return n >= 8 && string(hdr[0:4]) == "dex\n" && hdr[7] == 0
}

// ForEachDexReport streams each DEX file one at a time, collecting a structured
// BundleReport of processed, skipped, and failed entries.
func (b *InputBundle) ForEachDexReport(fn func(dexIdx int, f *File) error) (BundleReport, error) {
	var report BundleReport
	if !b.IsZip {
		for i, f := range b.allDex {
			report.ProcessedDex++
			if err := fn(i, f); err != nil {
				b.lastReport = report
				return report, err
			}
		}
		b.lastReport = report
		return report, nil
	}

	idx := 0
	for _, zf := range b.dexFiles {
		files, err := b.openZipDex(zf)
		if err != nil {
			if !isExpectedDexEntryPath(zf.Name) && !zipEntryStartsWithDexMagic(zf) {
				report.Skipped = append(report.Skipped, EntryIssue{
					Entry:  zf.Name,
					Kind:   "skipped",
					Reason: err.Error(),
				})
				continue
			}
			report.Failed = append(report.Failed, EntryIssue{
				Entry:  zf.Name,
				Kind:   "failed",
				Reason: err.Error(),
			})
			if !b.BestEffort {
				b.lastReport = report
				return report, fmt.Errorf("corrupt/unreadable DEX entry %q: %w", zf.Name, err)
			}
			continue
		}
		for _, df := range files {
			report.ProcessedDex++
			err = fn(idx, df)
			idx++
			if err != nil {
				for _, f2 := range files {
					_ = f2.Close()
				}
				b.lastReport = report
				return report, err
			}
		}
		for _, f2 := range files {
			_ = f2.Close()
		}
	}

	// Stream nested split .apk files (for .apkm / .apks / .xapk) one at a time to keep RSS flat!
	for _, apkZF := range b.nestedAPKs {
		subRep, err := b.streamNestedAPK(apkZF, func(df *File) error {
			err := fn(idx, df)
			idx++
			return err
		})
		report.ProcessedDex += subRep.ProcessedDex
		report.Skipped = append(report.Skipped, subRep.Skipped...)
		report.Failed = append(report.Failed, subRep.Failed...)
		if err != nil {
			if !b.BestEffort {
				b.lastReport = report
				return report, err
			}
		}
	}

	b.lastReport = report
	if len(report.Failed) > 0 {
		if !b.BestEffort || report.ProcessedDex == 0 {
			return report, fmt.Errorf("%d DEX/split entry failure(s), first: %s (%s)",
				len(report.Failed), report.Failed[0].Entry, report.Failed[0].Reason)
		}
	}
	return report, nil
}

// ForEachDex streams each DEX file one at a time, automatically unmapping and
// removing temporary extracted files after fn returns. This keeps peak RSS
// constant regardless of how many classes*.dex files an APK contains!
func (b *InputBundle) ForEachDex(fn func(dexIdx int, f *File) error) error {
	_, err := b.ForEachDexReport(fn)
	return err
}

func (b *InputBundle) streamNestedAPK(apkZF *zip.File, fn func(df *File) error) (BundleReport, error) {
	var rep BundleReport
	if b.tmpDir == "" {
		td, err := os.MkdirTemp("", "jadx-go-bundle-*")
		if err != nil {
			rep.Failed = append(rep.Failed, EntryIssue{Entry: apkZF.Name, Kind: "failed", Reason: err.Error()})
			return rep, err
		}
		b.tmpDir = td
	}
	tmpAPK := filepath.Join(b.tmpDir, "split_"+security.SanitizeRelPath(filepath.Base(apkZF.Name)))
	rc, err := security.OpenSafeZipFile(apkZF, security.DefaultMaxSingleEntryBytes)
	if err != nil {
		rep.Failed = append(rep.Failed, EntryIssue{Entry: apkZF.Name, Kind: "failed", Reason: err.Error()})
		return rep, fmt.Errorf("nested split %q: %w", apkZF.Name, err)
	}
	out, err := os.Create(tmpAPK)
	if err != nil {
		_ = rc.Close()
		rep.Failed = append(rep.Failed, EntryIssue{Entry: apkZF.Name, Kind: "failed", Reason: err.Error()})
		return rep, err
	}
	buf := make([]byte, 32*1024)
	_, copyErr := io.CopyBuffer(out, rc, buf)
	_ = rc.Close()
	closeErr := out.Close()
	defer os.Remove(tmpAPK)
	if copyErr != nil {
		rep.Failed = append(rep.Failed, EntryIssue{Entry: apkZF.Name, Kind: "failed", Reason: copyErr.Error()})
		return rep, fmt.Errorf("nested split %q: %w", apkZF.Name, copyErr)
	}
	if closeErr != nil {
		rep.Failed = append(rep.Failed, EntryIssue{Entry: apkZF.Name, Kind: "failed", Reason: closeErr.Error()})
		return rep, fmt.Errorf("nested split %q: %w", apkZF.Name, closeErr)
	}

	sub, err := OpenInput(tmpAPK)
	if err != nil {
		rep.Failed = append(rep.Failed, EntryIssue{Entry: apkZF.Name, Kind: "failed", Reason: err.Error()})
		return rep, fmt.Errorf("nested split %q: %w", apkZF.Name, err)
	}
	defer sub.Close()
	sub.BestEffort = b.BestEffort
	subRep, err := sub.ForEachDexReport(func(_ int, df *File) error {
		return fn(df)
	})
	rep.ProcessedDex += subRep.ProcessedDex
	for _, s := range subRep.Skipped {
		s.Entry = apkZF.Name + "!" + s.Entry
		rep.Skipped = append(rep.Skipped, s)
	}
	for _, f := range subRep.Failed {
		f.Entry = apkZF.Name + "!" + f.Entry
		rep.Failed = append(rep.Failed, f)
	}
	return rep, err
}

func (b *InputBundle) openZipDex(zf *zip.File) ([]*File, error) {
	rc, err := security.OpenSafeZipFile(zf, security.DefaultMaxSingleEntryBytes)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	// For tiny DEX files (< 256 KB), read directly into a small slice.
	// For larger DEX files, stream to a temp file and mmap it so it stays off Go heap!
	if zf.UncompressedSize64 > 0 && zf.UncompressedSize64 <= 256*1024 {
		buf, err := io.ReadAll(io.LimitReader(rc, 256*1024+1))
		if err != nil {
			return nil, err
		}
		if len(buf) <= 256*1024 {
			return ParseAll(zf.Name, buf, nil)
		}
		// Header lied about size (> 256 KB); fall through to streaming temp file.
		if b.tmpDir == "" {
			td, err := os.MkdirTemp("", "jadx-go-dex-*")
			if err != nil {
				return nil, err
			}
			b.tmpDir = td
		}
		tmpPath := filepath.Join(b.tmpDir, fmt.Sprintf("dex_%s", security.SanitizeRelPath(filepath.Base(zf.Name))))
		out, err := os.Create(tmpPath)
		if err != nil {
			return nil, err
		}
		if _, err := out.Write(buf); err != nil {
			_ = out.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		copyBuf := make([]byte, 32*1024)
		if _, err := io.CopyBuffer(out, rc, copyBuf); err != nil {
			_ = out.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := out.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		mf, err := OpenMapped(tmpPath)
		if err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		mf.tmpPath = tmpPath
		files, err := ParseAll(zf.Name, mf.Data(), mf)
		if err != nil {
			_ = mf.Close()
			return nil, err
		}
		return files, nil
	}

	if b.tmpDir == "" {
		td, err := os.MkdirTemp("", "jadx-go-dex-*")
		if err != nil {
			return nil, err
		}
		b.tmpDir = td
	}
	tmpPath := filepath.Join(b.tmpDir, fmt.Sprintf("dex_%s", security.SanitizeRelPath(filepath.Base(zf.Name))))
	out, err := os.Create(tmpPath)
	if err != nil {
		return nil, err
	}
	// Stream in 32 KB chunks -> zero large heap buffers!
	buf := make([]byte, 32*1024)
	if _, err := io.CopyBuffer(out, rc, buf); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}

	mf, err := OpenMapped(tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	mf.tmpPath = tmpPath
	files, err := ParseAll(zf.Name, mf.Data(), mf)
	if err != nil {
		_ = mf.Close()
		return nil, err
	}
	return files, nil
}

// ZipFiles returns all entries in the APK/ZIP (nil for standalone DEX).
func (b *InputBundle) ZipFiles() []*zip.File {
	if b.zipReader == nil {
		return nil
	}
	return b.zipReader.File
}

// FindZipEntry looks up a zip entry by exact path (e.g. "resources.arsc", "AndroidManifest.xml").
func (b *InputBundle) FindZipEntry(name string) *zip.File {
	if b.zipReader == nil {
		return nil
	}
	for _, zf := range b.zipReader.File {
		if zf.Name == name {
			return zf
		}
	}
	return nil
}

// Close closes all open readers, mappings, and removes any temporary files.
func (b *InputBundle) Close() error {
	var firstErr error
	for _, f := range b.allDex {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	b.allDex = nil
	if b.zipReader != nil {
		if err := b.zipReader.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		b.zipReader = nil
	}
	if b.tmpDir != "" {
		if err := os.RemoveAll(b.tmpDir); err != nil && firstErr == nil {
			firstErr = err
		}
		b.tmpDir = ""
	}
	return firstErr
}
