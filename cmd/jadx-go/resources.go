package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/skylot/jadx/jadx-go/pkg/axml"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
	"github.com/skylot/jadx/jadx-go/pkg/security"
)

// ResourceIssue records a resource read, decode, size-limit, path, or write failure.
type ResourceIssue struct {
	Entry  string
	Kind   string // "oversized", "decode_error", "write_error", "unsafe_path", "read_error"
	Reason string
}

// ResourceResult summarizes APK/AAB resource decoding and extraction.
type ResourceResult struct {
	Table         *axml.ResourceTable
	ManifestBytes []byte
	ManifestRaw   bool // true if AndroidManifest.xml failed binary XML decoding
	FilesWritten  int
	RawFallbacks  []ResourceIssue
	Issues        []ResourceIssue
}

type resourceExtractOptions struct {
	verbose     bool
	bestEffort  bool
	maxResBytes int64
}

func effectiveMaxResourceBytes(memLimitMB, maxResourceMB int64) int64 {
	if maxResourceMB > 0 {
		return maxResourceMB << 20
	}
	capBytes := security.MaxInMemoryResourceBytes()
	if memLimitMB > 0 {
		scaled := (memLimitMB << 20) / 4
		if scaled < 4<<20 {
			scaled = 4 << 20
		}
		if scaled < capBytes {
			capBytes = scaled
		}
	}
	return capBytes
}

func peekARSCChunkHeader(zf *zip.File) error {
	rc, err := security.OpenSafeZipFile(zf, 16)
	if err != nil {
		return err
	}
	defer rc.Close()
	var hdr [12]byte
	n, err := io.ReadFull(rc, hdr[:])
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	if n < 12 {
		return fmt.Errorf("resources.arsc too small (%d bytes)", n)
	}
	cType := binary.LittleEndian.Uint16(hdr[0:2])
	hSize := binary.LittleEndian.Uint16(hdr[2:4])
	if cType != axml.ResTableType {
		return fmt.Errorf("expected RES_TABLE_TYPE (0x0002), got 0x%04x", cType)
	}
	if hSize < 12 {
		return fmt.Errorf("invalid resources.arsc header size %d", hSize)
	}
	return nil
}

// extractAPKResources safely decodes resources.arsc & binary XML and streams non-XML res/**
// and assets/** directly to disk using a single reusable 32 KiB buffer. Every read, size-limit,
// decode, path-safety, and write failure is recorded explicitly in ResourceResult.Issues.
func extractAPKResources(bundle *dex.InputBundle, resOut string, opts resourceExtractOptions) ResourceResult {
	var res ResourceResult
	maxInMem := opts.maxResBytes
	if maxInMem <= 0 {
		maxInMem = security.MaxInMemoryResourceBytes()
	}

	if arscEntry := bundle.FindZipEntry("resources.arsc"); arscEntry != nil {
		// Validate the 12-byte ARSC header before reading the entry so invalid/random payloads
		// fail immediately without allocating a multi-megabyte buffer.
		if hdrErr := peekARSCChunkHeader(arscEntry); hdrErr != nil {
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  arscEntry.Name,
				Kind:   "decode_error",
				Reason: hdrErr.Error(),
			})
		} else {
			data, oversized, rerr := security.ReadBoundedZipEntry(arscEntry, maxInMem)
			if rerr != nil {
				kind := "read_error"
				if oversized {
					kind = "oversized"
				}
				res.Issues = append(res.Issues, ResourceIssue{
					Entry:  arscEntry.Name,
					Kind:   kind,
					Reason: rerr.Error(),
				})
			} else if rt, perr := axml.ParseARSC(data); perr != nil {
				res.Issues = append(res.Issues, ResourceIssue{
					Entry:  arscEntry.Name,
					Kind:   "decode_error",
					Reason: perr.Error(),
				})
			} else {
				res.Table = rt
				nWritten, werr := rt.WriteValuesXMLCount(resOut)
				res.FilesWritten += nWritten
				if werr != nil {
					res.Issues = append(res.Issues, ResourceIssue{
						Entry:  arscEntry.Name,
						Kind:   "write_error",
						Reason: werr.Error(),
					})
				}
			}
		}
	}

	copyBuf := make([]byte, 32*1024)
	var hdrBuf [64]byte

	for _, zf := range bundle.ZipFiles() {
		if zf.FileInfo().IsDir() {
			continue
		}
		isManifest := zf.Name == "AndroidManifest.xml" || zf.Name == "base/manifest/AndroidManifest.xml"
		isRes := strings.HasPrefix(zf.Name, "res/") || strings.HasPrefix(zf.Name, "base/res/")
		isAsset := strings.HasPrefix(zf.Name, "assets/") || strings.HasPrefix(zf.Name, "base/assets/")
		if !isManifest && !isRes && !isAsset {
			continue
		}

		relName := strings.TrimPrefix(zf.Name, "base/manifest/")
		relName = strings.TrimPrefix(relName, "base/")

		rc, err := security.OpenSafeZipFile(zf, security.DefaultMaxSingleEntryBytes)
		if err != nil {
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  zf.Name,
				Kind:   "read_error",
				Reason: err.Error(),
			})
			if opts.verbose {
				fmt.Fprintf(os.Stderr, "warning: skipping unsafe zip entry %s: %v\n", zf.Name, err)
			}
			continue
		}

		// Peek first 64 bytes to detect binary AXML and magic-header extensions on obfuscated res/ entries
		nHdr, peekErr := io.ReadFull(rc, hdrBuf[:])
		if peekErr != nil && peekErr != io.EOF && peekErr != io.ErrUnexpectedEOF {
			_ = rc.Close()
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  zf.Name,
				Kind:   "read_error",
				Reason: peekErr.Error(),
			})
			continue
		}
		hdr := hdrBuf[:nHdr]

		isBinaryXML := isBinaryAXMLHeader(hdr)
		if isBinaryXML || isManifest {
			_ = rc.Close()
			raw, oversized, rerr := security.ReadBoundedZipEntry(zf, maxInMem)
			if rerr != nil {
				kind := "read_error"
				if oversized {
					kind = "oversized"
				}
				res.Issues = append(res.Issues, ResourceIssue{
					Entry:  zf.Name,
					Kind:   kind,
					Reason: rerr.Error(),
				})
				continue
			}

			if isRes && isBinaryXML && filepath.Ext(relName) == "" {
				relName += ".xml"
			}

			var outData []byte
			outRel := relName
			if isBinaryXML {
				decoded, derr := axml.DecodeBinaryXML(raw, res.Table)
				if derr != nil {
					issue := ResourceIssue{
						Entry:  zf.Name,
						Kind:   "decode_error",
						Reason: derr.Error(),
					}
					res.Issues = append(res.Issues, issue)
					if isManifest {
						res.ManifestRaw = true
					}
					if !opts.bestEffort || isManifest {
						continue
					}
					// Under --best-effort for non-manifest binary XML, emit raw bytes under a
					// clearly distinct .raw.bin suffix and record it in RawFallbacks.
					outRel = relName + ".raw.bin"
					outData = raw
					res.RawFallbacks = append(res.RawFallbacks, ResourceIssue{
						Entry:  zf.Name,
						Kind:   "raw_fallback",
						Reason: fmt.Sprintf("binary XML decode failed (%v); wrote raw bytes to %s", derr, outRel),
					})
				} else {
					outData = decoded
					if isManifest {
						res.ManifestBytes = decoded
					}
				}
			} else {
				// Plain UTF-8 XML manifest (already decoded in some archives)
				outData = raw
				res.ManifestBytes = raw
			}

			dest, jerr := security.SafeJoin(resOut, security.SanitizeRelPath(outRel))
			if jerr != nil {
				res.Issues = append(res.Issues, ResourceIssue{
					Entry:  zf.Name,
					Kind:   "unsafe_path",
					Reason: jerr.Error(),
				})
				if opts.verbose {
					fmt.Fprintf(os.Stderr, "warning: blocked zip-slip entry %s: %v\n", zf.Name, jerr)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				res.Issues = append(res.Issues, ResourceIssue{
					Entry:  zf.Name,
					Kind:   "write_error",
					Reason: err.Error(),
				})
				continue
			}
			if err := os.WriteFile(dest, outData, 0o644); err != nil {
				res.Issues = append(res.Issues, ResourceIssue{
					Entry:  zf.Name,
					Kind:   "write_error",
					Reason: err.Error(),
				})
				continue
			}
			res.FilesWritten++
			continue
		}

		// Non-XML res/** or assets/**: sniff extension if obfuscated res entry lacks one, then stream to disk
		if isRes && filepath.Ext(relName) == "" {
			if ext := sniffResourceExtension(hdr); ext != "" {
				relName += ext
			}
		}
		dest, jerr := security.SafeJoin(resOut, security.SanitizeRelPath(relName))
		if jerr != nil {
			_ = rc.Close()
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  zf.Name,
				Kind:   "unsafe_path",
				Reason: jerr.Error(),
			})
			if opts.verbose {
				fmt.Fprintf(os.Stderr, "warning: blocked zip-slip entry %s: %v\n", zf.Name, jerr)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			_ = rc.Close()
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  zf.Name,
				Kind:   "write_error",
				Reason: err.Error(),
			})
			continue
		}
		outFile, err := os.Create(dest)
		if err != nil {
			_ = rc.Close()
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  zf.Name,
				Kind:   "write_error",
				Reason: err.Error(),
			})
			continue
		}
		var writeErr error
		if nHdr > 0 {
			_, writeErr = outFile.Write(hdr)
		}
		if writeErr == nil && peekErr == nil {
			_, writeErr = io.CopyBuffer(outFile, rc, copyBuf)
		}
		_ = rc.Close()
		closeErr := outFile.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(dest)
			e := writeErr
			if e == nil {
				e = closeErr
			}
			res.Issues = append(res.Issues, ResourceIssue{
				Entry:  zf.Name,
				Kind:   "write_error",
				Reason: e.Error(),
			})
			continue
		}
		res.FilesWritten++
	}

	return res
}

func isBinaryAXMLHeader(hdr []byte) bool {
	if len(hdr) < 8 {
		return false
	}
	cType := binary.LittleEndian.Uint16(hdr[0:2])
	hSize := binary.LittleEndian.Uint16(hdr[2:4])
	return cType == axml.ResXMLType && hSize == 8
}

// sniffResourceExtension detects common Android binary resource formats from magic bytes
// (used when resource obfuscators like AndResGuard strip file extensions under res/).
func sniffResourceExtension(hdr []byte) string {
	if len(hdr) >= 8 && bytes.Equal(hdr[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		if bytes.Contains(hdr, []byte("npTc")) {
			return ".9.png"
		}
		return ".png"
	}
	if len(hdr) >= 12 && bytes.Equal(hdr[:4], []byte("RIFF")) && bytes.Equal(hdr[8:12], []byte("WEBP")) {
		return ".webp"
	}
	if len(hdr) >= 3 && hdr[0] == 0xff && hdr[1] == 0xd8 && hdr[2] == 0xff {
		return ".jpg"
	}
	if len(hdr) >= 6 && (bytes.Equal(hdr[:6], []byte("GIF87a")) || bytes.Equal(hdr[:6], []byte("GIF89a"))) {
		return ".gif"
	}
	return ""
}
