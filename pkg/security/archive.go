package security

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultMaxZipEntries            = 100_000
	DefaultZipBombMinUncompressed   = 25 * 1024 * 1024  // 25 MiB
	DefaultZipBombDetectionFactor   = 100               // 100x compression ratio
	DefaultMaxSingleEntryBytes      = 512 * 1024 * 1024 // 512 MiB hard streaming cap
	DefaultMaxInMemoryResourceBytes = 16 * 1024 * 1024  // 16 MiB cap for ARSC / binary XML in memory
)

// MaxInMemoryResourceBytes returns the effective in-memory cap for ARSC / binary XML decoding,
// honoring JADX_MAX_IN_MEMORY_RESOURCE_BYTES when set.
func MaxInMemoryResourceBytes() int64 {
	return envInt64("JADX_MAX_IN_MEMORY_RESOURCE_BYTES", DefaultMaxInMemoryResourceBytes)
}

// ZipSecurityDisabled returns true when zip safety checks are explicitly disabled via JADX env vars.
func ZipSecurityDisabled() bool {
	return strings.EqualFold(os.Getenv("JADX_DISABLE_ZIP_SECURITY"), "true") ||
		strings.EqualFold(os.Getenv("JADX_DISABLE_ALL_SECURITY_FLAGS"), "true")
}

func envInt64(key string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// ValidateZipReader checks archive-level limits (entry count) against zip-bomb attacks.
func ValidateZipReader(zr *zip.Reader) error {
	if zr == nil || ZipSecurityDisabled() {
		return nil
	}
	maxEntries := int(envInt64("JADX_ZIP_MAX_ENTRIES_COUNT", DefaultMaxZipEntries))
	if len(zr.File) > maxEntries {
		return fmt.Errorf("zip archive rejected: entry count %d exceeds limit %d (set JADX_ZIP_MAX_ENTRIES_COUNT or JADX_DISABLE_ZIP_SECURITY=true to override)",
			len(zr.File), maxEntries)
	}
	return nil
}

type limitedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
	limit     int64
	name      string
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.rc.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("zip entry %q exceeded max decompressed size limit (%d bytes)", l.name, l.limit)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.rc.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}

// OpenSafeZipFile opens a zip entry with zip-bomb compression ratio validation and a strict
// streaming decompression byte cap (never trusting spoofed UncompressedSize64 headers).
func OpenSafeZipFile(zf *zip.File, maxBytes int64) (io.ReadCloser, error) {
	if zf == nil {
		return nil, fmt.Errorf("nil zip file")
	}
	disabled := ZipSecurityDisabled()
	if !disabled {
		minUncomp := uint64(envInt64("JADX_ZIP_BOMB_MIN_UNCOMPRESSED_SIZE", DefaultZipBombMinUncompressed))
		factor := uint64(envInt64("JADX_ZIP_BOMB_DETECTION_FACTOR", DefaultZipBombDetectionFactor))
		if zf.UncompressedSize64 >= minUncomp {
			if zf.CompressedSize64 == 0 || zf.UncompressedSize64/zf.CompressedSize64 > factor {
				return nil, fmt.Errorf("zip bomb detected in entry %q (compressed=%d, uncompressed=%d, factor>%d)",
					zf.Name, zf.CompressedSize64, zf.UncompressedSize64, factor)
			}
		}
	}
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	if disabled {
		return rc, nil
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSingleEntryBytes
	}
	return &limitedReadCloser{
		rc:        rc,
		remaining: maxBytes,
		limit:     maxBytes,
		name:      zf.Name,
	}, nil
}

// ReadBoundedZipEntry reads a zip entry into memory with both declared-size and
// streaming limit+1 enforcement. It returns (data, oversized, err). When oversized
// is true, err is non-nil and no oversized buffer was allocated.
func ReadBoundedZipEntry(zf *zip.File, maxBytes int64) ([]byte, bool, error) {
	if zf == nil {
		return nil, false, fmt.Errorf("nil zip file")
	}
	if maxBytes <= 0 {
		maxBytes = MaxInMemoryResourceBytes()
	}
	if !ZipSecurityDisabled() && zf.UncompressedSize64 > uint64(maxBytes) {
		return nil, true, fmt.Errorf("zip entry %q declared size %d exceeds in-memory resource limit (%d bytes)",
			zf.Name, zf.UncompressedSize64, maxBytes)
	}
	rc, err := OpenSafeZipFile(zf, maxBytes)
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()

	// Pre-allocate conservatively to avoid geometric io.ReadAll doubling (e.g. 2x32 MiB)
	// while never trusting spoofed huge UncompressedSize64 headers on tiny compressed payloads.
	initCap := int64(4096)
	if zf.UncompressedSize64 > 0 && zf.UncompressedSize64 <= uint64(maxBytes) {
		if zf.CompressedSize64 > 0 && zf.UncompressedSize64 <= zf.CompressedSize64*16+65536 {
			initCap = int64(zf.UncompressedSize64)
		} else if zf.UncompressedSize64 < 1<<20 {
			initCap = int64(zf.UncompressedSize64)
		} else {
			initCap = 1 << 20
		}
	}
	buf := make([]byte, 0, initCap)
	var chunk [32 * 1024]byte
	for {
		n, rerr := rc.Read(chunk[:])
		if n > 0 {
			if int64(len(buf)+n) > maxBytes {
				return nil, true, fmt.Errorf("zip entry %q exceeded max in-memory size limit (%d bytes)", zf.Name, maxBytes)
			}
			buf = append(buf, chunk[:n]...)
		}
		if rerr == io.EOF {
			return buf, false, nil
		}
		if rerr != nil {
			if strings.Contains(rerr.Error(), "exceeded max decompressed size limit") {
				return nil, true, rerr
			}
			return nil, false, rerr
		}
	}
}

// SafeJoin safely joins relPath beneath baseDir, rejecting Zip-Slip traversals,
// absolute paths, drive letters, and NUL bytes.
func SafeJoin(baseDir, relPath string) (string, error) {
	if strings.ContainsRune(relPath, 0) {
		return "", fmt.Errorf("unsafe path %q: contains NUL byte", relPath)
	}
	norm := strings.ReplaceAll(relPath, "\\", "/")
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("unsafe path %q: absolute path", relPath)
	}
	if len(norm) >= 2 && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) && norm[1] == ':' {
		return "", fmt.Errorf("unsafe path %q: contains drive prefix", relPath)
	}
	cleanBase := filepath.Clean(baseDir)
	cleanRel := filepath.Clean(filepath.FromSlash(norm))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("unsafe path %q: escapes output directory", relPath)
	}
	joined := filepath.Join(cleanBase, cleanRel)
	// Verify containment even when cleanBase is "." or a relative path.
	relCheck, err := filepath.Rel(cleanBase, joined)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("unsafe path %q: escapes base dir %q", relPath, baseDir)
	}
	return joined, nil
}

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {},
	"COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {},
	"LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// SanitizeRelPath sanitizes path segments for cross-platform safety (Windows-reserved
// device names like AUX/CON/NUL, illegal Windows chars, and non-printable control chars).
// It preserves path separators and does NOT mask ".." traversal segments (use SafeJoin for that).
func SanitizeRelPath(relPath string) string {
	norm := strings.ReplaceAll(relPath, "\\", "/")
	parts := strings.Split(norm, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			out = append(out, seg)
			continue
		}
		out = append(out, sanitizeSegment(seg))
	}
	return filepath.FromSlash(strings.Join(out, "/"))
}

func sanitizeSegment(seg string) string {
	var sb strings.Builder
	sb.Grow(len(seg))
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < 0x20 || c == 0x7f {
			sb.WriteByte('_')
			continue
		}
		switch c {
		case '<', '>', ':', '"', '|', '?', '*':
			sb.WriteByte('_')
		default:
			sb.WriteByte(c)
		}
	}
	s := strings.TrimRight(sb.String(), " .")
	if s == "" {
		return "_"
	}
	stem := s
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	if _, reserved := windowsReservedNames[strings.ToUpper(stem)]; reserved {
		s = "_" + s
	}
	return s
}
