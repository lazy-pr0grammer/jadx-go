package security

import (
	"archive/zip"
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeJoinBlocksZipSlip(t *testing.T) {
	base := t.TempDir()

	bad := []string{
		"../evil.xml",
		"res/../../evil.xml",
		"res/../../../etc/passwd",
		"/etc/passwd",
		`res\..\..\..\evil.xml`,
		"C:/Windows/evil.dll",
		"res/a\x00b.xml",
		".",
		"..",
	}
	for _, p := range bad {
		if got, err := SafeJoin(base, p); err == nil {
			t.Errorf("SafeJoin(%q, %q) unexpectedly succeeded with %q", base, p, got)
		}
	}

	good := []string{
		"AndroidManifest.xml",
		"res/layout/activity_main.xml",
		"assets/data/config.json",
	}
	for _, p := range good {
		got, err := SafeJoin(base, p)
		if err != nil {
			t.Errorf("SafeJoin(%q, %q) failed: %v", base, p, err)
			continue
		}
		if !strings.HasPrefix(got, filepath.Clean(base)) {
			t.Errorf("SafeJoin result %q outside base %q", got, base)
		}
	}
}

func TestSanitizeRelPath(t *testing.T) {
	cases := map[string]string{
		"com/example/aux.java":        filepath.FromSlash("com/example/_aux.java"),
		"com/CON/NUL.java":            filepath.FromSlash("com/_CON/_NUL.java"),
		"com/a:b*c?d/Foo<1>.java":     filepath.FromSlash("com/a_b_c_d/Foo_1_.java"),
		"com/example/NormalName.java": filepath.FromSlash("com/example/NormalName.java"),
	}
	for in, want := range cases {
		if got := SanitizeRelPath(in); got != want {
			t.Errorf("SanitizeRelPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenSafeZipFileEnforcesLimit(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("A"), 4096)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateZipReader(zr); err != nil {
		t.Fatalf("ValidateZipReader failed: %v", err)
	}

	rc, err := OpenSafeZipFile(zr.File[0], 1024)
	if err != nil {
		t.Fatalf("OpenSafeZipFile failed: %v", err)
	}
	defer rc.Close()
	if _, err := io.ReadAll(rc); err == nil {
		t.Fatalf("expected error when reading beyond 1024-byte cap, got nil")
	}

	rc2, err := OpenSafeZipFile(zr.File[0], 8192)
	if err != nil {
		t.Fatalf("OpenSafeZipFile failed: %v", err)
	}
	defer rc2.Close()
	got, err := io.ReadAll(rc2)
	if err != nil {
		t.Fatalf("unexpected error within limit: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("got %d bytes, want %d", len(got), len(payload))
	}
}

func TestValidateZipReaderRejectsTooManyEntries(t *testing.T) {
	t.Setenv("JADX_ZIP_MAX_ENTRIES_COUNT", "2")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"a", "b", "c"} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte("x"))
	}
	_ = zw.Close()

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateZipReader(zr); err == nil {
		t.Fatalf("expected ValidateZipReader to reject 3 entries when max=2")
	}
}
