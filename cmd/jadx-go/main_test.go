package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/axml"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func TestReorderFlagsFirst(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.String("d", "out", "")
	fs.Bool("deobf", false, "")
	fs.Int("j", 4, "")

	got := reorderFlagsFirst([]string{"app.apk", "-d", "mydir", "--deobf", "-j=8", "extra.dex"}, fs)
	want := []string{"-d", "mydir", "--deobf", "-j=8", "app.apk", "extra.dex"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reorderFlagsFirst = %v, want %v", got, want)
	}

	gotDash := reorderFlagsFirst([]string{"app.apk", "--", "-d", "literal.apk"}, fs)
	wantDash := []string{"app.apk", "-d", "literal.apk"}
	if !reflect.DeepEqual(gotDash, wantDash) {
		t.Errorf("reorderFlagsFirst(--) = %v, want %v", gotDash, wantDash)
	}
}

func TestSniffResourceExtension(t *testing.T) {
	pngHdr := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13}
	if got := sniffResourceExtension(pngHdr); got != ".png" {
		t.Errorf("png sniff = %q, want .png", got)
	}
	ninePatch := append(append([]byte(nil), pngHdr...), []byte("....npTc....")...)
	if got := sniffResourceExtension(ninePatch); got != ".9.png" {
		t.Errorf("9-patch sniff = %q, want .9.png", got)
	}
	webpHdr := []byte("RIFF\x10\x00\x00\x00WEBP")
	if got := sniffResourceExtension(webpHdr); got != ".webp" {
		t.Errorf("webp sniff = %q, want .webp", got)
	}
	jpgHdr := []byte{0xff, 0xd8, 0xff, 0xe0}
	if got := sniffResourceExtension(jpgHdr); got != ".jpg" {
		t.Errorf("jpg sniff = %q, want .jpg", got)
	}
}

func TestExtractAPKResourcesStreamsAssetsAndBlocksZipSlip(t *testing.T) {
	tmp := t.TempDir()
	apkPath := filepath.Join(tmp, "sample.apk")
	outRes := filepath.Join(tmp, "res_out")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// 1. Plain asset file
	w1, _ := zw.Create("assets/config.txt")
	_, _ = w1.Write([]byte("hello-asset"))

	// 2. Obfuscated extensionless PNG under res/
	w2, _ := zw.Create("res/3h")
	_, _ = w2.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x01, 0x02})

	// 3. Zip-Slip attack entry under res/
	w3, _ := zw.Create("res/../../escaped.txt")
	_, _ = w3.Write([]byte("pwned"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apkPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	bundle, err := dex.OpenInput(apkPath)
	if err != nil {
		t.Fatalf("OpenInput failed: %v", err)
	}
	defer bundle.Close()

	res := extractAPKResources(bundle, outRes, resourceExtractOptions{})
	if res.FilesWritten != 2 {
		t.Errorf("extracted count = %d, want 2 (asset + png, zip-slip blocked)", res.FilesWritten)
	}
	if len(res.Issues) != 1 || res.Issues[0].Kind != "unsafe_path" {
		t.Errorf("expected 1 unsafe_path issue for zip-slip entry, got %+v", res.Issues)
	}

	assetBytes, err := os.ReadFile(filepath.Join(outRes, "assets", "config.txt"))
	if err != nil || string(assetBytes) != "hello-asset" {
		t.Errorf("asset read failed: %q, err=%v", string(assetBytes), err)
	}
	if _, err := os.Stat(filepath.Join(outRes, "res", "3h.png")); err != nil {
		t.Errorf("expected obfuscated PNG to be saved as res/3h.png: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "escaped.txt")); err == nil {
		t.Errorf("zip-slip file unexpectedly written outside output dir!")
	}
}

func TestExtractAPKResourcesDetectsOversizedMalformedAndUnwritable(t *testing.T) {
	tmp := t.TempDir()
	apkPath := filepath.Join(tmp, "bad-res.apk")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// 1. Oversized binary XML (> 1 KiB cap used in this test)
	wBig, _ := zw.Create("res/layout/big.xml")
	bigXML := make([]byte, 2048)
	binary.LittleEndian.PutUint16(bigXML[0:2], axml.ResXMLType)
	binary.LittleEndian.PutUint16(bigXML[2:4], 8)
	binary.LittleEndian.PutUint32(bigXML[4:8], uint32(len(bigXML)))
	_, _ = wBig.Write(bigXML)

	// 2. Malformed binary XML (invalid string pool chunk inside RES_XML_TYPE)
	wBad, _ := zw.Create("res/layout/bad.xml")
	badXML := make([]byte, 20)
	binary.LittleEndian.PutUint16(badXML[0:2], axml.ResXMLType)
	binary.LittleEndian.PutUint16(badXML[2:4], 8)
	binary.LittleEndian.PutUint32(badXML[4:8], 20)
	binary.LittleEndian.PutUint16(badXML[8:10], axml.ResStringPoolType)
	binary.LittleEndian.PutUint16(badXML[10:12], 8)
	binary.LittleEndian.PutUint32(badXML[12:16], 12) // too small for string pool (< 28)
	_, _ = wBad.Write(badXML)

	// 3. Invalid resources.arsc
	wArsc, _ := zw.Create("resources.arsc")
	_, _ = wArsc.Write([]byte("not-an-arsc-file-at-all"))

	_ = zw.Close()
	if err := os.WriteFile(apkPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	bundle, err := dex.OpenInput(apkPath)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()

	// Strict mode: no truncated or raw files written; all 3 issues reported
	outStrict := filepath.Join(tmp, "out-strict")
	resStrict := extractAPKResources(bundle, outStrict, resourceExtractOptions{maxResBytes: 1024})
	if resStrict.FilesWritten != 0 {
		t.Errorf("expected 0 files written in strict mode, got %d", resStrict.FilesWritten)
	}
	if len(resStrict.Issues) != 3 {
		t.Errorf("expected 3 issues (oversized, decode_error, decode_error), got %+v", resStrict.Issues)
	}

	// Best-effort mode: bad.xml emits distinct .raw.bin fallback with warning
	outBE := filepath.Join(tmp, "out-be")
	resBE := extractAPKResources(bundle, outBE, resourceExtractOptions{maxResBytes: 1024, bestEffort: true})
	if len(resBE.RawFallbacks) != 1 {
		t.Errorf("expected 1 raw fallback in best-effort mode, got %+v", resBE.RawFallbacks)
	}
	if _, err := os.Stat(filepath.Join(outBE, "res", "layout", "bad.xml.raw.bin")); err != nil {
		t.Errorf("expected bad.xml.raw.bin to exist: %v", err)
	}

	// Unwritable output target (a regular file instead of directory) reports write_error
	blockingFile := filepath.Join(tmp, "not-a-dir")
	_ = os.WriteFile(blockingFile, []byte("x"), 0o644)
	smallAPK := filepath.Join("..", "..", "testdata", "fixtures", "small.apk")
	if bSmall, err := dex.OpenInput(smallAPK); err == nil {
		defer bSmall.Close()
		resW := extractAPKResources(bSmall, blockingFile, resourceExtractOptions{})
		if resW.FilesWritten != 0 {
			t.Errorf("expected 0 files written to unwritable target, got %d", resW.FilesWritten)
		}
		if len(resW.Issues) == 0 {
			t.Errorf("expected write_error issues when output dir is blocked by a file")
		}
	}
}

func TestCLICorruptArchivesAndGradleExportErrors(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "jadx-go-cli")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	writeZip := func(p string, entries map[string][]byte) {
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for name, data := range entries {
			w, _ := zw.Create(name)
			_, _ = w.Write(data)
		}
		_ = zw.Close()
		_ = f.Close()
	}

	// 1. Audit repro: corrupt APK exits nonzero and names classes.dex
	invalidAPK := filepath.Join(tmp, "invalid.apk")
	writeZip(invalidAPK, map[string][]byte{"classes.dex": []byte("bad dex payload")})
	out, err := exec.Command(bin, "-d", filepath.Join(tmp, "apk-out"), invalidAPK).CombinedOutput()
	if err == nil {
		t.Fatalf("expected invalid.apk to exit nonzero, got exit 0:\n%s", string(out))
	}
	if !strings.Contains(string(out), "classes.dex") {
		t.Errorf("expected error output to mention classes.dex, got:\n%s", string(out))
	}

	// 2. Audit repro: corrupt JAR exits nonzero and names Bad.class
	invalidJAR := filepath.Join(tmp, "invalid.jar")
	writeZip(invalidJAR, map[string][]byte{"Bad.class": []byte("bad class payload")})
	out, err = exec.Command(bin, "-d", filepath.Join(tmp, "jar-out"), invalidJAR).CombinedOutput()
	if err == nil {
		t.Fatalf("expected invalid.jar to exit nonzero, got exit 0:\n%s", string(out))
	}
	if !strings.Contains(string(out), "Bad.class") {
		t.Errorf("expected error output to mention Bad.class, got:\n%s", string(out))
	}

	// 3. Mixed valid + corrupt APK under --best-effort writes valid classes AND still exits nonzero
	helloDex := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	dexBytes, err := os.ReadFile(helloDex)
	if err != nil {
		t.Fatal(err)
	}
	mixedAPK := filepath.Join(tmp, "mixed.apk")
	writeZip(mixedAPK, map[string][]byte{
		"classes.dex":  dexBytes,
		"classes2.dex": []byte("broken secondary"),
	})
	mixedOut := filepath.Join(tmp, "mixed-out")
	out, err = exec.Command(bin, "--best-effort", "-d", mixedOut, mixedAPK).CombinedOutput()
	if err == nil {
		t.Fatalf("expected mixed.apk --best-effort to still exit nonzero on partial failure:\n%s", string(out))
	}
	if !strings.Contains(string(out), "classes2.dex") {
		t.Errorf("expected classes2.dex diagnostic in output:\n%s", string(out))
	}
	if _, statErr := os.Stat(filepath.Join(mixedOut, "sources", "HelloWorld.java")); statErr != nil {
		t.Errorf("expected valid HelloWorld.java to be written under --best-effort: %v", statErr)
	}

	// 4. --export-gradle without manifest fails cleanly instead of silently scaffolding com.example.app
	noManifestAPK := filepath.Join(tmp, "no-manifest.apk")
	writeZip(noManifestAPK, map[string][]byte{"classes.dex": dexBytes})
	out, err = exec.Command(bin, "--export-gradle", "-d", filepath.Join(tmp, "gradle-out"), noManifestAPK).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "AndroidManifest.xml") {
		t.Fatalf("expected --export-gradle without manifest to fail clearly; err=%v out=%s", err, string(out))
	}

	// 5. --version prints preview version cleanly
	verOut, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(verOut)), "jadx-go ") {
		t.Fatalf("unexpected --version output: err=%v out=%q", err, string(verOut))
	}
}
