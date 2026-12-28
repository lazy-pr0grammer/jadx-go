package dex

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenRealHelloDex(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	b, err := OpenInput(p)
	if err != nil {
		t.Fatalf("OpenInput(%s) failed: %v", p, err)
	}
	defer b.Close()

	var classes int
	var methods int
	var insns int
	var buf []DecodedInsn
	err = b.ForEachDex(func(_ int, f *File) error {
		for i := uint32(0); i < f.Header.ClassDefsSize; i++ {
			cd := f.ClassDefAt(i)
			clsName := f.TypeDescriptor(cd.ClassIdx)
			if clsName == "" {
				t.Errorf("empty class name at %d", i)
			}
			classes++
			data := f.ParseClassData(cd)
			for _, m := range append(data.DirectMethods, data.VirtualMethods...) {
				methods++
				if m.CodeOff != 0 {
					ci, ok := f.ParseCodeItem(m.CodeOff)
					if !ok {
						t.Errorf("failed ParseCodeItem at %d", m.CodeOff)
						continue
					}
					buf = f.DecodeInstructions(ci, buf)
					insns += len(buf)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachDex failed: %v", err)
	}
	if classes == 0 || methods == 0 || insns == 0 {
		t.Fatalf("expected non-zero decode: classes=%d methods=%d insns=%d", classes, methods, insns)
	}
	t.Logf("hello.dex: classes=%d methods=%d insns=%d", classes, methods, insns)
}

func TestOpenRealSmallApk(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "small.apk")
	b, err := OpenInput(p)
	if err != nil {
		t.Fatalf("OpenInput(%s) failed: %v", p, err)
	}
	defer b.Close()

	var classes, methods, insns int
	var buf []DecodedInsn
	err = b.ForEachDex(func(_ int, f *File) error {
		for i := uint32(0); i < f.Header.ClassDefsSize; i++ {
			cd := f.ClassDefAt(i)
			classes++
			data := f.ParseClassData(cd)
			for _, m := range append(data.DirectMethods, data.VirtualMethods...) {
				methods++
				if m.CodeOff != 0 {
					if ci, ok := f.ParseCodeItem(m.CodeOff); ok {
						buf = f.DecodeInstructions(ci, buf)
						insns += len(buf)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachDex failed: %v", err)
	}
	if classes == 0 {
		t.Fatalf("expected classes in small.apk")
	}
	t.Logf("small.apk: dex=%d classes=%d methods=%d insns=%d", b.DexCount(), classes, methods, insns)
}

func TestOpenApkWithFakeDex(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "app-with-fake-dex.apk")
	b, err := OpenInput(p)
	if err != nil {
		t.Fatalf("OpenInput(%s) failed: %v", p, err)
	}
	defer b.Close()

	var validDex int
	rep, err := b.ForEachDexReport(func(_ int, f *File) error {
		validDex++
		return nil
	})
	if err != nil {
		t.Fatalf("ForEachDexReport should skip non-DEX assets/classes.dex cleanly: %v", err)
	}
	if validDex != 1 || rep.ProcessedDex != 1 {
		t.Errorf("expected 1 valid dex, got validDex=%d processed=%d", validDex, rep.ProcessedDex)
	}
	if len(rep.Skipped) == 0 || rep.Skipped[0].Entry != "assets/classes.dex" {
		t.Errorf("expected assets/classes.dex in Skipped report, got %+v", rep.Skipped)
	}
	t.Logf("app-with-fake-dex.apk: validDex=%d skipped=%+v", validDex, rep.Skipped)
}

func TestCorruptAndMixedDexBundlesReportErrors(t *testing.T) {
	helloDex := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	dexBytes, err := os.ReadFile(helloDex)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()

	// 1. Corrupt-only APK must fail
	corruptAPK := filepath.Join(tmp, "corrupt.apk")
	writeZipEntries(t, corruptAPK, map[string][]byte{"classes.dex": []byte("bad dex payload")})
	b1, err := OpenInput(corruptAPK)
	if err != nil {
		t.Fatalf("OpenInput(corrupt.apk): %v", err)
	}
	rep1, err := b1.ForEachDexReport(func(_ int, _ *File) error { return nil })
	_ = b1.Close()
	if err == nil {
		t.Fatalf("expected error for corrupt-only classes.dex APK, got nil")
	}
	if len(rep1.Failed) != 1 || rep1.Failed[0].Entry != "classes.dex" {
		t.Errorf("expected classes.dex in Failed, got %+v", rep1.Failed)
	}

	// 2. Mixed valid + corrupt APK: default fails; BestEffort processes valid dex and reports failure
	mixedAPK := filepath.Join(tmp, "mixed.apk")
	writeZipEntries(t, mixedAPK, map[string][]byte{
		"classes.dex":  dexBytes,
		"classes2.dex": []byte("corrupt secondary dex"),
	})
	b2, err := OpenInput(mixedAPK)
	if err != nil {
		t.Fatalf("OpenInput(mixed.apk): %v", err)
	}
	if _, err := b2.ForEachDexReport(func(_ int, _ *File) error { return nil }); err == nil {
		t.Fatalf("expected default mode to fail on mixed valid+corrupt APK")
	}
	b2.BestEffort = true
	var gotClasses int
	rep2, err := b2.ForEachDexReport(func(_ int, f *File) error {
		gotClasses += int(f.Header.ClassDefsSize)
		return nil
	})
	_ = b2.Close()
	if err != nil {
		t.Fatalf("expected BestEffort to continue when at least 1 valid DEX exists, got: %v", err)
	}
	if gotClasses == 0 || rep2.ProcessedDex != 1 || len(rep2.Failed) != 1 || rep2.Failed[0].Entry != "classes2.dex" {
		t.Errorf("unexpected mixed BestEffort report: classes=%d rep=%+v", gotClasses, rep2)
	}

	// 3. Split .apkm with corrupt nested split .apk must fail and report nested entry
	corruptAPKM := filepath.Join(tmp, "corrupt.apkm")
	writeZipEntries(t, corruptAPKM, map[string][]byte{"split_bad.apk": []byte("not a zip")})
	b3, err := OpenInput(corruptAPKM)
	if err != nil {
		t.Fatalf("OpenInput(corrupt.apkm): %v", err)
	}
	rep3, err := b3.ForEachDexReport(func(_ int, _ *File) error { return nil })
	_ = b3.Close()
	if err == nil || len(rep3.Failed) == 0 {
		t.Fatalf("expected corrupt nested split .apk to fail; err=%v rep=%+v", err, rep3)
	}
}

func TestOpenAABAndAPKMBundles(t *testing.T) {
	helloDex := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	dexBytes, err := os.ReadFile(helloDex)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()

	// 1. Test .aab layout (`base/dex/classes.dex`)
	aabPath := filepath.Join(tmp, "app.aab")
	writeZipEntries(t, aabPath, map[string][]byte{"base/dex/classes.dex": dexBytes})
	b1, err := OpenInput(aabPath)
	if err != nil {
		t.Fatalf("OpenInput(.aab) failed: %v", err)
	}
	var aabClasses int
	_ = b1.ForEachDex(func(_ int, f *File) error {
		aabClasses += int(f.Header.ClassDefsSize)
		return nil
	})
	_ = b1.Close()
	if aabClasses == 0 {
		t.Errorf("expected classes from .aab")
	}

	// 2. Test .apkm layout (nested `base.apk` containing `classes.dex`)
	baseAPK := filepath.Join(tmp, "base.apk")
	writeZipEntries(t, baseAPK, map[string][]byte{"classes.dex": dexBytes})
	apkBytes, _ := os.ReadFile(baseAPK)
	apkmPath := filepath.Join(tmp, "bundle.apkm")
	writeZipEntries(t, apkmPath, map[string][]byte{"base.apk": apkBytes})

	b2, err := OpenInput(apkmPath)
	if err != nil {
		t.Fatalf("OpenInput(.apkm) failed: %v", err)
	}
	var apkmClasses int
	_ = b2.ForEachDex(func(_ int, f *File) error {
		apkmClasses += int(f.Header.ClassDefsSize)
		return nil
	})
	_ = b2.Close()
	if apkmClasses == 0 {
		t.Errorf("expected classes from .apkm nested split APK")
	}
}

func writeZipEntries(t *testing.T, zipPath string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	_ = zw.Close()
	_ = f.Close()
}
