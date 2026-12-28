package jvm

import (
	"archive/zip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecompileJVMClassAndJarRoundTrip(t *testing.T) {
	if _, err := exec.LookPath("javac"); err != nil {
		t.Skip("javac not found in PATH")
	}
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "JvmSample.java")
	clsDir := filepath.Join(tmp, "cls")
	_ = os.MkdirAll(clsDir, 0o755)

	const javaSrc = `package jvmdemo;
public class JvmSample {
    public static final int VERSION = 7;
    private int acc;

    public JvmSample(int start) {
        this.acc = start;
    }

    public int addLoop(int n) {
        int s = this.acc;
        for (int i = 1; i <= n; i++) {
            if (i % 2 == 0) {
                s += i;
            }
        }
        return s;
    }

    public static void main(String[] args) {
        JvmSample j = new JvmSample(10);
        System.out.println("v=" + VERSION + " sum=" + j.addLoop(6));
    }
}
`
	if err := os.WriteFile(srcPath, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("javac", "-g", "-d", clsDir, srcPath).CombinedOutput(); err != nil {
		t.Fatalf("javac failed: %v\n%s", err, string(out))
	}

	classFile := filepath.Join(clsDir, "jvmdemo", "JvmSample.class")
	raw, err := os.ReadFile(classFile)
	if err != nil {
		t.Fatal(err)
	}
	clsDesc, decompBytes, err := DecompileClass(raw, nil)
	if err != nil {
		t.Fatalf("DecompileClass failed: %v", err)
	}
	if clsDesc != "Ljvmdemo/JvmSample;" {
		t.Fatalf("unexpected clsDesc: %s", clsDesc)
	}
	decomp := string(decompBytes)
	t.Logf("Decompiled .class -> Java:\n%s", decomp)
	if !strings.Contains(decomp, "class JvmSample") || !strings.Contains(decomp, "VERSION = 7") {
		t.Errorf("unexpected decompiled class:\n%s", decomp)
	}

	// Recompile the decompiled Java and verify identical runtime output!
	reSrc := filepath.Join(tmp, "re_src", "jvmdemo", "JvmSample.java")
	reCls := filepath.Join(tmp, "re_cls")
	_ = os.MkdirAll(filepath.Dir(reSrc), 0o755)
	_ = os.MkdirAll(reCls, 0o755)
	_ = os.WriteFile(reSrc, decompBytes, 0o644)
	if out, err := exec.Command("javac", "-d", reCls, reSrc).CombinedOutput(); err != nil {
		t.Fatalf("recompile failed: %v\n%s", err, string(out))
	}
	origOut, _ := exec.Command("java", "-cp", clsDir, "jvmdemo.JvmSample").CombinedOutput()
	reOut, _ := exec.Command("java", "-cp", reCls, "jvmdemo.JvmSample").CombinedOutput()
	if string(origOut) != string(reOut) {
		t.Fatalf("runtime mismatch:\norig=%q\nre  =%q", string(origOut), string(reOut))
	}
	t.Logf("JVM .class round-trip output matched: %s", strings.TrimSpace(string(reOut)))

	// Also verify .jar packaging
	jarPath := filepath.Join(tmp, "sample.jar")
	jf, _ := os.Create(jarPath)
	zw := zip.NewWriter(jf)
	w, _ := zw.Create("jvmdemo/JvmSample.class")
	_, _ = w.Write(raw)
	_ = zw.Close()
	_ = jf.Close()

	st, err := DecompilePath(jarPath, filepath.Join(tmp, "jar_out"), nil)
	if err != nil || st.Classes != 1 {
		t.Fatalf("DecompilePath(.jar) failed: st=%+v err=%v", st, err)
	}
}

func TestCorruptAndMixedJarAndAARReportErrors(t *testing.T) {
	helloClass := filepath.Join("..", "..", "testdata", "fixtures", "HelloWorld.class")
	validClassBytes, err := os.ReadFile(helloClass)
	if err != nil {
		t.Fatalf("read HelloWorld.class: %v", err)
	}
	tmp := t.TempDir()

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

	// 1. Corrupt-only JAR must fail
	corruptJar := filepath.Join(tmp, "corrupt.jar")
	writeZip(corruptJar, map[string][]byte{"Bad.class": []byte("bad class payload")})
	st1, err := DecompilePath(corruptJar, filepath.Join(tmp, "out1"), nil)
	if err == nil || len(st1.Failed) == 0 || st1.Failed[0].Entry != "Bad.class" {
		t.Fatalf("expected corrupt.jar to fail with Bad.class, got st=%+v err=%v", st1, err)
	}

	// 2. Mixed valid + corrupt JAR: default fails; BestEffort writes valid class and records failure
	mixedJar := filepath.Join(tmp, "mixed.jar")
	writeZip(mixedJar, map[string][]byte{
		"HelloWorld.class": validClassBytes,
		"Bad.class":        []byte("corrupt"),
	})
	if _, err := DecompilePath(mixedJar, filepath.Join(tmp, "out2"), nil); err == nil {
		t.Fatalf("expected default mode to fail on mixed.jar")
	}
	st2, err := DecompilePathWithOptions(mixedJar, filepath.Join(tmp, "out2-be"), DecompileOptions{BestEffort: true})
	if err != nil {
		t.Fatalf("expected BestEffort on mixed.jar to return partial stats without fatal error, got: %v", err)
	}
	if st2.Classes != 1 || len(st2.Failed) != 1 || st2.Failed[0].Entry != "Bad.class" {
		t.Errorf("unexpected mixed.jar BestEffort stats: %+v", st2)
	}

	// 3. Corrupt AAR (corrupt classes.jar) must fail
	corruptAAR := filepath.Join(tmp, "corrupt.aar")
	writeZip(corruptAAR, map[string][]byte{"classes.jar": []byte("not a jar")})
	st3, err := DecompilePath(corruptAAR, filepath.Join(tmp, "out3"), nil)
	if err == nil || len(st3.Failed) == 0 {
		t.Fatalf("expected corrupt.aar to fail, got st=%+v err=%v", st3, err)
	}
}
