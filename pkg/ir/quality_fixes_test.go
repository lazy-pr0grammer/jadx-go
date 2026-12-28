package ir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/internal/testutil"
	"github.com/skylot/jadx/jadx-go/pkg/deobf"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// TestRealWorldQualityFixesRoundtrip exercises every P0 & P1 quality fix found
// during the real-world APK audit in an end-to-end javac -> d8 -> jadx-go -> javac -> java test:
//   - --deobf renaming declarations AND call sites/field accesses consistently
//   - PhiMove reference null typing (no `str = 0;`) & boolean phi typing (no `int z;`)
//   - Explicit (byte) cast on Arrays.fill(arr, (byte) 0)
//   - try-with-resources (AutoCloseable + addSuppressed) without breaking scope
//   - Java 7 multi-catch (`IllegalArgumentException | IllegalStateException`)
//   - Synchronized block with nested try/catch
//   - Negative literal subtraction (`n - 5` instead of `n + -5`)
//   - Multi-statement StringBuilder chain folding into `+`
//   - Clean wrapper variable names (Boolean -> bool, not v52) & float constants (1.0f)
func TestRealWorldQualityFixesRoundtrip(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "app")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	outDir := filepath.Join(tmp, "out")
	reclsDir := filepath.Join(tmp, "recls")
	for _, d := range []string{srcDir, clsDir, dexDir, outDir, reclsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	javaSrc := `package app;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.util.Arrays;

public class QualityDemo {
    public int a;
    public Boolean b;
    private final Object lock = new Object();

    public QualityDemo(int v) {
        this.a = v;
        this.b = null;
    }

    // Short obfuscated method name tested with --deobf call-site consistency
    public int c(int x) {
        return this.a + x - 5;
    }

    public boolean checkFlag(boolean fallback) {
        Boolean box = this.b;
        boolean z;
        if (box != null) {
            z = box.booleanValue();
        } else {
            z = fallback;
            this.b = Boolean.valueOf(z);
        }
        return z;
    }

    public String nullablePhi(boolean ok) {
        String s;
        if (ok) {
            s = "present";
        } else {
            s = null;
        }
        return s == null ? "missing" : s;
    }

    public byte[] wipeAndReturn() {
        byte[] buf = new byte[] { 1, 2, 3, 4 };
        Arrays.fill(buf, (byte) 0);
        return buf;
    }

    public String tryWithResAndConcat(int code) throws Exception {
        String msg;
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            bos.write(65);
            StringBuilder sb = new StringBuilder();
            sb.append("HTTP ");
            sb.append(code);
            sb.append(" ");
            sb.append(bos.toString("UTF-8"));
            msg = sb.toString();
        }
        return msg;
    }

    public String multiCatch(int mode) {
        try {
            if (mode == 1) {
                throw new IllegalArgumentException("bad-arg");
            }
            if (mode == 2) {
                throw new IllegalStateException("bad-state");
            }
            return "ok";
        } catch (IllegalArgumentException | IllegalStateException e) {
            return "caught:" + e.getMessage();
        }
    }

    public int syncedNestedTry(int x) {
        synchronized (this.lock) {
            try {
                if (x < 0) {
                    throw new RuntimeException("neg");
                }
                this.a = this.a - 1;
                return c(x);
            } catch (RuntimeException e) {
                return -1;
            }
        }
    }

    public float floatScale(float f) {
        return f > 0.0f ? f + 1.0f : 1.0f;
    }

    public String urlJoinAndRead(String raw) throws Exception {
        String path = "/api/" + raw.trim() + "/connect";
        BufferedReader br = new BufferedReader(new StringReader("L1\nL2\n"));
        StringBuilder out = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) {
            out.append(line).append(";");
        }
        return path + "|" + out.toString();
    }

    public static void main(String[] args) throws Exception {
        QualityDemo d = new QualityDemo(10);
        System.out.println("C=" + d.c(7));
        System.out.println("FLAG=" + d.checkFlag(true) + "," + d.checkFlag(false));
        System.out.println("PHI=" + d.nullablePhi(true) + "," + d.nullablePhi(false));
        System.out.println("WIPE=" + Arrays.toString(d.wipeAndReturn()));
        System.out.println("TWR=" + d.tryWithResAndConcat(200));
        System.out.println("MC=" + d.multiCatch(0) + "," + d.multiCatch(1) + "," + d.multiCatch(2));
        System.out.println("SYNC=" + d.syncedNestedTry(4) + "," + d.syncedNestedTry(-1));
        System.out.println("FLT=" + d.floatScale(2.5f) + "," + d.floatScale(-1.0f));
        System.out.println("URL=" + d.urlJoinAndRead("  dev42 "));
    }
}
`
	javaPath := filepath.Join(srcDir, "QualityDemo.java")
	if err := os.WriteFile(javaPath, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command("javac", "-d", clsDir, javaPath).CombinedOutput(); err != nil {
		t.Fatalf("javac original failed: %v\n%s", err, out)
	}
	origOut, err := exec.Command("java", "-cp", clsDir, "app.QualityDemo").CombinedOutput()
	if err != nil {
		t.Fatalf("java original failed: %v\n%s", err, origOut)
	}

	clsPath := filepath.Join(clsDir, "app", "QualityDemo.class")
	if out, err := exec.Command(d8Path, "--min-api", "26", "--output", dexDir, clsPath).CombinedOutput(); err != nil {
		t.Fatalf("d8 failed: %v\n%s", err, out)
	}

	bundle, err := dex.OpenInput(filepath.Join(dexDir, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()

	renamer, err := deobf.New(deobf.Config{Enabled: true, MinLen: 3, MaxLen: 64})
	if err != nil {
		t.Fatal(err)
	}

	_, err = DecompileBundle(bundle, Options{OutDir: outDir, Threads: 2, Renamer: renamer})
	if err != nil {
		t.Fatalf("DecompileBundle failed: %v", err)
	}

	decompPath := filepath.Join(outDir, "app", "QualityDemo.java")
	decompBytes, err := os.ReadFile(decompPath)
	if err != nil {
		t.Fatalf("read decompiled: %v", err)
	}
	code := string(decompBytes)
	t.Logf("Decompiled QualityDemo:\n%s", code)

	// Assertions on P0 & P1 quality improvements
	for _, forbidden := range []string{
		"/* op */",
		" + -",
		"// synchronized (",
		"1065353216",
		"int z;",
	} {
		if strings.Contains(code, forbidden) {
			t.Errorf("unexpected artifact %q in decompiled code", forbidden)
		}
	}
	for _, want := range []string{
		"Arrays.fill(",
		"(byte) 0",
		"synchronized (",
		"IllegalArgumentException | IllegalStateException",
		"1f",
		"\"/api/\" + ",
		"while ((",
	} {
		if !strings.Contains(code, want) {
			t.Errorf("expected %q in decompiled code", want)
		}
	}

	// Recompile decompiled Java (WITH --deobf enabled!) and assert 0 javac errors!
	if out, err := exec.Command("javac", "-d", reclsDir, decompPath).CombinedOutput(); err != nil {
		t.Fatalf("javac recompile failed: %v\n%s\nCode:\n%s", err, out, code)
	}
	reOut, err := exec.Command("java", "-cp", reclsDir, "app.QualityDemo").CombinedOutput()
	if err != nil {
		t.Fatalf("java run of recompiled code failed: %v\n%s", err, reOut)
	}
	if string(reOut) != string(origOut) {
		t.Fatalf("runtime output mismatch!\n--- original ---\n%s\n--- recompiled ---\n%s", origOut, reOut)
	}
}
