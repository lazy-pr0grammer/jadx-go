package ir

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/internal/testutil"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// TestTryWithResourcesAndEnumSwitchRoundtrip verifies:
//   - try-with-resources reconstruction (`try (ByteArrayOutputStream ... = new ByteArrayOutputStream())`)
//   - Enum switch reconstruction (`switch (color) { case RED: ... case GREEN: ... }`)
//   - Clean boolean return & condition expressions
//   - Recompiled Java compiles with 0 errors and produces identical stdout!
func TestTryWithResourcesAndEnumSwitchRoundtrip(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "par")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	outDir := filepath.Join(tmp, "out")
	reclsDir := filepath.Join(tmp, "recls")
	for _, d := range []string{srcDir, clsDir, dexDir, outDir, reclsDir} {
		_ = os.MkdirAll(d, 0o755)
	}

	javaSrc := `package par;

import java.io.ByteArrayOutputStream;

public class ParityDemo {
    public enum Color {
        RED, GREEN, BLUE
    }

    public static String readWithResource(String tag) throws Exception {
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            bos.write('O');
            bos.write('K');
            return tag + ":" + bos.toString("UTF-8");
        }
    }

    public static String colorName(Color c) {
        switch (c) {
            case RED:
                return "red";
            case GREEN:
                return "green";
            case BLUE:
                return "blue";
            default:
                return "unknown";
        }
    }

    public static String boolCheck(boolean a, boolean b) {
        if (a == true && b == false) {
            return "yes";
        }
        return "no";
    }

    public static void main(String[] args) throws Exception {
        System.out.println("TWR=" + readWithResource("T"));
        System.out.println("ENUM=" + colorName(Color.RED) + "," + colorName(Color.GREEN) + "," + colorName(Color.BLUE));
        System.out.println("BOOL=" + boolCheck(true, false) + "," + boolCheck(true, true));
    }
}
`
	jp := filepath.Join(srcDir, "ParityDemo.java")
	if err := os.WriteFile(jp, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
		t.Fatalf("javac orig: %v\n%s", err, out)
	}
	origOut, err := exec.Command("java", "-cp", clsDir, "par.ParityDemo").CombinedOutput()
	if err != nil {
		t.Fatalf("java orig: %v\n%s", err, origOut)
	}

	// Collect all generated .class files (including synthetic $1 switch-map class & Color enum)
	var clsFiles []string
	_ = filepath.WalkDir(clsDir, func(p string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() && strings.HasSuffix(p, ".class") {
			clsFiles = append(clsFiles, p)
		}
		return nil
	})
	d8Args := append([]string{"--min-api", "26", "--output", dexDir}, clsFiles...)
	if out, err := exec.Command(d8Path, d8Args...).CombinedOutput(); err != nil {
		t.Fatalf("d8: %v\n%s", err, out)
	}

	bundle, err := dex.OpenInput(filepath.Join(dexDir, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()

	if _, err := DecompileBundle(bundle, Options{OutDir: outDir, Threads: 2}); err != nil {
		t.Fatalf("DecompileBundle: %v", err)
	}
	decompPath := filepath.Join(outDir, "par", "ParityDemo.java")
	b, err := os.ReadFile(decompPath)
	if err != nil {
		t.Fatal(err)
	}
	code := string(b)
	t.Logf("Decompiled ParityDemo:\n%s", code)

	if !strings.Contains(code, "try (ByteArrayOutputStream ") {
		t.Errorf("expected reconstructed try-with-resources `try (ByteArrayOutputStream ...)`")
	}
	if strings.Contains(code, "addSuppressed") {
		t.Errorf("expected addSuppressed boilerplate to be lifted into try-with-resources")
	}
	if !strings.Contains(code, "case RED:") || !strings.Contains(code, "case GREEN:") || !strings.Contains(code, "case BLUE:") {
		t.Errorf("expected reconstructed enum switch cases (RED/GREEN/BLUE)")
	}
	if strings.Contains(code, " == true") || strings.Contains(code, " == false") {
		t.Errorf("expected boolean literal comparisons to be simplified")
	}

	// Recompile and verify identical runtime stdout
	if out, err := exec.Command("javac", "-d", reclsDir, decompPath).CombinedOutput(); err != nil {
		t.Fatalf("javac recompile failed: %v\n%s\nCode:\n%s", err, out, code)
	}
	reOut, err := exec.Command("java", "-cp", reclsDir, "par.ParityDemo").CombinedOutput()
	if err != nil {
		t.Fatalf("java recompile failed: %v\n%s", err, reOut)
	}
	if string(reOut) != string(origOut) {
		t.Fatalf("stdout mismatch!\norig:\n%s\nre:\n%s", origOut, reOut)
	}
}

// TestDirectEnumOrdinalSwitchAndJDK21AnonCtor verifies two JDK 21 javac bytecode patterns:
//  1. Direct `switch (e.ordinal()) { case 0: ... case 1: ... }` (JDK-8299760, no $SwitchMap$)
//  2. Anonymous inner class `<init>` with `Objects.requireNonNull(this$0)` before `iput-object`
func TestDirectEnumOrdinalSwitchAndJDK21AnonCtor(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "jdk21")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	outDir := filepath.Join(tmp, "out")
	reclsDir := filepath.Join(tmp, "recls")
	for _, d := range []string{srcDir, clsDir, dexDir, outDir, reclsDir} {
		_ = os.MkdirAll(d, 0o755)
	}

	// Emulates JDK 21's exact bytecode shapes even when compiled on JDK 17:
	//  - explicit switch (c.ordinal()) with 0-based case constants
	//  - anonymous Runnable inside an instance method capturing this + local param
	javaSrc := `package jdk21;

import java.util.Objects;

public class Jdk21Shapes {
    public enum Mode {
        FAST, SAFE, AUTO
    }

    private int base = 10;

    public static String label(Mode m) {
        switch (m.ordinal()) {
            case 0:
                return "fast";
            case 1:
                return "safe";
            case 2:
                return "auto";
            default:
                return "?";
        }
    }

    public Runnable makeRunner(final int add) {
        Objects.requireNonNull(this);
        return new Runnable() {
            @Override
            public void run() {
                int total = base + add;
                System.out.println("RUN=" + Integer.toString(total));
            }
        };
    }

    public static void main(String[] args) {
        System.out.println("MODE=" + label(Mode.FAST) + "," + label(Mode.SAFE) + "," + label(Mode.AUTO));
        new Jdk21Shapes().makeRunner(7).run();
    }
}
`
	jp := filepath.Join(srcDir, "Jdk21Shapes.java")
	if err := os.WriteFile(jp, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	origOut, err := exec.Command("java", "-cp", clsDir, "jdk21.Jdk21Shapes").CombinedOutput()
	if err != nil {
		t.Fatalf("java orig: %v\n%s", err, origOut)
	}

	var clsFiles []string
	_ = filepath.WalkDir(clsDir, func(p string, d os.DirEntry, werr error) error {
		if werr == nil && !d.IsDir() && strings.HasSuffix(p, ".class") {
			clsFiles = append(clsFiles, p)
		}
		return nil
	})
	if out, err := exec.Command(d8Path, append([]string{"--min-api", "26", "--output", dexDir}, clsFiles...)...).CombinedOutput(); err != nil {
		t.Fatalf("d8: %v\n%s", err, out)
	}

	bundle, err := dex.OpenInput(filepath.Join(dexDir, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()

	if _, err := DecompileBundle(bundle, Options{OutDir: outDir, Threads: 2}); err != nil {
		t.Fatalf("DecompileBundle: %v", err)
	}
	decompPath := filepath.Join(outDir, "jdk21", "Jdk21Shapes.java")
	b, err := os.ReadFile(decompPath)
	if err != nil {
		t.Fatal(err)
	}
	code := string(b)
	t.Logf("Decompiled Jdk21Shapes:\n%s", code)

	for _, want := range []string{"switch (mode)", "case FAST:", "case SAFE:", "case AUTO:", "new Runnable() {"} {
		if !strings.Contains(code, want) {
			t.Errorf("expected %q in decompiled output", want)
		}
	}
	if strings.Contains(code, "AnonymousClass1") {
		t.Errorf("unexpected AnonymousClass1 in decompiled output")
	}

	if out, err := exec.Command("javac", "-d", reclsDir, decompPath).CombinedOutput(); err != nil {
		t.Fatalf("javac recompile: %v\n%s", err, out)
	}
	reOut, err := exec.Command("java", "-cp", reclsDir, "jdk21.Jdk21Shapes").CombinedOutput()
	if err != nil {
		t.Fatalf("java recompile: %v\n%s", err, reOut)
	}
	if string(reOut) != string(origOut) {
		t.Fatalf("stdout mismatch!\norig:\n%s\nre:\n%s", origOut, reOut)
	}
}
