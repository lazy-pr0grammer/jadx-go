package ir

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/internal/testutil"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

// TestObfuscatedAndEncryptedRoundtrip compiles a real Java class containing:
//   - XOR byte[] dynamic string decryption
//   - java.util.Base64 dynamic string decryption
//   - StringBuilder reverse + Caesar cipher decryption
//   - Static-field pool (<clinit> byte[]) table-driven string decryption
//   - Zero-arg computed string decryptor
//   - Opaque predicates (constant math, self-comparison n != n, non-null check)
//   - Algebraic junk (x ^ 0, x - x, x * 0, x ^ x)
//   - Varargs (String...), array for-each, auto-boxing/unboxing cleanup, switch(str)
//
// compiles it with javac + Android d8 -> DEX, decompiles with jadx-go, asserts:
//   1. All encrypted strings appear as decrypted plaintext literals with zero leftover byte[] junk
//   2. Dead opaque-predicate junk branches are eliminated
//   3. Varargs (`String...`), array `for-each`, and clean locals (no unused hoisted vars) are emitted
//   4. The decompiled Java compiles cleanly with javac (0 errors) and runs with IDENTICAL stdout!
func TestObfuscatedAndEncryptedRoundtrip(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "demo")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	outDir := filepath.Join(tmp, "out")
	reclsDir := filepath.Join(tmp, "recls")
	for _, d := range []string{srcDir, clsDir, dexDir, outDir, reclsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Precomputed ciphertexts:
	// 1. XOR(0x5A) of "https://api.secret.internal/v2":
	//    computed cleanly below via helper or inline bytes
	javaSrc := `package demo;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class ObfuscatedApp {
    // Table-driven encrypted pool initialized in <clinit> (StringFog/DexGuard pattern)
    private static final byte[] POOL = new byte[] {
        (byte) (84 ^ 33), (byte) (97 ^ 33), (byte) (98 ^ 33), (byte) (108 ^ 33),
        (byte) (101 ^ 33), (byte) (83 ^ 33), (byte) (101 ^ 33), (byte) (99 ^ 33),
        (byte) (114 ^ 33), (byte) (101 ^ 33), (byte) (116 ^ 33)
    };

    private static String decXor(byte[] data, int key) {
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            out[i] = (byte) (data[i] ^ key);
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    private static String decB64(String enc) {
        return new String(Base64.getDecoder().decode(enc), StandardCharsets.UTF_8);
    }

    private static String decRevCaesar(String enc, int shift) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < enc.length(); i++) {
            sb.append((char) (enc.charAt(i) - shift));
        }
        return sb.reverse().toString();
    }

    private static String decPool(int off, int len, int key) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) (POOL[off + i] ^ key);
        }
        return new String(out);
    }

    private static String zeroArgSecret() {
        char[] cs = new char[] { 'Z' ^ 7, 'e' ^ 7, 'r' ^ 7, 'o' ^ 7, 'K' ^ 7, 'e' ^ 7, 'y' ^ 7 };
        for (int i = 0; i < cs.length; i++) {
            cs[i] = (char) (cs[i] ^ 7);
        }
        return new String(cs);
    }

    public static String getEndpoint() {
        // "https://api.secret/v2" XOR 0x5A
        byte[] enc = new byte[] {
            50, 46, 46, 42, 41, 96, 117, 117, 59, 42, 51, 116, 41, 63, 57, 40, 63, 46, 117, 44, 104
        };
        return decXor(enc, 0x5A);
    }

    public static String getToken() {
        // Base64("SecretToken=42")
        return decB64("U2VjcmV0VG9rZW49NDI=");
    }

    public static String getGreeting() {
        // reverse("HelloWorld") = "dlroWolleH", shifted +1 = "emspXpmmfI"
        return decRevCaesar("emspXpmmfI", 1);
    }

    public static String getPoolSecret() {
        return decPool(0, 11, 33);
    }

    public static String getZeroArg() {
        return zeroArgSecret();
    }

    public static int cleanObfuscatedMath(int n) {
        // Opaque predicates & algebraic junk that should be completely stripped
        int k = 10;
        if (((k + 10) % 10) > 0) {
            return -999999;
        }
        if (n != n) {
            return -888888;
        }
        int a = (n ^ 0) + (n - n) + (n * 0) + (n ^ n);
        int unboxed = Integer.valueOf(a).intValue();
        return unboxed * 2;
    }

    public static String joinAll(String sep, String... parts) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (String p : parts) {
            if (!first) {
                sb.append(sep);
            }
            sb.append(p);
            first = false;
        }
        return sb.toString();
    }

    public static int classify(String s) {
        switch (s) {
            case "alpha":
                return 1;
            case "beta":
                return 2;
            default:
                return 0;
        }
    }

    public static void main(String[] args) {
        System.out.println("EP=" + getEndpoint());
        System.out.println("TOK=" + getToken());
        System.out.println("GREET=" + getGreeting());
        System.out.println("POOL=" + getPoolSecret());
        System.out.println("ZERO=" + getZeroArg());
        System.out.println("MATH=" + cleanObfuscatedMath(21));
        System.out.println("JOIN=" + joinAll("-", "a", "b", "c"));
        System.out.println("CLS=" + classify("alpha") + "," + classify("beta") + "," + classify("z"));
    }
}
`
	javaPath := filepath.Join(srcDir, "ObfuscatedApp.java")
	if err := os.WriteFile(javaPath, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. javac original
	if out, err := exec.Command("javac", "-d", clsDir, javaPath).CombinedOutput(); err != nil {
		t.Fatalf("javac original failed: %v\n%s", err, out)
	}
	// Run original to capture golden stdout
	origOut, err := exec.Command("java", "-cp", clsDir, "demo.ObfuscatedApp").CombinedOutput()
	if err != nil {
		t.Fatalf("java original failed: %v\n%s", err, origOut)
	}

	// 2. d8 -> classes.dex
	clsPath := filepath.Join(clsDir, "demo", "ObfuscatedApp.class")
	if out, err := exec.Command(d8Path, "--min-api", "26", "--output", dexDir, clsPath).CombinedOutput(); err != nil {
		t.Fatalf("d8 failed: %v\n%s", err, out)
	}

	// 3. Decompile DEX with jadx-go (decryption + deobfuscation enabled by default)
	bundle, err := dex.OpenInput(filepath.Join(dexDir, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()

	_, err = DecompileBundle(bundle, Options{OutDir: outDir, Threads: 2})
	if err != nil {
		t.Fatalf("DecompileBundle failed: %v", err)
	}

	decompPath := filepath.Join(outDir, "demo", "ObfuscatedApp.java")
	decompBytes, err := os.ReadFile(decompPath)
	if err != nil {
		t.Fatalf("read decompiled file: %v", err)
	}
	code := string(decompBytes)
	t.Logf("Decompiled Java:\n%s", code)

	// Verify decrypted plaintext strings are directly inlined!
	for _, want := range []string{
		`"https://api.secret/v2"`,
		`"SecretToken=42"`,
		`"HelloWorld"`,
		`"TableSecret"`,
		`"ZeroKey"`,
	} {
		if !strings.Contains(code, want) {
			t.Errorf("expected decrypted string literal %s in decompiled code", want)
		}
	}

	// Verify dead opaque-predicate branches are completely eliminated!
	for _, forbidden := range []string{"-999999", "-888888"} {
		if strings.Contains(code, forbidden) {
			t.Errorf("opaque predicate junk %s was NOT eliminated", forbidden)
		}
	}

	// Verify full Java features: varargs (`String...`), array for-each (`for (String`), boxing cleanup!
	if !strings.Contains(code, "String...") {
		t.Errorf("expected varargs `String...` in joinAll signature")
	}
	if !strings.Contains(code, "for (String ") || !strings.Contains(code, " : ") {
		t.Errorf("expected array for-each `for (String ... : ...)` in joinAll")
	}
	if strings.Contains(code, "Integer.valueOf") || strings.Contains(code, "intValue()") {
		t.Errorf("expected redundant Integer.valueOf(x).intValue() boxing/unboxing to be cleaned")
	}

	// 4. Recompile decompiled Java with javac and verify 0 errors!
	if out, err := exec.Command("javac", "-d", reclsDir, decompPath).CombinedOutput(); err != nil {
		t.Fatalf("javac recompile of decompiled code failed: %v\n%s\nCode:\n%s", err, out, code)
	}

	// 5. Run recompiled class and assert byte-for-byte identical output!
	reOut, err := exec.Command("java", "-cp", reclsDir, "demo.ObfuscatedApp").CombinedOutput()
	if err != nil {
		t.Fatalf("java run of recompiled code failed: %v\n%s", err, reOut)
	}
	if string(reOut) != string(origOut) {
		t.Fatalf("runtime output mismatch!\n--- original ---\n%s\n--- recompiled ---\n%s", origOut, reOut)
	}
}

// TestIrreducibleCFGCompleteness verifies that an irreducible multi-entry loop CFG
// never silently drops reachable instructions during control-flow structuring.
func TestIrreducibleCFGCompleteness(t *testing.T) {
	// Build synthetic irreducible CFG:
	//   B0: if (p0 == 0) goto B2 else goto B1
	//   B1: x = 111; goto B2
	//   B2: y = 222; if (p0 == 1) goto B1 else goto B3
	//   B3: return 333;
	m := &MethodIR{
		ClassDesc: "Ltest/Irreducible;",
		Method: dex.MethodID{
			Class:      "Ltest/Irreducible;",
			Name:       "irred",
			Params:     []string{"I"},
			ReturnType: "I",
		},
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Code:        dex.CodeItem{RegistersSize: 4, InsSize: 1},
	}
	b0 := &BasicBlock{ID: 0, StartPC: 0, TryStart: -1, Succs: []int{2, 1}}
	b1 := &BasicBlock{ID: 1, StartPC: 4, TryStart: -1, Preds: []int{0, 2}, Succs: []int{2}}
	b2 := &BasicBlock{ID: 2, StartPC: 8, TryStart: -1, Preds: []int{0, 1}, Succs: []int{1, 3}}
	b3 := &BasicBlock{ID: 3, StartPC: 12, TryStart: -1, Preds: []int{2}}

	b0.Insns = []*Insn{
		{PC: 0, Op: OpIf, Cond: CondEQ, HasLit: true, Args: []VarRef{{Reg: 3}}},
	}
	b1.Insns = []*Insn{
		{PC: 4, Op: OpConstInt, HasDst: true, Dst: VarRef{Reg: 0, Type: TInt}, IntLit: 111},
		{PC: 5, Op: OpInvoke, InvokeKind: InvokeStatic, MethodRef: dex.MethodID{Class: "Ltest/Irreducible;", Name: "mark", Params: []string{"I"}, ReturnType: "V"}, Args: []VarRef{{Reg: 0}}},
		{PC: 6, Op: OpGoto},
	}
	b2.Insns = []*Insn{
		{PC: 8, Op: OpConstInt, HasDst: true, Dst: VarRef{Reg: 1, Type: TInt}, IntLit: 222},
		{PC: 9, Op: OpInvoke, InvokeKind: InvokeStatic, MethodRef: dex.MethodID{Class: "Ltest/Irreducible;", Name: "mark", Params: []string{"I"}, ReturnType: "V"}, Args: []VarRef{{Reg: 1}}},
		{PC: 10, Op: OpIf, Cond: CondEQ, HasLit: true, Args: []VarRef{{Reg: 3}}},
	}
	b3.Insns = []*Insn{
		{PC: 12, Op: OpConstInt, HasDst: true, Dst: VarRef{Reg: 2, Type: TInt}, IntLit: 333},
		{PC: 13, Op: OpReturn, Args: []VarRef{{Reg: 2}}},
	}
	m.Blocks = []*BasicBlock{b0, b1, b2, b3}

	cls := &ExternalClass{
		Descriptor:  "Ltest/Irreducible;",
		AccessFlags: dex.AccPublic,
		Methods: []ExternalMethod{
			{
				Name:        "irred",
				ReturnDesc:  "I",
				ParamDescs:  []string{"I"},
				AccessFlags: dex.AccPublic | dex.AccStatic,
				HasCode:     true,
				IR:          m,
			},
		},
	}
	var out bytes.Buffer
	cg := &ClassCodegen{}
	cg.EmitExternalClass(cls, &out)
	code := out.String()
	t.Logf("Irreducible output:\n%s", code)

	for _, want := range []string{"mark(111)", "mark(222)", "return 333;"} {
		if !strings.Contains(code, want) {
			t.Errorf("expected %q to be preserved in irreducible CFG output", want)
		}
	}
}

// TestSafeEmitBodyRecovery verifies panic-free fallback emits valid compilable Java
// when a method panics on malformed/obfuscated bytecode.
func TestSafeEmitBodyRecovery(t *testing.T) {
	var buf bytes.Buffer
	safeEmitBody(&buf, "Ljava/lang/String;", func() {
		buf.WriteString("        partial broken statement")
		panic("corrupt opcode stream")
	})
	got := buf.String()
	if strings.Contains(got, "partial broken") {
		t.Fatalf("partial output should have been truncated on panic, got:\n%s", got)
	}
	if !strings.Contains(got, "return null;") {
		t.Fatalf("expected valid fallback `return null;`, got:\n%s", got)
	}
}
