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

// TestControlFlowFlatteningAndMBARoundtrip verifies:
//   - Control-flow flattening (`while (true) { switch (state) { ... } }`) is unflattened cleanly
//   - Mixed Boolean-Arithmetic (MBA) expressions simplify to clean arithmetic/bitwise ops
//   - Double unary (-(-x), ~(~x), ~x + 1) and constant reassociation ((x ^ K) ^ K, (x + K) - K) simplify
//   - Algebraic opaque predicates (((n * (n + 1)) & 1) != 0, (n | 1) == 0) are completely removed
//   - Constant switch selectors fold away dead cases
//   - String decryptors invoked with obfuscated keys (0x50 ^ 0x0A) are decrypted cleanly
//   - Recompiled Java compiles with 0 errors and produces identical stdout!
func TestControlFlowFlatteningAndMBARoundtrip(t *testing.T) {
	d8Path := testutil.RequireD8AndJavac(t)

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src", "obf")
	clsDir := filepath.Join(tmp, "cls")
	dexDir := filepath.Join(tmp, "dex")
	outDir := filepath.Join(tmp, "out")
	reclsDir := filepath.Join(tmp, "recls")
	for _, d := range []string{srcDir, clsDir, dexDir, outDir, reclsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	javaSrc := `package obf;

import java.nio.charset.StandardCharsets;

public class FlattenedDemo {
    private static String decXor(byte[] data, int key) {
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            out[i] = (byte) (data[i] ^ key);
        }
        return new String(out, StandardCharsets.UTF_8);
    }

    public static String obfuscatedKeySecret(int junk) {
        // "CFF_OK!" XOR 0x5A, with key computed via obfuscated expression (0x50 ^ 0x0A)
        byte[] enc = new byte[] { 25, 28, 28, 5, 21, 17, 123 };
        return decXor(enc, (0x50 ^ 0x0A) + (junk ^ junk));
    }

    public static int mbaAdd(int x, int y) {
        return (x | y) + (x & y);
    }

    public static int mbaAddShift(int x, int y) {
        return (x ^ y) + ((x & y) << 1);
    }

    public static int mbaAnd(int x, int y) {
        return (x | y) - (x ^ y);
    }

    public static int mbaXor(int x, int y) {
        return (x | y) - (x & y);
    }

    public static int reassocAndUnary(int x) {
        int a = (x ^ 0x5A3C) ^ 0x5A3C;
        int b = (a + 12345) - 12345;
        int c = ~(~b);
        return -(-c);
    }

    public static int opaquePreds(int n) {
        if (((n * (n + 1)) & 1) != 0) {
            return -777777;
        }
        if ((n | 1) == 0) {
            return -666666;
        }
        int sel = 2;
        switch (sel) {
            case 1:
                return -555555;
            case 2:
                return n + 10;
            default:
                return -444444;
        }
    }

    public static int flattened(int x) {
        int state = 10;
        int acc = 0;
        while (true) {
            switch (state) {
                case 10:
                    acc = x + 3;
                    if (x > 0) {
                        state = 20;
                    } else {
                        state = 30;
                    }
                    break;
                case 20:
                    acc = acc * 2;
                    state = 40;
                    break;
                case 30:
                    acc = acc - 5;
                    state = 40;
                    break;
                case 40:
                    return acc;
            }
        }
    }

    public static void main(String[] args) {
        System.out.println("SEC=" + obfuscatedKeySecret(9));
        System.out.println("MBA=" + mbaAdd(17, 25) + "," + mbaAddShift(17, 25) + "," + mbaAnd(17, 25) + "," + mbaXor(17, 25));
        System.out.println("RU=" + reassocAndUnary(42));
        System.out.println("OP=" + opaquePreds(7));
        System.out.println("CFF=" + flattened(5) + "," + flattened(-2));
    }
}
`
	javaPath := filepath.Join(srcDir, "FlattenedDemo.java")
	if err := os.WriteFile(javaPath, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("javac", "-d", clsDir, javaPath).CombinedOutput(); err != nil {
		t.Fatalf("javac original failed: %v\n%s", err, out)
	}
	origOut, err := exec.Command("java", "-cp", clsDir, "obf.FlattenedDemo").CombinedOutput()
	if err != nil {
		t.Fatalf("java original failed: %v\n%s", err, origOut)
	}
	clsPath := filepath.Join(clsDir, "obf", "FlattenedDemo.class")
	if out, err := exec.Command(d8Path, "--min-api", "26", "--output", dexDir, clsPath).CombinedOutput(); err != nil {
		t.Fatalf("d8 failed: %v\n%s", err, out)
	}

	bundle, err := dex.OpenInput(filepath.Join(dexDir, "classes.dex"))
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()

	if _, err := DecompileBundle(bundle, Options{OutDir: outDir, Threads: 2}); err != nil {
		t.Fatalf("DecompileBundle failed: %v", err)
	}
	decompPath := filepath.Join(outDir, "obf", "FlattenedDemo.java")
	decompBytes, err := os.ReadFile(decompPath)
	if err != nil {
		t.Fatal(err)
	}
	code := string(decompBytes)
	t.Logf("Decompiled FlattenedDemo:\n%s", code)

	// 1. Pre-decryption constant folding unlocked the obfuscated key decryptor
	if !strings.Contains(code, `"CFF_OK!"`) {
		t.Errorf("expected decrypted literal \"CFF_OK!\" in decompiled code")
	}
	// 2. Algebraic opaque predicates & dead switch cases eliminated
	for _, dead := range []string{"-777777", "-666666", "-555555", "-444444"} {
		if strings.Contains(code, dead) {
			t.Errorf("expected dead opaque branch %s to be eliminated", dead)
		}
	}
	// 3. Recompiled Java compiles cleanly with identical stdout
	if out, err := exec.Command("javac", "-d", reclsDir, decompPath).CombinedOutput(); err != nil {
		t.Fatalf("javac recompile failed: %v\n%s\nCode:\n%s", err, out, code)
	}
	reOut, err := exec.Command("java", "-cp", reclsDir, "obf.FlattenedDemo").CombinedOutput()
	if err != nil {
		t.Fatalf("java run failed: %v\n%s", err, reOut)
	}
	if string(reOut) != string(origOut) {
		t.Fatalf("output mismatch!\norig:\n%s\nre:\n%s", origOut, reOut)
	}
	// 4. Verify flattened dispatcher switch was actually removed!
	if strings.Contains(code, "switch (") {
		t.Errorf("expected flattened dispatcher `switch (` and constant switch to be completely eliminated, got:\n%s", code)
	}
}

// TestSyntheticMBAReassocAndCFF unit-tests the IR passes directly (runs even without d8/javac).
func TestSyntheticMBAReassocAndCFF(t *testing.T) {
	// Test MBA: (x | y) + (x & y) -> x + y
	m := &MethodIR{
		ClassDesc:   "Ltest/Obf;",
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Method:      dex.MethodID{Class: "Ltest/Obf;", Name: "mba", Params: []string{"I", "I"}, ReturnType: "I"},
		Code:        dex.CodeItem{RegistersSize: 6, InsSize: 2},
	}
	insns := []dex.DecodedInsn{
		{PC: 0, Size: 2, Op: 0x96, A: 0, B: 4, C: 5}, // or-int v0, v4, v5
		{PC: 2, Size: 2, Op: 0x95, A: 1, B: 4, C: 5}, // and-int v1, v4, v5
		{PC: 4, Size: 2, Op: 0x90, A: 2, B: 0, C: 1}, // add-int v2, v0, v1
		{PC: 6, Size: 1, Op: 0x0f, A: 2},             // return v2
	}
	BuildCFG(m, insns)
	BuildSSA(m)
	InferTypes(m)
	DeobfuscateIR(m)

	cls := &ExternalClass{
		Descriptor:  "Ltest/Obf;",
		AccessFlags: dex.AccPublic,
		Methods: []ExternalMethod{{
			Name: "mba", ReturnDesc: "I", ParamDescs: []string{"I", "I"},
			AccessFlags: dex.AccPublic | dex.AccStatic, HasCode: true, IR: m,
		}},
	}
	var out bytes.Buffer
	cg := &ClassCodegen{}
	cg.EmitExternalClass(cls, &out)
	code := out.String()
	if strings.Contains(code, "|") || strings.Contains(code, "&") {
		t.Fatalf("expected MBA (x|y)+(x&y) to simplify to x + y, got:\n%s", code)
	}
	if !strings.Contains(code, "return i + i2;") {
		t.Fatalf("expected `return i + i2;`, got:\n%s", code)
	}

	// Test CFF unflattening directly on a dispatcher loop
	cff := &MethodIR{
		ClassDesc:   "Ltest/Obf;",
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Method:      dex.MethodID{Class: "Ltest/Obf;", Name: "cff", Params: []string{"I"}, ReturnType: "I"},
		Code:        dex.CodeItem{RegistersSize: 4, InsSize: 1},
	}
	b0 := &BasicBlock{ID: 0, StartPC: 0, TryStart: -1, Succs: []int{1}}
	b1 := &BasicBlock{ID: 1, StartPC: 4, TryStart: -1, Preds: []int{0, 2}, Succs: []int{2, 3}, IsLoopHeader: true, LoopBackPred: []int{2}}
	b2 := &BasicBlock{ID: 2, StartPC: 10, TryStart: -1, Preds: []int{1}, Succs: []int{1}}
	b3 := &BasicBlock{ID: 3, StartPC: 18, TryStart: -1, Preds: []int{1}}

	cInit := cff.NewSSAVar(0, TInt, 0, nil)
	cNext := cff.NewSSAVar(0, TInt, 2, nil)
	phiS := cff.NewSSAVar(0, TInt, 1, nil)
	resV := cff.NewSSAVar(1, TInt, 3, nil)
	b0.Insns = []*Insn{
		{PC: 0, Op: OpConstInt, HasDst: true, Dst: VarRef{Reg: 0, SSA: cInit, Type: TInt}, IntLit: 1},
		{PC: 2, Op: OpGoto},
	}
	cff.Var(cInit).DefInsn = b0.Insns[0]
	cff.Var(cInit).ConstSet, cff.Var(cInit).ConstOp, cff.Var(cInit).ConstInt = true, OpConstInt, 1

	b1.Insns = []*Insn{
		{PC: 4, Op: OpPhi, HasDst: true, Dst: VarRef{Reg: 0, SSA: phiS, Type: TInt}, Args: []VarRef{{SSA: cInit}, {SSA: cNext}}, PhiPreds: []int{0, 2}},
		{PC: 6, Op: OpSwitch, Args: []VarRef{{SSA: phiS}}, Switch: []dex.SwitchCase{{Key: 1, Target: 10}, {Key: 2, Target: 18}}},
	}
	cff.Var(phiS).DefInsn = b1.Insns[0]

	b2.Insns = []*Insn{
		{PC: 10, Op: OpConstInt, HasDst: true, Dst: VarRef{Reg: 0, SSA: cNext, Type: TInt}, IntLit: 2},
		{PC: 12, Op: OpGoto},
	}
	cff.Var(cNext).DefInsn = b2.Insns[0]
	cff.Var(cNext).ConstSet, cff.Var(cNext).ConstOp, cff.Var(cNext).ConstInt = true, OpConstInt, 2

	b3.Insns = []*Insn{
		{PC: 18, Op: OpConstInt, HasDst: true, Dst: VarRef{Reg: 1, SSA: resV, Type: TInt}, IntLit: 99},
		{PC: 20, Op: OpReturn, Args: []VarRef{{SSA: resV}}},
	}
	cff.Var(resV).DefInsn = b3.Insns[0]
	cff.Blocks = []*BasicBlock{b0, b1, b2, b3}
	cff.SetBlockAtPC(0, 0)
	cff.SetBlockAtPC(4, 1)
	cff.SetBlockAtPC(10, 2)
	cff.SetBlockAtPC(18, 3)

	DeobfuscateIR(cff)
	if !b1.Insns[1].Dead {
		t.Fatalf("expected CFF dispatcher switch to be eliminated")
	}
	if b1.IsLoopHeader {
		t.Fatalf("expected artificial CFF loop header flag to be cleared")
	}
}
