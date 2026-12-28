package ir

import (
	"bytes"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func TestDecompileRealHelloDex(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "hello.dex")
	b, err := dex.OpenInput(p)
	if err != nil {
		t.Fatalf("OpenInput failed: %v", err)
	}
	defer b.Close()

	var outputs []string
	stats, err := DecompileBundle(b, Options{
		Threads: 1,
		OnClass: func(classDesc string, source []byte) error {
			outputs = append(outputs, string(source))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("DecompileBundle failed: %v", err)
	}
	if stats.Classes == 0 || len(outputs) == 0 {
		t.Fatalf("expected decompiled classes, got %+v", stats)
	}
	src := outputs[0]
	t.Logf("Decompiled hello.dex:\n%s", src)
	if !strings.Contains(src, "class HelloWorld") {
		t.Errorf("expected HelloWorld class in output:\n%s", src)
	}
	if !strings.Contains(src, "println") {
		t.Errorf("expected println call in output:\n%s", src)
	}
}

func TestDecompileRealSmallApk(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "small.apk")
	b, err := dex.OpenInput(p)
	if err != nil {
		t.Fatalf("OpenInput failed: %v", err)
	}
	defer b.Close()

	var mu sync.Mutex
	outputs := make(map[string]string)
	stats, err := DecompileBundle(b, Options{
		Threads: 2,
		OnClass: func(classDesc string, source []byte) error {
			mu.Lock()
			outputs[classDesc] = string(source)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("DecompileBundle failed: %v", err)
	}
	if stats.Classes < 2 {
		t.Fatalf("expected >=2 classes in small.apk, got %d", stats.Classes)
	}
	for cls, src := range outputs {
		t.Logf("=== %s ===\n%s", cls, src)
		if !strings.Contains(src, "class ") {
			t.Errorf("missing class keyword in %s", cls)
		}
	}
}

func TestCFGSSATypeInferenceAndStructuring(t *testing.T) {
	// Synthesize an IR method directly for:
	//   int sumPositive(int n) {
	//     int sum = 0;
	//     int i = 0;
	//     while (i < n) {
	//       if (i > 0) {
	//         sum = sum + i;
	//       }
	//       i = i + 1;
	//     }
	//     return sum;
	//   }
	mir := &MethodIR{
		ClassDesc:   "Lcom/example/MathTest;",
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Method: dex.MethodID{
			Class:      "Lcom/example/MathTest;",
			Name:       "sumPositive",
			ReturnType: "I",
			Params:     []string{"I"},
		},
		Code: dex.CodeItem{
			RegistersSize: 3, // v0=sum, v1=i, v2=n (param)
			InsSize:       1,
		},
		Debug: dex.DebugInfo{
			ParamNames: []string{"n"},
		},
	}

	// Build decoded Dalvik instructions for the loop + if
	insns := []dex.DecodedInsn{
		{PC: 0, Size: 1, Op: 0x12, A: 0, B: 0},             // const/4 v0, 0 (sum = 0)
		{PC: 1, Size: 1, Op: 0x12, A: 1, B: 0},             // const/4 v1, 0 (i = 0)
		{PC: 2, Size: 2, Op: 0x35, A: 1, B: 2, Target: 10}, // if-ge v1, v2, :exit (10)
		{PC: 4, Size: 2, Op: 0x3d, A: 1, Target: 7},        // if-lez v1, :inc (7)
		{PC: 6, Size: 1, Op: 0xb0, A: 0, B: 1},             // add-int/2addr v0, v1
		{PC: 7, Size: 2, Op: 0xd8, A: 1, B: 1, C: 1},       // add-int/lit8 v1, v1, 1
		{PC: 9, Size: 1, Op: 0x28, B: -7, Target: 2},       // goto :loop (2)
		{PC: 10, Size: 1, Op: 0x0f, A: 0},                  // return v0
	}

	BuildCFG(mir, insns)
	BuildSSA(mir)
	InferTypes(mir)
	reg := StructureCFG(mir)

	cg := &ClassCodegen{
		classDesc:  mir.ClassDesc,
		pkgName:    "com.example",
		className:  "MathTest",
		imports:    map[string]string{},
		importList: map[string]bool{},
	}
	mc := newMethodCodegen(cg, mir, map[string]bool{"n": true})
	var buf bytes.Buffer
	mc.emitMethodRegion(&buf, reg)
	out := buf.String()
	t.Logf("Structured sumPositive:\n%s", out)

	if !strings.Contains(out, "for (") {
		t.Errorf("expected structured for loop, got:\n%s", out)
	}
	if !strings.Contains(out, "if (") {
		t.Errorf("expected structured if statement, got:\n%s", out)
	}
	if !strings.Contains(out, "return ") {
		t.Errorf("expected return statement, got:\n%s", out)
	}
}

func TestGenericSignatureParser(t *testing.T) {
	cg := &ClassCodegen{
		pkgName:    "demo",
		className:  "Box",
		imports:    map[string]string{"Box": "demo.Box"},
		importList: map[string]bool{},
	}
	cs, ok := cg.ParseClassSignature("<T:Ljava/lang/Number;:Ljava/lang/Comparable<TT;>;>Ljava/lang/Object;Ljava/io/Serializable;")
	if !ok {
		t.Fatalf("ParseClassSignature failed")
	}
	if cs.TypeParams != "<T extends Number & Comparable<T>>" {
		t.Errorf("unexpected TypeParams: %q", cs.TypeParams)
	}
	if len(cs.Interfaces) != 1 || cs.Interfaces[0] != "Serializable" {
		t.Errorf("unexpected Interfaces: %v", cs.Interfaces)
	}

	ms, ok := cg.ParseMethodSignature("<R:Ljava/lang/Object;>(Ljava/util/List<+TR;>;)Ljava/util/Map<Ljava/lang/String;TR;>;")
	if !ok {
		t.Fatalf("ParseMethodSignature failed")
	}
	if ms.TypeParams != "<R>" || len(ms.Params) != 1 || ms.Params[0] != "List<? extends R>" || ms.ReturnType != "Map<String, R>" {
		t.Errorf("unexpected MethodSig: %+v", ms)
	}

	fs, ok := cg.ParseFieldSignature("Ljava/util/List<Ljava/lang/String;>;")
	if !ok || fs != "List<String>" {
		t.Errorf("unexpected FieldSig: %q (ok=%v)", fs, ok)
	}
}
