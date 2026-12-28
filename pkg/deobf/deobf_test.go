package deobf

import (
	"bytes"
	"encoding/binary"
	"hash/adler32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func TestDeobfAndMappings(t *testing.T) {
	tmp := t.TempDir()
	mapFile := filepath.Join(tmp, "proguard.map")
	const content = `
com.example.UserService -> a.b:
    java.lang.String userName -> f
    1:12:void fetchUser(int) -> m
c com.obf.x = CleanHelper
`
	if err := os.WriteFile(mapFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	r, err := New(Config{Enabled: true, MinLen: 3, MappingsPath: mapFile})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if got := r.RenameClass("La/b;", "b"); got != "UserService" {
		t.Errorf("expected UserService, got %q", got)
	}
	if got := r.RenameField("La/b;", "f"); got != "userName" {
		t.Errorf("expected userName, got %q", got)
	}
	if got := r.RenameMethod("La/b;", "m"); got != "fetchUser" {
		t.Errorf("expected fetchUser, got %q", got)
	}
	if got := r.RenameClass("Lcom/obf/x;", "x"); got != "CleanHelper" {
		t.Errorf("expected CleanHelper, got %q", got)
	}
	// Auto-deobfuscation for short unmapped names
	if got := r.RenameClass("Lcom/app/z;", "z"); !strings.HasPrefix(got, "C0001") {
		t.Errorf("expected C0001* alias for short class 'z', got %q", got)
	}
	// Framework classes untouched
	if got := r.RenameClass("Ljava/lang/String;", "String"); got != "String" {
		t.Errorf("framework class should not be renamed, got %q", got)
	}
}

func TestSaveAndLoadJOBFRoundtrip(t *testing.T) {
	tmp := t.TempDir()
	jobfPath := filepath.Join(tmp, "app.jobf")

	r1, err := New(Config{Enabled: true, MinLen: 3})
	if err != nil {
		t.Fatal(err)
	}
	cName := r1.RenameClass("La/b;", "b")
	fName := r1.RenameField("La/b;", "x")
	mName := r1.RenameMethod("La/b;", "y")
	if err := r1.SaveJOBF(jobfPath); err != nil {
		t.Fatalf("SaveJOBF failed: %v", err)
	}

	r2, err := New(Config{Enabled: false, MappingsPath: jobfPath})
	if err != nil {
		t.Fatalf("New with saved jobf failed: %v", err)
	}
	if got := r2.RenameClass("La/b;", "b"); got != cName {
		t.Errorf("roundtrip class = %q, want %q", got, cName)
	}
	if got := r2.RenameField("La/b;", "x"); got != fName {
		t.Errorf("roundtrip field = %q, want %q", got, fName)
	}
	if got := r2.RenameMethod("La/b;", "y"); got != mName {
		t.Errorf("roundtrip method = %q, want %q", got, mName)
	}
}

func TestPrepareDexDeterministicAndHierarchyAware(t *testing.T) {
	// Build a minimal DEX with:
	// - La/a; (app superclass declaring virtual method `a()V`)
	// - La/b; extends La/a; implements Ljava/lang/Runnable; declaring virtual methods `a()V` (overrides La/a;.a) and `run()V` (overrides SDK Runnable.run)
	dexBytes := buildHierarchyTestDex()
	files, err := dex.ParseAll("test.dex", dexBytes, nil)
	if err != nil || len(files) != 1 {
		t.Fatalf("ParseAll failed: %v", err)
	}
	df := files[0]

	g, err := clsp.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded failed: %v", err)
	}
	g.AddAppClass("La/a;", "Ljava/lang/Object;", nil)
	g.AddAppMethod("La/a;", "a", 0)
	g.AddAppClass("La/b;", "La/a;", []string{"Ljava/lang/Runnable;"})

	r1, _ := New(Config{Enabled: true, MinLen: 4}) // MinLen=4 so even 3-char "run" would be renamed if not SDK-protected!
	r1.PrepareDex(df, g)

	r2, _ := New(Config{Enabled: true, MinLen: 4})
	r2.PrepareDex(df, g)

	// 1. Determinism across runs
	if r1.RenameClass("La/a;", "a") != r2.RenameClass("La/a;", "a") ||
		r1.RenameClass("La/b;", "b") != r2.RenameClass("La/b;", "b") {
		t.Errorf("PrepareDex class renames not deterministic")
	}

	// 2. Subclass override inherits superclass method rename
	baseM := r1.RenameMethod("La/a;", "a")
	subM := r1.RenameMethod("La/b;", "a")
	if baseM == "a" || baseM != subM {
		t.Errorf("expected La/b;.a to inherit La/a;.a rename; got base=%q sub=%q", baseM, subM)
	}

	// 3. SDK interface override (Runnable.run) is preserved untouched despite len("run") < MinLen(4)
	if got := r1.RenameMethod("La/b;", "run"); got != "run" {
		t.Errorf("expected SDK override Runnable.run() to stay 'run', got %q", got)
	}
}

func buildHierarchyTestDex() []byte {
	// Strings: 0:"La/a;", 1:"La/b;", 2:"Ljava/lang/Object;", 3:"Ljava/lang/Runnable;", 4:"V", 5:"a", 6:"run"
	strs := []string{"La/a;", "La/b;", "Ljava/lang/Object;", "Ljava/lang/Runnable;", "V", "a", "run"}
	// Types: 0:La/a;, 1:La/b;, 2:Object, 3:Runnable, 4:V
	types := []uint32{0, 1, 2, 3, 4}
	// Protos: 0:()V (shorty=4, ret=4, params=0)
	// Methods: 0:La/a;.a()V, 1:La/b;.a()V, 2:La/b;.run()V
	type mSpec struct{ cls, proto, name uint32 }
	methods := []mSpec{
		{0, 0, 5},
		{1, 0, 5},
		{1, 0, 6},
	}

	headerSize := uint32(112)
	strIDsOff := headerSize
	typeIDsOff := strIDsOff + uint32(len(strs))*4
	protoIDsOff := typeIDsOff + uint32(len(types))*4
	methodIDsOff := protoIDsOff + 12
	classDefsOff := methodIDsOff + uint32(len(methods))*8
	dataOff := classDefsOff + 2*32

	var data bytes.Buffer
	align4 := func() {
		for data.Len()%4 != 0 {
			data.WriteByte(0)
		}
	}
	curOff := func() uint32 { return dataOff + uint32(data.Len()) }
	writeULEB := func(v uint32) {
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				b |= 0x80
			}
			data.WriteByte(b)
			if v == 0 {
				break
			}
		}
	}

	strOffs := make([]uint32, len(strs))
	for i, s := range strs {
		strOffs[i] = curOff()
		writeULEB(uint32(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}

	// Interfaces type_list for La/b;: [type 3 (Runnable)]
	align4()
	ifaceOff := curOff()
	_ = binary.Write(&data, binary.LittleEndian, uint32(1))
	_ = binary.Write(&data, binary.LittleEndian, uint16(3))

	// class_data for La/a;: 0 sf, 0 if, 0 dm, 1 vm (method 0)
	cd0 := curOff()
	writeULEB(0)
	writeULEB(0)
	writeULEB(0)
	writeULEB(1)
	writeULEB(0)
	writeULEB(dex.AccPublic)
	writeULEB(0)

	// class_data for La/b;: 0 sf, 0 if, 0 dm, 2 vm (method 1, method 2)
	cd1 := curOff()
	writeULEB(0)
	writeULEB(0)
	writeULEB(0)
	writeULEB(2)
	writeULEB(1)
	writeULEB(dex.AccPublic)
	writeULEB(0)
	writeULEB(1) // diff -> method 2
	writeULEB(dex.AccPublic)
	writeULEB(0)
	align4()

	fileSize := dataOff + uint32(data.Len())
	out := make([]byte, fileSize)
	le := binary.LittleEndian
	copy(out[0:8], []byte("dex\n035\x00"))
	le.PutUint32(out[32:36], fileSize)
	le.PutUint32(out[36:40], headerSize)
	le.PutUint32(out[40:44], dex.EndianConstant)
	le.PutUint32(out[56:60], uint32(len(strs)))
	le.PutUint32(out[60:64], strIDsOff)
	le.PutUint32(out[64:68], uint32(len(types)))
	le.PutUint32(out[68:72], typeIDsOff)
	le.PutUint32(out[72:76], 1)
	le.PutUint32(out[76:80], protoIDsOff)
	le.PutUint32(out[88:92], uint32(len(methods)))
	le.PutUint32(out[92:96], methodIDsOff)
	le.PutUint32(out[96:100], 2)
	le.PutUint32(out[100:104], classDefsOff)
	le.PutUint32(out[104:108], uint32(data.Len()))
	le.PutUint32(out[108:112], dataOff)

	for i, off := range strOffs {
		le.PutUint32(out[strIDsOff+uint32(i)*4:], off)
	}
	for i, si := range types {
		le.PutUint32(out[typeIDsOff+uint32(i)*4:], si)
	}
	le.PutUint32(out[protoIDsOff:], 4)
	le.PutUint32(out[protoIDsOff+4:], 4)
	le.PutUint32(out[protoIDsOff+8:], 0)
	for i, m := range methods {
		o := methodIDsOff + uint32(i)*8
		le.PutUint16(out[o:], uint16(m.cls))
		le.PutUint16(out[o+2:], uint16(m.proto))
		le.PutUint32(out[o+4:], m.name)
	}

	// class_def 0: La/a; extends Object
	o := classDefsOff
	le.PutUint32(out[o:], 0)
	le.PutUint32(out[o+4:], dex.AccPublic)
	le.PutUint32(out[o+8:], 2)
	le.PutUint32(out[o+16:], dex.NoIndex)
	le.PutUint32(out[o+24:], cd0)

	// class_def 1: La/b; extends La/a; implements Runnable
	o = classDefsOff + 32
	le.PutUint32(out[o:], 1)
	le.PutUint32(out[o+4:], dex.AccPublic)
	le.PutUint32(out[o+8:], 0)
	le.PutUint32(out[o+12:], ifaceOff)
	le.PutUint32(out[o+16:], dex.NoIndex)
	le.PutUint32(out[o+24:], cd1)

	copy(out[dataOff:], data.Bytes())
	le.PutUint32(out[8:12], adler32.Checksum(out[12:]))
	return out
}
