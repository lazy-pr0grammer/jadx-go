package ir

import (
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func TestParseSMAPAndKotlinMetadata(t *testing.T) {
	smapRaw := `SMAP
UserRepo.kt
Kotlin
*S Kotlin
*F
+ 1 UserRepo.kt
com/example/UserRepoKt
*L
1#1,45:1
*E`
	smap := ParseSMAP(smapRaw)
	if smap == nil || len(smap.Files) != 1 {
		t.Fatalf("expected 1 SMAP file, got %+v", smap)
	}
	fp, alias := smap.PrimarySourceAlias()
	if fp != "com/example/UserRepoKt" || alias != "UserRepo" {
		t.Fatalf("unexpected SMAP alias: path=%q alias=%q", fp, alias)
	}

	anns := []dex.Annotation{
		{
			TypeDesc: "Lkotlin/Metadata;",
			Elements: []dex.AnnotationElement{
				{Name: "k", Value: dex.EncodedValue{Type: dex.ValueInt, IntVal: 1}},
				{Name: "mv", Value: dex.EncodedValue{Type: dex.ValueArray, ArrayVal: []dex.EncodedValue{
					{Type: dex.ValueInt, IntVal: 2},
					{Type: dex.ValueInt, IntVal: 0},
				}}},
				{Name: "d2", Value: dex.EncodedValue{Type: dex.ValueArray, ArrayVal: []dex.EncodedValue{
					{Type: dex.ValueString, StrVal: "Companion"},
				}}},
			},
		},
		{
			TypeDesc: "Lkotlin/jvm/internal/SourceDebugExtension;",
			Elements: []dex.AnnotationElement{
				{Name: "value", Value: dex.EncodedValue{Type: dex.ValueString, StrVal: smapRaw}},
			},
		},
	}

	km := ExtractKotlinMetadata(anns)
	if km == nil || km.Kind != 1 || !km.HasComp || km.ClassAlias != "UserRepo" {
		t.Fatalf("unexpected KotlinClassMeta: %+v", km)
	}
	km.IsDataCls = true
	km.FieldHints = map[string]string{"a": "userId", "b": "email"}
	hdr := formatKotlinComment(km)
	for _, want := range []string{"Kotlin 2.0 data class", "source: com/example/UserRepoKt", "alias: UserRepo", "a=userId", "b=email"} {
		if !strings.Contains(hdr, want) {
			t.Errorf("expected %q in Kotlin comment %q", want, hdr)
		}
	}
}

func TestCleanKotlinCloseFinally(t *testing.T) {
	m := &MethodIR{
		ClassDesc:   "Lkt/Demo;",
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Method:      dex.MethodID{Class: "Lkt/Demo;", Name: "f", ReturnType: "V"},
	}
	resV := m.NewSSAVar(0, TypeFromDesc("Ljava/io/Closeable;"), 0, nil)
	nullV := m.NewSSAVar(1, TNull, 0, nil)
	nullInsn := &Insn{Op: OpConstNull, HasDst: true, Dst: VarRef{Reg: 1, SSA: nullV, Type: TNull}}
	m.Var(nullV).DefInsn = nullInsn

	closeCall := &Insn{
		Op:         OpInvoke,
		InvokeKind: InvokeStatic,
		MethodRef:  dex.MethodID{Class: "Lkotlin/io/CloseableKt;", Name: "closeFinally", Params: []string{"Ljava/io/Closeable;", "Ljava/lang/Throwable;"}, ReturnType: "V"},
		Args:       []VarRef{{Reg: 0, SSA: resV}, {Reg: 1, SSA: nullV}},
	}
	m.Blocks = []*BasicBlock{{ID: 0, TryStart: -1, Insns: []*Insn{nullInsn, closeCall}}}

	cleanKotlinCloseFinally(m)
	if closeCall.InvokeKind != InvokeInterface || closeCall.MethodRef.Name != "close" || len(closeCall.Args) != 1 {
		t.Fatalf("expected CloseableKt.closeFinally(res, null) rewritten to res.close(), got %+v", closeCall)
	}
}

func TestDecodeRealKotlinMetadataProtobuf(t *testing.T) {
	// Exact @Metadata(d1, d2, k=1, mv={1,8,0}) from jadx-plugins/jadx-kotlin-metadata/src/test/smali/deobf/TestKotlinMetadata/a.smali
	d1 := []string{
		"\u0000&\n\u0002\u0018\u0002\n\u0002\u0010\u0000\n\u0002\u0010\u000e\n\u0000\n\u0002\u0010\u0008\n\u0002\u0008\u0002\n\u0002\u0010\u000b\n\u0002\u0008\u0008\n\u0002\u0010\n\n\u0002\u0008\u000b\u0008\u0086\u0008\u0018\u0000 \u00192\u00020\u0001:\u0001\u001aB\u0017\u0012\u0006\u0010\u000c\u001a\u00020\u0002\u0012\u0006\u0010\u000f\u001a\u00020\u0004\u00a2\u0006\u0004\u0008\u0017\u0010\u0018J\t\u0010\u0003\u001a\u00020\u0002H\u00d6\u0001J\t\u0010\u0005\u001a\u00020\u0004H\u00d6\u0001J\u0013\u0010\u0008\u001a\u00020\u00072\u0008\u0010\u0006\u001a\u0004\u0018\u00010\u0001H\u00d6\u0003R\u0017\u0010\u000c\u001a\u00020\u00028\u0006\u00a2\u0006\u000c\n\u0004\u0008\t\u0010\n\u001a\u0004\u0008\t\u0010\u000bR\u0014\u0010\u000f\u001a\u00020\u00048\u0002X\u0082\u0004\u00a2\u0006\u0006\n\u0004\u0008\r\u0010\u000eR\"\u0010\u0016\u001a\u00020\u00108\u0006@\u0006X\u0086\u000e\u00a2\u0006\u0012\n\u0004\u0008\u0011\u0010\u0012\u001a\u0004\u0008\u0013\u0010\u0014\"\u0004\u0008\r\u0010\u0015\u00a8\u0006\u001b",
	}
	d2 := []string{
		"Ldeobf/DataClassSample;", "", "", "toString", "", "hashCode", "other", "", "equals",
		"a", "Ljava/lang/String;", "()Ljava/lang/String;", "name", "b", "I", "id", "", "c", "S",
		"getInner", "()S", "(S)V", "inner", "<init>", "(Ljava/lang/String;I)V", "d", "Companion", "app_release",
	}

	anns := []dex.Annotation{{
		TypeDesc: "Lkotlin/Metadata;",
		Elements: []dex.AnnotationElement{
			{Name: "k", Value: dex.EncodedValue{Type: dex.ValueInt, IntVal: 1}},
			{Name: "d1", Value: dex.EncodedValue{Type: dex.ValueArray, ArrayVal: []dex.EncodedValue{{Type: dex.ValueString, StrVal: d1[0]}}}},
			{Name: "d2", Value: dex.EncodedValue{Type: dex.ValueArray, ArrayVal: func() []dex.EncodedValue {
				out := make([]dex.EncodedValue, len(d2))
				for i, s := range d2 {
					out[i] = dex.EncodedValue{Type: dex.ValueString, StrVal: s}
				}
				return out
			}()}},
		},
	}}

	meta := ExtractKotlinMetadata(anns)
	if meta == nil {
		t.Fatal("expected non-nil KotlinClassMeta")
	}
	t.Logf("Decoded meta: FQName=%q Alias=%q IsData=%v Companion=%q Ctors=%v Funcs=%+v Props=%v",
		meta.FQName, meta.ClassAlias, meta.IsDataCls, meta.CompanionName, meta.Constructors, meta.Functions, meta.Properties)

	if !meta.IsDataCls {
		t.Errorf("expected IsDataCls=true")
	}
	if meta.ClassAlias != "DataClassSample" {
		t.Errorf("expected ClassAlias=DataClassSample, got %q", meta.ClassAlias)
	}
	if eqParams := meta.LookupParamNames("equals", 1); len(eqParams) != 1 || eqParams[0] != "other" {
		t.Errorf("expected equals param [other], got %v", eqParams)
	}
	if ctorParams := meta.LookupParamNames("<init>", 2); len(ctorParams) != 2 || ctorParams[0] != "name" || ctorParams[1] != "id" {
		t.Errorf("expected <init> params [name id], got %v", ctorParams)
	}
	if len(meta.Properties) != 3 || meta.Properties[0] != "name" || meta.Properties[1] != "id" || meta.Properties[2] != "inner" {
		t.Errorf("expected properties [name id inner], got %v", meta.Properties)
	}
}

func TestCleanKotlinCoroutines(t *testing.T) {
	m := &MethodIR{
		ClassDesc: "Lkt/SuspendFlow;",
		Method:    dex.MethodID{Class: "Lkt/SuspendFlow;", Name: "invokeSuspend", Params: []string{"Ljava/lang/Object;"}, ReturnType: "Ljava/lang/Object;"},
	}
	p0 := m.NewSSAVar(1, TObject, -1, nil)
	m.Var(p0).IsParam = true
	m.Params = []int32{p0}

	suspV := m.NewSSAVar(0, TObject, 0, nil)
	suspInsn := &Insn{
		Op:         OpInvoke,
		InvokeKind: InvokeStatic,
		HasDst:     true,
		Dst:        VarRef{Reg: 0, SSA: suspV, Type: TObject},
		MethodRef:  dex.MethodID{Class: "Lkotlin/coroutines/intrinsics/IntrinsicsKt;", Name: "getCOROUTINE_SUSPENDED", ReturnType: "Ljava/lang/Object;"},
	}
	m.Var(suspV).DefInsn = suspInsn
	m.Blocks = []*BasicBlock{{ID: 0, TryStart: -1, Insns: []*Insn{suspInsn}}}

	CleanKotlinCoroutines(m)
	if m.Var(p0).Name != "result" {
		t.Errorf("expected invokeSuspend param named 'result', got %q", m.Var(p0).Name)
	}
	if m.Var(suspV).Name != "coroutineSuspended" {
		t.Errorf("expected COROUTINE_SUSPENDED var named 'coroutineSuspended', got %q", m.Var(suspV).Name)
	}
}
