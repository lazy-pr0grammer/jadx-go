package ir

import (
	"bytes"
	"strings"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func TestKotlinIntrinsicsCleanup(t *testing.T) {
	mir := &MethodIR{
		ClassDesc:   "Lcom/example/KtDemo;",
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Method: dex.MethodID{
			Class:      "Lcom/example/KtDemo;",
			Name:       "greet",
			ReturnType: "Z",
			Params:     []string{"Ljava/lang/String;", "Ljava/lang/String;"},
		},
		Code: dex.CodeItem{RegistersSize: 4, InsSize: 2},
	}

	bb := &BasicBlock{ID: 0, StartPC: 0, EndPC: 6, IDom: -1, TryStart: -1}
	bb.Insns = []*Insn{
		{PC: 0, Op: OpConstStr, HasDst: true, Dst: VarRef{Reg: 0, Type: TString}, StrLit: "userName"},
		{PC: 1, Op: OpInvoke, InvokeKind: InvokeStatic,
			MethodRef: dex.MethodID{Class: "Lkotlin/jvm/internal/Intrinsics;", Name: "checkNotNullParameter", ReturnType: "V", Params: []string{"Ljava/lang/Object;", "Ljava/lang/String;"}},
			Args:      []VarRef{{Reg: 2}, {Reg: 0}}},
		{PC: 2, Op: OpInvoke, InvokeKind: InvokeStatic, HasDst: true, Dst: VarRef{Reg: 1, Type: TBoolean},
			MethodRef: dex.MethodID{Class: "Lkotlin/jvm/internal/Intrinsics;", Name: "areEqual", ReturnType: "Z", Params: []string{"Ljava/lang/Object;", "Ljava/lang/Object;"}},
			Args:      []VarRef{{Reg: 2}, {Reg: 3}}},
		{PC: 3, Op: OpReturn, Args: []VarRef{{Reg: 1}}},
	}
	mir.Blocks = []*BasicBlock{bb}

	ext := &ExternalClass{
		Descriptor: "Lcom/example/KtDemo;",
		SuperDesc:  "Ljava/lang/Object;",
		Methods: []ExternalMethod{{
			Name:        "greet",
			ReturnDesc:  "Z",
			ParamDescs:  []string{"Ljava/lang/String;", "Ljava/lang/String;"},
			AccessFlags: dex.AccPublic | dex.AccStatic,
			HasCode:     true,
			IR:          mir,
		}},
	}

	var cg ClassCodegen
	var out bytes.Buffer
	cg.EmitExternalClass(ext, &out)
	src := out.String()
	t.Logf("Kotlin cleaned output:\n%s", src)

	if strings.Contains(src, "checkNotNullParameter") {
		t.Errorf("expected checkNotNullParameter to be stripped:\n%s", src)
	}
	if !strings.Contains(src, "String userName") {
		t.Errorf("expected recovered parameter name 'userName':\n%s", src)
	}
	if !strings.Contains(src, "Objects.equals(userName,") {
		t.Errorf("expected Intrinsics.areEqual rewritten to Objects.equals:\n%s", src)
	}
}

func TestLambdaMetafactoryFormatting(t *testing.T) {
	mir := &MethodIR{
		ClassDesc:   "Lcom/example/LambdaDemo;",
		AccessFlags: dex.AccPublic | dex.AccStatic,
		Method: dex.MethodID{
			Class:      "Lcom/example/LambdaDemo;",
			Name:       "make",
			ReturnType: "Ljava/lang/Runnable;",
		},
		Code: dex.CodeItem{RegistersSize: 2, InsSize: 0},
	}

	bb := &BasicBlock{ID: 0, StartPC: 0, EndPC: 2, IDom: -1, TryStart: -1}
	bb.Insns = []*Insn{
		{
			PC: 0, Op: OpInvoke, InvokeKind: InvokeCustom, HasDst: true,
			Dst: VarRef{Reg: 0, Type: TypeFromDesc("Ljava/lang/Runnable;")},
			CallSite: dex.CallSite{
				Valid:      true,
				MethodName: "run",
				Bootstrap: dex.MethodHandle{
					Type:      dex.MHInvokeStatic,
					MethodRef: dex.MethodID{Class: "Ljava/lang/invoke/LambdaMetafactory;", Name: "metafactory"},
				},
				ImplHandle: dex.MethodHandle{
					Type:      dex.MHInvokeStatic,
					MethodRef: dex.MethodID{Class: "Lcom/example/LambdaDemo;", Name: "lambda$make$0"},
				},
			},
		},
		{PC: 1, Op: OpReturn, Args: []VarRef{{Reg: 0}}},
	}
	mir.Blocks = []*BasicBlock{bb}

	ext := &ExternalClass{
		Descriptor: "Lcom/example/LambdaDemo;",
		SuperDesc:  "Ljava/lang/Object;",
		Methods: []ExternalMethod{{
			Name:        "make",
			ReturnDesc:  "Ljava/lang/Runnable;",
			AccessFlags: dex.AccPublic | dex.AccStatic,
			HasCode:     true,
			IR:          mir,
		}},
	}
	var cg ClassCodegen
	var out bytes.Buffer
	cg.EmitExternalClass(ext, &out)
	src := out.String()
	t.Logf("Lambda output:\n%s", src)
	if !strings.Contains(src, "() -> lambda$make$0()") {
		t.Errorf("expected lambda expression in output:\n%s", src)
	}
}
