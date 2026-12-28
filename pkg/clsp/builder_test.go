package clsp

import (
	"bytes"
	"testing"
)

func TestBuildAndLoadJCSTRoundtrip(t *testing.T) {
	inputs := []ClspClassInput{
		{
			Name:        "java.lang.Object",
			AccessFlags: 0x0001,
			Methods: []ClspMethodInput{
				{Name: "toString", ReturnDesc: "Ljava/lang/String;", AccessFlags: 0x0001},
				{Name: "equals", ParamDescs: []string{"Ljava/lang/Object;"}, ReturnDesc: "Z", AccessFlags: 0x0001},
				{Name: "secret", ReturnDesc: "V", AccessFlags: 0x0002}, // private -> skipped
			},
		},
		{
			Name:        "java.lang.String",
			AccessFlags: 0x0011,
			SuperName:   "java.lang.Object",
			Interfaces:  []string{"java.lang.CharSequence"},
			Methods: []ClspMethodInput{
				{Name: "length", ReturnDesc: "I", AccessFlags: 0x0001},
			},
		},
		{
			Name:        "java.lang.CharSequence",
			AccessFlags: 0x0601,
			SuperName:   "java.lang.Object",
			Methods: []ClspMethodInput{
				{Name: "length", ReturnDesc: "I", AccessFlags: 0x0401},
			},
		},
		{
			Name:        "com.example.Child",
			AccessFlags: 0x0001,
			SuperName:   "java.lang.Object",
			Interfaces:  []string{"java.lang.CharSequence"},
		},
		{
			Name:        "com.example.Sibling",
			AccessFlags: 0x0001,
			SuperName:   "java.lang.Object",
			Interfaces:  []string{"java.lang.CharSequence"},
		},
	}

	var buf bytes.Buffer
	if err := BuildFromInputs(&buf, 37, 3700, inputs); err != nil {
		t.Fatalf("BuildFromInputs failed: %v", err)
	}

	g, err := Load(&buf)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if g.APILevel != 37 || g.FullAPILevel != 3700 {
		t.Errorf("unexpected API levels: %d / %d", g.APILevel, g.FullAPILevel)
	}
	if !g.IsOverride("Lcom/example/Child;", "length", 0) {
		t.Errorf("expected Child.length() to be detected as @Override of CharSequence.length()")
	}
	if !g.IsOverride("Lcom/example/Child;", "toString", 0) {
		t.Errorf("expected Child.toString() to be detected as @Override of Object.toString()")
	}
	if g.IsOverride("Lcom/example/Child;", "secret", 0) {
		t.Errorf("private method should not be indexed in .jcst")
	}
	anc := g.CommonAncestor("Lcom/example/Child;", "Lcom/example/Sibling;")
	if anc != "Ljava/lang/CharSequence;" && anc != "Ljava/lang/Object;" {
		t.Errorf("unexpected common ancestor: %s", anc)
	}
}
