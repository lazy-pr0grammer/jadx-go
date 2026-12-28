package jvm

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/clsp"
)

func TestBuildCLSTFromCompiledClasses(t *testing.T) {
	if _, err := exec.LookPath("javac"); err != nil {
		t.Skip("javac not found")
	}
	tmp := t.TempDir()
	src := `package sdk;
public class Base {
    public String greet(int n) { return "hi"; }
}
`
	jp := filepath.Join(tmp, "Base.java")
	_ = os.WriteFile(jp, []byte(src), 0o644)
	clsDir := filepath.Join(tmp, "cls")
	_ = os.MkdirAll(clsDir, 0o755)
	if out, err := exec.Command("javac", "-d", clsDir, jp).CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}

	outJCST := filepath.Join(tmp, "mini.jcst")
	n, err := BuildCLSTFromJars(outJCST, 35, 3500, []string{clsDir})
	if err != nil {
		t.Fatalf("BuildCLSTFromJars: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 class, got %d", n)
	}

	g, err := clsp.LoadFile(outJCST)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	g.AddAppClass("Lapp/Sub;", "Lsdk/Base;", nil)
	if !g.IsOverride("Lapp/Sub;", "greet", 1) {
		t.Fatalf("expected app.Sub.greet(int) to override sdk.Base.greet(int)")
	}
}
