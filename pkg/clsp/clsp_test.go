package clsp

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestLoadRealCoreJcst(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "core.jcst")
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	g, err := LoadFile(p)
	if err != nil {
		t.Fatalf("LoadFile(%s) failed: %v", p, err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	usedMiB := float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)) / (1 << 20)
	t.Logf("core.jcst loaded: api=%d classes=%d heapDelta=%.2f MiB", g.APILevel, g.ClassCount(), usedMiB)

	if g.ClassCount() < 1000 {
		t.Fatalf("expected >= 1000 SDK classes, got %d", g.ClassCount())
	}

	// Verify subtype & common ancestor lookups
	if !g.IsSubtype("Ljava/util/ArrayList;", "Ljava/util/List;") {
		t.Errorf("expected ArrayList subtype of List")
	}
	anc := g.CommonAncestor("Ljava/util/ArrayList;", "Ljava/util/LinkedList;")
	t.Logf("CommonAncestor(ArrayList, LinkedList) = %s", anc)
	if anc != "Ljava/util/AbstractList;" && anc != "Ljava/util/List;" {
		t.Errorf("unexpected common ancestor: %s", anc)
	}

	// Verify @Override detection
	g.AddAppClass("Lcom/example/MyActivity;", "Landroid/app/Activity;", nil)
	if !g.IsOverride("Lcom/example/MyActivity;", "onCreate", 1) {
		t.Errorf("expected MyActivity.onCreate(Bundle) to be detected as @Override")
	}
	if !g.IsOverride("Lcom/example/MyActivity;", "toString", 0) {
		t.Errorf("expected MyActivity.toString() to be detected as @Override")
	}
	if g.IsOverride("Lcom/example/MyActivity;", "nonExistentCustomMethodXYZ", 0) {
		t.Errorf("unexpected @Override for non-existent method")
	}
}

func TestLoadEmbeddedCoreJcst(t *testing.T) {
	g, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded failed: %v", err)
	}
	if g.ClassCount() < 7000 {
		t.Fatalf("expected >= 7000 embedded Android SDK classes, got %d", g.ClassCount())
	}
	if !g.IsSubtype("Ljava/util/ArrayList;", "Ljava/util/List;") {
		t.Errorf("expected ArrayList subtype of List")
	}
	g.AddAppClass("Lcom/example/MyTask;", "Ljava/lang/Object;", []string{"Ljava/lang/Runnable;"})
	if !g.IsOverride("Lcom/example/MyTask;", "run", 0) {
		t.Errorf("expected MyTask.run() to override Runnable.run()")
	}
	owner, isSDK, found := g.FindAncestorMethodOwner("Lcom/example/MyTask;", "run", 0)
	if !found || !isSDK || owner != "Ljava/lang/Runnable;" {
		t.Errorf("FindAncestorMethodOwner(MyTask.run) = (%q, %v, %v), want (Runnable, true, true)", owner, isSDK, found)
	}
}
