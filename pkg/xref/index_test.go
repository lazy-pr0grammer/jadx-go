package xref

import (
	"path/filepath"
	"testing"

	"github.com/skylot/jadx/jadx-go/pkg/dex"
)

func TestSearchAndXRefsOnRealSmallApk(t *testing.T) {
	apk := filepath.Join("..", "..", "testdata", "fixtures", "small.apk")
	b, err := dex.OpenInput(apk)
	if err != nil {
		t.Fatalf("OpenInput failed: %v", err)
	}
	defer b.Close()

	hits, err := SearchBundle(b, "SmallApp", 20)
	if err != nil {
		t.Fatalf("SearchBundle failed: %v", err)
	}
	if len(hits) == 0 {
		t.Fatalf("expected hits for 'SmallApp'")
	}
	t.Logf("Search hits: %+v", hits)

	xrefs, err := FindXRefs(b, "Log.i", 20)
	if err != nil {
		t.Fatalf("FindXRefs failed: %v", err)
	}
	if len(xrefs) == 0 {
		t.Fatalf("expected xref hits for 'Log.i'")
	}
	t.Logf("XRef hits: %+v", xrefs)
}
