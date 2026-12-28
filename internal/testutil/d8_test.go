package testutil

import (
	"testing"
)

func TestFindD8RejectsExplicitMissingEnvVar(t *testing.T) {
	t.Setenv("JADX_GO_D8", "/nonexistent/path/to/d8")
	if got, err := FindD8(); err == nil {
		t.Fatalf("expected FindD8 to fail for missing JADX_GO_D8, got %q", got)
	}
}

func TestRequireD8ModeFailsWhenMissing(t *testing.T) {
	t.Setenv("JADX_GO_REQUIRE_D8", "1")
	t.Setenv("JADX_GO_D8", "/nonexistent/path/to/d8")

	if !requireD8Mode() {
		t.Fatalf("expected requireD8Mode() == true")
	}
	if _, err := FindD8(); err == nil {
		t.Fatalf("expected FindD8 to fail when JADX_GO_D8 points to missing path")
	}
}
