package testutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
)

var logToolchainOnce sync.Once

// FindD8 locates Android's `d8` tool from:
//  1. JADX_GO_D8 or D8_PATH environment variable
//  2. PATH (`exec.LookPath("d8")`)
//  3. ANDROID_HOME / ANDROID_SDK_ROOT / ~/Android/Sdk / /usr/lib/android-sdk build-tools/*/d8
//
// Returns the resolved path or an error explaining what was searched.
func FindD8() (string, error) {
	exeName := "d8"
	if runtime.GOOS == "windows" {
		exeName = "d8.bat"
	}

	for _, envKey := range []string{"JADX_GO_D8", "D8_PATH"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			if fi, err := os.Stat(v); err == nil && !fi.IsDir() {
				return v, nil
			}
			return "", fmt.Errorf("%s=%q does not point to an executable file", envKey, v)
		}
	}

	if p, err := exec.LookPath(exeName); err == nil {
		return p, nil
	}

	var sdkRoots []string
	for _, k := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			sdkRoots = append(sdkRoots, v)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		sdkRoots = append(sdkRoots,
			filepath.Join(home, "Android", "Sdk"),
			filepath.Join(home, "Library", "Android", "sdk"),
		)
	}
	sdkRoots = append(sdkRoots, "/usr/lib/android-sdk")

	var candidates []string
	for _, root := range sdkRoots {
		matches, _ := filepath.Glob(filepath.Join(root, "build-tools", "*", exeName))
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && !fi.IsDir() {
				candidates = append(candidates, m)
			}
		}
	}
	if len(candidates) > 0 {
		sort.Strings(candidates)
		return candidates[len(candidates)-1], nil
	}

	return "", fmt.Errorf("Android %s not found (set JADX_GO_D8, D8_PATH, ANDROID_HOME, or install Android build-tools)", exeName)
}

func requireD8Mode() bool {
	v := strings.TrimSpace(os.Getenv("JADX_GO_REQUIRE_D8"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// RequireD8AndJavac resolves `d8` and verifies `javac` (and `java`) are available.
// When JADX_GO_REQUIRE_D8=1 is set (as in CI), missing tools FAIL the test instead of skipping.
func RequireD8AndJavac(t testing.TB) string {
	t.Helper()
	required := requireD8Mode()

	d8Path, d8Err := FindD8()
	if d8Err != nil {
		if required {
			t.Fatalf("required DEX roundtrip prerequisite missing (JADX_GO_REQUIRE_D8=1): %v", d8Err)
		}
		t.Skipf("%v; skipping DEX roundtrip test", d8Err)
	}

	javacPath, jcErr := exec.LookPath("javac")
	if jcErr != nil {
		if required {
			t.Fatalf("required DEX roundtrip prerequisite missing (JADX_GO_REQUIRE_D8=1): javac not found in PATH")
		}
		t.Skip("javac not found; skipping DEX roundtrip test")
	}

	logToolchainOnce.Do(func() {
		jcVer, _ := exec.Command(javacPath, "-version").CombinedOutput()
		d8Ver, _ := exec.Command(d8Path, "--version").CombinedOutput()
		t.Logf("roundtrip toolchain: javac=%s (%s) | d8=%s (%s)",
			javacPath, strings.TrimSpace(string(jcVer)),
			d8Path, strings.TrimSpace(string(d8Ver)))
	})
	return d8Path
}
