package export

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteGradleProject(t *testing.T) {
	const manifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="io.github.skylot.smallapp"
    android:versionCode="7"
    android:versionName="2.3"
    android:compileSdkVersion="34">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="33" />
</manifest>`

	tmp := t.TempDir()
	if err := WriteGradleProject(tmp, []byte(manifest)); err != nil {
		t.Fatalf("WriteGradleProject failed: %v", err)
	}
	appGradle, err := os.ReadFile(filepath.Join(tmp, "app", "build.gradle"))
	if err != nil {
		t.Fatalf("missing app/build.gradle: %v", err)
	}
	s := string(appGradle)
	for _, want := range []string{`namespace 'io.github.skylot.smallapp'`, `compileSdk 34`, `minSdk 26`, `targetSdk 33`, `versionCode 7`, `versionName "2.3"`} {
		if !strings.Contains(s, want) {
			t.Errorf("app/build.gradle missing %q:\n%s", want, s)
		}
	}
}
