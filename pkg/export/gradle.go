package export

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// GradleMeta holds Android SDK & package metadata extracted from AndroidManifest.xml.
type GradleMeta struct {
	ApplicationID string
	CompileSDK    string
	MinSDK        string
	TargetSDK     string
	VersionCode   string
	VersionName   string
}

var (
	rePkg        = regexp.MustCompile(`package="([^"]+)"`)
	reCompileSDK = regexp.MustCompile(`android:compileSdkVersion="(\d+)"`)
	reMinSDK     = regexp.MustCompile(`android:minSdkVersion="(\d+)"`)
	reTargetSDK  = regexp.MustCompile(`android:targetSdkVersion="(\d+)"`)
	reVerCode    = regexp.MustCompile(`android:versionCode="(\d+)"`)
	reVerName    = regexp.MustCompile(`android:versionName="([^"]+)"`)
)

// ParseManifestMeta extracts Gradle coordinates from decoded AndroidManifest.xml text.
func ParseManifestMeta(manifestXML []byte) GradleMeta {
	meta := GradleMeta{
		ApplicationID: "com.example.app",
		CompileSDK:    "34",
		MinSDK:        "24",
		TargetSDK:     "34",
		VersionCode:   "1",
		VersionName:   "1.0",
	}
	if len(manifestXML) == 0 {
		return meta
	}
	s := string(manifestXML)
	if m := rePkg.FindStringSubmatch(s); len(m) == 2 {
		meta.ApplicationID = m[1]
	}
	if m := reCompileSDK.FindStringSubmatch(s); len(m) == 2 {
		meta.CompileSDK = m[1]
	}
	if m := reMinSDK.FindStringSubmatch(s); len(m) == 2 {
		meta.MinSDK = m[1]
	}
	if m := reTargetSDK.FindStringSubmatch(s); len(m) == 2 {
		meta.TargetSDK = m[1]
	}
	if m := reVerCode.FindStringSubmatch(s); len(m) == 2 {
		meta.VersionCode = m[1]
	}
	if m := reVerName.FindStringSubmatch(s); len(m) == 2 {
		meta.VersionName = m[1]
	}
	return meta
}

// WriteGradleProject creates settings.gradle, root build.gradle, and app/build.gradle in outDir.
func WriteGradleProject(outDir string, manifestXML []byte) error {
	meta := ParseManifestMeta(manifestXML)
	appDir := filepath.Join(outDir, "app")
	if err := os.MkdirAll(filepath.Join(appDir, "src", "main", "java"), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(appDir, "src", "main", "res"), 0o755); err != nil {
		return err
	}

	settingsGradle := "rootProject.name = \"decompiled-app\"\ninclude ':app'\n"
	if err := os.WriteFile(filepath.Join(outDir, "settings.gradle"), []byte(settingsGradle), 0o644); err != nil {
		return err
	}

	rootGradle := `buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath 'com.android.tools.build:gradle:8.5.0'
    }
}

allprojects {
    repositories {
        google()
        mavenCentral()
    }
}
`
	if err := os.WriteFile(filepath.Join(outDir, "build.gradle"), []byte(rootGradle), 0o644); err != nil {
		return err
	}

	appGradle := fmt.Sprintf(`plugins {
    id 'com.android.application'
}

android {
    namespace '%s'
    compileSdk %s

    defaultConfig {
        applicationId "%s"
        minSdk %s
        targetSdk %s
        versionCode %s
        versionName "%s"
    }

    compileOptions {
        sourceCompatibility JavaVersion.VERSION_17
        targetCompatibility JavaVersion.VERSION_17
    }
}
`, meta.ApplicationID, meta.CompileSDK, meta.ApplicationID, meta.MinSDK, meta.TargetSDK, meta.VersionCode, meta.VersionName)

	return os.WriteFile(filepath.Join(appDir, "build.gradle"), []byte(appGradle), 0o644)
}
