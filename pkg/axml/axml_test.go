package axml

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readFileBytes(p string) ([]byte, error) {
	return os.ReadFile(p)
}

func readZipEntry(t *testing.T, apkPath, entryName string) []byte {
	t.Helper()
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		t.Fatalf("open %s: %v", apkPath, err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == entryName {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open entry %s: %v", entryName, err)
			}
			defer rc.Close()
			data, err := io.ReadAll(rc)
			if err != nil {
				t.Fatalf("read entry %s: %v", entryName, err)
			}
			return data
		}
	}
	t.Fatalf("entry %s not found in %s", entryName, apkPath)
	return nil
}

func TestDecodeSmallApkARSCAndManifest(t *testing.T) {
	apk := filepath.Join("..", "..", "testdata", "fixtures", "small.apk")

	arscBytes := readZipEntry(t, apk, "resources.arsc")
	rt, err := ParseARSC(arscBytes)
	if err != nil {
		t.Fatalf("ParseARSC failed: %v", err)
	}
	if len(rt.Entries) == 0 {
		t.Fatalf("expected non-empty resource table")
	}
	t.Logf("small.apk resources.arsc: package=%s entries=%d", rt.PackageName, len(rt.Entries))

	manifestBytes := readZipEntry(t, apk, "AndroidManifest.xml")
	xmlOut, err := DecodeBinaryXML(manifestBytes, rt)
	if err != nil {
		t.Fatalf("DecodeBinaryXML failed: %v", err)
	}
	manifestStr := string(xmlOut)
	t.Logf("Decoded AndroidManifest.xml:\n%s", manifestStr)
	if !strings.Contains(manifestStr, "<manifest") || !strings.Contains(manifestStr, "MainActivity") {
		t.Errorf("unexpected decoded manifest:\n%s", manifestStr)
	}

	tmpDir := t.TempDir()
	if err := rt.WriteValuesXML(tmpDir); err != nil {
		t.Fatalf("WriteValuesXML failed: %v", err)
	}
}

func TestDecodeResourcesOnlyApk(t *testing.T) {
	apk := filepath.Join("..", "..", "testdata", "fixtures", "resources-only.apk")
	manifestBytes := readZipEntry(t, apk, "AndroidManifest.xml")
	xmlOut, err := DecodeBinaryXML(manifestBytes, nil)
	if err != nil {
		t.Fatalf("DecodeBinaryXML failed: %v", err)
	}
	if !strings.Contains(string(xmlOut), "<manifest") {
		t.Errorf("expected <manifest in output:\n%s", string(xmlOut))
	}
	t.Logf("resources-only.apk AndroidManifest.xml:\n%s", string(xmlOut))
}

func TestWriteBagStylesArraysPluralsXML(t *testing.T) {
	rt := &ResourceTable{
		PackageName: "com.example.app",
		ByID: map[uint32]ResourceEntry{
			0x7f010001: {ID: 0x7f010001, TypeName: "attr", Name: "colorPrimary"},
			0x7f020001: {ID: 0x7f020001, TypeName: "style", Name: "BaseTheme"},
		},
		Entries: []ResourceEntry{
			{
				ID: 0x7f020002, TypeName: "style", Name: "AppTheme", IsComplex: true, BagParent: 0x7f020001,
				BagItems: []BagItem{
					{NameID: 0x7f010001, ValType: TypeIntColorRGB8, ValData: 0xff3f51b5},
				},
			},
			{
				ID: 0x7f030001, TypeName: "array", Name: "planets", IsComplex: true,
				BagItems: []BagItem{
					{NameID: 0x02000000, ValType: TypeString, StrVal: "Mercury"},
					{NameID: 0x02000001, ValType: TypeString, StrVal: "Venus"},
				},
			},
			{
				ID: 0x7f040001, TypeName: "plurals", Name: "songs", IsComplex: true,
				BagItems: []BagItem{
					{NameID: 0x01000006, ValType: TypeString, StrVal: "%d song"},
					{NameID: 0x01000004, ValType: TypeString, StrVal: "%d songs"},
				},
			},
		},
	}

	tmpDir := t.TempDir()
	if err := rt.WriteValuesXML(tmpDir); err != nil {
		t.Fatalf("WriteValuesXML failed: %v", err)
	}

	for _, check := range []struct {
		file, want string
	}{
		{"styles.xml", `<style name="AppTheme" parent="@style/BaseTheme">`},
		{"styles.xml", `<item name="colorPrimary">#3f51b5</item>`},
		{"arrays.xml", `<string-array name="planets">`},
		{"arrays.xml", `<item>Mercury</item>`},
		{"plurals.xml", `<plurals name="songs">`},
		{"plurals.xml", `<item quantity="one">%d song</item>`},
	} {
		data, err := readFileBytes(filepath.Join(tmpDir, "res", "values", check.file))
		if err != nil {
			t.Fatalf("missing %s: %v", check.file, err)
		}
		if !strings.Contains(string(data), check.want) {
			t.Errorf("%s missing %q:\n%s", check.file, check.want, string(data))
		}
	}
}
