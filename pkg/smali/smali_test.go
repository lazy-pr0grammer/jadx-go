package smali

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTranslateRealHelloWorldSmali(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "HelloWorld.smali")
	clsDesc, javaBytes, err := TranslateFile(p)
	if err != nil {
		t.Fatalf("TranslateFile failed: %v", err)
	}
	src := string(javaBytes)
	t.Logf("HelloWorld.smali (%s) -> Java:\n%s", clsDesc, src)
	if !strings.Contains(src, "package smali;") {
		t.Errorf("expected package smali; in:\n%s", src)
	}
	if !strings.Contains(src, `System.out.println("Hello, World")`) {
		t.Errorf("expected System.out.println(\"Hello, World\") in:\n%s", src)
	}
}

func TestTranslateRealParamsSmali(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "params.smali")
	clsDesc, javaBytes, err := TranslateFile(p)
	if err != nil {
		t.Fatalf("TranslateFile failed: %v", err)
	}
	src := string(javaBytes)
	t.Logf("params.smali (%s) -> Java:\n%s", clsDesc, src)
	if !strings.Contains(src, "AdapterView<?>") {
		t.Errorf("expected generic signature AdapterView<?> in:\n%s", src)
	}
	if !strings.Contains(src, "new Intent(") {
		t.Errorf("expected folded new Intent(...) in:\n%s", src)
	}
	if !strings.Contains(src, "startActivity(") {
		t.Errorf("expected startActivity call in:\n%s", src)
	}
}

func TestTranslateRealSwitchSmali(t *testing.T) {
	p := filepath.Join("..", "..", "testdata", "fixtures", "switch.smali")
	clsDesc, javaBytes, err := TranslateFile(p)
	if err != nil {
		t.Fatalf("TranslateFile failed: %v", err)
	}
	src := string(javaBytes)
	t.Logf("switch.smali (%s) -> Java:\n%s", clsDesc, src)
	if !strings.Contains(src, "class SwitchTest") {
		t.Errorf("expected class SwitchTest in:\n%s", src)
	}
}

func TestTranslateSmaliTryCatchAndLoop(t *testing.T) {
	const sample = `
.class public Ldemo/SmaliDemo;
.super Ljava/lang/Object;

.field private count:I

.method public parseAndSum(Ljava/lang/String;I)I
    .locals 3
    .param p1, "text"
    .param p2, "limit"

    :try_start
    invoke-static {p1}, Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I
    move-result v0
    :try_end
    .catch Ljava/lang/NumberFormatException; {:try_start .. :try_end} :catch_nfe

    const/4 v1, 0x0
    :loop
    if-ge v1, p2, :done
    add-int/2addr v0, v1
    add-int/lit8 v1, v1, 0x1
    goto :loop

    :done
    return v0

    :catch_nfe
    move-exception v2
    const/4 v0, -0x1
    return v0
.end method
`
	_, javaBytes, err := TranslateString(sample)
	if err != nil {
		t.Fatalf("TranslateString failed: %v", err)
	}
	src := string(javaBytes)
	t.Logf("SmaliDemo -> Java:\n%s", src)
	if !strings.Contains(src, "try {") || !strings.Contains(src, "catch (NumberFormatException") {
		t.Errorf("expected try/catch in:\n%s", src)
	}
	if !strings.Contains(src, "for (") {
		t.Errorf("expected for loop in:\n%s", src)
	}
	if !strings.Contains(src, "Integer.parseInt(text)") {
		t.Errorf("expected Integer.parseInt(text) in:\n%s", src)
	}
}
