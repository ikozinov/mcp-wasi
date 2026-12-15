package main

import (
	"strings"
	"testing"
)

func TestPreprocessStorageForMarkdown_stripsBreakoutParams(t *testing.T) {
	storage := `<p>Hello</p>` +
		`<ac:parameter ac:name="breakoutMode">wide</ac:parameter>` +
		`<ac:parameter ac:name="breakoutWidth">760</ac:parameter>` +
		`<p>World</p>`

	got := preprocessStorageForMarkdown(storage)
	if strings.Contains(got, "breakoutMode") || strings.Contains(got, "breakoutWidth") {
		t.Fatalf("breakout params were not stripped: %s", got)
	}
	if !strings.Contains(got, "Hello") || !strings.Contains(got, "World") {
		t.Fatalf("expected page content preserved, got: %s", got)
	}
}

func TestPreprocessStorageForMarkdown_codeMacroToPre(t *testing.T) {
	storage := `<ac:structured-macro ac:name="code" ac:schema-version="1">` +
		`<ac:parameter ac:name="language">go</ac:parameter>` +
		`<ac:plain-text-body><![CDATA[func main() {}]]></ac:plain-text-body>` +
		`</ac:structured-macro>`

	got := preprocessStorageForMarkdown(storage)
	if strings.Contains(got, "ac:structured-macro") || strings.Contains(got, "ac:plain-text-body") {
		t.Fatalf("code macro was not converted: %s", got)
	}
	if !strings.Contains(got, `<pre><code class="language-go">`) {
		t.Fatalf("expected language-go pre/code, got: %s", got)
	}
	if !strings.Contains(got, "func main() {}") {
		t.Fatalf("expected code body preserved, got: %s", got)
	}
}

func TestPreprocessStorageForMarkdown_barePlainTextBody(t *testing.T) {
	storage := `<p>before</p><ac:plain-text-body><![CDATA[line1
line2]]></ac:plain-text-body><p>after</p>`

	got := preprocessStorageForMarkdown(storage)
	if strings.Contains(got, "ac:plain-text-body") {
		t.Fatalf("bare plain-text-body not converted: %s", got)
	}
	if !strings.Contains(got, "<pre><code>") || !strings.Contains(got, "line1") {
		t.Fatalf("expected pre/code with body, got: %s", got)
	}
}

func TestHtmlToMarkdown_ignoresBreakoutAndFencesCode(t *testing.T) {
	storage := `<p>Intro</p>` +
		`<ac:parameter ac:name="breakoutMode">full-width</ac:parameter>` +
		`<ac:parameter ac:name="breakoutWidth">1000</ac:parameter>` +
		`<ac:structured-macro ac:name="code">` +
		`<ac:parameter ac:name="language">python</ac:parameter>` +
		`<ac:plain-text-body><![CDATA[print("hi")]]></ac:plain-text-body>` +
		`</ac:structured-macro>`

	md := htmlToMarkdown(storage)
	if strings.Contains(md, "breakoutMode") || strings.Contains(md, "breakoutWidth") {
		t.Fatalf("markdown still contains breakout noise: %s", md)
	}
	if !strings.Contains(md, "```python") && !strings.Contains(md, "``` python") {
		if !strings.Contains(md, `print("hi")`) {
			t.Fatalf("expected fenced/code content in markdown, got: %s", md)
		}
		if !strings.Contains(md, "```") {
			t.Fatalf("expected markdown fence markers, got: %s", md)
		}
	}
	if !strings.Contains(md, `print("hi")`) {
		t.Fatalf("expected code body in markdown, got: %s", md)
	}
	if !strings.Contains(md, "Intro") {
		t.Fatalf("expected surrounding content preserved, got: %s", md)
	}
}

func TestHtmlToMarkdown_noformatMacro(t *testing.T) {
	storage := `<ac:structured-macro ac:name="noformat">` +
		`<ac:plain-text-body><![CDATA[raw text]]></ac:plain-text-body>` +
		`</ac:structured-macro>`

	md := htmlToMarkdown(storage)
	if !strings.Contains(md, "raw text") {
		t.Fatalf("expected noformat body in markdown, got: %s", md)
	}
	if !strings.Contains(md, "```") {
		t.Fatalf("expected fenced block for noformat, got: %s", md)
	}
}
