package output

import (
	"fmt"
	"strings"
	"testing"
)

func TestFenceTrackerAndOpenFenceClosing(t *testing.T) {
	if got := OpenFenceClosing("plain text\nno fences here"); got != "" {
		t.Fatalf("expected no fence, got %q", got)
	}
	if got := OpenFenceClosing("```go\nfunc main() {}\n```\nafter"); got != "" {
		t.Fatalf("expected closed backtick fence, got %q", got)
	}
	if got := OpenFenceClosing("```go\nfunc main() {\n  println(1)"); got != "```" {
		t.Fatalf("expected ``` closing fence, got %q", got)
	}
	if got := OpenFenceClosing("````markdown\n```go\ninner\n```\nstill inside outer"); got != "````" {
		t.Fatalf("expected 4-backtick closing fence, got %q", got)
	}
	if got := OpenFenceClosing("~~~rust\nfn main() {}"); got != "~~~" {
		t.Fatalf("expected ~~~ closing fence, got %q", got)
	}
	// Backtick info string containing another backtick is NOT a valid opening fence per CommonMark §4.5.
	if got := OpenFenceClosing("```inline `code` here```\nplain"); got != "" {
		t.Fatalf("expected inline triple backticks not to open fence, got %q", got)
	}
}

func TestTruncateWithByteNoticeClosesOpenFenceWithinBudget(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("# Report\n\n```go\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&sb, "func line_%02d() { fmt.Println(\"hello world %d\") }\n", i, i)
	}
	sb.WriteString("```\n")

	out := TruncateWithByteNotice(sb.String(), 400)
	if len(out) > 400 {
		t.Fatalf("exceeded budget: len=%d > 400", len(out))
	}
	if got := OpenFenceClosing(out); got != "" {
		t.Fatalf("expected truncated output to have balanced code fence, open=%q\nout:\n%s", got, out)
	}
	if !strings.Contains(out, "... [truncated:") {
		t.Fatalf("expected truncation notice, got:\n%s", out)
	}
}

func TestTruncateHeadTailBytesBalancesFences(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("Header\n```ts\n")
	for i := 0; i < 80; i++ {
		fmt.Fprintf(&sb, "const row_%02d = \"payload value %d\";\n", i, i)
	}
	sb.WriteString("```\nFooter\n")

	out := TruncateHeadTailBytes(sb.String(), 500, "; full value: state.get('__result_1')")
	if len(out) > 500 {
		t.Fatalf("exceeded budget: len=%d > 500", len(out))
	}
	if got := OpenFenceClosing(out); got != "" {
		t.Fatalf("expected balanced fences in head+tail output, open=%q\nout:\n%s", got, out)
	}
	// Footer must stay outside the fenced code block (exactly one opening and one closing fence).
	if cnt := strings.Count(out, "```"); cnt != 2 {
		t.Fatalf("expected exactly 2 fence delimiters so Footer remains outside code block, got %d:\n%s", cnt, out)
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "Footer") {
		t.Fatalf("expected Footer after closing fence, got:\n%s", out)
	}
}

func TestSpillDigestMarkdownLogAndJSON(t *testing.T) {
	// 1. Markdown doc with headings (ignoring # comments inside code fences).
	var md strings.Builder
	md.WriteString("# Architecture Guide\n\nIntro paragraph.\n\n```bash\n# This is a bash comment, NOT a heading\necho hi\n```\n\n")
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&md, "Filler line %d with some prose text.\n", i)
	}
	md.WriteString("\n## Deployment Steps\nDetails.\n\n### Rollback Plan\nDetails.\n")
	mdDig := SpillDigest(md.String(), 600)
	if !strings.Contains(mdDig, "Digest (markdown, 3 headings):") || !strings.Contains(mdDig, "# Architecture Guide") || !strings.Contains(mdDig, "## Deployment Steps") || !strings.Contains(mdDig, "### Rollback Plan") {
		t.Fatalf("unexpected markdown digest: %q", mdDig)
	}
	if strings.Contains(mdDig, "bash comment") {
		t.Fatalf("code fence comment leaked into markdown headings: %q", mdDig)
	}

	// 2. Build/test log with buried failure.
	var logBuf strings.Builder
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&logBuf, "=== RUN TestCase%03d\n--- PASS: TestCase%03d (0.01s)\n", i, i)
	}
	logBuf.WriteString("pkg/auth/jwt.go:88:12: undefined: ParseKey\n")
	logBuf.WriteString("FAIL\tgithub.com/example/pkg/auth [build failed]\n")
	logDig := SpillDigest(logBuf.String(), 600)
	if !strings.Contains(logDig, "Digest (log:") || !strings.Contains(logDig, "L201: pkg/auth/jwt.go:88:12: undefined: ParseKey") || !strings.Contains(logDig, "FAIL") {
		t.Fatalf("unexpected log digest: %q", logDig)
	}

	// 3. Large raw JSON string.
	var j strings.Builder
	j.WriteString(`{"status":"ok","items":[`)
	for i := 0; i < 60; i++ {
		if i > 0 {
			j.WriteByte(',')
		}
		fmt.Fprintf(&j, `{"id":%d,"name":"item-%d"}`, i, i)
	}
	j.WriteString(`]}`)
	jsonDig := SpillDigest(j.String(), 400)
	if !strings.Contains(jsonDig, "Digest (json):") || !strings.Contains(jsonDig, "items: array(60) of {id, name}") {
		t.Fatalf("unexpected json digest: %q", jsonDig)
	}
}
