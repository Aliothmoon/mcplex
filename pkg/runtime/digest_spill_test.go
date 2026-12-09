package runtime

import (
	"strings"
	"testing"

	"github.com/aliothmoon/mcplex/pkg/output"
)

func TestSpillHeaderIncludesStructuralDigestAndFenceSafePreview(t *testing.T) {
	eng, ws := newErrWorkspace(t)

	// 1. Large Markdown document with buried heading and long fenced code block that crosses page 1 boundary.
	outMD, isErr := run(t, eng, ws, `
const fence = String.fromCharCode(96).repeat(3);
const lines = ["# Top Spec", "", "## Code Example", "", fence + "go"];
for (let i = 0; i < 320; i++) {
  lines.push("func sampleLine_" + i + "() { return " + i + " }");
}
lines.push(fence, "", "## Chapter 6: Secret Answer", "The answer is 42.");
print(lines.join("\n"));
`)
	if isErr {
		t.Fatalf("unexpected error: %s", outMD)
	}
	if len(outMD) > output.DefaultInlineMaxBytes {
		t.Fatalf("spilled response exceeded %d bytes: got %d", output.DefaultInlineMaxBytes, len(outMD))
	}
	mustContainAll(t, outMD, "Digest (markdown, 3 headings):", "# Top Spec", "## Chapter 6: Secret Answer")
	if open := output.OpenFenceClosing(outMD); open != "" {
		t.Fatalf("expected spilled Markdown preview to close open code fence, got open=%q", open)
	}

	// 2. Large build log with buried Go compile error past page 1.
	outLog, isErr := run(t, eng, ws, `
const rows = [];
for (let i = 0; i < 400; i++) {
  rows.push("=== RUN TestItem_" + i + " (passing padding payload 0123456789abcdef)");
}
rows.push("pkg/server/handler.go:99:4: undefined: missingHelper");
rows.push("FAIL\tgithub.com/example/pkg/server [build failed]");
print(rows.join("\n"));
`)
	if isErr {
		t.Fatalf("unexpected error: %s", outLog)
	}
	if len(outLog) > output.DefaultInlineMaxBytes {
		t.Fatalf("spilled log exceeded %d bytes: got %d", output.DefaultInlineMaxBytes, len(outLog))
	}
	mustContainAll(t, outLog, "Digest (log:", "pkg/server/handler.go:99:4: undefined: missingHelper", "FAIL")
	if !strings.Contains(outLog, "L401:") {
		t.Fatalf("expected exact line number L401 in log digest, got:\n%s", outLog)
	}
}
