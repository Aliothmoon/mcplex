package capabilities

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestOutlineCacheHitsAndInvalidatesOnWriteAndEdit(t *testing.T) {
	defaultOutlineCache.reset()
	ws := t.TempDir()
	goFile := filepath.Join(ws, "sample.go")
	orig := "package sample\n\nfunc Alpha() int { return 1 }\n"
	if err := os.WriteFile(goFile, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	pol := policy.NewEngine(ws)
	fsBinder := &FSSearchBinder{Policy: pol}
	astBinder := &ASTBinder{Policy: pol}
	editBinder := &EditTxBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			const o1 = await ast.outline("sample.go");
			const o2 = await ast.outline("sample.go");
			await fs.write("sample.go", "package sample\n\nfunc Brav0() int { return 1 }\n");
			const o3 = await ast.outline("sample.go");
			await edit.apply({ edits: [{ path: "sample.go", hunks: [{ target: "func Brav0()", replacement: "func Char1()" }] }] });
			const o4 = await ast.outline("sample.go");
			return {
				n1: o1.symbols.map(s => s.name),
				n2: o2.symbols.map(s => s.name),
				n3: o3.symbols.map(s => s.name),
				n4: o4.symbols.map(s => s.name),
			};
		`,
	}, fsBinder, astBinder, editBinder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	checkFirst := func(key, want string) {
		t.Helper()
		arr, _ := m[key].([]any)
		if len(arr) != 1 || arr[0].(string) != want {
			t.Fatalf("%s: got %+v, want [%s]", key, arr, want)
		}
	}
	checkFirst("n1", "Alpha")
	checkFirst("n2", "Alpha")
	checkFirst("n3", "Brav0")
	checkFirst("n4", "Char1")

	stats := OutlineCacheStats()
	if stats.Hits < 1 {
		t.Fatalf("expected at least 1 outline cache hit, got %+v", stats)
	}
	if stats.Misses < 3 {
		t.Fatalf("expected at least 3 outline cache misses (initial + 2 invalidations), got %+v", stats)
	}
}

func TestASTSearchAcrossLanguagesFiltersAndCacheWarmup(t *testing.T) {
	defaultOutlineCache.reset()
	ws := t.TempDir()
	files := map[string]string{
		"pkg/auth/verifier.go": `package auth
type TokenVerifier struct{}
func (v *TokenVerifier) CheckToken(raw string) bool { return raw != "" }
func helperCheck() {}
`,
		"web/client.ts": `export class AuthClient {
  checkSession(id: string): boolean { return id.length > 0; }
}
export function verifyHeader(h: string) { return h.trim(); }
`,
		"native/core.rs": `pub struct Engine;
impl Engine {
    pub fn run_check(&self) -> bool { true }
}
`,
		"docs/guide.md":           "# Auth Guide\n\n## Check Flow\nDetails.\n",
		"node_modules/ignored.js": "export function CheckIgnored() {}\n",
	}
	for rel, body := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pol := policy.NewEngine(ws)
	astBinder := &ASTBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			const allChecks = await ast.search("check", { ignoreCase: true });
			const goOnly = await ast.search("Check", { glob: "*.go" });
			const structsOnly = await ast.search("", { kind: ["struct", "class"] });
			const capped = await ast.search("check", { ignoreCase: true, maxResults: 2 });
			let badArgsErr = "";
			try { await ast.search(""); } catch (e) { badArgsErr = e.name; }
			return { allChecks, goOnly, structsOnly, capped, badArgsErr };
		`,
	}, astBinder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)

	allChecks := m["allChecks"].([]any)
	var names []string
	for _, item := range allChecks {
		hm := item.(map[string]any)
		if strings.Contains(hm["file"].(string), "node_modules") {
			t.Fatalf("node_modules file should be skipped, got %+v", hm)
		}
		names = append(names, hm["file"].(string)+":"+hm["name"].(string))
	}
	joined := strings.Join(names, "\n")
	for _, want := range []string{"pkg/auth/verifier.go", "CheckToken", "web/client.ts", "checkSession", "native/core.rs", "run_check", "docs/guide.md"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ast.search missing %q in:\n%s", want, joined)
		}
	}

	goOnly := m["goOnly"].([]any)
	if len(goOnly) != 2 {
		t.Errorf("expected 2 Go hits matching 'Check', got %d: %+v", len(goOnly), goOnly)
	}

	structsOnly := m["structsOnly"].([]any)
	if len(structsOnly) < 3 {
		t.Errorf("expected >=3 struct/class hits (TokenVerifier, AuthClient, Engine), got %+v", structsOnly)
	}

	capped := m["capped"].([]any)
	if len(capped) != 2 {
		t.Errorf("expected capped maxResults=2, got %d", len(capped))
	}
	if m["badArgsErr"].(string) != "BadArgs" {
		t.Errorf("expected BadArgs on empty pattern+kind, got %q", m["badArgsErr"])
	}

	stats := OutlineCacheStats()
	if stats.Hits < 8 {
		t.Errorf("expected warm outline cache hits across repeated ast.search calls, got %+v", stats)
	}

	hasCapWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "ast.search: capped at 2") {
			hasCapWarn = true
		}
	}
	if !hasCapWarn {
		t.Errorf("expected ast.search cap warning, got warnings=%v", res.Warnings)
	}
}
