package capabilities

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestDynamicImportFsKeepsAliasesAndHidesInternals(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := runCaps(t, ws, `
		const m = await import("node:fs");
		const { readFile, default: dflt } = m;
		return [await readFile("a.txt"), dflt === fs, "_bytes" in m, m._bytes === undefined, Object.keys(fs).includes("_bytes"),
			(await fs.bytes("a.txt")).toString()];
	`)
	if got := fmt.Sprint(res.Value); got != "[alpha true false true false alpha]" {
		t.Fatalf("got %s", got)
	}
}

func TestDynamicImportFsReportsUnknownMethods(t *testing.T) {
	ws := t.TempDir()
	_, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{Cwd: ws, Timeout: 5 * time.Second,
		Code: `const m = await import("node:fs"); return m.nope("x");`}, &FSSearchBinder{Policy: policy.NewEngine(ws)})
	if err == nil || !strings.Contains(err.Error(), "UnknownMethod") || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("got %v", err)
	}
}

func TestGlobClassesAndLiteralBrackets(t *testing.T) {
	for _, tc := range []struct {
		pat, path string
		want      bool
	}{
		{"src/[ab]*.go", "src/a.go", true},
		{"src/[ab]*.go", "src/c.go", false},
		{"**/[ab]*.go", "x/y/b1.go", true},
		{"**/[ab]*.go", "a.go", true},
		{"[ab]*.go", "src/a.go", true},
		{"[!a]*.go", "src/b.go", true},
		{"[!a]*.go", "src/a.go", false},
		{"src/[^a].go", "src/b.go", true},
		{"src/v[0-9].go", "src/v7.go", true},
		{"a[!b]c", "a/c", false},
		{"app/[id]/page.tsx", "app/[id]/page.tsx", true},
		{"app/[id]/page.tsx", "app/i/page.tsx", true},
		{"app/[...slug]/*.tsx", "app/[...slug]/page.tsx", true},
		{"app/[[...slug]]/*.tsx", "app/[[...slug]]/page.tsx", true},
		{"[id].tsx", "pages/[id].tsx", true},
		{"src/[ab", "src/[ab", true},
		{"src/[z-a].go", "src/[z-a].go", true},
		{"src/[]a].go", "src/].go", true},
	} {
		g, err := compileGlob(tc.pat)
		if err != nil {
			t.Fatalf("%s: %v", tc.pat, err)
		}
		if got := g.Match(tc.path); got != tc.want {
			t.Errorf("%s ~ %s: got %v want %v", tc.pat, tc.path, got, tc.want)
		}
	}

	ws := t.TempDir()
	for _, f := range []string{"src/a.go", "src/c.go", "app/[id]/page.tsx"} {
		p := filepath.Join(ws, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := runCaps(t, ws, `return [await search.glob("src/[ab]*.go"), await search.glob("**/[ab]*.go"), await search.glob("app/[id]/*.tsx")]`)
	if got := fmt.Sprint(res.Value); got != "[[src/a.go] [src/a.go] [app/[id]/page.tsx]]" {
		t.Fatalf("got %s", got)
	}
}

func TestShBashAndPwshPickTheirDialect(t *testing.T) {
	for _, tc := range []struct{ shell, code, want string }{
		{"bash", `(await sh.bash("echo ${BASH_VERSION:+is-bash}")).output.trim()`, "is-bash"},
		{"bash", `(await sh.bash({ command: "echo ${BASH_VERSION:+is-bash}" })).output.trim()`, "is-bash"},
		{"pwsh", `(await sh.pwsh("if ($PSVersionTable.PSVersion) { 'is-pwsh' }", { timeoutMs: 14000 })).output.trim()`, "is-pwsh"},
	} {
		if _, err := exec.LookPath(tc.shell); err != nil {
			t.Logf("%s not installed", tc.shell)
			continue
		}
		if res := runCaps(t, t.TempDir(), "return "+tc.code); !strings.Contains(fmt.Sprint(res.Value), tc.want) {
			t.Errorf("%s: got %v", tc.code, res.Value)
		}
	}
}
