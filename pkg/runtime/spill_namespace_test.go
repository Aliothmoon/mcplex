package runtime

import (
	"context"
	"strings"
	"testing"
)

// stdio workers all share session "": each namespace must page its own truncated output.
func TestSpillsAreIsolatedPerExecNamespace(t *testing.T) {
	ws := t.TempDir()
	eng := NewEngine(t.TempDir(), ws)
	run := func(ns, code string) string {
		out, isErr := eng.RunMCPExec(context.Background(), ExecInput{Cwd: ws, Namespace: ns, Code: code, MaxOutputBytes: 2000})
		if isErr {
			t.Fatalf("ns %q: %s", ns, out)
		}
		return out
	}
	run("a", `return "alpha\n".repeat(9000)`)
	run("b", `return "bravo\n".repeat(9000)`)
	if out := run("a", `return state.page(1).slice(0, 5)`); !strings.Contains(out, "alpha") {
		t.Fatalf("worker a paged foreign output: %s", out)
	}
	if out := run("b", `return state.page(1).slice(0, 5)`); !strings.Contains(out, "bravo") {
		t.Fatalf("worker b paged foreign output: %s", out)
	}
	if out := run("", `try { return state.page(1) } catch (e) { return e.name }`); !strings.Contains(out, "NotFound") {
		t.Fatalf("default scope sees worker spills: %s", out)
	}
}
