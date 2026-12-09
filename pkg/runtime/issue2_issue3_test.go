package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aliothmoon/mcplex/pkg/audit"
)

func TestExecInputNamespaceIsolatesConcurrentWorkers(t *testing.T) {
	eng, ws := newErrWorkspace(t)

	outA, isErr := eng.RunMCPExec(t.Context(), ExecInput{
		Cwd:       ws,
		Namespace: "worker-a",
		Code:      `state.set("entries", [{ file: "src/a.ts" }]); return state.keys();`,
	})
	if isErr {
		t.Fatalf("worker-a failed: %s", outA)
	}

	outB, isErr := eng.RunMCPExec(t.Context(), ExecInput{
		Cwd:       ws,
		Namespace: "worker-b",
		Code:      `state.set("entries", [{ path: "src/b.ts" }]); return state.keys();`,
	})
	if isErr {
		t.Fatalf("worker-b failed: %s", outB)
	}

	readA, isErr := eng.RunMCPExec(t.Context(), ExecInput{
		Cwd:       ws,
		Namespace: "worker-a",
		Code:      `return state.get("entries");`,
	})
	if isErr || !strings.Contains(readA, `"file": "src/a.ts"`) || strings.Contains(readA, "src/b.ts") {
		t.Fatalf("worker-a state contaminated: %s", readA)
	}

	// Clearing worker-b must not affect worker-a.
	_, _ = eng.RunMCPExec(t.Context(), ExecInput{Cwd: ws, Namespace: "worker-b", Code: `state.clear();`})
	readA2, isErr := eng.RunMCPExec(t.Context(), ExecInput{Cwd: ws, Namespace: "worker-a", Code: `return state.get("entries");`})
	if isErr || !strings.Contains(readA2, `"file": "src/a.ts"`) {
		t.Fatalf("worker-a lost state after worker-b clear: %s", readA2)
	}

	// Invalid namespace returns BadArgs cleanly.
	badText, badErr := eng.RunMCPExec(t.Context(), ExecInput{Cwd: ws, Namespace: "bad space!", Code: `return 1;`})
	if !badErr || !strings.Contains(badText, "BadArgs:") {
		t.Fatalf("expected BadArgs on invalid namespace, got: %v %q", badErr, badText)
	}
}

func TestPromiseAllSiblingCancelRecordedAsCanceledNotError(t *testing.T) {
	eng, ws := newErrWorkspace(t)
	for i := 0; i < 40; i++ {
		_ = os.WriteFile(filepath.Join(ws, "f_"+string(rune('a'+(i%26)))+".txt"), []byte(strings.Repeat("hello world\n", 200)), 0o644)
	}

	out, isErr := eng.RunMCPExec(t.Context(), ExecInput{
		Cwd:  ws,
		Code: `await Promise.all([fs.read("definitely_missing.go"), sh.exec("sleep 2")]);`,
	})
	if !isErr {
		t.Fatalf("expected error from missing file in Promise.all, got: %s", out)
	}

	entries, _, err := audit.LoadEntries(eng.dataDir, false)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected audit entry, err=%v len=%d", err, len(entries))
	}
	last := entries[len(entries)-1]
	for _, tr := range last.Traces {
		if tr.Capability == "sh.exec" && tr.Status == "error" && strings.Contains(strings.ToLower(tr.Error), "cancel") {
			t.Fatalf("expected canceled sibling sh.exec trace to have status='canceled', got: %+v", tr)
		}
	}
	stats := audit.ComputeStats(entries)
	for _, fc := range stats.FailingCapabilities {
		if fc.Capability == "sh.exec" {
			t.Fatalf("cascading canceled sh.exec should not appear in FailingCapabilities: %+v", stats.FailingCapabilities)
		}
	}
}
