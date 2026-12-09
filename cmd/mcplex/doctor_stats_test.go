package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunDoctorJSONAndText(t *testing.T) {
	dataDir := t.TempDir()
	capture := func(fn func() int) (int, string) {
		t.Helper()
		tmpPath := filepath.Join(t.TempDir(), "stdout.txt")
		f, err := os.Create(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		orig := os.Stdout
		os.Stdout = f
		code := fn()
		os.Stdout = orig
		_ = f.Close()
		out, err := os.ReadFile(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		return code, string(out)
	}

	code, jsonOut := capture(func() int {
		return runDoctor([]string{"--data-dir", dataDir, "--json"})
	})
	if code != 0 {
		t.Fatalf("runDoctor --json failed with %d:\n%s", code, jsonOut)
	}
	var rep DoctorReport
	if err := json.Unmarshal([]byte(jsonOut), &rep); err != nil {
		t.Fatalf("unmarshal doctor JSON failed: %v\nraw: %s", err, jsonOut)
	}
	if !rep.OK || len(rep.Checks) < 6 {
		t.Fatalf("expected healthy doctor report with >=6 checks, got %+v", rep)
	}
	seen := map[string]string{}
	for _, c := range rep.Checks {
		seen[c.Name] = c.Status
	}
	for _, req := range []string{"encoding", "sandbox_vm", "ast_cache", "audit_logs"} {
		if seen[req] != "ok" {
			t.Errorf("check %q = %q, want ok (full: %+v)", req, seen[req], rep.Checks)
		}
	}

	codeTxt, txtOut := capture(func() int {
		return runDoctor([]string{"--data-dir", dataDir})
	})
	if codeTxt != 0 || !strings.Contains(txtOut, "Overall: HEALTHY") || !strings.Contains(txtOut, "ast_cache") {
		t.Fatalf("unexpected text doctor output (code=%d):\n%s", codeTxt, txtOut)
	}
}

func TestRunStatsJSONAndSinceFilter(t *testing.T) {
	dataDir := t.TempDir()
	logsDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	oldTS := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	newTS := now.Add(-2 * time.Hour).Format(time.RFC3339)
	lines := strings.Join([]string{
		`{"id":"r_old","timestamp":"` + oldTS + `","workspace":"OldRepo","status":"ok","durationMs":100,"hostOps":6,"responseBytes":500,"traces":[{"capability":"fs.read","status":"ok","bytes":40500}]}`,
		`{"id":"r_new","timestamp":"` + newTS + `","workspace":"NewRepo","status":"ok","durationMs":50,"hostOps":4,"responseBytes":1000,"traces":[{"capability":"search.rg","status":"ok","bytes":21000}]}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(logsDir, "executions.jsonl"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	captureStats := func(args ...string) (int, string) {
		t.Helper()
		tmpPath := filepath.Join(t.TempDir(), "stats.txt")
		f, err := os.Create(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		orig := os.Stdout
		os.Stdout = f
		code := runStats(args)
		os.Stdout = orig
		_ = f.Close()
		out, err := os.ReadFile(tmpPath)
		if err != nil {
			t.Fatal(err)
		}
		return code, string(out)
	}

	code, out7d := captureStats("--data-dir", dataDir, "--since", "7d", "--json")
	if code != 0 {
		t.Fatalf("runStats --since 7d failed: %d\n%s", code, out7d)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out7d), &m); err != nil {
		t.Fatalf("unmarshal stats JSON failed: %v", err)
	}
	if int(m["totalRuns"].(float64)) != 1 || int(m["turnsSaved"].(float64)) != 3 || int(m["contextBytesTrimmed"].(float64)) != 20000 {
		t.Fatalf("unexpected 7d stats summary: %+v", m)
	}

	codeAll, txtAll := captureStats("--data-dir", dataDir, "--since", "all")
	if codeAll != 0 || !strings.Contains(txtAll, "Tool round-trips saved   : 8 turns collapsed") || !strings.Contains(txtAll, "Est. context tokens saved:") {
		t.Fatalf("unexpected text stats output (code=%d):\n%s", codeAll, txtAll)
	}
}
