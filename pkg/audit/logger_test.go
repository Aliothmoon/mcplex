package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestAuditDisableEnvVar(t *testing.T) {
	t.Setenv("MCPLEX_DISABLE_AUDIT", "1")
	dir := t.TempDir()
	logger := NewLogger(dir)
	logger.Record(Entry{
		Title:  "should-not-write",
		Status: "ok",
	})
	if _, err := os.Stat(filepath.Join(dir, "logs", "executions.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("expected no audit log when MCPLEX_DISABLE_AUDIT=1, got err=%v", err)
	}
}

func TestClassifyErrorUpdatedPatterns(t *testing.T) {
	cases := []struct {
		phase string
		msg   string
		want  string
	}{
		{"canceled", "Canceled: execution canceled by client", "canceled"},
		{"runtime", "NoMatch: target not found in foo.go", "edit_hunk_mismatch"},
		{"runtime", "Ambiguous: target matches 3 places in foo.go", "edit_hunk_mismatch"},
		{"runtime", "BadArgs: hunks 1 and 2 overlap in foo.go", "edit_hunk_mismatch"},
		{"runtime", "Error: operation budget exceeded (2000 ops)", "op_budget_exceeded"},
		{"runtime", "OpBudgetError: op budget limit reached", "op_budget_exceeded"},
	}
	for _, tc := range cases {
		if got := ClassifyError(tc.phase, tc.msg, nil); got != tc.want {
			t.Errorf("ClassifyError(%q, %q) = %q, want %q", tc.phase, tc.msg, got, tc.want)
		}
	}
}

func TestClassifyErrorDistinguishesEditNoMatchFromASTSymbolNoMatch(t *testing.T) {
	// Caught/trace NoMatch from ast.read must NOT be misclassified as edit_hunk_mismatch!
	gotAST := ClassifyError("partial_op", "", []sandbox.OpTrace{
		{Seq: 1, Capability: "ast.read", Status: "error", Kind: "NoMatch", Error: "pkg/tui/view.go: symbol buildCodeBoxRows not found"},
	})
	if gotAST != "not_found" {
		t.Fatalf("expected ast.read NoMatch to classify as not_found, got %q", gotAST)
	}

	gotEdit := ClassifyError("runtime", "", []sandbox.OpTrace{
		{Seq: 1, Capability: "t.edit", Status: "error", Kind: "NoMatch", Error: "pkg/tui/model.go hunk 1: target not found"},
	})
	if gotEdit != "edit_hunk_mismatch" {
		t.Fatalf("expected t.edit NoMatch to classify as edit_hunk_mismatch, got %q", gotEdit)
	}
}

func TestClassifyErrorScansTracesInReverseAndPrioritizesStructuredKind(t *testing.T) {
	// Earlier try/catch-recovered NotFound (#1) must NOT mask final uncaught policy_gate (#2)
	got := ClassifyError("runtime", "NeedsApproval: sh.exec: rm -rf requires confirmation", []sandbox.OpTrace{
		{Seq: 1, Capability: "fs.read", Status: "error", Kind: "NotFound", Error: "missing.txt not found"},
		{Seq: 2, Capability: "sh.exec", Status: "error", Kind: "NeedsApproval", Error: "rm -rf requires confirmation"},
	})
	if got != "policy_gate" {
		t.Fatalf("expected final uncaught trace to win (policy_gate), got %q", got)
	}

	// Structured CmdFailed kind must win even if command output contains substring heuristics ("target not found" / "is not a function")
	gotCmd := ClassifyError("runtime", "CmdFailed: sh.exec: exit 1: TypeError: x is not a function; target not found", []sandbox.OpTrace{
		{Seq: 1, Capability: "sh.exec", Status: "error", Kind: "CmdFailed", Error: "exit 1: TypeError: x is not a function; target not found"},
	})
	if gotCmd != "command_failed" {
		t.Fatalf("expected structured CmdFailed kind to classify as command_failed, got %q", gotCmd)
	}
}

func TestLoggerCapsEntryLogsPermissionsAndSafeRotation(t *testing.T) {
	dir := t.TempDir()
	logger := NewLogger(dir)

	logsDir := filepath.Join(dir, "logs")
	fi, err := os.Stat(logsDir)
	if err != nil {
		t.Fatalf("logs dir not created: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 logs dir permissions, got %o", fi.Mode().Perm())
	}

	// Record 100 lines totaling >20KB; stored entry must cap at <=32 lines and <=8KB
	manyLogs := make([]string, 100)
	for i := range manyLogs {
		manyLogs[i] = strings.Repeat("L", 250)
	}
	logger.Record(Entry{
		ID:     "run_capped",
		Title:  "cap-test",
		Status: "ok",
		Logs:   manyLogs,
	})

	entries, _, err := LoadEntries(dir, false)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 loaded entry, got %d (err=%v)", len(entries), err)
	}
	if len(entries[0].Logs) > maxAuditLogLines {
		t.Fatalf("expected <= %d stored log lines, got %d", maxAuditLogLines, len(entries[0].Logs))
	}
	totalLogBytes := 0
	for _, l := range entries[0].Logs {
		totalLogBytes += len(l)
	}
	if totalLogBytes > maxAuditLogBytes {
		t.Fatalf("expected <= %d stored log bytes, got %d", maxAuditLogBytes, totalLogBytes)
	}

	// Concurrent rotation safety: `.1` must keep the full pre-rotation payload and never be overwritten by tiny post-rotation writes.
	rotFile := filepath.Join(dir, "logs", "rot_test.jsonl")
	bigContent := bytes.Repeat([]byte("A"), 4096)
	if err := os.WriteFile(rotFile, bigContent, 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			logger.mu.Lock()
			logger.appendJSONL(rotFile, map[string]string{"tiny": "x"}, 2048)
			logger.mu.Unlock()
		}()
	}
	wg.Wait()

	bak, err := os.ReadFile(rotFile + ".1")
	if err != nil {
		t.Fatalf("expected rotated .1 file: %v", err)
	}
	if len(bak) < 4096 {
		t.Fatalf(".1 backup was overwritten by a tiny post-rotation file (%d bytes < 4096)", len(bak))
	}
}

func TestDiscoverLogDirsIncludesStandaloneMcplexConfigDir(t *testing.T) {
	fakeHome := t.TempDir()
	fakeCfg := filepath.Join(fakeHome, "AppDataRoaming")
	mcplexLogs := filepath.Join(fakeCfg, "mcplex", "logs")
	if err := os.MkdirAll(mcplexLogs, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("AppData", fakeCfg)
	t.Setenv("XDG_CONFIG_HOME", fakeCfg)

	dirs := DiscoverLogDirs("")
	found := false
	for _, d := range dirs {
		if strings.EqualFold(filepath.Clean(d), filepath.Clean(mcplexLogs)) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected DiscoverLogDirs(\"\") to include standalone mcplex logs dir %q, got %v", mcplexLogs, dirs)
	}
}

func TestClassifyErrorSkipsSecondaryContextCanceledTraceInPromiseAll(t *testing.T) {
	got := ClassifyError("runtime", "NotFound: search.rg: missing/file.cc not found", []sandbox.OpTrace{
		{Seq: 3, Capability: "search.rg", Status: "error", Kind: "NotFound", Error: "missing/file.cc not found"},
		{Seq: 1, Capability: "git.log", Status: "error", Kind: "Error", Error: "git log timed out: context canceled"},
	})
	if got != "not_found" {
		t.Fatalf("expected primary NotFound to win over sibling context canceled trace, got %q", got)
	}
}

func TestClassifyErrorSkipsSecondaryShellCancelTrace(t *testing.T) {
	traces := []sandbox.OpTrace{
		{Seq: 1, Wave: 1, Capability: "search.rg", Target: "scripts/device/test_container.py", DurationMs: 3, Status: "error", Kind: "NotFound", Error: "scripts/device/test_container.py not found"},
		{Seq: 2, Wave: 1, Capability: "search.rg", Target: "return 20", DurationMs: 20, Status: "error", Kind: "Error", Error: "context canceled"},
		{Seq: 3, Wave: 1, Capability: "sh.exec", Target: "adb shell logcat -d -t 150", DurationMs: 722, Status: "error", Kind: "Error", Error: "CANCELED after 722ms (outer execution already ended)"},
		{Seq: 4, Wave: 1, Capability: "sh.run", Target: "adb.exe", DurationMs: 603, Status: "error", Kind: "Error", Error: "adb.exe -s edcf25eb shell \"ls\" canceled after 601ms (outer program ended)"},
	}
	got := ClassifyError("runtime", "NotFound: search.rg: scripts/device/test_container.py not found", traces)
	if got != "not_found" {
		t.Fatalf("expected primary 'not_found' category instead of secondary shell cancel, got %q", got)
	}
}

func TestDiscoverLogDirsIncludesConfigPluginData(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("MCPLEX_DATA_DIR", "")
	logs := filepath.Join(fakeHome, ".gemini", "config", "plugin_data", "agy-ptc", "logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range DiscoverLogDirs("") {
		if strings.EqualFold(filepath.Clean(d), filepath.Clean(logs)) {
			return
		}
	}
	t.Fatalf("expected DiscoverLogDirs(\"\") to include %q", logs)
}

func TestClipLineKeepsUTF8AndMoreSuffix(t *testing.T) {
	if got := clipLine("short", 10); got != "short" {
		t.Fatalf("got %q", got)
	}
	cn := strings.Repeat("系统找不到指定的文件", 4) // 3-byte runes: a byte cut would split one
	got := clipLine("fs.read: "+cn+" (+2 more)", 40)
	if !utf8.ValidString(got) || !strings.HasSuffix(got, "... (+2 more)") {
		t.Fatalf("expected valid UTF-8 with kept suffix, got %q", got)
	}
}

func TestSummarizeFailedOps(t *testing.T) {
	cases := []struct {
		name   string
		traces []sandbox.OpTrace
		want   string
	}{
		{"none", []sandbox.OpTrace{{Capability: "fs.read", Status: "ok"}}, ""},
		{"single", []sandbox.OpTrace{
			{Capability: "fs.read", Status: "ok"},
			{Capability: "fs.list", Status: "error", Kind: "NotFound", Error: "a/ not found"},
		}, "fs.list: a/ not found"},
		{"last primary wins like ClassifyError", []sandbox.OpTrace{
			{Capability: "fs.list", Status: "error", Kind: "NotFound", Error: "a/ not found"},
			{Capability: "edit.apply", Status: "error", Kind: "NoMatch", Error: "target not found"},
		}, "edit.apply: target not found (+1 more)"},
		{"skips sibling cancel", []sandbox.OpTrace{
			{Capability: "search.rg", Status: "error", Kind: "NotFound", Error: "x.cc not found"},
			{Capability: "git.log", Status: "error", Kind: "Error", Error: "git log timed out: context canceled"},
			{Capability: "sh.run", Status: "canceled", Kind: "Canceled", Error: "context canceled"},
		}, "search.rg: x.cc not found (+1 more)"},
		{"all cancels falls back to last", []sandbox.OpTrace{
			{Capability: "git.log", Status: "error", Kind: "Error", Error: "context canceled"},
			{Capability: "git.status", Status: "error", Kind: "Error", Error: "git status: context canceled"},
		}, "git.status: git status: context canceled (+1 more)"},
		{"multiline error keeps first line and (+N more)", []sandbox.OpTrace{
			{Capability: "fs.read", Status: "error", Kind: "NotFound", Error: "a.go not found"},
			{Capability: "edit.apply", Status: "error", Kind: "NoMatch", Error: "hunk 1: target not found; closest L47-50:\n  - target (1): foo\n  + file L48: bar"},
		}, "edit.apply: hunk 1: target not found; closest L47-50: (+1 more)"},
	}
	for _, c := range cases {
		if got := SummarizeFailedOps(c.traces); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// Long UTF-8 error text must truncate cleanly on rune boundaries and retain (+1 more).
	longZh := strings.Repeat("中文错误", 40) // 480 bytes
	gotLong := SummarizeFailedOps([]sandbox.OpTrace{
		{Capability: "fs.read", Status: "error", Kind: "NotFound", Error: "x"},
		{Capability: "fs.read", Status: "error", Kind: "Error", Error: longZh},
	})
	if !strings.HasPrefix(gotLong, "fs.read: ") || !strings.HasSuffix(gotLong, "... (+1 more)") || strings.Contains(gotLong, "\n") {
		t.Fatalf("unexpected truncated summary: %q", gotLong)
	}
	if !utf8.ValidString(gotLong) {
		t.Fatalf("truncated summary produced invalid UTF-8: %q", gotLong)
	}
}

func TestLoadEntriesAndRecentEntriesIncludeRotatedBackup(t *testing.T) {
	dataDir := t.TempDir()
	logsDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	bakContent := strings.Join([]string{
		`{"id":"r1","timestamp":"2026-12-10T10:00:00Z","status":"ok","hostOps":2}`,
		`{"id":"r2","timestamp":"2026-12-11T10:00:00Z","status":"ok","hostOps":3}`,
		`{"id":"r3","timestamp":"2026-12-12T10:00:00Z","status":"ok","hostOps":4}`,
		`{"id":"r4","timestamp":"2026-12-13T00:00:00Z","status":"ok","hostOps":5}`,
	}, "\n") + "\n"
	// Include overlapping duplicate r4 to verify deduplication across rotation boundary.
	curContent := strings.Join([]string{
		`{"id":"r4","timestamp":"2026-12-13T00:00:00Z","status":"ok","hostOps":5}`,
		`{"id":"r5","timestamp":"2026-12-13T01:00:00Z","status":"ok","hostOps":6}`,
	}, "\n") + "\n"

	if err := os.WriteFile(filepath.Join(logsDir, "executions.jsonl.1"), []byte(bakContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logsDir, "executions.jsonl"), []byte(curContent), 0o600); err != nil {
		t.Fatal(err)
	}

	all, files, err := LoadEntries(dataDir, false)
	if err != nil {
		t.Fatalf("LoadEntries err: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 usedFiles (.1 + current), got %v", files)
	}
	if len(all) != 5 || all[0].ID != "r1" || all[4].ID != "r5" {
		t.Fatalf("expected 5 deduplicated entries r1..r5, got %d (%+v)", len(all), all)
	}

	// LoadRecentEntries backfills from .1 when current file has fewer than maxTail entries.
	recent4, recentFiles, err := LoadRecentEntries(dataDir, false, 4)
	if err != nil {
		t.Fatalf("LoadRecentEntries(4) err: %v", err)
	}
	if len(recentFiles) != 2 {
		t.Fatalf("expected 2 files when backfilling from .1, got %v", recentFiles)
	}
	if len(recent4) != 4 || recent4[0].ID != "r2" || recent4[3].ID != "r5" {
		t.Fatalf("expected r2..r5, got %+v", recent4)
	}

	// When current file already satisfies maxTail, .1 is not read.
	recent2, curOnlyFiles, err := LoadRecentEntries(dataDir, false, 2)
	if err != nil {
		t.Fatalf("LoadRecentEntries(2) err: %v", err)
	}
	if len(curOnlyFiles) != 1 || filepath.Base(curOnlyFiles[0]) != "executions.jsonl" {
		t.Fatalf("expected only current file when tail fits, got %v", curOnlyFiles)
	}
	if len(recent2) != 2 || recent2[0].ID != "r4" || recent2[1].ID != "r5" {
		t.Fatalf("expected r4..r5, got %+v", recent2)
	}
}
