package audit

import (
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestComputeStatsAndFormatSavings(t *testing.T) {
	now := time.Now().UTC()
	entries := []Entry{
		{
			ID:            "run_1",
			Timestamp:     now.Add(-48 * time.Hour).Format(time.RFC3339),
			Workspace:     "RepoA",
			Status:        "ok",
			DurationMs:    120,
			HostOps:       5,
			ResponseBytes: 2000,
			Traces: []sandbox.OpTrace{
				{Capability: "fs.read", Status: "ok", Bytes: 32000},
				{Capability: "search.rg", Status: "ok", Bytes: 10000},
			},
		},
		{
			ID:            "run_2",
			Timestamp:     now.Add(-1 * time.Hour).Format(time.RFC3339),
			Workspace:     "RepoA",
			Status:        "partial_op_error",
			ErrorCategory: "not_found",
			DurationMs:    80,
			HostOps:       3,
			ResponseBytes: 1000,
			AutoSpilled:   true,
			Traces: []sandbox.OpTrace{
				{Capability: "ast.outline", Status: "ok", Bytes: 11000},
				{Capability: "fs.read", Status: "error", Error: "missing.go not found"},
			},
		},
	}

	s := ComputeStats(entries)
	if s.TotalRuns != 2 || s.CleanSuccesses != 1 || s.PartialCaught != 1 || s.HardErrors != 0 {
		t.Fatalf("unexpected run counts: %+v", s)
	}
	// (5-1) + (3-1) = 6 turns saved
	if s.TurnsSaved != 6 {
		t.Fatalf("TurnsSaved = %d, want 6", s.TurnsSaved)
	}
	// RawOpBytes = 32000+10000+11000 = 53000; ResponseBytes = 3000; Trimmed = 50000; Tokens = 12500
	if s.RawOpBytes != 53000 || s.ResponseBytes != 3000 || s.ContextBytesTrimmed != 50000 || s.EstTokensSaved != 12500 {
		t.Fatalf("unexpected byte/token savings: %+v", s)
	}
	if s.EstTimeSavedMs != 6*estMsPerSavedTurn {
		t.Fatalf("EstTimeSavedMs = %d, want %d", s.EstTimeSavedMs, 6*estMsPerSavedTurn)
	}

	txt := FormatStats(entries)
	for _, want := range []string{
		"Telemetry & Error Optimization Summary (2 total runs)",
		"Tool round-trips saved   : 6 turns collapsed",
		"Est. context tokens saved: ~12,500 tokens",
		"Top Workspaces:",
		"RepoA",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("FormatStats missing %q:\n%s", want, txt)
		}
	}

	// Time window filtering.
	d24h, err := ParseSinceDuration("24h")
	if err != nil || d24h != 24*time.Hour {
		t.Fatalf("ParseSinceDuration(24h) = (%v, %v)", d24h, err)
	}
	d7d, err := ParseSinceDuration("7d")
	if err != nil || d7d != 7*24*time.Hour {
		t.Fatalf("ParseSinceDuration(7d) = (%v, %v)", d7d, err)
	}
	if _, err := ParseSinceDuration("bad"); err == nil {
		t.Fatalf("expected error on invalid --since")
	}
	recent := FilterEntriesSince(entries, now.Add(-24*time.Hour))
	if len(recent) != 1 || recent[0].ID != "run_2" {
		t.Fatalf("expected only run_2 in last 24h, got %+v", recent)
	}
}
