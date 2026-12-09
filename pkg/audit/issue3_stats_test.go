package audit

import (
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestClassifyErrorDistinguishesNullDerefAndScriptTypeError(t *testing.T) {
	cases := []struct {
		msg  string
		want string
	}{
		{"UnknownMethodError: fs.readFile is not a method", "unknown_method_or_type"},
		{"TypeError: fs.nope is not a function", "unknown_method_or_type"},
		{"TypeError: Cannot read property 'split' of undefined or null", "null_deref"},
		{"TypeError: Cannot read properties of null (reading 'map')", "null_deref"},
		{"TypeError: Value is not an object: undefined", "null_deref"},
		{"TypeError: items is not iterable", "script_type_error"},
	}
	for _, tc := range cases {
		if got := ClassifyError("runtime", tc.msg, nil); got != tc.want {
			t.Errorf("ClassifyError(%q) = %q, want %q", tc.msg, got, tc.want)
		}
	}
}

func TestComputeStatsSeparatesCaughtProbesFiltersCancelsAndPicksMostFrequentSample(t *testing.T) {
	now := time.Now().UTC().Format(time.RFC3339)
	entries := []Entry{
		// Caught defensive probe (.catch(() => [])) -> partial_op_error MUST NOT pollute ErrorCategories / FailingCapabilities.
		{
			ID: "r1", Timestamp: now, Status: "partial_op_error", ErrorCategory: "not_found", HostOps: 2,
			Traces: []sandbox.OpTrace{
				{Seq: 1, Capability: "fs.list", Status: "error", Kind: "NotFound", Error: "docs/adr not found"},
				{Seq: 2, Capability: "fs.read", Status: "ok"},
			},
		},
		// Uncaught failure where sibling search.rg was canceled (new Status:"canceled" AND legacy Status:"error"+"context canceled").
		{
			ID: "r2", Timestamp: now, Status: "runtime_error", ErrorCategory: "not_found", HostOps: 3,
			Traces: []sandbox.OpTrace{
				{Seq: 1, Capability: "fs.read", Status: "error", Kind: "NotFound", Error: "missing.go not found"},
				{Seq: 2, Capability: "search.rg", Status: "canceled", Kind: "Canceled", Error: "context canceled"},
				{Seq: 3, Capability: "git.status", Status: "error", Kind: "Error", Error: "git status canceled: context canceled"},
			},
		},
		// Three edit.apply uncaught failures: 1x rare error first, then 2x frequent error -> sample must be the frequent one!
		{
			ID: "r3", Timestamp: now, Status: "runtime_error", ErrorCategory: "edit_hunk_mismatch", HostOps: 1,
			Traces: []sandbox.OpTrace{
				{Seq: 1, Capability: "edit.apply", Status: "error", Kind: "BadArgs", Error: "rare overlap error"},
			},
		},
		{
			ID: "r4", Timestamp: now, Status: "runtime_error", ErrorCategory: "edit_hunk_mismatch", HostOps: 1,
			Traces: []sandbox.OpTrace{
				{Seq: 1, Capability: "edit.apply", Status: "error", Kind: "NoMatch", Error: "frequent target not found"},
			},
		},
		{
			ID: "r5", Timestamp: now, Status: "runtime_error", ErrorCategory: "edit_hunk_mismatch", HostOps: 1,
			Traces: []sandbox.OpTrace{
				{Seq: 1, Capability: "edit.apply", Status: "error", Kind: "NoMatch", Error: "frequent target not found"},
			},
		},
	}

	s := ComputeStats(entries)

	// ErrorCategories must contain ONLY uncaught failures (not_found: 1, edit_hunk_mismatch: 3), NOT the caught r1.
	catMap := map[string]int{}
	for _, kv := range s.ErrorCategories {
		catMap[kv.Key] = kv.Count
	}
	if catMap["not_found"] != 1 || catMap["edit_hunk_mismatch"] != 3 {
		t.Fatalf("unexpected ErrorCategories: %+v", s.ErrorCategories)
	}
	// CaughtCategories must hold r1's caught not_found.
	if len(s.CaughtCategories) != 1 || s.CaughtCategories[0].Key != "not_found" || s.CaughtCategories[0].Count != 1 {
		t.Fatalf("unexpected CaughtCategories: %+v", s.CaughtCategories)
	}

	// FailingCapabilities must NOT include fs.list (caught), search.rg (canceled), or git.status (legacy context canceled).
	failMap := map[string]CapFailureStat{}
	for _, cf := range s.FailingCapabilities {
		failMap[cf.Capability] = cf
	}
	if _, leaked := failMap["fs.list"]; leaked {
		t.Fatalf("caught fs.list leaked into FailingCapabilities: %+v", s.FailingCapabilities)
	}
	if _, leaked := failMap["search.rg"]; leaked {
		t.Fatalf("canceled search.rg leaked into FailingCapabilities: %+v", s.FailingCapabilities)
	}
	if _, leaked := failMap["git.status"]; leaked {
		t.Fatalf("legacy context canceled git.status leaked into FailingCapabilities: %+v", s.FailingCapabilities)
	}
	if ef := failMap["edit.apply"]; ef.Failed != 3 || ef.Sample != "frequent target not found" {
		t.Fatalf("expected edit.apply most-frequent sample, got %+v", ef)
	}

	txt := FormatStatsSummary(s)
	if !strings.Contains(txt, "Error Categories (Uncaught Failures):") || !strings.Contains(txt, "Caught / Recovered Probes (Non-Fatal):") {
		t.Fatalf("expected separated uncaught vs caught sections:\n%s", txt)
	}
}
