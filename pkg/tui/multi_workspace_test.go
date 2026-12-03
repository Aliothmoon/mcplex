package tui

import (
	"strings"
	"testing"

	"github.com/aliothmoon/mcplex/pkg/audit"
	"github.com/aliothmoon/mcplex/pkg/events"
)

func TestMultiWorkspaceAuditSynthesisAndDetailMeta(t *testing.T) {
	entry := audit.Entry{
		ID:         "run-mw-1",
		Timestamp:  "2026-12-03T12:00:00Z",
		Cwd:        "F:/Project/Golang/AgyPTC",
		Workspace:  "agyptc",
		Workspaces: []string{"agyptc", "mcplex", "docs"},
		Title:      "cross-repo check",
		Code:       "return workspaces.list();",
		Status:     "ok",
		DurationMs: 42,
		HostOps:    2,
	}

	evs := SynthesizeEventsFromAuditEntry(entry)
	if len(evs) < 2 {
		t.Fatalf("expected start & end events, got %d", len(evs))
	}
	if evs[0].SessionLabel != "agyptc +2" {
		t.Fatalf("expected multi-workspace session label 'agyptc +2', got %q", evs[0].SessionLabel)
	}
	if evs[0].Workspace != "agyptc" || len(evs[0].Workspaces) != 3 {
		t.Fatalf("expected workspace metadata preserved on start event, got ws=%q list=%v", evs[0].Workspace, evs[0].Workspaces)
	}

	_, _, metaLine, _ := buildDetailContent(evs[0], &evs[len(evs)-1], 100)
	if !strings.Contains(metaLine, "Workspace: agyptc (agyptc, mcplex, docs)") {
		t.Fatalf("expected multi-workspace metadata in detail metaLine, got: %q", metaLine)
	}

	m := NewModel(Config{}, nil)
	m.ingestEvents(evs)
	if len(m.groups) != 1 {
		t.Fatalf("expected 1 run group, got %d", len(m.groups))
	}
	hdr := m.formatGroupHeader(m.groups[0], false, false, 120)
	if !strings.Contains(hdr, "@agyptc") {
		t.Fatalf("expected @agyptc badge in multi-workspace group header, got: %q", hdr)
	}

	// Single-workspace event must NOT render an extra @workspace badge.
	singleEv := events.Event{
		Kind:      events.KindExecStart,
		SessionID: "single-1",
		RunID:     "run-single-1",
		Tool:      "exec",
		Cwd:       "F:/Project/Golang/AgyPTC",
		Workspace: "agyptc",
		Title:     "single run",
		Status:    "ok",
	}
	if badge := m.renderInlineWorkspaceBadge(singleEv); badge != "" {
		t.Fatalf("expected empty badge for single-workspace event, got %q", badge)
	}
}
