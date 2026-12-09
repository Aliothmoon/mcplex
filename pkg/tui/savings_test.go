package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/aliothmoon/mcplex/pkg/events"
)

func TestHeaderBarDisplaysSavedTurnsMetric(t *testing.T) {
	m := NewModel(Config{
		Version:  "0.9.3",
		Endpoint: "http://127.0.0.1:8787/mcp",
	}, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 32})
	m.connected = true

	m.ingestEvent(events.Event{
		Seq:       1,
		Kind:      events.KindExecStart,
		RunID:     "run_savings_1",
		SessionID: "ws_1",
		Tool:      "exec",
		Title:     "Multi-op refactor",
	})
	m.ingestEvent(events.Event{
		Seq:        2,
		Kind:       events.KindExecEnd,
		RunID:      "run_savings_1",
		SessionID:  "ws_1",
		Tool:       "exec",
		Status:     "ok",
		HostOps:    6,
		DurationMs: 45,
	})

	if m.totalRuns != 1 || m.totalOps != 6 || m.savedTurns != 5 {
		t.Fatalf("unexpected counters: runs=%d ops=%d saved=%d", m.totalRuns, m.totalOps, m.savedTurns)
	}
	hdr := ansi.Strip(m.renderHeaderBar())
	if !strings.Contains(hdr, "5 turns saved") {
		t.Fatalf("expected header bar to display '5 turns saved', got:\n%s", hdr)
	}
}
