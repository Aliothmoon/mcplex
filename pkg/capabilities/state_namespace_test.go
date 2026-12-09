package capabilities

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestStateNamespaceIsolationAndSpillAccess(t *testing.T) {
	ws := t.TempDir()
	dataDir := t.TempDir()
	store := NewStateStore(dataDir, ws)
	spillKey := store.SaveAutoSpillForSession("sess-1", "line 1\nline 2\nline 3")

	binder := &StateBinder{Store: store, SessionID: "sess-1"}
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			state.set("entries", [{ owner: "global" }]);
			const a = state.ns("worker-a");
			const b = state.ns("worker-b");
			a.set("entries", [{ file: "src/a.ts" }]);
			b.set("entries", [{ path: "src/b.ts" }]);

			const globalKeys = state.keys();
			const aKeys = a.keys();
			const bKeys = b.keys();

			// Clearing worker-b must NOT affect global or worker-a.
			b.clear();
			const afterBClear = {
				globalVal: state.get("entries"),
				aVal: a.get("entries"),
				bVal: b.get("entries"),
			};

			// Spill keys remain readable via namespace handle even after worker-b.clear().
			const spillVal = a.get(P.spillKey);

			// Clearing global must NOT affect worker-a.
			state.clear();
			const afterGlobalClear = {
				globalVal: state.get("entries"),
				aVal: a.get("entries"),
			};

			let invalidNSErr = "";
			try { state.ns("bad space!"); } catch (e) { invalidNSErr = e.name; }
			let spoofErr = "";
			try { state.set("__ns:worker-a:entries", 1); } catch (e) { spoofErr = e.message; }

			return { globalKeys, aKeys, bKeys, afterBClear, afterGlobalClear, spillVal, invalidNSErr, spoofErr };
		`,
		Payloads: map[string]string{"spillKey": spillKey},
	}, binder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)

	// Global keys must NOT leak internal __ns:... keys.
	for _, k := range m["globalKeys"].([]any) {
		if strings.HasPrefix(k.(string), "__ns:") {
			t.Fatalf("global state.keys() leaked namespaced key: %q", k)
		}
	}
	afterB := m["afterBClear"].(map[string]any)
	if afterB["bVal"] != nil {
		t.Fatalf("expected worker-b cleared, got %+v", afterB["bVal"])
	}
	if afterB["aVal"] == nil || afterB["globalVal"] == nil {
		t.Fatalf("worker-b clear clobbered other scopes: %+v", afterB)
	}
	afterG := m["afterGlobalClear"].(map[string]any)
	if afterG["globalVal"] != nil || afterG["aVal"] == nil {
		t.Fatalf("global clear should preserve isolated namespaces: %+v", afterG)
	}
	if m["spillVal"] != "line 1\nline 2\nline 3" {
		t.Fatalf("expected spill readable through ns handle, got %+v", m["spillVal"])
	}
	if m["invalidNSErr"] != "BadArgs" {
		t.Fatalf("expected BadArgs on invalid namespace, got %q", m["invalidNSErr"])
	}
	if !strings.Contains(m["spoofErr"].(string), "reserved prefix") {
		t.Fatalf("expected reserved prefix error on __ns: key spoof, got %q", m["spoofErr"])
	}
}
