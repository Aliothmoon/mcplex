package capabilities

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestStateEvictionStaysInNamespace(t *testing.T) {
	store := NewStateStore("", t.TempDir())
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{Timeout: 20 * time.Second, Cwd: t.TempDir(), Code: `
		const big = "x".repeat(2000000);
		state.set("shared", big);
		for (let i = 0; i < 3; i++) state.ns("other").set("k" + i, big);
		const mine = state.ns("mine");
		let last;
		for (let i = 0; i < 5; i++) last = mine.set("m" + i, big);
		mine.set("doc", "line\n".repeat(9000));
		return { evicted: last.evicted, shared: state.keys(), other: state.ns("other").keys(), footer: mine.page("doc", 1).split("\n").pop() };
	`}, &StateBinder{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	m := res.Value.(map[string]any)
	if got := fmt.Sprint(m["evicted"]); got != "[m0]" {
		t.Fatalf("evicted = %s", got)
	}
	if got := fmt.Sprint(m["shared"], m["other"]); got != "[shared] [k0 k1 k2]" {
		t.Fatalf("other namespaces lost data: %s", got)
	}
	if f := m["footer"].(string); !strings.Contains(f, "state.ns('mine').page('doc', 2)") {
		t.Fatalf("footer = %q", f)
	}
	if w := strings.Join(res.Warnings, "\n"); strings.Contains(w, stateNamespacePrefix) {
		t.Fatalf("storage keys leaked: %s", w)
	}
}

func TestStateGlobalLimitReportsForeignEvictionsWithoutNames(t *testing.T) {
	store := NewStateStore("", t.TempDir())
	big := strings.Repeat("x", 2_000_000)
	for i := 0; i < 16; i++ {
		if _, foreign, err := store.setWithEvictInNamespace(fmt.Sprintf("w%d", i/4), fmt.Sprintf("k%d", i%4), big); err != nil || foreign != 0 {
			t.Fatalf("entry %d: foreign=%d err=%v", i, foreign, err)
		}
	}
	evicted, foreign, err := store.setWithEvictInNamespace("late", "k", big)
	if err != nil || foreign != 1 || len(evicted) != 0 {
		t.Fatalf("evicted=%v foreign=%d err=%v", evicted, foreign, err)
	}
	if got := fmt.Sprint(store.KeysForSessionInNamespace("", "w0")); got != "[k1 k2 k3]" {
		t.Fatalf("oldest foreign entry should go first, w0 = %s", got)
	}
}

func TestSpillScopeSeparatesNamespaces(t *testing.T) {
	store := NewStateStore("", t.TempDir())
	store.SaveAutoSpillForSession(SpillScope("s", "a"), "A")
	store.SaveAutoSpillForSession(SpillScope("s", "b"), "B")
	for ns, want := range map[string]string{"a": "A", "b": "B"} {
		if v, _, ok := store.GetResolvedForSessionInNamespace(SpillScope("s", ns), ns, lastResultKey); !ok || v != want {
			t.Fatalf("ns %s: got %v ok=%v", ns, v, ok)
		}
	}
	if _, _, ok := store.GetResolvedForSession("s", lastResultKey); ok {
		t.Fatal("default scope must not see worker spills")
	}
	store.SaveAutoSpillForSession("s2", "keep")
	store.ClearSessionSpills("s")
	if _, _, ok := store.GetResolvedForSession(SpillScope("s", "a"), lastResultKey); ok {
		t.Fatal("closing a session must drop every namespace's spills")
	}
	if _, _, ok := store.GetResolvedForSession("s2", lastResultKey); !ok {
		t.Fatal("other sessions must keep their spills")
	}
}
