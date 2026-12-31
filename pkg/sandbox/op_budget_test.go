package sandbox

import (
	"context"
	"strings"
	"testing"
	"time"
)

func runBudget(t *testing.T, code string) (*ExecResult, error) {
	t.Helper()
	return Execute(context.Background(), ExecRequest{Cwd: t.TempDir(), Code: code, Timeout: 20 * time.Second}, &hintsMockBinder{})
}

func TestStateCallsDoNotConsumeHostBudget(t *testing.T) {
	res, err := runBudget(t, `
		for (let i = 0; i < 400; i++) await fs.stat("f");
		state.set("summary", 1);
		try { await fs.stat("f"); return "no cap"; } catch (e) { return e.message; }
	`)
	if err != nil {
		t.Fatal(err)
	}
	if msg, _ := res.Value.(string); !strings.Contains(msg, "400 host calls") || strings.Contains(msg, "state.set") {
		t.Fatalf("got %v", res.Value)
	}
}

func TestStateCallsHaveTheirOwnCap(t *testing.T) {
	res, err := runBudget(t, `
		let n = 0;
		try { for (;;) { state.set("k", n); n++; } } catch (e) { return [n, e.message]; }
	`)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Value.([]any)
	if out[0] != int64(maxStateOps) || !strings.Contains(out[1].(string), "op budget exceeded (4000 state calls)") {
		t.Fatalf("got %v", out)
	}
}

func TestMaxOpsEnvOverride(t *testing.T) {
	for raw, want := range map[string]int{"": 400, "7": 7, "999999": maxOpsLimit, "0": 400, "x": 400} {
		t.Setenv("AGY_PTC_MAX_OPS", raw)
		if got := EffectiveMaxOps(); got != want {
			t.Errorf("%q: got %d want %d", raw, got, want)
		}
	}
	t.Setenv("AGY_PTC_MAX_OPS", "7")
	res, err := runBudget(t, `let n = 0; try { for (;;) { await fs.stat("f"); n++; } } catch (e) { return n; }`)
	if err != nil || res.Value != int64(7) {
		t.Fatalf("res=%v err=%v", res, err)
	}
}
