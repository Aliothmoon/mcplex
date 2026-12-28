package sandbox

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/workspace"
)

type hintsMockBinder struct {
	txEditCalls [][]any
}

func (b *hintsMockBinder) Bind(env *ExecutionEnv) error {
	if err := env.SetNamespace("sh", map[string]AsyncHostFunc{
		"exec": func(_ context.Context, _ []any) (any, error) {
			return map[string]any{
				"ok":         true,
				"exitCode":   0,
				"timedOut":   false,
				"durationMs": 5,
				"output":     "hello",
			}, nil
		},
		"run": func(_ context.Context, _ []any) (any, error) {
			return map[string]any{
				"ok":         true,
				"exitCode":   0,
				"timedOut":   false,
				"durationMs": 5,
				"stdout":     "hello",
				"stderr":     "",
			}, nil
		},
	}, nil); err != nil {
		return err
	}
	if err := env.SetNamespace("fs", map[string]AsyncHostFunc{
		"read": func(_ context.Context, _ []any) (any, error) {
			return "file body", nil
		},
		"stat": func(_ context.Context, _ []any) (any, error) {
			return map[string]any{"size": 12, "isDir": false}, nil
		},
	}, map[string]SyncHostFunc{
		"exists": func(_ context.Context, args []any) (any, error) {
			if len(args) > 0 && args[0] == "present.txt" {
				return true, nil
			}
			return false, nil
		},
	}); err != nil {
		return err
	}
	if err := env.SetNamespace("search", map[string]AsyncHostFunc{
		"rg": func(_ context.Context, _ []any) (any, error) {
			return []any{
				map[string]any{"file": "a.go", "line": 1, "column": 1, "match": "foo", "text": "func foo()"},
			}, nil
		},
	}, nil); err != nil {
		return err
	}
	if err := env.SetNamespace("state", nil, map[string]SyncHostFunc{
		"get": func(_ context.Context, _ []any) (any, error) {
			return "stored", nil
		},
		"set": func(_ context.Context, _ []any) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	}); err != nil {
		return err
	}
	return env.SetNamespace("tx", map[string]AsyncHostFunc{
		"_begin": func(_ context.Context, _ []any) (any, error) {
			return map[string]any{"id": "tx_1"}, nil
		},
		"_edit": func(_ context.Context, args []any) (any, error) {
			b.txEditCalls = append(b.txEditCalls, args)
			return map[string]any{"ok": true}, nil
		},
		"_commit": func(_ context.Context, _ []any) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	}, nil)
}

func TestEnrichTypeHintChainedUndefinedReturnShapes(t *testing.T) {
	binder := &hintsMockBinder{}
	cases := []struct {
		name     string
		code     string
		mustHave []string
	}{
		{
			name: "sh.exec.stdout.trim",
			code: `const r: any = await sh.exec("echo hi"); return r.stdout.trim();`,
			mustHave: []string{
				"Cannot read property 'trim' of undefined",
				"'stdout' is undefined on object {durationMs, exitCode, ok, output, timedOut}",
				"check the API's return shape",
			},
		},
		{
			name: "sh.exec bracket stdout.trim",
			code: `const r: any = await sh.exec("echo hi"); return r["stdout"].trim();`,
			mustHave: []string{
				"'stdout' is undefined on object {durationMs, exitCode, ok, output, timedOut}",
			},
		},
		{
			name: "sh.run.output.trim",
			code: `const r: any = await sh.run("echo", ["hi"]); return r.output.trim();`,
			mustHave: []string{
				"'output' is undefined on object {durationMs, exitCode, ok, stderr, stdout, timedOut}",
			},
		},
		{
			name: "search.rg.matches.map",
			code: `const hits: any = await search.rg("foo"); return hits.matches.map((h: any) => h.file);`,
			mustHave: []string{
				"'matches' is undefined on Array (len=1, item: object {column, file, line, match, text})",
			},
		},
		{
			name: "fs.read.content.trim",
			code: `const txt: any = await fs.read("a.txt"); return txt.content.trim();`,
			mustHave: []string{
				"'content' is undefined on string (len=9",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Execute(context.Background(), ExecRequest{
				Cwd:     t.TempDir(),
				Code:    tc.code,
				Timeout: 5 * time.Second,
			}, binder)
			if err == nil {
				t.Fatalf("expected TypeError, got nil")
			}
			msg := err.Error()
			for _, want := range tc.mustHave {
				if !strings.Contains(msg, want) {
					t.Fatalf("expected %q in error message, got:\n%s", want, msg)
				}
			}
		})
	}

	// Unrelated undefined access across statement boundary or comma separator must NOT receive a stale hint.
	for _, neg := range []struct {
		name string
		code string
	}{
		{
			name: "semicolon boundary",
			code: `const r: any = await sh.exec("echo hi"); const other: any = undefined; const a = r.stdout; return other.trim();`,
		},
		{
			name: "comma expression boundary",
			code: `const r: any = await sh.exec("echo hi"); const other: any = undefined; return [r.stdout, other.trim()];`,
		},
	} {
		t.Run(neg.name, func(t *testing.T) {
			_, err := Execute(context.Background(), ExecRequest{
				Cwd:     t.TempDir(),
				Code:    neg.code,
				Timeout: 5 * time.Second,
			}, binder)
			if err == nil {
				t.Fatal("expected TypeError")
			}
			if strings.Contains(err.Error(), "'stdout' is undefined") {
				t.Fatalf("unexpected stale return-shape hint (%s):\n%s", neg.name, err.Error())
			}
		})
	}
}

func TestEnrichTypeHintSyncThenDoesNotClobberReceiverType(t *testing.T) {
	binder := &hintsMockBinder{}

	// 1. fs.exists(p).then(...) on true and false booleans
	for _, target := range []string{"present.txt", "missing.txt"} {
		_, err := Execute(context.Background(), ExecRequest{
			Cwd:     t.TempDir(),
			Code:    `return (fs.exists("` + target + `") as any).then((ok: any) => ok);`,
			Timeout: 5 * time.Second,
		}, binder)
		if err == nil {
			t.Fatalf("expected TypeError for fs.exists(%q).then()", target)
		}
		wantBool := "boolean (false)"
		if target == "present.txt" {
			wantBool = "boolean (true)"
		}
		msg := err.Error()
		if !strings.Contains(msg, "Cannot call .then() on "+wantBool) || !strings.Contains(msg, "fs.exists() and state.* are synchronous") {
			t.Fatalf("expected sync .then() hint for %s, got:\n%s", target, msg)
		}
	}

	// 2. state.get(k).then(...)
	_, err := Execute(context.Background(), ExecRequest{
		Cwd:     t.TempDir(),
		Code:    `return (state.get("k") as any).then((v: any) => v);`,
		Timeout: 5 * time.Second,
	}, binder)
	if err == nil || !strings.Contains(err.Error(), "Cannot call .then() on string") {
		t.Fatalf("expected sync .then() hint for state.get().then(), got: %v", err)
	}

	// 3. `await fs.exists(...)` reads .then internally, yet must NOT clobber __ptcLastReceiverType.
	_, err = Execute(context.Background(), ExecRequest{
		Cwd:     t.TempDir(),
		Code:    `const ok: any = await fs.exists("present.txt"); return ok.split(",");`,
		Timeout: 5 * time.Second,
	}, binder)
	if err == nil || !strings.Contains(err.Error(), "Object has no member 'split' (actual type: boolean (true)") {
		t.Fatalf("expected normal member type hint after await fs.exists(), got: %v", err)
	}

	// 4. Unrelated `Value is not an object: undefined` adjacent to a `.then(` line must NOT be rewritten.
	_, err = Execute(context.Background(), ExecRequest{
		Cwd: t.TempDir(),
		Code: `const st = await fs.stat("a.txt");
let fn: any = undefined;
fn();
Promise.resolve(1).then(() => st);`,
		Timeout: 5 * time.Second,
	}, binder)
	if err == nil {
		t.Fatal("expected TypeError for calling undefined fn()")
	}
	if strings.Contains(err.Error(), "Cannot call .then()") {
		t.Fatalf("unexpected false .then() rewrite for adjacent line:\n%s", err.Error())
	}
}

func TestTxEditForwardsThirdOptsArgument(t *testing.T) {
	binder := &hintsMockBinder{}
	_, err := Execute(context.Background(), ExecRequest{
		Cwd: t.TempDir(),
		Code: `
			const t = await tx.begin();
			await t.edit("b.go", [{ target: "old", replacement: "new" }], { workspace: "beta" });
			await t.edit("a.go", [{ target: "x", replacement: "y" }]);
			await t.commit();
		`,
		Timeout: 5 * time.Second,
	}, binder)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(binder.txEditCalls) != 2 {
		t.Fatalf("expected 2 _edit calls, got %d", len(binder.txEditCalls))
	}
	if len(binder.txEditCalls[0]) != 4 {
		t.Fatalf("expected 4 args (id, path, hunks, opts) on first call, got %d: %#v", len(binder.txEditCalls[0]), binder.txEditCalls[0])
	}
	opts, ok := binder.txEditCalls[0][3].(map[string]any)
	if !ok || opts["workspace"] != "beta" {
		t.Fatalf("expected opts={workspace:beta}, got %#v", binder.txEditCalls[0][3])
	}
	if len(binder.txEditCalls[1]) != 3 {
		t.Fatalf("expected 3 args when opts omitted, got %d", len(binder.txEditCalls[1]))
	}
}

func TestOpBudgetReportsDominantOpAndRecordsCaughtTraces(t *testing.T) {
	binder := &hintsMockBinder{}

	// 1. Dominant op (fs.stat x 5) should drive the hint even when the 6th call is state.set.
	_, err := Execute(context.Background(), ExecRequest{
		Cwd: t.TempDir(),
		Code: `
			for (let i = 0; i < 5; i++) await fs.stat("f" + i);
			state.set("summary", { done: true });
		`,
		MaxOps:  5,
		Timeout: 5 * time.Second,
	}, binder)
	if err == nil {
		t.Fatal("expected op budget error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "top ops: fs.stat×5") || !strings.Contains(msg, "instead of looping fs.stat") {
		t.Fatalf("expected dominant fs.stat breakdown & hint, got:\n%s", msg)
	}

	// 2. Caught op-budget rejections (both sync and async) must record failed OpTrace entries.
	res, err := Execute(context.Background(), ExecRequest{
		Cwd: t.TempDir(),
		Code: `
			for (let i = 0; i < 3; i++) await fs.stat("f" + i);
			let caughtSync = "";
			let caughtAsync = "";
			try { state.set("k", 1); } catch (e: any) { caughtSync = e.message; }
			try { await fs.read("a.txt"); } catch (e: any) { caughtAsync = e.message; }
			return { caughtSync, caughtAsync };
		`,
		MaxOps:  3,
		Timeout: 5 * time.Second,
	}, binder)
	if err != nil {
		t.Fatalf("expected caught errors to complete execution, got: %v", err)
	}
	failed := 0
	for _, tr := range res.Traces {
		if tr.Status == "error" && strings.Contains(tr.Error, "op budget exceeded") {
			failed++
		}
	}
	if failed != 2 {
		t.Fatalf("expected 2 failed op-budget traces recorded, got %d (traces=%+v)", failed, res.Traces)
	}
}

func TestUnknownMethodProxyCoversOSAndWorkspaces(t *testing.T) {
	wsDir := t.TempDir()
	ws, err := workspace.FromPath(wsDir, "primary", workspace.AccessReadWrite, "test")
	if err != nil {
		t.Fatalf("FromPath: %v", err)
	}
	wsSet := workspace.NewSet(ws)

	// Valid os & workspaces calls still succeed.
	res, err := Execute(context.Background(), ExecRequest{
		Cwd:        wsDir,
		Workspaces: wsSet,
		Code:       `return { cpus: os.cpus().length, eol: typeof os.EOL, primary: workspaces.primary, count: workspaces.list().length, missing: workspaces.get("nope") };`,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("valid os/workspaces calls failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if m["primary"] != "primary" || m["missing"] != nil {
		t.Fatalf("unexpected os/workspaces result: %#v", m)
	}

	// Missing os method -> UnknownMethodError listing available os keys.
	_, err = Execute(context.Background(), ExecRequest{
		Cwd:     wsDir,
		Code:    `return (os as any).freemem();`,
		Timeout: 5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "UnknownMethodError: 'os.freemem' does not exist") || !strings.Contains(err.Error(), "cpus") {
		t.Fatalf("expected UnknownMethodError for os.freemem(), got: %v", err)
	}

	// Missing workspaces method -> UnknownMethodError listing available workspaces keys.
	_, err = Execute(context.Background(), ExecRequest{
		Cwd:        wsDir,
		Workspaces: wsSet,
		Code:       `return (workspaces as any).resolve("primary");`,
		Timeout:    5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "UnknownMethodError: 'workspaces.resolve' does not exist") || !strings.Contains(err.Error(), "list") {
		t.Fatalf("expected UnknownMethodError for workspaces.resolve(), got: %v", err)
	}
}

func TestShRunIsSideEffectOp(t *testing.T) {
	if !IsSideEffectOp("sh.run") {
		t.Fatal("expected sh.run to be marked as a side-effect op")
	}
}

type fastThenSlowBinder struct{}

func (fastThenSlowBinder) Bind(env *ExecutionEnv) error {
	return env.SetNamespace("sh", map[string]AsyncHostFunc{
		"run": func(ctx context.Context, args []any) (any, error) {
			needMs := 1000
			sleepMs := 0
			if len(args) > 0 {
				if n, ok := args[0].(int64); ok {
					needMs = int(n)
				}
			}
			if len(args) > 1 {
				if n, ok := args[1].(int64); ok {
					sleepMs = int(n)
				}
			}
			env.ExtendDefaultDeadline("sh.run", time.Duration(needMs)*time.Millisecond)
			if sleepMs > 0 {
				t := time.NewTimer(time.Duration(sleepMs) * time.Millisecond)
				defer t.Stop()
				select {
				case <-t.C:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return map[string]any{"ok": true}, nil
		},
	}, nil)
}

func TestDeadlineClippedNoteIgnoresEqualTimeoutAndCompletedFastOps(t *testing.T) {
	// 1. Equal outer & inner timeout after startup latency must NOT report clippedNote.
	dlCtx, cancel := newExtendableDeadlineCtx(context.Background(), 800*time.Millisecond, 2*time.Second, true)
	defer cancel()
	time.Sleep(25 * time.Millisecond)
	if dlCtx.extendOrNote("sh.run", 800*time.Millisecond) {
		t.Fatal("explicit timeout must not extend")
	}
	if note := dlCtx.clippedTimeoutNote(); note != "" {
		t.Fatalf("expected empty clippedNote when need <= outerBudget, got %q", note)
	}

	// 2. Fast completed op that requested timeoutMs > outerBudget must NOT be blamed when a later sleep times out.
	_, err := Execute(context.Background(), ExecRequest{
		Cwd:     t.TempDir(),
		Timeout: 250 * time.Millisecond,
		Code: `
			await sh.run(1000, 0);
			await sleep(2000);
		`,
	}, fastThenSlowBinder{})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if strings.Contains(err.Error(), "outer timeoutMs clipped sh.run") {
		t.Fatalf("completed fast sh.run must not be blamed for later sleep timeout:\n%s", err.Error())
	}

	// 3. In-flight op whose requested timeoutMs > outerBudget DOES report clipping with remaining outer budget.
	_, err = Execute(context.Background(), ExecRequest{
		Cwd:     t.TempDir(),
		Timeout: 250 * time.Millisecond,
		Code:    `await sh.run(5000, 2000);`,
	}, fastThenSlowBinder{})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !strings.Contains(err.Error(), "outer timeoutMs clipped sh.run requested timeoutMs=5000") || !strings.Contains(err.Error(), "remaining outer budget") {
		t.Fatalf("expected active clipped note with remaining budget, got:\n%s", err.Error())
	}
}
