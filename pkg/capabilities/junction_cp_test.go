package capabilities

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func TestFsCpRecursiveMultiWorkspaceAndOutlineCacheInvalidation(t *testing.T) {
	dirA, dirB, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)

	// Prepare a source directory in beta and one in alpha.
	if err := os.MkdirAll(filepath.Join(dirB, "bSrc", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "bSrc", "nested", "hello.txt"), []byte("from-beta-src"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dirA, "aSrc", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "aSrc", "deep", "item.txt"), []byte("from-alpha-src"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Recursive fs.cp with `{ workspace: "beta", recursive: true }` must write inside beta, NOT alpha.
	runMultiWS(t, binders, wsSet, `
await fs.cp("bSrc", "bDst", { workspace: "beta", recursive: true });
await fs.cp("aSrc", "@beta/dstViaAlias", { recursive: true });
await fs.cp("@alpha/aSrc", "dstFromAliasWithWsOpt", { workspace: "beta", recursive: true });
`)

	checkFile := func(path, want string) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("expected file %s to exist: %v", path, err)
		}
		if string(b) != want {
			t.Fatalf("file %s = %q, want %q", path, string(b), want)
		}
	}
	checkMissing := func(path string) {
		t.Helper()
		if _, err := os.Lstat(path); err == nil {
			t.Fatalf("expected %s NOT to exist (wrong workspace leak)", path)
		}
	}

	checkFile(filepath.Join(dirB, "bDst", "nested", "hello.txt"), "from-beta-src")
	checkMissing(filepath.Join(dirA, "bDst"))

	checkFile(filepath.Join(dirB, "dstViaAlias", "deep", "item.txt"), "from-alpha-src")
	checkMissing(filepath.Join(dirA, "@beta"))

	checkFile(filepath.Join(dirB, "dstFromAliasWithWsOpt", "deep", "item.txt"), "from-alpha-src")
	checkMissing(filepath.Join(dirA, "dstFromAliasWithWsOpt"))

	// 2. Outline cache invalidation on single-file and recursive fs.cp (even with identical size + mtime).
	v1 := "package demo\n\nfunc OldName() {}\n"
	v2 := "package demo\n\nfunc NewName() {}\n"
	if len(v1) != len(v2) {
		t.Fatalf("test invariant violated: len(v1)=%d != len(v2)=%d", len(v1), len(v2))
	}
	dstFile := filepath.Join(dirA, "cached.go")
	srcFile := filepath.Join(dirA, "updated.go")
	if err := os.WriteFile(dstFile, []byte(v1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFile, []byte(v2), 0o644); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	_ = os.Chtimes(dstFile, fixedTime, fixedTime)

	// Populate outline cache with OldName.
	ol1, err := defaultOutlineCache.getOrParse(dirA, dstFile)
	if err != nil || len(ol1.Symbols) == 0 || ol1.Symbols[0].Name != "OldName" {
		t.Fatalf("expected initial cached outline OldName, got %+v err=%v", ol1, err)
	}
	// Single-file fs.cp overwrites cached.go; force identical mtime to ensure cache invalidation happened.
	runMultiWS(t, binders, wsSet, `await fs.cp("updated.go", "cached.go");`)
	_ = os.Chtimes(dstFile, fixedTime, fixedTime)
	ol2, err := defaultOutlineCache.getOrParse(dirA, dstFile)
	if err != nil || len(ol2.Symbols) == 0 || ol2.Symbols[0].Name != "NewName" {
		t.Fatalf("expected outline cache invalidated after single-file fs.cp, got %+v err=%v", ol2, err)
	}

	// Recursive fs.cp overwrites directory containing cached2.go.
	srcRecDir := filepath.Join(dirA, "rec_src")
	dstRecDir := filepath.Join(dirA, "rec_dst")
	_ = os.MkdirAll(srcRecDir, 0o755)
	_ = os.MkdirAll(dstRecDir, 0o755)
	dstRecFile := filepath.Join(dstRecDir, "mod.go")
	srcRecFile := filepath.Join(srcRecDir, "mod.go")
	_ = os.WriteFile(dstRecFile, []byte(v1), 0o644)
	_ = os.WriteFile(srcRecFile, []byte(v2), 0o644)
	_ = os.Chtimes(dstRecFile, fixedTime, fixedTime)

	ol3, err := defaultOutlineCache.getOrParse(dirA, dstRecFile)
	if err != nil || len(ol3.Symbols) == 0 || ol3.Symbols[0].Name != "OldName" {
		t.Fatalf("expected initial rec outline OldName, got %+v err=%v", ol3, err)
	}
	runMultiWS(t, binders, wsSet, `await fs.cp("rec_src", "rec_dst", { recursive: true });`)
	_ = os.Chtimes(dstRecFile, fixedTime, fixedTime)
	ol4, err := defaultOutlineCache.getOrParse(dirA, dstRecFile)
	if err != nil || len(ol4.Symbols) == 0 || ol4.Symbols[0].Name != "NewName" {
		t.Fatalf("expected outline cache invalidated after recursive fs.cp, got %+v err=%v", ol4, err)
	}
}

func TestWindowsJunctionHandlingInFsCpAndASTSearch(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("NTFS directory junctions are Windows-specific")
	}

	mkJunction := func(linkPath, targetDir string) {
		t.Helper()
		out, err := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetDir).CombinedOutput()
		if err != nil {
			t.Fatalf("mklink /J %s -> %s failed: %v\n%s", linkPath, targetDir, err, string(out))
		}
	}

	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	outside := filepath.Join(base, "outside_secret")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.go"), []byte("package secret\nfunc LeakedSecret() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pol := policy.NewEngineWithOptions(ws, policy.Options{
		StrictWorkspace: true,
		SensitivePaths:  []string{outside},
	})
	fsb := &FSSearchBinder{Policy: pol, Locks: NewFileLockTable()}
	astb := &ASTBinder{Policy: pol}

	// 1. Recursive fs.cp blocks a junction pointing to a sensitive outside directory.
	srcEscape := filepath.Join(ws, "src_escape")
	_ = os.MkdirAll(srcEscape, 0o755)
	_ = os.WriteFile(filepath.Join(srcEscape, "ok.txt"), []byte("ok"), 0o644)
	mkJunction(filepath.Join(srcEscape, "j_secret"), outside)

	if _, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code:    `await fs.cp("src_escape", "dst_escape", { recursive: true });`,
		Cwd:     ws,
		Timeout: 5 * time.Second,
	}, fsb); err == nil {
		t.Fatal("expected recursive fs.cp to reject junction pointing to sensitive outside directory")
	}

	// 2. Recursive fs.cp detects junction directory cycles cleanly instead of crashing with "Incorrect function".
	srcCycle := filepath.Join(ws, "src_cycle")
	_ = os.MkdirAll(srcCycle, 0o755)
	_ = os.WriteFile(filepath.Join(srcCycle, "a.txt"), []byte("hello"), 0o644)
	mkJunction(filepath.Join(srcCycle, "loop"), srcCycle)

	if _, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code:    `await fs.cp("src_cycle", "dst_cycle", { recursive: true });`,
		Cwd:     ws,
		Timeout: 5 * time.Second,
	}, fsb); err == nil || !strings.Contains(strings.ToLower(err.Error()), "cycle") {
		t.Fatalf("expected junction cycle error, got: %v", err)
	}

	// 3. Valid in-workspace junction inside recursive fs.cp copies files cleanly without "Incorrect function".
	targetInWS := filepath.Join(ws, "shared_in_ws")
	_ = os.MkdirAll(targetInWS, 0o755)
	_ = os.WriteFile(filepath.Join(targetInWS, "data.txt"), []byte("in-workspace-junction"), 0o644)
	srcValid := filepath.Join(ws, "src_valid")
	_ = os.MkdirAll(srcValid, 0o755)
	mkJunction(filepath.Join(srcValid, "linked"), targetInWS)

	if _, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code:    `await fs.cp("src_valid", "dst_valid", { recursive: true });`,
		Cwd:     ws,
		Timeout: 5 * time.Second,
	}, fsb); err != nil {
		t.Fatalf("expected in-workspace junction recursive fs.cp to succeed, got: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(ws, "dst_valid", "linked", "data.txt"))
	if err != nil || string(got) != "in-workspace-junction" {
		t.Fatalf("copied junction file mismatch: got=%q err=%v", string(got), err)
	}

	// 4. ast.search skips junctions cleanly (never follows sensitive outside junction).
	if err := os.WriteFile(filepath.Join(ws, "safe.go"), []byte("package safe\nfunc SafeFunc() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mkJunction(filepath.Join(ws, "j_ast_secret"), outside)
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code:    `return await ast.search("LeakedSecret|SafeFunc");`,
		Cwd:     ws,
		Timeout: 5 * time.Second,
	}, astb)
	if err != nil {
		t.Fatalf("ast.search failed: %v", err)
	}
	hits, ok := res.Value.([]any)
	if !ok {
		t.Fatalf("unexpected ast.search result type %T: %#v", res.Value, res.Value)
	}
	foundSafe := false
	for _, raw := range hits {
		m, _ := raw.(map[string]any)
		if m["name"] == "LeakedSecret" {
			t.Fatalf("ast.search leaked symbol through NTFS junction: %#v", m)
		}
		if m["name"] == "SafeFunc" {
			foundSafe = true
		}
	}
	if !foundSafe {
		t.Fatalf("expected SafeFunc in ast.search hits, got: %#v", hits)
	}

	// 5. writeFileForRollback removes a junction rather than leaving or traversing it.
	rollbackVictim := filepath.Join(ws, "rollback_victim_dir")
	_ = os.MkdirAll(rollbackVictim, 0o755)
	rollbackPath := filepath.Join(ws, "replaced_by_junction")
	mkJunction(rollbackPath, rollbackVictim)
	if err := writeFileForRollback(rollbackPath, []byte("restored-regular-file"), 0o644); err != nil {
		t.Fatalf("writeFileForRollback over junction failed: %v", err)
	}
	fi, err := os.Lstat(rollbackPath)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("expected regular file after rollback over junction, fi=%v err=%v", fi, err)
	}
	if b, _ := os.ReadFile(rollbackPath); string(b) != "restored-regular-file" {
		t.Fatalf("restored content mismatch: %q", string(b))
	}
}
