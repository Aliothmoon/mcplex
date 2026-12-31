//go:build windows

package policy

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func createWindowsJunction(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	cmd := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J %s -> %s failed: %v\noutput: %s", linkPath, targetDir, err, string(out))
	}
}

func TestJunctionWindowsNTFSBlockedByAllPolicyGuards(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PLUGIN_DATA", "")
	t.Setenv("PLUGIN_ROOT", "")

	base := t.TempDir()
	ws := filepath.Join(base, "workspace")
	outsideDir := filepath.Join(base, "outside")
	roDir := filepath.Join(base, "readonly_ws")
	sensDir := filepath.Join(base, "sensitive_tokens")
	gitHooksDir := filepath.Join(ws, ".git", "hooks")
	for _, d := range []string{ws, outsideDir, roDir, sensDir, gitHooksDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "spec.md"), []byte("READONLY"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sensDir, "token.json"), []byte(`{"token":"secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	createWindowsJunction(t, filepath.Join(ws, "j_outside"), outsideDir)
	createWindowsJunction(t, filepath.Join(ws, "j_ro"), roDir)
	createWindowsJunction(t, filepath.Join(ws, "j_sens"), sensDir)
	createWindowsJunction(t, filepath.Join(ws, "j_hooks"), gitHooksDir)

	// Also verify dangling junction pointing to a not-yet-created sensitive subdir.
	danglingTarget := filepath.Join(sensDir, "nested", "future")
	createWindowsJunction(t, filepath.Join(ws, "j_dangling_sens"), danglingTarget)

	eng := NewEngineWithOptions(ws, Options{
		StrictWorkspace: true,
		ReadOnlyRoots:   []string{roDir},
		SensitivePaths:  []string{sensDir},
	})

	// 1. EvalRealPath resolves junctions to real target.
	realOutside, err := EvalRealPath(filepath.Join(ws, "j_outside"))
	if err != nil {
		t.Fatalf("EvalRealPath(j_outside) failed: %v", err)
	}
	wantOutside, _ := EvalRealPath(outsideDir)
	if normalizeComparePath(realOutside) != normalizeComparePath(wantOutside) {
		t.Fatalf("EvalRealPath(j_outside) = %q, want %q", realOutside, wantOutside)
	}

	// 2. StrictWorkspace blocks read & write through junction outside workspace (both existing and new files).
	if _, err := eng.ResolveAndCheckRead(ws, "j_outside/secret.txt"); !IsApprovalRequired(err) {
		t.Fatalf("expected StrictWorkspace APPROVAL_REQUIRED reading j_outside/secret.txt, got: %v", err)
	}
	if _, err := eng.ResolveAndCheckWrite(ws, "j_outside/new_file.txt"); !IsApprovalRequired(err) {
		t.Fatalf("expected StrictWorkspace APPROVAL_REQUIRED writing j_outside/new_file.txt, got: %v", err)
	}
	if _, err := eng.ResolveAndCheckStrictCwd(ws, "j_outside"); err == nil || IsApprovalRequired(err) {
		t.Fatalf("expected StrictCwd POLICY_DENIED for j_outside, got: %v", err)
	}

	// 3. SensitivePaths blocks read & write through junction (existing, non-existent child, and dangling junction).
	for _, rel := range []string{"j_sens/token.json", "j_sens/new.json", "j_dangling_sens/stolen.json"} {
		if _, err := eng.ResolveAndCheckRead(ws, rel); err == nil || IsApprovalRequired(err) {
			t.Fatalf("expected POLICY_DENIED reading %s, got: %v", rel, err)
		}
		if _, err := eng.ResolveAndCheckWrite(ws, rel); err == nil || IsApprovalRequired(err) {
			t.Fatalf("expected POLICY_DENIED writing %s, got: %v", rel, err)
		}
	}

	// 4. ReadOnlyRoots allows read via junction, but denies write via junction.
	if _, err := eng.ResolveAndCheckRead(ws, "j_ro/spec.md"); err != nil {
		t.Fatalf("expected read-only junction read allowed, got: %v", err)
	}
	if _, err := eng.ResolveAndCheckWrite(ws, "j_ro/spec.md"); err == nil || IsApprovalRequired(err) {
		t.Fatalf("expected POLICY_DENIED writing j_ro/spec.md, got: %v", err)
	}
	if _, err := eng.ResolveAndCheckWrite(ws, "j_ro/new.md"); err == nil || IsApprovalRequired(err) {
		t.Fatalf("expected POLICY_DENIED writing j_ro/new.md, got: %v", err)
	}

	// 5. .git/hooks write through junction is denied unconditionally.
	if _, err := eng.ResolveAndCheckWrite(ws, "j_hooks/pre-commit"); err == nil || IsApprovalRequired(err) {
		t.Fatalf("expected POLICY_DENIED writing j_hooks/pre-commit, got: %v", err)
	}

	// 6. Normal file inside workspace remains allowed.
	if _, err := eng.ResolveAndCheckWrite(ws, "ok/file.txt"); err != nil {
		t.Fatalf("expected normal workspace write allowed, got: %v", err)
	}
}
