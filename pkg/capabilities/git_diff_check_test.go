package capabilities

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

// git diff --check exits 2 when it finds whitespace errors; git.diff({ check: true }) must return them.
func TestGitDiffCheckReturnsFindings(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ws := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	run("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init")
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")

	exec1 := func(code string) any {
		t.Helper()
		res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{Cwd: ws, Timeout: 15 * time.Second, Code: code},
			&ShellGitBinder{Policy: policy.NewEngine(ws)})
		if err != nil {
			t.Fatalf("sandbox.Execute(%s): %v", code, err)
		}
		return res.Value
	}
	if got := exec1(`return await git.diff({ staged: true, check: true });`); got != "" {
		t.Fatalf("expected no findings for clean change, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("clean\ntrailing   \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")
	for _, code := range []string{
		`return await git.diff({ staged: true, check: true });`,
		`return await git.diff("--cached --check");`,
	} {
		got, _ := exec1(code).(string)
		if !strings.Contains(got, "a.txt:2: trailing whitespace") {
			t.Fatalf("%s: expected trailing whitespace finding, got %q", code, got)
		}
	}
}
