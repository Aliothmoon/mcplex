package capabilities

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aliothmoon/mcplex/pkg/policy"
)

// Only the job dir created here is deleted. Which dirs are eligible is covered without deleting anything by
// policy.TestIsDisposableTempDir.
func TestFsRmRecursiveTempDirKeepsLinkTargets(t *testing.T) {
	root := t.TempDir()
	job := filepath.Join(root, "job")
	target := filepath.Join(root, "target")
	for _, d := range []string{filepath.Join(job, "sub"), target} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	kept := filepath.Join(target, "keep.txt")
	for _, f := range []string{filepath.Join(job, "sub", "f.txt"), kept} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(job, "link")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v\n%s", err, out)
		}
	} else if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if !policy.NewEngine(t.TempDir()).IsDisposableTempDir(job) {
		t.Skip("test temp dir is not below the OS temp dir")
	}

	res := runCapsWith(t, policy.NewEngine(t.TempDir()), t.TempDir(), map[string]string{"job": job}, `
		let plain = "";
		try { await fs.rm(P.job); } catch (e) { plain = e.name; }
		await fs.rm(P.job, { recursive: true });
		return plain;
	`)
	if res.Value != "BadArgs" {
		t.Fatalf("a non-empty dir needs { recursive: true }, got %v", res.Value)
	}
	if _, err := os.Lstat(job); !os.IsNotExist(err) {
		t.Fatalf("job dir still there: %v", err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("link target must survive: %v", err)
	}
}
