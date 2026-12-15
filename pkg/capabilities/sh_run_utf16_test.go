package capabilities

import (
	"context"
	"os/exec"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

// wsl.exe and some Windows tools write BOM-less UTF-16LE; sh.run must honor an explicit { encoding: "utf16le" }.
func TestShRunExplicitUTF16LE(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	ws := t.TempDir()
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 15 * time.Second,
		Code: `
			const r = await sh.run("node", ["-e", "process.stdout.write(Buffer.from('hi 世界', 'utf16le'))"], { encoding: "utf16le" });
			return r.stdout;
		`,
	}, &ShellGitBinder{Policy: policy.NewEngine(ws)})
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	if got, _ := res.Value.(string); got != "hi 世界" {
		t.Fatalf("expected UTF-16LE stdout decoded to %q, got %q", "hi 世界", got)
	}
}
