package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aliothmoon/mcplex/pkg/capabilities"
	"github.com/aliothmoon/mcplex/pkg/workspace"
)

func TestMultiWorkspaceSharedStateAndPrimarySwitch(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "repo-a")
	dirB := filepath.Join(root, "repo-b")
	dirRO := filepath.Join(root, "docs-ro")
	for _, d := range []string{dirA, dirB, dirRO} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	_ = os.WriteFile(filepath.Join(dirA, "a.txt"), []byte("from-a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirB, "b.txt"), []byte("from-b\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirRO, "doc.md"), []byte("# RO Doc\n"), 0o644)

	wsA, _ := workspace.FromPath(dirA, "alpha", workspace.AccessReadWrite, "cli")
	wsB, _ := workspace.FromPath(dirB, "beta", workspace.AccessReadWrite, "cli")
	wsRO, _ := workspace.FromPath(dirRO, "docs", workspace.AccessReadOnly, "cli")

	eng := NewEngineWithOptions(EngineOptions{
		DataDir:    filepath.Join(root, "data"),
		DefaultCwd: dirA,
		Workspaces: []workspace.Workspace{wsA, wsB, wsRO},
	})
	defer eng.Close()

	// 1) Set state while primary is alpha
	txt1, isErr1 := eng.RunMCPExec(context.Background(), ExecInput{
		Code: `state.set("sharedKey", { token: "multi-ws-ok" }); return { primary: workspaces.primary };`,
	})
	if isErr1 || !strings.Contains(txt1, `"primary": "alpha"`) {
		t.Fatalf("turn 1 failed (isErr=%v): %s", isErr1, txt1)
	}

	// 2) Switch primary to beta via `workspace: "beta"` and read the SAME StateStore!
	txt2, isErr2 := eng.RunMCPExec(context.Background(), ExecInput{
		Workspace: "beta",
		Code: `
const v = state.get("sharedKey");
const bText = await fs.read("b.txt");
const aText = await fs.read("@alpha/a.txt");
return { primary: workspaces.primary, token: v && v.token, bText: bText.trim(), aText: aText.trim() };
`,
	})
	if isErr2 {
		t.Fatalf("turn 2 failed: %s", txt2)
	}
	if !strings.Contains(txt2, `"primary": "beta"`) || !strings.Contains(txt2, `"token": "multi-ws-ok"`) || !strings.Contains(txt2, `"bText": "from-b"`) || !strings.Contains(txt2, `"aText": "from-a"`) {
		t.Fatalf("unexpected turn 2 output:\n%s", txt2)
	}

	// 3) Writing to :ro workspace via RunMCPExec must fail with Denied
	txtRO, isErrRO := eng.RunMCPExec(context.Background(), ExecInput{
		Code: `await fs.write("doc.md", "nope", { workspace: "docs" });`,
	})
	if !isErrRO || !strings.Contains(txtRO, "read-only") {
		t.Fatalf("expected read-only denial on docs workspace (isErr=%v): %s", isErrRO, txtRO)
	}

	// 4) RunReadTool supports both { workspace } and @alias/rel
	read1, err1 := eng.RunReadTool(context.Background(), capabilities.DirectReadRequest{
		Path:      "b.txt",
		Workspace: "beta",
	})
	if err1 != nil || read1 == nil || !strings.Contains(read1.Text, "from-b") {
		t.Fatalf("RunReadTool with Workspace failed: err=%v res=%+v", err1, read1)
	}
	read2, err2 := eng.RunReadTool(context.Background(), capabilities.DirectReadRequest{
		Path: "@docs/doc.md",
	})
	if err2 != nil || read2 == nil || !strings.Contains(read2.Text, "# RO Doc") {
		t.Fatalf("RunReadTool with @alias failed: err=%v res=%+v", err2, read2)
	}
}

func TestMultiWorkspaceStrictRootBlocksSmuggling(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "repo-a")
	dirB := filepath.Join(root, "repo-b")
	dirOutside := filepath.Join(root, "outside")
	for _, d := range []string{dirA, dirB, dirOutside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	_ = os.WriteFile(filepath.Join(dirOutside, "secret.txt"), []byte("top-secret"), 0o644)

	wsA, _ := workspace.FromPath(dirA, "alpha", workspace.AccessReadWrite, "cli")
	wsB, _ := workspace.FromPath(dirB, "beta", workspace.AccessReadWrite, "cli")

	eng := NewEngineWithOptions(EngineOptions{
		DataDir:         filepath.Join(root, "data"),
		DefaultCwd:      dirA,
		Workspaces:      []workspace.Workspace{wsA, wsB},
		StrictWorkspace: true,
	})
	defer eng.Close()

	// Switching primary among anchored roots is allowed
	okTxt, okErr := eng.RunMCPExec(context.Background(), ExecInput{
		Workspace: "beta",
		Code:      `return workspaces.primary;`,
	})
	if okErr || !strings.Contains(okTxt, "beta") {
		t.Fatalf("switching primary among anchored roots should succeed (isErr=%v): %s", okErr, okTxt)
	}

	// Injecting an outside root via `workspaces` argument MUST be rejected in strict mode
	badTxt, badErr := eng.RunMCPExec(context.Background(), ExecInput{
		Workspaces: workspace.Specs{"outside=" + dirOutside},
		Code:       `return await fs.read("@outside/secret.txt");`,
	})
	if !badErr || !strings.Contains(badTxt, "strict") {
		t.Fatalf("expected strict-root rejection for injected workspace (isErr=%v): %s", badErr, badTxt)
	}
}

func TestMultiWorkspaceHintFileLoading(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "ws-one")
	dirB := filepath.Join(root, "ws-two")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	hintFile := filepath.Join(dataDir, "active-workspace.json")
	payload, _ := json.Marshal(map[string]any{
		"cwd":        dirA,
		"workspaces": []string{"one=" + dirA, "two=" + dirB + ":ro"},
	})
	if err := os.WriteFile(hintFile, payload, 0o644); err != nil {
		t.Fatalf("write hint: %v", err)
	}

	eng := NewEngineWithOptions(EngineOptions{
		DataDir: dataDir,
	})
	defer eng.Close()

	wsSet := eng.readWorkspaceHintSet()
	if wsSet == nil || wsSet.Len() != 2 {
		t.Fatalf("expected 2 workspaces from hint file, got %#v", wsSet)
	}
	wsTwo, ok := wsSet.ByName("two")
	if !ok || !wsTwo.IsReadOnly() {
		t.Fatalf("expected 'two' to be mounted :ro from hint file, got %#v", wsTwo)
	}
}
