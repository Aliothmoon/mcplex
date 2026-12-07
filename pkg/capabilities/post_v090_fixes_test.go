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

func TestCppMultiLevelNamespaceSymbolResolution(t *testing.T) {
	dir := t.TempDir()
	cppSrc := `namespace other {}

void asst::Controller::connect(int port) {
    int x = port + 1;
    (void)x;
}

template <typename T>
void asst::Box<T>::reset() {
    return;
}
`
	cppPath := filepath.Join(dir, "Controller.cpp")
	if err := os.WriteFile(cppPath, []byte(cppSrc), 0o644); err != nil {
		t.Fatalf("write cpp: %v", err)
	}

	pol := policy.NewEngine(dir)
	locks := NewFileLockTable()
	binders := []sandbox.Binder{
		&ASTBinder{Policy: pol},
		&EditTxBinder{Policy: pol, Locks: locks},
	}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     dir,
		Timeout: 10 * time.Second,
		Code: `
const ol = await ast.outline("Controller.cpp");
const fullRead = await ast.read("Controller.cpp", "asst::Controller::connect");
const shortRead = await ast.read("Controller.cpp", "Controller::connect");
const tmplRead = await ast.read("Controller.cpp", "asst::Box<T>::reset");
const tmplShort = await ast.read("Controller.cpp", "Box::reset");
await edit.replaceSymbol("Controller.cpp", "asst::Controller::connect", "void asst::Controller::connect(int port) {\n    int x = port + 2;\n    (void)x;\n}");
return {
  names: ol.symbols.map(s => s.name),
  fullName: fullRead.name,
  shortName: shortRead.name,
  tmplName: tmplRead.name,
  tmplShortName: tmplShort.name,
};
`,
	}, binders...)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if m["fullName"] != "asst::Controller::connect" || m["shortName"] != "asst::Controller::connect" {
		t.Fatalf("unexpected resolved symbol names: %#v", m)
	}
	if m["tmplName"] != "asst::Box::reset" || m["tmplShortName"] != "asst::Box::reset" {
		t.Fatalf("unexpected template symbol names: %#v", m)
	}
	updated, _ := os.ReadFile(cppPath)
	if !strings.Contains(string(updated), "port + 2") {
		t.Fatalf("edit.replaceSymbol with full namespace failed:\n%s", string(updated))
	}
}

func TestGitReadOnlyCatFileAndNotFound(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "tracked.txt"), []byte("hello\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "untracked.md"), []byte("local only\n"), 0o644)

	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("add", "tracked.txt")
	runGit("commit", "-q", "-m", "initial")
	runGit("tag", "-a", "v1.0.0", "-m", "release v1.0.0")

	pol := policy.NewEngine(dir)
	binders := []sandbox.Binder{
		&ShellGitBinder{Policy: pol},
	}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     dir,
		Timeout: 10 * time.Second,
		Code: `
const tagType = (await git.query("cat-file -t v1.0.0")).trim();
const trackedBody = (await git.query("cat-file -p HEAD:tracked.txt")).trim();

let filtersErr = "";
try {
  await git.query("cat-file --filters HEAD:tracked.txt");
} catch (e) {
  filtersErr = e.name + ":" + e.message;
}

let showMissingKind = "";
try {
  await git.show({ ref: "HEAD:untracked.md" });
} catch (e) {
  showMissingKind = e.name;
}

let queryMissingKind = "";
try {
  await git.query("show HEAD:does-not-exist.txt");
} catch (e) {
  queryMissingKind = e.name;
}

return { tagType, trackedBody, filtersErr, showMissingKind, queryMissingKind };
`,
	}, binders...)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if m["tagType"] != "tag" || m["trackedBody"] != "hello" {
		t.Fatalf("unexpected cat-file results: %#v", m)
	}
	if !strings.HasPrefix(m["filtersErr"].(string), "BadArgs:") {
		t.Fatalf("expected --filters to be rejected with BadArgs, got %v", m["filtersErr"])
	}
	if m["showMissingKind"] != "NotFound" || m["queryMissingKind"] != "NotFound" {
		t.Fatalf("expected NotFound for missing path in HEAD, got show=%v query=%v", m["showMissingKind"], m["queryMissingKind"])
	}
}

func TestShRunUndefinedFileError(t *testing.T) {
	dir := t.TempDir()
	pol := policy.NewEngine(dir)
	binders := []sandbox.Binder{
		&ShellGitBinder{Policy: pol},
	}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     dir,
		Timeout: 10 * time.Second,
		Code: `
let undefErr = "";
try {
  const cxx: any = undefined;
  await sh.run(cxx, ["--version"]);
} catch (e) {
  undefErr = e.name + ":" + e.message;
}
let noArgErr = "";
try {
  await (sh.run as any)();
} catch (e) {
  noArgErr = e.name + ":" + e.message;
}
return { undefErr, noArgErr };
`,
	}, binders...)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if !strings.Contains(m["undefErr"].(string), "undefined/null") {
		t.Fatalf("expected undefined/null diagnostic for sh.run(undefined, ...), got %v", m["undefErr"])
	}
	if !strings.Contains(m["noArgErr"].(string), "pass (file, args?, opts?)") {
		t.Fatalf("expected signature hint for sh.run(), got %v", m["noArgErr"])
	}
}

func TestAbsPathRepeatedRelativePrefixDedup(t *testing.T) {
	dir := t.TempDir()
	relDir := filepath.Join(dir, ".cache", "issue-logs", "local-123", "schedule")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	realFile := filepath.Join(relDir, "trigger.log")
	if err := os.WriteFile(realFile, []byte("trigger-ok\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	pol := policy.NewEngine(dir)
	binders := []sandbox.Binder{
		&FSSearchBinder{Policy: pol, Locks: NewFileLockTable()},
	}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     dir,
		Timeout: 10 * time.Second,
		Code: `
const outDir = path.join(process.cwd(), ".cache/issue-logs/local-123");
const files = await search.glob("schedule/*.log", { path: outDir });
const doubled = path.join(outDir, files[0]);
const txt = await fs.read(doubled);
return { file0: files[0], txt: txt.trim() };
`,
	}, binders...)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if m["txt"] != "trigger-ok" {
		t.Fatalf("expected deduplicated read 'trigger-ok', got %#v", m)
	}
}

func TestGitQueryCherryAndPipeHint(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	dir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v1\n"), 0o644)
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("add", "a.txt")
	runGit("commit", "-q", "-m", "init")
	runGit("checkout", "-q", "-b", "feat")
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("v2\n"), 0o644)
	runGit("add", "a.txt")
	runGit("commit", "-q", "-m", "feat commit")

	pol := policy.NewEngine(dir)
	binders := []sandbox.Binder{
		&ShellGitBinder{Policy: pol},
	}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     dir,
		Timeout: 10 * time.Second,
		Code: `
const cherryOut = (await git.query("cherry -v HEAD~1 HEAD")).trim();
let pipeErr = "";
try {
  await git.query("tag --sort=-creatordate | head -n 15");
} catch (e) {
  pipeErr = e.name + ":" + e.message;
}
return { cherryOut, pipeErr };
`,
	}, binders...)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if !strings.Contains(m["cherryOut"].(string), "feat commit") {
		t.Fatalf("expected git cherry -v to include 'feat commit', got %#v", m["cherryOut"])
	}
	if !strings.Contains(m["pipeErr"].(string), "without a shell") {
		t.Fatalf("expected clear pipe diagnostic for git.query with '|', got %#v", m["pipeErr"])
	}
}
