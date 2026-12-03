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
	"github.com/aliothmoon/mcplex/pkg/workspace"
)

func setupMultiWorkspaceSandbox(t *testing.T, strict bool) (dirA, dirB, dirRO string, wsSet *workspace.WorkspaceSet, binders []sandbox.Binder, pol *policy.Engine) {
	t.Helper()
	root := t.TempDir()
	dirA = filepath.Join(root, "repo-a")
	dirB = filepath.Join(root, "repo-b")
	dirRO = filepath.Join(root, "docs-ro")
	for _, d := range []string{dirA, dirB, dirRO} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	mustWrite := func(base, rel, body string) {
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir parent %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	mustWrite(dirA, "a.go", "package a\n\n// SharedMarker in A\nfunc Alpha() string {\n\treturn \"from-a\"\n}\n")
	mustWrite(dirA, "only-a.txt", "alpha-only\n")
	mustWrite(dirB, "b.go", "package b\n\n// SharedMarker in B\nfunc Beta() string {\n\treturn \"from-b\"\n}\n")
	mustWrite(dirB, "sub/nested.txt", "nested-in-b\n")
	mustWrite(dirRO, "spec.md", "# Spec\n\nSharedMarker in RO\n")

	wsA, err := workspace.FromPath(dirA, "alpha", workspace.AccessReadWrite, "test")
	if err != nil {
		t.Fatalf("FromPath A: %v", err)
	}
	wsB, err := workspace.FromPath(dirB, "beta", workspace.AccessReadWrite, "test")
	if err != nil {
		t.Fatalf("FromPath B: %v", err)
	}
	wsRO, err := workspace.FromPath(dirRO, "docs", workspace.AccessReadOnly, "test")
	if err != nil {
		t.Fatalf("FromPath RO: %v", err)
	}
	wsSet = workspace.NewSet(wsA, wsB, wsRO)

	pol = policy.NewEngineWithOptions(wsSet.PrimaryPath(), policy.Options{
		ExtraRoots:      wsSet.ExtraReadWriteRoots(),
		ReadOnlyRoots:   wsSet.ReadOnlyRoots(),
		StrictWorkspace: strict,
	})
	locks := NewFileLockTable()
	shellBinder := &ShellGitBinder{Policy: pol}
	binders = []sandbox.Binder{
		&FSSearchBinder{Policy: pol, Locks: locks},
		&ASTBinder{Policy: pol},
		&EditTxBinder{Policy: pol, ShellRunner: shellBinder, Locks: locks},
		shellBinder,
	}
	return dirA, dirB, dirRO, wsSet, binders, pol
}

func runMultiWS(t *testing.T, binders []sandbox.Binder, wsSet *workspace.WorkspaceSet, code string) *sandbox.ExecResult {
	t.Helper()
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:        wsSet.PrimaryPath(),
		Workspaces: wsSet,
		Code:       code,
		Timeout:    15 * time.Second,
	}, binders...)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	return res
}

func TestMultiWorkspaceGlobalAndFSReadWriteRO(t *testing.T) {
	_, dirB, dirRO, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)

	res := runMultiWS(t, binders, wsSet, `
const list = workspaces.list();
const betaTxt = await fs.read("b.go", { workspace: "beta" });
const aliasTxt = await fs.read("@beta/sub/nested.txt");
const roTxt = await fs.read("spec.md", { workspace: "docs" });
const existsBeta = fs.exists("b.go", { workspace: "beta" });
const existsAlias = fs.exists("@docs/spec.md");
const listedBeta = await fs.list({ workspace: "beta" });
const catRes = await fs.cat(["only-a.txt", "@beta/sub/nested.txt", "@docs/spec.md"]);
const hashB = await fs.hash("@beta/sub/nested.txt", "sha256");

// Write to secondary rw workspace succeeds
await fs.write("created.txt", "hello-beta\n", { workspace: "beta" });

// Write to :ro workspace MUST fail with Denied
let roErrName = "";
let roErrMsg = "";
try {
  await fs.write("spec.md", "tampered", { workspace: "docs" });
} catch (e) {
  roErrName = e.name;
  roErrMsg = e.message;
}

// Copy from :ro to primary :rw succeeds
await fs.cp("@docs/spec.md", "copied-spec.md");

return {
  primary: workspaces.primary,
  count: list.length,
  betaPath: workspaces.path("beta", "sub", "nested.txt"),
  hasBetaFunc: betaTxt.includes("func Beta"),
  aliasTrim: aliasTxt.trim(),
  roHasSpec: roTxt.includes("# Spec"),
  existsBeta,
  existsAlias,
  listedBeta,
  catKeys: Object.keys(catRes),
  catRO: catRes["@docs/spec.md"].includes("SharedMarker"),
  hashLen: hashB.length,
  roErrName,
  roErrMsg,
  copied: fs.exists("copied-spec.md"),
};
`)

	m, ok := res.Value.(map[string]any)
	if !ok {
		t.Fatalf("expected map result, got %T (%v)", res.Value, res.Value)
	}
	if m["primary"] != "alpha" {
		t.Fatalf("primary = %v, want alpha", m["primary"])
	}
	if m["hasBetaFunc"] != true || m["aliasTrim"] != "nested-in-b" || m["roHasSpec"] != true {
		t.Fatalf("unexpected cross-workspace reads: %#v", m)
	}
	if m["existsBeta"] != true || m["existsAlias"] != true || m["copied"] != true {
		t.Fatalf("unexpected exists/copy flags: %#v", m)
	}
	if m["roErrName"] != "Denied" || !strings.Contains(m["roErrMsg"].(string), "read-only") {
		t.Fatalf("expected Denied read-only error, got name=%v msg=%v", m["roErrName"], m["roErrMsg"])
	}
	if got, err := os.ReadFile(filepath.Join(dirB, "created.txt")); err != nil || string(got) != "hello-beta\n" {
		t.Fatalf("expected created.txt in dirB, err=%v got=%q", err, string(got))
	}
	if got, err := os.ReadFile(filepath.Join(dirRO, "spec.md")); err != nil || !strings.Contains(string(got), "# Spec") {
		t.Fatalf("read-only spec.md must remain intact: err=%v got=%q", err, string(got))
	}
}

func TestMultiWorkspaceAliasCollisionGuard(t *testing.T) {
	dirA, _, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)
	// Create a real `@beta` folder inside primary repo A; `@beta/local.txt` must NOT be hijacked.
	localAtDir := filepath.Join(dirA, "@beta")
	if err := os.MkdirAll(localAtDir, 0o755); err != nil {
		t.Fatalf("mkdir @beta: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localAtDir, "local.txt"), []byte("primary-at-beta"), 0o644); err != nil {
		t.Fatalf("write local.txt: %v", err)
	}

	res := runMultiWS(t, binders, wsSet, `
const fromAtDir = await fs.read("@beta/local.txt");
const fromExplicit = await fs.read("b.go", { workspace: "beta" });
return { fromAtDir, hasBeta: fromExplicit.includes("func Beta") };
`)

	m := res.Value.(map[string]any)
	if m["fromAtDir"] != "primary-at-beta" || m["hasBeta"] != true {
		t.Fatalf("collision guard failed: %#v", m)
	}
}

func TestMultiWorkspaceSearchBlastRadiusAndMultiRoot(t *testing.T) {
	_, _, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)

	res := runMultiWS(t, binders, wsSet, `
// Default search MUST stay primary-only
const defHits = await search.rg("SharedMarker");
// Single secondary workspace
const betaHits = await search.rg("SharedMarker", { workspace: "beta" });
// All workspaces
const allHits = await search.rg("SharedMarker", { workspaces: "all" });
// Subset workspaces
const subHits = await search.rg("SharedMarker", { workspaces: ["alpha", "docs"] });
// Default glob stays primary-only
const defGlob = await search.glob("**/*.go");
// Multi-workspace glob with detail
const allGlobDetail = await search.glob("**/*.{go,md}", { workspaces: "all", detail: true });
return {
  defCount: defHits.length,
  defWs: defHits.map(h => h.workspace),
  betaCount: betaHits.length,
  betaWs: betaHits.map(h => h.workspace),
  allCount: allHits.length,
  allWs: allHits.map(h => h.workspace).sort(),
  subCount: subHits.length,
  subWs: subHits.map(h => h.workspace).sort(),
  defGlob,
  allGlobDetailWs: allGlobDetail.map(x => x.workspace).sort(),
};
`)

	m := res.Value.(map[string]any)
	if m["defCount"] != int64(1) {
		t.Fatalf("default search.rg should only hit primary (1 hit), got %#v", m)
	}
	if m["betaCount"] != int64(1) {
		t.Fatalf("workspace:'beta' should return 1 hit, got %#v", m)
	}
	if m["allCount"] != int64(3) {
		t.Fatalf("workspaces:'all' should return 3 hits (alpha, beta, docs), got %#v", m)
	}
	if m["subCount"] != int64(2) {
		t.Fatalf("workspaces:['alpha','docs'] should return 2 hits, got %#v", m)
	}
	defGlob := m["defGlob"].([]any)
	if len(defGlob) != 1 || defGlob[0] != "a.go" {
		t.Fatalf("default search.glob must stay primary-only [a.go], got %#v", defGlob)
	}
	allDetailWs := m["allGlobDetailWs"].([]any)
	if len(allDetailWs) != 3 {
		t.Fatalf("expected 3 detail workspace entries across alpha/beta/docs, got %#v", allDetailWs)
	}
}

func TestMultiWorkspaceASTAndCrossRepoAtomicTx(t *testing.T) {
	dirA, dirB, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)

	// 1) AST outline/read across workspaces + atomic cross-repo edit.apply
	res := runMultiWS(t, binders, wsSet, `
const olB = await ast.outline("b.go", { workspace: "beta" });
const fnB = await ast.read("@beta/b.go", "Beta");
await edit.apply({
  edits: [
    { path: "a.go", workspace: "alpha", hunks: [{ target: "from-a", replacement: "from-a-v2" }] },
    { path: "b.go", workspace: "beta", hunks: [{ target: "from-b", replacement: "from-b-v2" }] },
  ],
});
// 2) Transaction editing BOTH workspaces, then rolling back atomically
const t = await tx.begin();
await t.edit([
  { path: "a.go", workspace: "alpha", hunks: [{ target: "from-a-v2", replacement: "tx-a" }] },
  { path: "@beta/b.go", hunks: [{ target: "from-b-v2", replacement: "tx-b" }] },
]);
const midA = await fs.read("a.go");
const midB = await fs.read("b.go", { workspace: "beta" });
await t.rollback();
return {
  olBSyms: olB.symbols.map(s => s.name),
  fnBName: fnB.name,
  midAHasTx: midA.includes("tx-a"),
  midBHasTx: midB.includes("tx-b"),
};
`)

	m := res.Value.(map[string]any)
	if m["fnBName"] != "Beta" || m["midAHasTx"] != true || m["midBHasTx"] != true {
		t.Fatalf("unexpected AST/tx result: %#v", m)
	}
	gotA, _ := os.ReadFile(filepath.Join(dirA, "a.go"))
	gotB, _ := os.ReadFile(filepath.Join(dirB, "b.go"))
	if !strings.Contains(string(gotA), "from-a-v2") || strings.Contains(string(gotA), "tx-a") {
		t.Fatalf("repo A should reflect edit.apply and rollback tx: %s", string(gotA))
	}
	if !strings.Contains(string(gotB), "from-b-v2") || strings.Contains(string(gotB), "tx-b") {
		t.Fatalf("repo B should reflect edit.apply and rollback tx: %s", string(gotB))
	}
}

func TestMultiWorkspaceShellChecksAndGit(t *testing.T) {
	dirA, dirB, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)
	if _, err := execLookPathGit(); err != nil {
		t.Skip("git binary not installed")
	}
	initGitRepo := func(dir string) {
		for _, args := range [][]string{
			{"init", "-q"},
			{"config", "user.email", "test@example.com"},
			{"config", "user.name", "Test"},
			{"add", "."},
			{"commit", "-q", "-m", "init"},
		} {
			cmd := exec.Command("git", args...)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
			}
		}
	}
	initGitRepo(dirA)
	initGitRepo(dirB)

	res := runMultiWS(t, binders, wsSet, `
const [stA, stB, stAlias, chk] = await Promise.all([
  git.status(),
  git.status({ workspace: "beta" }),
  git.status("beta"),
  sh.checks([
    { name: "check-a", cmd: "echo ok-a", workspace: "alpha" },
    { name: "check-b", cmd: "echo ok-b", workspace: "beta" },
  ]),
]);
return {
  aRepo: stA.isRepo,
  bRepo: stB.isRepo,
  aliasRepo: stAlias.isRepo,
  chkOk: chk.ok,
  chkWs: chk.results.map(r => r.workspace),
};
`)

	m := res.Value.(map[string]any)
	if m["aRepo"] != true || m["bRepo"] != true || m["aliasRepo"] != true || m["chkOk"] != true {
		t.Fatalf("unexpected git/sh multi-ws result: %#v", m)
	}
	wsList := m["chkWs"].([]any)
	if len(wsList) != 2 || wsList[0] != "alpha" || wsList[1] != "beta" {
		t.Fatalf("expected check result workspaces [alpha beta], got %#v", wsList)
	}
}

func execLookPathGit() (string, error) {
	return exec.LookPath("git")
}
