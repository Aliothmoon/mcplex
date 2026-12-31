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
	"github.com/aliothmoon/mcplex/pkg/skill"
	"github.com/aliothmoon/mcplex/pkg/workspace"
)

func TestShExecAndShRunBadArgsAndNotFoundHints(t *testing.T) {
	ws := t.TempDir()
	pol := policy.NewEngine(ws)
	binder := &ShellGitBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			async function catchErr(fn: () => Promise<any>) {
				try { await fn(); return ""; }
				catch (e: any) { return e.name + ":" + e.message; }
			}
			const execArray2nd = await catchErr(() => (sh.exec as any)("git", ["status"]));
			const execString2nd = await catchErr(() => (sh.exec as any)("git", "--version"));
			const execArray1st = await catchErr(() => (sh.exec as any)(["git", "status"]));
			const runString2nd = await catchErr(() => (sh.run as any)("git", "--version"));
			const runFullCmd = await catchErr(() => sh.run("git --version"));
			const execNullOpts = await sh.exec("echo ok", null as any);
			return { execArray2nd, execString2nd, execArray1st, runString2nd, runFullCmd, execNullOptsOk: execNullOpts.ok };
		`,
	}, binder)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	for _, k := range []string{"execArray2nd", "execString2nd", "execArray1st"} {
		got := m[k].(string)
		if !strings.HasPrefix(got, "BadArgs:") || !strings.Contains(got, "sh.run(cmd, args, opts?)") {
			t.Fatalf("%s: expected BadArgs with sh.run hint, got %q", k, got)
		}
	}
	if got := m["runString2nd"].(string); !strings.HasPrefix(got, "BadArgs:") || !strings.Contains(got, "string[]") {
		t.Fatalf("runString2nd: expected BadArgs string[] hint, got %q", got)
	}
	if got := m["runFullCmd"].(string); !strings.HasPrefix(got, "NotFound:") || !strings.Contains(got, "without a shell") {
		t.Fatalf("runFullCmd: expected NotFound shell hint, got %q", got)
	}
	if m["execNullOptsOk"] != true {
		t.Fatalf("expected sh.exec('echo ok', null) to succeed, got %#v", m)
	}
}

func TestShRunOuterTimeoutPreservesPartialOutputAndLabel(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	ws := t.TempDir()
	pol := policy.NewEngine(ws)
	binder := &ShellGitBinder{Policy: pol}

	_, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 800 * time.Millisecond,
		Code: `
			await sh.run("node", ["-e", "console.log('PARTIAL_STDOUT_LINE'); console.error('PARTIAL_STDERR_LINE'); setTimeout(() => {}, 5000);"], { timeoutMs: 800 });
		`,
	}, binder)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	ee, ok := err.(*sandbox.ExecutionError)
	if !ok {
		t.Fatalf("expected *sandbox.ExecutionError, got %T: %v", err, err)
	}
	if ee.Phase != "timeout" {
		t.Fatalf("expected phase=timeout, got %q", ee.Phase)
	}
	if strings.Contains(ee.Message, "outer timeoutMs clipped") {
		t.Fatalf("equal outer/inner timeoutMs=800 must not trigger clippedNote:\n%s", ee.Message)
	}
	var runErr string
	for _, tr := range ee.Traces {
		if tr.Capability == "sh.run" {
			runErr = tr.Error
		}
	}
	if !strings.Contains(runErr, "TIMED OUT after ") {
		t.Fatalf("expected sh.run trace error to say TIMED OUT (not canceled), got:\n%s", runErr)
	}
	if !strings.Contains(runErr, "PARTIAL_STDOUT_LINE") || !strings.Contains(runErr, "PARTIAL_STDERR_LINE") {
		t.Fatalf("expected sh.run trace error to preserve partial stdout/stderr, got:\n%s", runErr)
	}

	// Also verify explicit client cancel reports CANCELED (not TIMED OUT) and keeps partial stdout.
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(350 * time.Millisecond)
		cancel()
	}()
	_, cancelErr := sandbox.Execute(cancelCtx, sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			await sh.run("node", ["-e", "console.log('CANCEL_PARTIAL_LINE'); setTimeout(() => {}, 5000);"]);
		`,
	}, binder)
	if cancelErr == nil {
		t.Fatal("expected cancel error")
	}
	cee, ok := cancelErr.(*sandbox.ExecutionError)
	if !ok || cee.Phase != "canceled" {
		t.Fatalf("expected canceled ExecutionError, got %T: %v", cancelErr, cancelErr)
	}
	var cancelTraceErr string
	for _, tr := range cee.Traces {
		if tr.Capability == "sh.run" {
			cancelTraceErr = tr.Error
		}
	}
	if !strings.Contains(cancelTraceErr, "CANCELED after ") || !strings.Contains(cancelTraceErr, "CANCEL_PARTIAL_LINE") {
		t.Fatalf("expected CANCELED with partial stdout in trace, got:\n%s", cancelTraceErr)
	}
}

func TestMergeEnvDeletesNullVariables(t *testing.T) {
	t.Setenv("MCPLEX_TEST_UNSET_ME", "still-present")
	t.Setenv("MCPLEX_TEST_KEEP_ME", "keep-val")

	merged := mergeEnv(map[string]any{
		"MCPLEX_TEST_UNSET_ME": nil,
		"MCPLEX_TEST_ADDED":    "added-val",
		"":                     "ignored-empty",
		"BAD=KEY":              "ignored-eq",
	})
	found := map[string]string{}
	for _, kv := range merged {
		if k, v, ok := strings.Cut(kv, "="); ok {
			if runtime.GOOS == "windows" {
				found[strings.ToUpper(k)] = v
			} else {
				found[k] = v
			}
		}
	}
	if _, exists := found["MCPLEX_TEST_UNSET_ME"]; exists {
		t.Fatalf("expected MCPLEX_TEST_UNSET_ME to be deleted by nil override, got %q", found["MCPLEX_TEST_UNSET_ME"])
	}
	if found["MCPLEX_TEST_KEEP_ME"] != "keep-val" {
		t.Fatalf("expected MCPLEX_TEST_KEEP_ME kept, got %q", found["MCPLEX_TEST_KEEP_ME"])
	}
	if found["MCPLEX_TEST_ADDED"] != "added-val" {
		t.Fatalf("expected MCPLEX_TEST_ADDED added, got %q", found["MCPLEX_TEST_ADDED"])
	}

	if _, err := exec.LookPath("node"); err == nil {
		ws := t.TempDir()
		res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
			Cwd:     ws,
			Timeout: 10 * time.Second,
			Code: `
				const r = await sh.run("node", ["-e", "console.log(String(process.env.MCPLEX_TEST_UNSET_ME))"], { env: { MCPLEX_TEST_UNSET_ME: null } });
				return r.stdout;
			`,
		}, &ShellGitBinder{Policy: policy.NewEngine(ws)})
		if err != nil {
			t.Fatalf("sh.run env null test failed: %v", err)
		}
		if res.Value != "undefined" {
			t.Fatalf("expected MCPLEX_TEST_UNSET_ME to be undefined in child process, got %q", res.Value)
		}
	}
}

func TestMaybeSpillWindowsInlineScriptRespectsPositionalStopAndFlags(t *testing.T) {
	big := strings.Repeat("Z", 27000)

	// Must NOT spill when -c / -e / -Command belongs to a positional script or follows `--` / `-m` / `-File`.
	noSpillCases := []struct {
		exe  string
		argv []string
	}{
		{"python.exe", []string{"script.py", "-c", big}},
		{"python.exe", []string{"-I", "script.py", "-c", big}},
		{"python.exe", []string{"-m", "my_mod", "-c", big}},
		{"python.exe", []string{"--", "script.py", "-c", big}},
		{"python.exe", []string{"-c", "print(1)", "-c", big}},
		{"node.exe", []string{"app.js", "-e", big}},
		{"node.exe", []string{"--", "app.js", "-e", big}},
		{"node.exe", []string{"-e", "console.log(1)", "-e", big}},
		{"pwsh.exe", []string{"-File", "app.ps1", "-Command", big}},
		{"pwsh.exe", []string{"app.ps1", "-Command", big}},
	}
	for _, tc := range noSpillCases {
		got, cleanup := maybeSpillWindowsInlineScript(tc.exe, tc.argv)
		if cleanup != nil {
			cleanup()
			t.Fatalf("expected NO spill for %s %v, but spilled to %v", tc.exe, tc.argv[:min(len(tc.argv), 3)], got)
		}
	}

	// MUST still spill legitimate inline interpreter invocations after value-taking flags.
	spillCases := []struct {
		exe    string
		argv   []string
		suffix string
	}{
		{"python.exe", []string{"-I", "-X", "utf8", "-W", "ignore", "-c", big}, ".py"},
		{"node.exe", []string{"-r", "preload.js", "--input-type", "module", "-e", big}, ".mjs"},
		{"node.exe", []string{"--input-type=module", "-e", big}, ".mjs"},
		{"pwsh.exe", []string{"-NoProfile", "-WindowStyle", "Hidden", "-Command", big}, ".ps1"},
	}
	for _, tc := range spillCases {
		got, cleanup := maybeSpillWindowsInlineScript(tc.exe, tc.argv)
		if cleanup == nil {
			t.Fatalf("expected spill for %s %v", tc.exe, tc.argv[:len(tc.argv)-1])
		}
		defer cleanup()
		foundTmp := false
		for _, a := range got {
			if strings.HasSuffix(a, tc.suffix) {
				foundTmp = true
				break
			}
		}
		if !foundTmp {
			t.Fatalf("expected spilled temp file ending in %s, got %v", tc.suffix, got)
		}
	}
}

func TestLookPathInCustomPATHSupportsDottedBinaryNamesOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows PATHEXT test")
	}
	dir := t.TempDir()
	dottedBat := filepath.Join(dir, "tool.1.bat")
	plainBat := filepath.Join(dir, "run.bat")
	if err := os.WriteFile(dottedBat, []byte("@echo off\r\necho ok\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plainBat, []byte("@echo off\r\necho ok\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Even if a non-executable extensionless/data file named "tool.1" exists alongside "tool.1.bat",
	// PATHEXT candidates must be checked before the bare name on Windows.
	dottedRaw := filepath.Join(dir, "tool.1")
	if err := os.WriteFile(dottedRaw, []byte("not executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := lookPathInCustomPATH("tool.1", dir)
	if !ok || !strings.EqualFold(filepath.Clean(got), filepath.Clean(dottedBat)) {
		t.Fatalf("expected tool.1 -> %s (PATHEXT before bare), got ok=%v path=%q", dottedBat, ok, got)
	}
	gotExact, okExact := lookPathInCustomPATH("run.bat", dir)
	if !okExact || !strings.EqualFold(filepath.Clean(gotExact), filepath.Clean(plainBat)) {
		t.Fatalf("expected run.bat -> %s, got ok=%v path=%q", plainBat, okExact, gotExact)
	}
}

func TestGitExcludePathspecsCountObjectsAndDirectoryResolution(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	root := t.TempDir()
	repo1 := filepath.Join(root, "repo1")
	spacedRepo := filepath.Join(root, "my spaced repo")
	nestedRepo := filepath.Join(repo1, "nested-repo")
	for _, d := range []string{filepath.Join(repo1, "sub"), spacedRepo, nestedRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
		}
	}

	// Setup repo1 with tracked root.txt + sub/child.txt + excluded.txt
	for _, f := range [][2]string{
		{"root.txt", "root-v1\n"},
		{"sub/child.txt", "child-v1\n"},
		{"excluded.txt", "excl-v1\n"},
	} {
		if err := os.WriteFile(filepath.Join(repo1, filepath.FromSlash(f[0])), []byte(f[1]), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(repo1, "init", "-q")
	runGit(repo1, "add", "root.txt", "sub/child.txt", "excluded.txt")
	runGit(repo1, "commit", "-q", "-m", "init repo1")
	// Add a second commit touching ONLY root.txt so git.log("sub") proves subdir filtering works.
	_ = os.WriteFile(filepath.Join(repo1, "root.txt"), []byte("root-committed\n"), 0o644)
	runGit(repo1, "add", "root.txt")
	runGit(repo1, "commit", "-q", "-m", "root-only-commit")
	// Modify all 3 files in repo1
	_ = os.WriteFile(filepath.Join(repo1, "root.txt"), []byte("root-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo1, "sub", "child.txt"), []byte("child-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo1, "excluded.txt"), []byte("excl-v2\n"), 0o644)

	// Setup relative spaced repo inside repo1 as well as sibling spacedRepo
	relSpacedRepo := filepath.Join(repo1, "rel spaced repo")
	if err := os.MkdirAll(relSpacedRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(relSpacedRepo, "rel.txt"), []byte("ok\n"), 0o644)
	runGit(relSpacedRepo, "init", "-q")
	runGit(relSpacedRepo, "add", "rel.txt")
	runGit(relSpacedRepo, "commit", "-q", "-m", "init rel spaced")
	_ = os.WriteFile(filepath.Join(relSpacedRepo, "rel_untracked.txt"), []byte("hi\n"), 0o644)

	// Setup spacedRepo with its own untracked file
	_ = os.WriteFile(filepath.Join(spacedRepo, "init.txt"), []byte("ok\n"), 0o644)
	runGit(spacedRepo, "init", "-q")
	runGit(spacedRepo, "add", "init.txt")
	runGit(spacedRepo, "commit", "-q", "-m", "init spaced")
	_ = os.WriteFile(filepath.Join(spacedRepo, "only_in_spaced.txt"), []byte("hi\n"), 0o644)

	// Setup nestedRepo inside repo1 with its own .git
	_ = os.WriteFile(filepath.Join(nestedRepo, "inner.txt"), []byte("inner-v1\n"), 0o644)
	runGit(nestedRepo, "init", "-q")
	runGit(nestedRepo, "add", "inner.txt")
	runGit(nestedRepo, "commit", "-q", "-m", "init nested")
	_ = os.WriteFile(filepath.Join(nestedRepo, "inner.txt"), []byte("inner-v2\n"), 0o644)

	pol := policy.NewEngineWithOptions(repo1, policy.Options{
		ExtraRoots:      []string{spacedRepo},
		StrictWorkspace: true,
	})
	binder := &ShellGitBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     repo1,
		Timeout: 15 * time.Second,
		Payloads: map[string]string{
			"spaced": filepath.ToSlash(spacedRepo),
		},
		Code: `
			const diffExclShort = await git.diff({ path: ":!excluded.txt" });
			const diffExclCaret = await git.query("diff -- ':^excluded.txt'");
			const diffExclLong = await git.query("diff -- ':(top,exclude)excluded.txt'");
			const diffExclIcase = await git.query("diff -- ':(icase,exclude)EXCLUDED.TXT'");
			const countObj = await git.query("count-objects -vH");
			const diffSub = await git.diff("sub");
			const logSub = await git.log("sub");
			const diffNested = await git.diff("nested-repo");
			const stSpaced = await git.status(P.spaced);
			const stRelSpaced = await git.status("rel spaced repo");
			const brSpaced = await git.branch(P.spaced);

			async function errKind(fn: () => Promise<any>) {
				try { await fn(); return "OK"; }
				catch (e: any) { return e.name; }
			}
			const missingStatus = await errKind(() => git.status("does-not-exist-dir"));
			const missingBranch = await errKind(() => git.branch("does-not-exist-dir"));
			const topMagicBlocked = await errKind(() => git.query("diff -- ':(top)root.txt'"));
			const attrMagicBlocked = await errKind(() => git.query("diff -- ':(exclude,attr:secret)root.txt'"));
			const unknownMagicBlocked = await errKind(() => git.query("diff -- ':(exclude,unknown)root.txt'"));

			return {
				diffExclShort, diffExclCaret, diffExclLong, diffExclIcase,
				countObj, diffSub, logSub, diffNested,
				stSpacedUntracked: stSpaced.untracked,
				stSpacedModified: stSpaced.modified,
				stRelSpacedUntracked: stRelSpaced.untracked,
				brSpaced,
				missingStatus, missingBranch,
				topMagicBlocked, attrMagicBlocked, unknownMagicBlocked,
			};
		`,
	}, binder)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	for _, k := range []string{"diffExclShort", "diffExclCaret", "diffExclLong", "diffExclIcase"} {
		out := m[k].(string)
		if !strings.Contains(out, "root-v2") || strings.Contains(out, "excl-v2") {
			t.Fatalf("%s: expected root-v2 included and excl-v2 excluded, got:\n%s", k, out)
		}
	}
	if !strings.Contains(m["countObj"].(string), "count:") {
		t.Fatalf("expected count-objects output, got: %q", m["countObj"])
	}
	diffSub := m["diffSub"].(string)
	if !strings.Contains(diffSub, "child-v2") || strings.Contains(diffSub, "root-v2") {
		t.Fatalf("git.diff('sub') must only diff sub/, got:\n%s", diffSub)
	}
	logSub := m["logSub"].(string)
	if !strings.Contains(logSub, "init repo1") || strings.Contains(logSub, "root-only-commit") {
		t.Fatalf("git.log('sub') must only include commits touching sub/, got:\n%s", logSub)
	}
	relUntracked := m["stRelSpacedUntracked"].([]any)
	if len(relUntracked) != 1 || relUntracked[0] != "rel_untracked.txt" {
		t.Fatalf("git.status('rel spaced repo') queried wrong repo: untracked=%v", relUntracked)
	}
	diffNested := m["diffNested"].(string)
	if !strings.Contains(diffNested, "inner-v2") || strings.Contains(diffNested, "root-v2") {
		t.Fatalf("git.diff('nested-repo') should target nested .git repo, got:\n%s", diffNested)
	}
	untracked := m["stSpacedUntracked"].([]any)
	modified := m["stSpacedModified"].([]any)
	if len(untracked) != 1 || untracked[0] != "only_in_spaced.txt" || len(modified) != 0 {
		t.Fatalf("git.status(spacedRepo) queried wrong repo: untracked=%v modified=%v", untracked, modified)
	}
	if strings.TrimSpace(m["brSpaced"].(string)) == "" {
		t.Fatalf("expected git.branch(spacedRepo) output")
	}
	if m["missingStatus"] != "NotFound" || m["missingBranch"] != "NotFound" {
		t.Fatalf("expected NotFound for missing repo dir, got status=%v branch=%v", m["missingStatus"], m["missingBranch"])
	}
	for _, k := range []string{"topMagicBlocked", "attrMagicBlocked", "unknownMagicBlocked"} {
		if m[k] != "BadArgs" {
			t.Fatalf("expected %s to be blocked with BadArgs, got %v", k, m[k])
		}
	}
}

func TestClampShellTimeoutRespectsEffectiveMaxTimeout(t *testing.T) {
	t.Setenv("AGY_PTC_MAX_TIMEOUT_MS", "300000")
	got, explicit := parseCommandTimeout(map[string]any{"timeoutMs": 240000}, DefaultShellTimeout)
	if !explicit || got != 240*time.Second {
		t.Fatalf("expected 240s when AGY_PTC_MAX_TIMEOUT_MS=300000, got explicit=%v dur=%v", explicit, got)
	}
	clamped := clampShellTimeout(400 * time.Second)
	if clamped != 300*time.Second {
		t.Fatalf("expected clamp at 300s, got %v", clamped)
	}
}

func TestTxEditThirdOptsArgMultiWorkspaceEndToEnd(t *testing.T) {
	_, dirB, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)
	res := runMultiWS(t, binders, wsSet, `
		const t = await tx.begin();
		await t.edit("b.go", [{ target: "from-b", replacement: "from-b-via-opts" }], { workspace: "beta" });
		await t.commit();
		return await fs.read("b.go", { workspace: "beta" });
	`)
	if got, _ := res.Value.(string); !strings.Contains(got, "from-b-via-opts") {
		t.Fatalf("expected t.edit 3rd opts arg to edit beta/b.go, got:\n%s", got)
	}
	raw, err := os.ReadFile(filepath.Join(dirB, "b.go"))
	if err != nil || !strings.Contains(string(raw), "from-b-via-opts") {
		t.Fatalf("beta/b.go not updated on disk: err=%v content=%q", err, string(raw))
	}
}

func TestMetadataDocDriftAlignment(t *testing.T) {
	foundFsList := false
	for _, d := range builtinDescriptors() {
		if d.Ref == "fs.list" {
			foundFsList = true
			if !strings.Contains(d.Description, "string[]") || !strings.Contains(d.Description, "detail: true") {
				t.Fatalf("fs.list descriptor still drifted: %q", d.Description)
			}
		}
	}
	if !foundFsList {
		t.Fatal("fs.list descriptor missing")
	}

	checks := []struct {
		topic string
		wants []string
	}{
		{"fs", []string{"maxBytes?", "encoding?"}},
		{"search", []string{"detail?"}},
		{"ast", []string{"Array<FileOutline>"}},
		{"sh", []string{"max 12 commands", "`compact` defaults to `true`"}},
		{"workspaces", []string{"or `null`"}},
	}
	for _, tc := range checks {
		body := skill.Lookup(tc.topic, "", true, true)
		for _, w := range tc.wants {
			if !strings.Contains(body, w) {
				t.Fatalf("skill topic %q missing %q:\n%s", tc.topic, w, body)
			}
		}
	}
}

func TestGitAliasSubdirAndStatusBranchValidation(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}
	dirA, dirB, _, wsSet, binders, pol := setupMultiWorkspaceSandbox(t, true)
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
		}
	}

	// Setup alpha with root file + pkg/inside.txt
	if err := os.MkdirAll(filepath.Join(dirA, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "pkg", "inside.txt"), []byte("pkg-v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(dirA, "init", "-q")
	runGit(dirA, "add", ".")
	runGit(dirA, "commit", "-q", "-m", "init alpha")
	_ = os.WriteFile(filepath.Join(dirA, "only-a.txt"), []byte("alpha-root-v2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirA, "pkg", "inside.txt"), []byte("pkg-v2\n"), 0o644)

	// Setup beta with root file + sub/nested.txt and a second commit touching only root b.go
	runGit(dirB, "init", "-q")
	runGit(dirB, "add", ".")
	runGit(dirB, "commit", "-q", "-m", "init beta")
	_ = os.WriteFile(filepath.Join(dirB, "b.go"), []byte("package b\n// root-only-beta\n"), 0o644)
	runGit(dirB, "add", "b.go")
	runGit(dirB, "commit", "-q", "-m", "beta-root-only")
	_ = os.WriteFile(filepath.Join(dirB, "b.go"), []byte("package b\n// root-dirty-beta\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirB, "sub", "nested.txt"), []byte("nested-dirty-beta\n"), 0o644)

	res := runMultiWS(t, binders, wsSet, `
		const diffAlphaPkg = await git.diff("@alpha/pkg");
		const diffAlphaRoot = await git.diff("@alpha");
		const logBetaSub = await git.log("@beta/sub");
		const diffBetaSub = await git.diff("@beta/sub");

		async function catchErr(fn: () => Promise<any>) {
			try { await fn(); return "OK"; }
			catch (e: any) { return e.name + ":" + e.message; }
		}
		const statusUnknownOpt = await catchErr(() => (git.status as any)({ short: true }));
		const branchUnknownOpt = await catchErr(() => (git.branch as any)({ all: true }));
		const branchFlagStr = await catchErr(() => git.branch("-a"));
		const statusFlagStr = await catchErr(() => git.status("--short"));

		return {
			diffAlphaPkg, diffAlphaRoot, logBetaSub, diffBetaSub,
			statusUnknownOpt, branchUnknownOpt, branchFlagStr, statusFlagStr,
		};
	`)
	m := res.Value.(map[string]any)
	if out := m["diffAlphaPkg"].(string); !strings.Contains(out, "pkg-v2") || strings.Contains(out, "alpha-root-v2") {
		t.Fatalf("git.diff('@alpha/pkg') must filter to pkg/, got:\n%s", out)
	}
	if out := m["diffAlphaRoot"].(string); !strings.Contains(out, "pkg-v2") || !strings.Contains(out, "alpha-root-v2") {
		t.Fatalf("git.diff('@alpha') must remain repo-wide, got:\n%s", out)
	}
	if out := m["logBetaSub"].(string); !strings.Contains(out, "init beta") || strings.Contains(out, "beta-root-only") {
		t.Fatalf("git.log('@beta/sub') must filter to beta/sub, got:\n%s", out)
	}
	if out := m["diffBetaSub"].(string); !strings.Contains(out, "nested-dirty-beta") || strings.Contains(out, "root-dirty-beta") {
		t.Fatalf("git.diff('@beta/sub') must filter to beta/sub, got:\n%s", out)
	}
	for _, k := range []string{"statusUnknownOpt", "branchUnknownOpt"} {
		got := m[k].(string)
		if !strings.HasPrefix(got, "BadArgs:") || !strings.Contains(got, "git.query") {
			t.Fatalf("%s: expected BadArgs mentioning git.query, got %q", k, got)
		}
	}
	for _, k := range []string{"branchFlagStr", "statusFlagStr"} {
		got := m[k].(string)
		if !strings.HasPrefix(got, "BadArgs:") || !strings.Contains(got, "git.query") {
			t.Fatalf("%s: expected BadArgs mentioning git.query (not NotFound), got %q", k, got)
		}
	}

	// Non-directory workspace target must format a non-empty path in the BadArgs error.
	filePath := filepath.Join(dirA, "only-a.txt")
	fileWS := workspace.NewSet(
		workspace.Workspace{Name: "alpha", Path: dirA, RealPath: dirA, Mode: workspace.AccessReadWrite},
		workspace.Workspace{Name: "filews", Path: filePath, RealPath: filePath, Mode: workspace.AccessReadWrite},
	)
	sgb := &ShellGitBinder{Policy: pol}
	_, err := sgb.resolveGitRepoDirOnlyInEnv(&sandbox.ExecutionEnv{Cwd: dirA, Workspaces: fileWS}, []any{map[string]any{"workspace": "filews"}})
	if err == nil {
		t.Fatal("expected error for non-directory workspace")
	}
	if strings.HasPrefix(err.Error(), " is not a directory") || !strings.Contains(err.Error(), "only-a.txt") {
		t.Fatalf("expected non-empty path in not-a-directory error, got %q", err.Error())
	}
}

func TestTxEditSingleHunkObjectThirdOptsArg(t *testing.T) {
	_, dirB, _, wsSet, binders, _ := setupMultiWorkspaceSandbox(t, true)
	res := runMultiWS(t, binders, wsSet, `
		const t = await tx.begin();
		await t.edit("b.go", { target: "from-b", replacement: "from-b-single-hunk-opts" }, { workspace: "beta" });
		await t.commit();
		return await fs.read("b.go", { workspace: "beta" });
	`)
	if got, _ := res.Value.(string); !strings.Contains(got, "from-b-single-hunk-opts") {
		t.Fatalf("expected single-hunk t.edit 3rd opts arg to edit beta/b.go, got:\n%s", got)
	}
	raw, err := os.ReadFile(filepath.Join(dirB, "b.go"))
	if err != nil || !strings.Contains(string(raw), "from-b-single-hunk-opts") {
		t.Fatalf("beta/b.go not updated on disk: err=%v content=%q", err, string(raw))
	}
}
