package workspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseSpecAliasModesAndWindowsDrives(t *testing.T) {
	dir := t.TempDir()

	// 1. Plain path
	w1, err := ParseSpec(dir, "flag")
	if err != nil {
		t.Fatalf("ParseSpec plain failed: %v", err)
	}
	if w1.Path != filepath.Clean(dir) || w1.IsReadOnly() || w1.Name != "" {
		t.Fatalf("unexpected plain workspace: %+v", w1)
	}

	// 2. Explicit alias + :ro
	w2, err := ParseSpec("sdk="+dir+":ro", "flag")
	if err != nil {
		t.Fatalf("ParseSpec alias:ro failed: %v", err)
	}
	if w2.Name != "sdk" || !w2.IsReadOnly() || w2.Path != filepath.Clean(dir) {
		t.Fatalf("unexpected alias:ro workspace: %+v", w2)
	}

	// 3. Explicit :rw
	w3, err := ParseSpec("repo="+dir+":RW", "flag")
	if err != nil {
		t.Fatalf("ParseSpec :RW failed: %v", err)
	}
	if w3.Name != "repo" || w3.IsReadOnly() {
		t.Fatalf("unexpected :RW workspace: %+v", w3)
	}
}

func TestWorkspaceSetDisambiguationAliasCollisionAndCacheKey(t *testing.T) {
	base := t.TempDir()
	a1 := filepath.Join(base, "teamA", "app")
	a2 := filepath.Join(base, "teamB", "app")
	typesRepo := filepath.Join(base, "types")
	for _, d := range []string{a1, a2, typesRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Create a real `@types` directory inside teamA/app to verify collision guard!
	if err := os.MkdirAll(filepath.Join(a1, "@types"), 0o755); err != nil {
		t.Fatal(err)
	}

	w1, _ := FromPath(a1, "", AccessReadWrite, "flag")
	w2, _ := FromPath(a2, "", AccessReadWrite, "flag")
	w3, _ := FromPath(typesRepo, "types", AccessReadOnly, "flag")
	set := NewSet(w1, w2, w3)

	if set.Len() != 3 || !set.IsMulti() {
		t.Fatalf("expected 3 workspaces, got %d", set.Len())
	}
	if set.Workspaces[0].Name != "teamA-app" || set.Workspaces[1].Name != "teamB-app" || set.Workspaces[2].Name != "types" {
		t.Fatalf("unexpected disambiguated names: %v", set.Names())
	}

	// Alias expansion works for teamB-app
	exp, ws, ok := set.ExpandAliasPath(a1, "@teamB-app/src/main.go")
	if !ok || ws.Name != "teamB-app" || exp != filepath.Join(a2, "src", "main.go") {
		t.Fatalf("expected @teamB-app expansion, got exp=%q ws=%+v ok=%v", exp, ws, ok)
	}

	// Collision guard: `@types/index.d.ts` MUST NOT be hijacked because `<a1>/@types` exists on disk!
	raw, _, hijacked := set.ExpandAliasPath(a1, "@types/index.d.ts")
	if hijacked || raw != "@types/index.d.ts" {
		t.Fatalf("expected local @types dir to prevent alias hijacking, got raw=%q hijacked=%v", raw, hijacked)
	}

	// Explicit `{ workspace: "types" }` STILL resolves unambiguously!
	resolved, baseDir, matched, err := set.ResolvePath(a1, "index.d.ts", "types")
	if err != nil || matched.Name != "types" || baseDir != typesRepo || resolved != filepath.Join(typesRepo, "index.d.ts") {
		t.Fatalf("unexpected explicit workspace resolution: resolved=%q base=%q ws=%+v err=%v", resolved, baseDir, matched, err)
	}

	// Switching primary preserves order-independent CacheKey!
	switched, ok := set.WithPrimary("teamB-app")
	if !ok || switched.Primary != "teamB-app" {
		t.Fatalf("WithPrimary failed")
	}
	if switched.CacheKey() != set.CacheKey() {
		t.Fatalf("expected CacheKey to be order-independent across primary switches: %q vs %q", switched.CacheKey(), set.CacheKey())
	}

	// Single-workspace CacheKey MUST equal legacy CanonicalPathKey!
	single := NewSet(w1)
	if single.CacheKey() != CanonicalPathKey(a1) {
		t.Fatalf("single-workspace CacheKey mismatch: got %q want %q", single.CacheKey(), CanonicalPathKey(a1))
	}

	if lbl := NewSet(w1, w3).SummaryLabel(); !strings.Contains(lbl, "app") || !strings.Contains(lbl, "types") {
		t.Fatalf("unexpected 2-workspace summary label: %q", lbl)
	}
}

func TestFileURIToPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		if got := FileURIToPath("file:///F:/Project/My%20App"); got != `F:\Project\My App` {
			t.Fatalf("unexpected Windows FileURIToPath: %q", got)
		}
	} else {
		if got := FileURIToPath("file:///tmp/my%20app"); got != "/tmp/my app" {
			t.Fatalf("unexpected Unix FileURIToPath: %q", got)
		}
	}
}

func TestResolvePathAndDirHonorExplicitAliasOverWorkspaceFallback(t *testing.T) {
	base := t.TempDir()
	dirA := filepath.Join(base, "alpha")
	dirB := filepath.Join(base, "beta")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	wA, _ := FromPath(dirA, "alpha", AccessReadWrite, "test")
	wB, _ := FromPath(dirB, "beta", AccessReadWrite, "test")
	set := NewSet(wA, wB)

	resolved, baseDir, matched, err := set.ResolvePath(dirA, "@alpha/src/file.go", "beta")
	if err != nil {
		t.Fatalf("ResolvePath failed: %v", err)
	}
	if matched.Name != "alpha" || baseDir != dirA || resolved != filepath.Join(dirA, "src", "file.go") {
		t.Fatalf("expected @alpha prefix to take precedence over workspace fallback, got resolved=%q base=%q ws=%+v", resolved, baseDir, matched)
	}

	resolvedDir, matchedDir, err := set.ResolveDir(dirA, "@alpha/src", "beta")
	if err != nil {
		t.Fatalf("ResolveDir failed: %v", err)
	}
	if matchedDir.Name != "alpha" || resolvedDir != filepath.Join(dirA, "src") {
		t.Fatalf("expected ResolveDir @alpha prefix to take precedence, got dir=%q ws=%+v", resolvedDir, matchedDir)
	}
}

func TestWorkspaceEvalSymlinksBestEffortResolvesWindowsJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("NTFS junctions are Windows-specific")
	}
	base := t.TempDir()
	realDir := filepath.Join(base, "real_repo")
	juncDir := filepath.Join(base, "junc_repo")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("cmd", "/c", "mklink", "/J", juncDir, realDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v\n%s", err, string(out))
	}

	wsReal, err := FromPath(realDir, "real", AccessReadWrite, "test")
	if err != nil {
		t.Fatal(err)
	}
	wsJunc, err := FromPath(juncDir, "junc", AccessReadWrite, "test")
	if err != nil {
		t.Fatal(err)
	}
	if CanonicalPathKey(wsJunc.RealPath) != CanonicalPathKey(wsReal.RealPath) {
		t.Fatalf("expected junction RealPath %q to match real dir %q", wsJunc.RealPath, wsReal.RealPath)
	}
	// NewSet must deduplicate a junction pointing at the same real workspace.
	set := NewSet(wsReal, wsJunc)
	if set.Len() != 1 {
		t.Fatalf("expected NewSet to deduplicate junction to same real root, got %d workspaces: %+v", set.Len(), set.Workspaces)
	}
}
