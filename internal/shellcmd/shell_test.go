package shellcmd

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultShellAndUnknownShell(t *testing.T) {
	def := DefaultShellName()
	if def == "" {
		t.Fatal("DefaultShellName returned empty")
	}
	exe, args, dialect, err := Resolve("")
	if err != nil {
		t.Fatalf("Resolve default failed: %v", err)
	}
	if exe == "" || dialect == "" || len(args) == 0 {
		t.Fatalf("unexpected Resolve result: exe=%q args=%v dialect=%q", exe, args, dialect)
	}

	_, _, _, err = Resolve("totally-unknown-shell")
	if err == nil || IsNotFound(err) {
		t.Fatalf("expected BadArgs (NotFound=false) for unknown shell, got: %v", err)
	}
}

func TestIsWSLSystemBashExcludesSystem32AndSysnative(t *testing.T) {
	blocked := []string{
		`C:\Windows\System32\bash.exe`,
		`c:/windows/system32/bash.exe`,
		`C:\Windows\Sysnative\bash.exe`,
		`C:\Users\me\AppData\Local\Microsoft\WindowsApps\bash.exe`,
	}
	for _, p := range blocked {
		if !IsWSLSystemBash(p) {
			t.Errorf("expected %q to be recognized as WSL bash launcher", p)
		}
	}

	allowed := []string{
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\sh.exe`,
		`/bin/bash`,
		`/usr/bin/sh`,
	}
	for _, p := range allowed {
		if IsWSLSystemBash(p) {
			t.Errorf("expected %q NOT to be treated as WSL bash launcher", p)
		}
	}
}

func TestGitForWindowsShellLayoutDiscovery(t *testing.T) {
	fakeGitRoot := t.TempDir()
	cmdDir := filepath.Join(fakeGitRoot, "cmd")
	usrBin := filepath.Join(fakeGitRoot, "usr", "bin")
	if err := os.MkdirAll(cmdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(usrBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGit := filepath.Join(cmdDir, "git.exe")
	fakeBash := filepath.Join(usrBin, "bash.exe")
	if err := os.WriteFile(fakeGit, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeBash, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}

	got := findGitForWindowsShell(fakeGit, "bash")
	if got != fakeBash {
		t.Fatalf("expected %q, got %q", fakeBash, got)
	}
}

func TestIsWindowsAppsAlias(t *testing.T) {
	aliases := []string{
		`C:\Users\user\AppData\Local\Microsoft\WindowsApps\pwsh.exe`,
		`c:/users/user/appdata/local/microsoft/windowsapps/pwsh.exe`,
		`C:\Program Files\WindowsApps\Microsoft.PowerShell_7.5.0.0_x64__8wekyb3d8bbwe\pwsh.exe`,
	}
	for _, p := range aliases {
		if !IsWindowsAppsAlias(p) {
			t.Errorf("expected %q to be recognized as WindowsApps alias/package", p)
		}
	}

	standalone := []string{
		`C:\Program Files\PowerShell\7\pwsh.exe`,
		`C:\Program Files (x86)\PowerShell\7\pwsh.exe`,
		`C:\tools\pwsh\pwsh.exe`,
		`/usr/local/bin/pwsh`,
	}
	for _, p := range standalone {
		if IsWindowsAppsAlias(p) {
			t.Errorf("expected %q NOT to be treated as WindowsApps alias", p)
		}
	}
}

func TestFindWindowsPwshPrefersStandaloneOverMSIX(t *testing.T) {
	root := t.TempDir()
	winAppsDir := filepath.Join(root, "AppData", "Local", "Microsoft", "WindowsApps")
	standalonePathDir := filepath.Join(root, "tools", "pwsh")
	progFilesDir := filepath.Join(root, "ProgramFiles")
	progFilesPwshDir := filepath.Join(progFilesDir, "PowerShell", "7")

	for _, d := range []string{winAppsDir, standalonePathDir, progFilesPwshDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	msixStub := filepath.Join(winAppsDir, "pwsh.exe")
	pathStandalone := filepath.Join(standalonePathDir, "pwsh.exe")
	progFilesStandalone := filepath.Join(progFilesPwshDir, "pwsh.exe")
	for _, f := range []string{msixStub, pathStandalone, progFilesStandalone} {
		if err := os.WriteFile(f, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Prefer a non-WindowsApps pwsh.exe later on PATH over an earlier WindowsApps stub.
	pathWithStandalone := strings.Join([]string{winAppsDir, standalonePathDir}, string(os.PathListSeparator))
	if got := findWindowsPwsh(pathWithStandalone, []string{progFilesDir}, msixStub); got != pathStandalone {
		t.Fatalf("expected standalone PATH pwsh %q, got %q", pathStandalone, got)
	}

	// 2. When PATH only has WindowsApps stub, prefer %ProgramFiles%\PowerShell\7\pwsh.exe.
	if got := findWindowsPwsh(winAppsDir, []string{progFilesDir}, msixStub); got != progFilesStandalone {
		t.Fatalf("expected ProgramFiles pwsh %q, got %q", progFilesStandalone, got)
	}

	// 3. Fall back to MSIX stub when no standalone install exists.
	emptyProgFiles := t.TempDir()
	if got := findWindowsPwsh(winAppsDir, []string{emptyProgFiles}, msixStub); got != msixStub {
		t.Fatalf("expected fallback to MSIX stub %q, got %q", msixStub, got)
	}
}

func TestFindWindowsPwshIgnoresRelativePathAndProgramFilesEntries(t *testing.T) {
	ws := t.TempDir()
	t.Chdir(ws)

	relToolsDir := filepath.Join(ws, "tools")
	relProgDir := filepath.Join(ws, "relprog", "PowerShell", "7")
	absStandaloneDir := filepath.Join(ws, "abs-pwsh")
	absProgRoot := filepath.Join(ws, "abs-progfiles")
	absProgPwshDir := filepath.Join(absProgRoot, "PowerShell", "7")
	winAppsDir := filepath.Join(ws, "AppData", "Local", "Microsoft", "WindowsApps")

	for _, d := range []string{relToolsDir, relProgDir, absStandaloneDir, absProgPwshDir, winAppsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	dotPwsh := filepath.Join(ws, "pwsh.exe")
	toolsPwsh := filepath.Join(relToolsDir, "pwsh.exe")
	relProgPwsh := filepath.Join(relProgDir, "pwsh.exe")
	absStandalonePwsh := filepath.Join(absStandaloneDir, "pwsh.exe")
	absProgPwsh := filepath.Join(absProgPwshDir, "pwsh.exe")
	msixStub := filepath.Join(winAppsDir, "pwsh.exe")
	for _, f := range []string{dotPwsh, toolsPwsh, relProgPwsh, absStandalonePwsh, absProgPwsh, msixStub} {
		if err := os.WriteFile(f, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	sep := string(os.PathListSeparator)
	relPath := strings.Join([]string{".", "tools", "." + string(os.PathSeparator) + "tools"}, sep)

	// 1. Relative PATH entries (., tools, ./tools) and relative programFilesDirs must be ignored -> fallback to MSIX stub.
	if got := findWindowsPwsh(relPath, []string{"relprog"}, msixStub); got != msixStub {
		t.Fatalf("expected relative PATH/ProgramFiles entries to be ignored (fallback %q), got %q", msixStub, got)
	}

	// 2. Relative PATH entries before an absolute standalone dir must be skipped in favor of the absolute dir.
	pathWithAbs := strings.Join([]string{".", "tools", absStandaloneDir}, sep)
	if got := findWindowsPwsh(pathWithAbs, []string{"relprog"}, msixStub); got != absStandalonePwsh {
		t.Fatalf("expected absolute standalone pwsh %q after skipping relative PATH entries, got %q", absStandalonePwsh, got)
	}

	// 3. Relative programFilesDirs entry before an absolute ProgramFiles root must be skipped.
	if got := findWindowsPwsh(relPath, []string{"relprog", absProgRoot}, msixStub); got != absProgPwsh {
		t.Fatalf("expected absolute ProgramFiles pwsh %q after skipping relative entries, got %q", absProgPwsh, got)
	}
}

func TestWindowsCmdBuildCommandPreservesQuotesWithoutBackslashEscaping(t *testing.T) {
	if runtime.GOOS != "windows" {
		_, _, _, err := Resolve("cmd")
		if err == nil || IsNotFound(err) {
			t.Fatalf("expected cmd on non-Windows to fail as BadArgs, got %v", err)
		}
		return
	}
	cmd, err := BuildCommand(context.Background(), "cmd", `echo "a b"`)
	if err != nil {
		t.Fatalf("BuildCommand(cmd) failed: %v", err)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cmd execution failed: %v (out=%q)", err, string(out))
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed != `"a b"` {
		t.Fatalf(`expected raw quotes "a b", got %q`, trimmed)
	}
}
