//go:build windows

package policy

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf16"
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

func TestJunctionWindowsFailClosedOnLoopBlockedDeviceAndLongPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("PLUGIN_DATA", "")
	t.Setenv("PLUGIN_ROOT", "")

	base := t.TempDir()
	ws := filepath.Join(base, "workspace")
	outsideDir := filepath.Join(base, "outside")
	sensDir := filepath.Join(base, "sensitive_tokens")
	for _, d := range []string{ws, outsideDir, sensDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	eng := NewEngineWithOptions(ws, Options{
		StrictWorkspace: true,
		SensitivePaths:  []string{sensDir},
	})

	// 1. Junction cycle (`j_loop_a -> j_loop_b -> j_loop_a`) must fail closed (DecisionDeny),
	// never ascending to workspace root or falling back to unresolved absPath.
	loopA := filepath.Join(ws, "j_loop_a")
	loopB := filepath.Join(ws, "j_loop_b")
	createWindowsJunction(t, loopA, loopB)
	createWindowsJunction(t, loopB, loopA)
	t.Cleanup(func() {
		_ = os.Remove(loopA)
		_ = os.Remove(loopB)
	})

	if _, err := EvalRealPath(loopA); err == nil {
		t.Fatal("expected EvalRealPath on junction loop to fail")
	}
	if _, err := EvalSymlinksExisting(loopA); err == nil {
		t.Fatal("expected EvalSymlinksExisting on junction loop to fail")
	}
	if _, err := EvalSymlinksExisting(filepath.Join(loopA, "child.txt")); err == nil {
		t.Fatal("expected EvalSymlinksExisting on child under junction loop to fail")
	}
	for _, rel := range []string{"j_loop_a", "j_loop_a/child.txt"} {
		var pe *PolicyError
		if _, err := eng.ResolveAndCheckRead(ws, rel); !asPolicyError(err, &pe) || pe.Decision != DecisionDeny {
			t.Fatalf("expected DecisionDeny reading junction loop %s, got: %v", rel, err)
		}
		if _, err := eng.ResolveAndCheckWrite(ws, rel); !asPolicyError(err, &pe) || pe.Decision != DecisionDeny {
			t.Fatalf("expected DecisionDeny writing junction loop %s, got: %v", rel, err)
		}
		if _, err := eng.ResolveAndCheckStrictCwd(ws, rel); !asPolicyError(err, &pe) || pe.Decision != DecisionDeny {
			t.Fatalf("expected DecisionDeny strict cwd on junction loop %s, got: %v", rel, err)
		}
	}

	// 2. Blocked device / Volume GUID / GLOBALROOT targets must fail closed, never falling back to filepath.EvalSymlinks.
	for _, target := range []string{
		`\??\Volume{00000000-0000-0000-0000-000000000000}\`,
		`\\?\Volume{00000000-0000-0000-0000-000000000000}\secret`,
		`\??\GLOBALROOT\Device\HarddiskVolume1\Windows`,
		`\\.\PhysicalDrive0`,
		`\Device\HarddiskVolume1\secret`,
	} {
		if _, err := normalizeWindowsReadlinkTarget(filepath.Join(ws, "j_dev"), target); !errors.Is(err, errBlockedDevicePath) {
			t.Fatalf("expected errBlockedDevicePath for %q, got: %v", target, err)
		}
	}

	for _, rawFinal := range []string{
		`\\?\Volume{00000000-0000-0000-0000-000000000000}\secret.txt`,
		`\??\GLOBALROOT\Device\HarddiskVolume1\Windows\win.ini`,
		`\\.\PhysicalDrive0`,
	} {
		if _, err := normalizeFinalPathResult(rawFinal); !errors.Is(err, errBlockedDevicePath) {
			t.Fatalf("expected errBlockedDevicePath from normalizeFinalPathResult(%q), got: %v", rawFinal, err)
		}
	}

	jVol := filepath.Join(ws, "j_vol")
	createRawWindowsMountPoint(t, jVol, `\??\Volume{00000000-0000-0000-0000-000000000000}\`)
	t.Cleanup(func() {
		_ = os.Remove(jVol)
	})
	jGlobal := filepath.Join(ws, "j_globalroot")
	createRawWindowsMountPoint(t, jGlobal, `\??\GLOBALROOT\Device\HarddiskVolume1\Windows`)
	t.Cleanup(func() {
		_ = os.Remove(jGlobal)
	})
	if _, err := EvalRealPath(jGlobal); !errors.Is(err, errBlockedDevicePath) {
		t.Fatalf("expected EvalRealPath(j_globalroot) to return errBlockedDevicePath, got: %v", err)
	}
	if _, err := eng.ResolveAndCheckRead(ws, "j_globalroot/win.ini"); err == nil || IsApprovalRequired(err) {
		t.Fatalf("expected DecisionDeny reading GLOBALROOT mount junction, got: %v", err)
	}

	if _, err := EvalRealPath(jVol); !errors.Is(err, errBlockedDevicePath) {
		t.Fatalf("expected EvalRealPath(j_vol) to return errBlockedDevicePath, got: %v", err)
	}
	if _, err := EvalSymlinksExisting(filepath.Join(jVol, "secret.txt")); !errors.Is(err, errBlockedDevicePath) {
		t.Fatalf("expected EvalSymlinksExisting(j_vol/secret.txt) to return errBlockedDevicePath, got: %v", err)
	}
	for _, rel := range []string{"j_vol", "j_vol/secret.txt"} {
		var pe *PolicyError
		if _, err := eng.ResolveAndCheckRead(ws, rel); !asPolicyError(err, &pe) || pe.Decision != DecisionDeny {
			t.Fatalf("expected DecisionDeny reading volume mount junction %s, got: %v", rel, err)
		}
		if _, err := eng.ResolveAndCheckWrite(ws, rel); !asPolicyError(err, &pe) || pe.Decision != DecisionDeny {
			t.Fatalf("expected DecisionDeny writing volume mount junction %s, got: %v", rel, err)
		}
	}

	// 3. Component-walk fallback resolves ancestor junctions on non-ENOENT failures (e.g. ERROR_ACCESS_DENIED on leaf).
	jSens := filepath.Join(ws, "j_sens")
	createWindowsJunction(t, jSens, sensDir)
	lockedFile := filepath.Join(sensDir, "locked.txt")
	if err := os.WriteFile(lockedFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolvedFallback, err := resolveWindowsPathByComponents(filepath.Join(jSens, "locked.txt"), syscall.Errno(5), 0)
	if err != nil {
		t.Fatalf("resolveWindowsPathByComponents(j_sens/locked.txt) failed: %v", err)
	}
	wantLocked, _ := EvalRealPath(lockedFile)
	if normalizeComparePath(resolvedFallback) != normalizeComparePath(wantLocked) {
		t.Fatalf("resolveWindowsPathByComponents = %q, want %q", resolvedFallback, wantLocked)
	}
	if _, err := resolveWindowsPathByComponents(filepath.Join(jVol, "locked.txt"), syscall.Errno(5), 0); !errors.Is(err, errBlockedDevicePath) {
		t.Fatalf("expected errBlockedDevicePath from component walk through j_vol, got: %v", err)
	}
	if _, err := resolveWindowsPathByComponents(filepath.Join(loopA, "locked.txt"), syscall.Errno(5), 0); !errors.Is(err, errRealPathLoop) {
		t.Fatalf("expected errRealPathLoop from component walk through loop, got: %v", err)
	}

	// 4. Long path (>= 248 chars) prefixing and resolution through a Windows junction.
	longSeg := strings.Repeat("a", 60)
	deepOutside := filepath.Join(outsideDir, longSeg, longSeg, longSeg, longSeg)
	if err := os.MkdirAll(toWin32LongPath(deepOutside), 0o755); err != nil {
		t.Fatalf("mkdir long outside dir: %v", err)
	}
	deepFile := filepath.Join(deepOutside, "secret.txt")
	if err := os.WriteFile(toWin32LongPath(deepFile), []byte("LONG_OUTSIDE"), 0o644); err != nil {
		t.Fatalf("write long outside file: %v", err)
	}
	jLongOut := filepath.Join(ws, "j_long_out")
	createWindowsJunction(t, jLongOut, outsideDir)
	viaJunctionLong := filepath.Join(jLongOut, longSeg, longSeg, longSeg, longSeg, "secret.txt")
	if len(viaJunctionLong) < winLongPathThreshold {
		t.Fatalf("test invariant violated: len(viaJunctionLong)=%d < %d", len(viaJunctionLong), winLongPathThreshold)
	}
	if prefixed := toWin32LongPath(viaJunctionLong); !strings.HasPrefix(prefixed, `\\?\`) {
		t.Fatalf("expected toWin32LongPath to prepend \\\\?\\, got: %q", prefixed)
	}
	realLong, err := EvalRealPath(viaJunctionLong)
	if err != nil {
		t.Fatalf("EvalRealPath on long junction path failed: %v", err)
	}
	wantLong, err := EvalRealPath(deepFile)
	if err != nil {
		t.Fatalf("EvalRealPath on long target file failed: %v", err)
	}
	if normalizeComparePath(realLong) != normalizeComparePath(wantLong) {
		t.Fatalf("EvalRealPath(long junction) = %q, want %q", realLong, wantLong)
	}
	if _, err := eng.ResolveAndCheckRead(ws, viaJunctionLong); !IsApprovalRequired(err) {
		t.Fatalf("expected StrictWorkspace APPROVAL_REQUIRED on long junction read, got: %v", err)
	}
}

// createRawWindowsMountPoint creates a real NTFS IO_REPARSE_TAG_MOUNT_POINT reparse point directly via
// FSCTL_SET_REPARSE_POINT (no admin required), enabling tests with Volume GUID and \??\GLOBALROOT targets
// that cmd.exe's `mklink /J` CLI rejects before invoking the kernel.
func createRawWindowsMountPoint(t *testing.T, linkPath, substituteTarget string) {
	t.Helper()
	if err := os.Mkdir(linkPath, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", linkPath, err)
	}
	const (
		fileFlagOpenReparsePoint = 0x00200000
		fsctlSetReparsePoint     = 0x000900A4
		ioReparseTagMountPoint   = 0xA0000003
	)
	ptr, err := syscall.UTF16PtrFromString(linkPath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%s): %v", linkPath, err)
	}
	h, err := syscall.CreateFile(
		ptr,
		syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		winFileFlagBackupSemantics|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(%s): %v", linkPath, err)
	}
	defer syscall.CloseHandle(h)

	subU16 := utf16.Encode([]rune(substituteTarget))
	printTarget := strings.TrimPrefix(substituteTarget, `\??\`)
	printU16 := utf16.Encode([]rune(printTarget))
	subBytes := len(subU16) * 2
	printBytes := len(printU16) * 2
	reparseDataLen := 8 + subBytes + 2 + printBytes + 2
	buf := make([]byte, 8+reparseDataLen)

	binary.LittleEndian.PutUint32(buf[0:4], ioReparseTagMountPoint)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(reparseDataLen))
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint16(buf[8:10], 0)
	binary.LittleEndian.PutUint16(buf[10:12], uint16(subBytes))
	binary.LittleEndian.PutUint16(buf[12:14], uint16(subBytes+2))
	binary.LittleEndian.PutUint16(buf[14:16], uint16(printBytes))

	off := 16
	for _, u := range subU16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}
	off += 2 // NUL terminator
	for _, u := range printU16 {
		binary.LittleEndian.PutUint16(buf[off:off+2], u)
		off += 2
	}

	var returned uint32
	if err := syscall.DeviceIoControl(
		h,
		fsctlSetReparsePoint,
		&buf[0],
		uint32(len(buf)),
		nil,
		0,
		&returned,
		nil,
	); err != nil {
		t.Fatalf("FSCTL_SET_REPARSE_POINT(%s -> %s): %v", linkPath, substituteTarget, err)
	}
}
