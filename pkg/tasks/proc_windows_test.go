//go:build windows

package tasks

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
)

func isTaskProcessAliveWindows(pid int) bool {
	if pid <= 0 {
		return false
	}
	ph, _, _ := procOpenProcess.Call(processQueryLimitedInformation|syscall.SYNCHRONIZE, 0, uintptr(pid))
	if ph == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(ph))
	ev, err := syscall.WaitForSingleObject(syscall.Handle(ph), 0)
	return err == nil && ev == syscall.WAIT_TIMEOUT
}

func forceKillTaskPIDForTest(pid int) {
	if pid <= 0 {
		return
	}
	tk := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))
	tk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = tk.Run()
}

func TestTasksKillReapsPwshChildTree(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh not installed on this Windows host")
	}

	dir := t.TempDir()
	mgr := NewManager(dir)
	defer mgr.Close()

	pol := policy.NewEngineWithOptions(dir, policy.Options{StrictWorkspace: true})
	wait0 := 100
	startRes, err := mgr.Start(context.Background(), pol, StartRequest{
		Command: `$c = Start-Process ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -NoNewWindow; Write-Output ("CHILD_PID=" + $c.Id); Start-Sleep -Seconds 30`,
		Cwd:     dir,
		Shell:   "pwsh",
		Daemon:  true,
		WaitMs:  &wait0,
		Name:    "pwsh-tree",
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	waitRes, err := mgr.Manage(context.Background(), ManageRequest{
		Action: "wait",
		TaskID: startRes.TaskID,
		Expect: `CHILD_PID=\d+`,
		WaitMs: 15000,
	})
	if err != nil {
		t.Fatalf("wait failed: %v", err)
	}
	if !waitRes.Matched {
		t.Fatalf("expected CHILD_PID match, got: %+v", waitRes)
	}
	re := regexp.MustCompile(`CHILD_PID=(\d+)`)
	m := re.FindStringSubmatch(waitRes.MatchLine)
	if len(m) != 2 {
		t.Fatalf("failed parsing CHILD_PID from %q", waitRes.MatchLine)
	}
	childPID, _ := strconv.Atoi(m[1])
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		forceKillTaskPIDForTest(childPID)
	})

	killRes, err := mgr.Manage(context.Background(), ManageRequest{
		Action: "kill",
		TaskID: startRes.TaskID,
	})
	if err != nil {
		t.Fatalf("kill failed: %v", err)
	}
	if killRes.Task == nil || killRes.Task.Status != StatusKilled {
		t.Fatalf("expected StatusKilled, got: %+v", killRes)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && isTaskProcessAliveWindows(childPID) {
		time.Sleep(25 * time.Millisecond)
	}
	if isTaskProcessAliveWindows(childPID) {
		t.Fatalf("expected child ping.exe (PID %d) spawned by pwsh to be killed on task kill", childPID)
	}
}

func TestTasksNormalExitReapsPwshOrphan(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh not installed on this Windows host")
	}

	dir := t.TempDir()
	mgr := NewManager(dir)
	defer mgr.Close()

	pol := policy.NewEngineWithOptions(dir, policy.Options{StrictWorkspace: true})
	wait := 15000
	res, err := mgr.Start(context.Background(), pol, StartRequest{
		Command: `$c = Start-Process ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -NoNewWindow; Write-Output ("ORPHAN_PID=" + $c.Id)`,
		Cwd:     dir,
		Shell:   "pwsh",
		WaitMs:  &wait,
		Name:    "pwsh-orphan",
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if res.Status != StatusCompleted {
		t.Fatalf("expected StatusCompleted, got %s (out=%q)", res.Status, res.Output)
	}
	re := regexp.MustCompile(`ORPHAN_PID=(\d+)`)
	m := re.FindStringSubmatch(res.Output)
	if len(m) != 2 {
		t.Fatalf("failed parsing ORPHAN_PID from %q", res.Output)
	}
	orphanPID, _ := strconv.Atoi(m[1])
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		forceKillTaskPIDForTest(orphanPID)
	})

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && isTaskProcessAliveWindows(orphanPID) {
		time.Sleep(25 * time.Millisecond)
	}
	if isTaskProcessAliveWindows(orphanPID) {
		t.Fatalf("expected orphan ping.exe (PID %d) spawned by pwsh to be reaped on normal task exit", orphanPID)
	}
}

func TestTaskProcHandlePinRetainedAcrossConcurrentCloseAndBailAfterClose(t *testing.T) {
	cmd := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ping.exe: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	h := attachProcessHandle(cmd)
	pid, created, pinned, active, release := h.acquireRootForKill()
	if !active || !pinned || pid != cmd.Process.Pid || created == 0 {
		t.Fatalf("unexpected acquireRootForKill result: pid=%d created=%d pinned=%v active=%v", pid, created, pinned, active)
	}

	// Simulate reapTask calling h.Close() mid-kill while killTaskProcessTree still holds the pin.
	h.Close()

	h.mu.Lock()
	stillClosed := h.closed
	stillRefs := h.rootRefs
	stillHandle := h.rootHandle
	h.mu.Unlock()
	if !stillClosed || stillRefs != 1 || stillHandle == 0 {
		t.Fatalf("expected rootHandle retained while kill holds ref: closed=%v refs=%d handle=%v", stillClosed, stillRefs, stillHandle)
	}
	if _, ok := queryTaskHandleCreationTime(stillHandle); !ok {
		t.Fatal("expected retained rootHandle to remain valid after concurrent Close()")
	}

	// Subsequent acquireRootForKill must bail early once h.closed is true.
	if _, _, _, activeAfter, _ := h.acquireRootForKill(); activeAfter {
		t.Fatal("expected acquireRootForKill to return active=false after Close()")
	}

	// Releasing the kill ref must close rootHandle cleanly and be idempotent.
	release()
	release()

	h.mu.Lock()
	finalRefs := h.rootRefs
	finalHandle := h.rootHandle
	h.mu.Unlock()
	if finalRefs != 0 || finalHandle != 0 {
		t.Fatalf("expected rootHandle closed after final release: refs=%d handle=%v", finalRefs, finalHandle)
	}
}

func TestTaskNtQueryParentPIDAndUnpinnedFallback(t *testing.T) {
	cmd := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ping.exe: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	ph, created := pinTaskProcessAndQueryStart(cmd.Process.Pid, 0)
	if ph == 0 || created == 0 {
		t.Fatalf("pinTaskProcessAndQueryStart(%d) failed: ph=%v created=%d", cmd.Process.Pid, ph, created)
	}
	defer syscall.CloseHandle(ph)

	ppid, ok := queryTaskHandleParentPID(ph)
	if !ok {
		t.Fatal("queryTaskHandleParentPID failed on live child handle")
	}
	if want := uint32(os.Getpid()); ppid != want {
		t.Fatalf("expected parent PID %d, got %d", want, ppid)
	}

	if unpinned, unpinnedStart := pinTaskProcessAndQueryStart(0x7ffffffc, 12345); unpinned != 0 || unpinnedStart != 0 {
		if unpinned != 0 {
			_ = syscall.CloseHandle(unpinned)
		}
		t.Fatalf("expected (0, 0) for nonexistent PID, got (%v, %d)", unpinned, unpinnedStart)
	}
}
