//go:build windows

package tasks

import (
	"context"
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
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run()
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
		Command: `$c = Start-Process ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; Write-Output ("CHILD_PID=" + $c.Id); Start-Sleep -Seconds 30`,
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
		WaitMs: 8000,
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
	t.Cleanup(func() { forceKillTaskPIDForTest(childPID) })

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
	wait := 8000
	res, err := mgr.Start(context.Background(), pol, StartRequest{
		Command: `$c = Start-Process ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; Write-Output ("ORPHAN_PID=" + $c.Id)`,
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
	t.Cleanup(func() { forceKillTaskPIDForTest(orphanPID) })

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && isTaskProcessAliveWindows(orphanPID) {
		time.Sleep(25 * time.Millisecond)
	}
	if isTaskProcessAliveWindows(orphanPID) {
		t.Fatalf("expected orphan ping.exe (PID %d) spawned by pwsh to be reaped on normal task exit", orphanPID)
	}
}
