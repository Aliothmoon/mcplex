//go:build windows

package capabilities

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func isProcessAliveWindows(pid int) bool {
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

func forceKillPIDForTest(pid int) {
	if pid <= 0 {
		return
	}
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run()
}

func TestWindowsTimeoutReapsPwshChildAndGrandchildTree(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh not installed on this Windows host")
	}

	ws := t.TempDir()
	pol := policy.NewEngineWithOptions(ws, policy.Options{StrictWorkspace: true})
	binder := &ShellGitBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code: `
			const inner = "$g = Start-Process ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; Write-Output ('CHILD=' + $PID + ' GRANDCHILD=' + $g.Id); Start-Sleep -Seconds 30";
			const cmd = "powershell.exe -NoLogo -NoProfile -NonInteractive -Command @'\n" + inner + "\n'@";
			const r = await sh.exec(cmd, { shell: "pwsh", timeoutMs: 2500 });
			return { ok: r.ok, timedOut: r.timedOut, output: r.output };
		`,
		Cwd:     ws,
		Timeout: 15 * time.Second,
	}, binder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m, _ := res.Value.(map[string]any)
	if m["timedOut"] != true {
		t.Fatalf("expected timedOut=true, got: %+v", m)
	}
	out := fmt.Sprint(m["output"])
	re := regexp.MustCompile(`CHILD=(\d+)\s+GRANDCHILD=(\d+)`)
	match := re.FindStringSubmatch(out)
	if len(match) != 3 {
		t.Fatalf("expected CHILD and GRANDCHILD PIDs in partial output, got: %q", out)
	}
	childPID, _ := strconv.Atoi(match[1])
	grandchildPID, _ := strconv.Atoi(match[2])
	t.Cleanup(func() {
		forceKillPIDForTest(grandchildPID)
		forceKillPIDForTest(childPID)
	})

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && (isProcessAliveWindows(childPID) || isProcessAliveWindows(grandchildPID)) {
		time.Sleep(25 * time.Millisecond)
	}
	if isProcessAliveWindows(childPID) {
		t.Fatalf("child powershell.exe (PID %d) survived sh.exec timeout", childPID)
	}
	if isProcessAliveWindows(grandchildPID) {
		t.Fatalf("grandchild ping.exe (PID %d) survived sh.exec timeout", grandchildPID)
	}
}

func TestWindowsNormalExitReapsMultiLevelPwshOrphans(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh not installed on this Windows host")
	}

	ws := t.TempDir()
	pol := policy.NewEngineWithOptions(ws, policy.Options{StrictWorkspace: true})
	binder := &ShellGitBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code: `
			const marker = P.marker;
			const inner = "$g = Start-Process ping.exe -ArgumentList '-n','60','127.0.0.1' -PassThru -WindowStyle Hidden; Set-Content -Path '" + marker + "' -Value ($PID.ToString() + ' ' + $g.Id.ToString()); Start-Sleep -Seconds 30";
			const script = "$c = Start-Process powershell.exe -ArgumentList '-NoLogo','-NoProfile','-NonInteractive','-Command',@'\n" + inner + "\n'@ -PassThru -WindowStyle Hidden; for ($i=0; $i -lt 80; $i++) { if (Test-Path '" + marker + "') { break }; Start-Sleep -Milliseconds 50 }; Get-Content '" + marker + "'";
			const r = await sh.exec(script, { shell: "pwsh", timeoutMs: 10000 });
			return { ok: r.ok, output: r.output };
		`,
		Payloads: map[string]string{"marker": ws + `\pids.txt`},
		Cwd:      ws,
		Timeout:  15 * time.Second,
	}, binder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m, _ := res.Value.(map[string]any)
	fields := strings.Fields(fmt.Sprint(m["output"]))
	if len(fields) < 2 {
		t.Fatalf("expected child and grandchild PIDs in output, got: %+v", m)
	}
	childPID, _ := strconv.Atoi(fields[0])
	grandchildPID, _ := strconv.Atoi(fields[1])
	t.Cleanup(func() {
		forceKillPIDForTest(grandchildPID)
		forceKillPIDForTest(childPID)
	})

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && (isProcessAliveWindows(childPID) || isProcessAliveWindows(grandchildPID)) {
		time.Sleep(25 * time.Millisecond)
	}
	if isProcessAliveWindows(childPID) {
		t.Fatalf("detached child powershell.exe (PID %d) survived normal sh.exec exit", childPID)
	}
	if isProcessAliveWindows(grandchildPID) {
		t.Fatalf("detached grandchild ping.exe (PID %d) survived normal sh.exec exit", grandchildPID)
	}
}

func TestWindowsReapDescendantsCreationTimeGuardAndQueryJobPIDs(t *testing.T) {
	cmd := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ping.exe: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// 1. Verify dynamic queryJobProcessIDs finds the assigned PID cleanly.
	job := attachJobObject(pid)
	if job == 0 {
		t.Fatal("attachJobObject returned 0")
	}
	pids, complete := queryJobProcessIDs(syscall.Handle(job))
	if !complete {
		t.Fatalf("expected complete=true from queryJobProcessIDs, got pids=%v", pids)
	}
	found := false
	for _, p := range pids {
		if int(p) == pid {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected PID %d in queryJobProcessIDs result %v", pid, pids)
	}

	// Disarm KILL_ON_JOB_CLOSE before closing so we can also test creation-time guard on the same child.
	var disarm jobObjectExtendedLimitInformationStruct
	disarm.BasicLimitInformation.LimitFlags = jobObjectLimitBreakawayOK
	_, _, _ = procSetInformationJobObject.Call(
		job,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&disarm)),
		unsafe.Sizeof(disarm),
	)
	_ = syscall.CloseHandle(syscall.Handle(job))

	// 2. Verify creation-time guard refuses to kill a child older than rootStart (PID-reuse protection).
	childStart, ok := queryProcessCreationTimeByPID(pid)
	if !ok || childStart == 0 {
		t.Fatalf("queryProcessCreationTimeByPID(%d) failed", pid)
	}
	futureStart := childStart + uint64(60*time.Second/100) // +60s in 100ns FILETIME ticks
	reapDescendantsWindows(syscall.Getpid(), futureStart, true)
	if !isProcessAliveWindows(pid) {
		t.Fatalf("expected creation-time guard to spare child PID %d created before futureStart", pid)
	}
}
