//go:build windows

package capabilities

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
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
	tk := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))
	tk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = tk.Run()
}

func TestWindowsTreeHelperProcess(t *testing.T) {
	if os.Getenv("MCPLEX_TEST_TREE_HELPER") != "1" {
		return
	}
	grand := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	grand.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := grand.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "helper start ping failed: %v\n", err)
		os.Exit(2)
	}
	line := fmt.Sprintf("CHILD=%d GRANDCHILD=%d\n", os.Getpid(), grand.Process.Pid)
	if marker := os.Getenv("MCPLEX_TEST_TREE_MARKER"); marker != "" {
		tmp := marker + ".tmp"
		if err := os.WriteFile(tmp, []byte(line), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "helper write tmp marker failed: %v\n", err)
			os.Exit(3)
		}
		if err := os.Rename(tmp, marker); err != nil {
			fmt.Fprintf(os.Stderr, "helper rename marker failed: %v\n", err)
			os.Exit(4)
		}
	} else {
		_, _ = os.Stdout.WriteString(line)
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

func TestWindowsTimeoutReapsPwshChildAndGrandchildTree(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh not installed on this Windows host")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}

	ws := t.TempDir()
	pol := policy.NewEngineWithOptions(ws, policy.Options{StrictWorkspace: true})
	binder := &ShellGitBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code: `
			const exe = P.exe.replace(/'/g, "''");
			const cmd = "$env:MCPLEX_TEST_TREE_HELPER='1'; & '" + exe + "' '-test.run=^TestWindowsTreeHelperProcess$'";
			const r = await sh.exec(cmd, { shell: "pwsh", timeoutMs: 6000 });
			return { ok: r.ok, timedOut: r.timedOut, output: r.output };
		`,
		Payloads: map[string]string{"exe": exe},
		Cwd:      ws,
		Timeout:  25 * time.Second,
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
		if !t.Failed() {
			return
		}
		forceKillPIDForTest(grandchildPID)
		forceKillPIDForTest(childPID)
	})

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && (isProcessAliveWindows(childPID) || isProcessAliveWindows(grandchildPID)) {
		time.Sleep(25 * time.Millisecond)
	}
	if isProcessAliveWindows(childPID) {
		t.Fatalf("child helper (PID %d) survived sh.exec timeout", childPID)
	}
	if isProcessAliveWindows(grandchildPID) {
		t.Fatalf("grandchild ping.exe (PID %d) survived sh.exec timeout", grandchildPID)
	}
}

func TestWindowsNormalExitReapsMultiLevelPwshOrphans(t *testing.T) {
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh not installed on this Windows host")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}

	ws := t.TempDir()
	pol := policy.NewEngineWithOptions(ws, policy.Options{StrictWorkspace: true})
	binder := &ShellGitBinder{Policy: pol}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Code: `
			const exe = P.exe.replace(/'/g, "''");
			const marker = P.marker.replace(/'/g, "''");
			const script = [
				"$env:MCPLEX_TEST_TREE_HELPER = '1'",
				"$env:MCPLEX_TEST_TREE_MARKER = '" + marker + "'",
				"$c = Start-Process -FilePath '" + exe + "' -ArgumentList '-test.run=^TestWindowsTreeHelperProcess$' -PassThru -NoNewWindow",
				"$out = ''",
				"for ($i = 0; $i -lt 200; $i++) {",
				"  if (Test-Path '" + marker + "') {",
				"    $txt = Get-Content -Raw -ErrorAction SilentlyContinue '" + marker + "'",
				"    if ($txt -and $txt.Trim() -match '^CHILD=\\d+\\s+GRANDCHILD=\\d+$') { $out = $txt.Trim(); break }",
				"  }",
				"  Start-Sleep -Milliseconds 50",
				"}",
				"Write-Output $out",
			].join("\n");
			const r = await sh.exec(script, { shell: "pwsh", timeoutMs: 15000 });
			return { ok: r.ok, output: r.output };
		`,
		Payloads: map[string]string{
			"exe":    exe,
			"marker": ws + `\pids.txt`,
		},
		Cwd:     ws,
		Timeout: 25 * time.Second,
	}, binder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m, _ := res.Value.(map[string]any)
	out := fmt.Sprint(m["output"])
	re := regexp.MustCompile(`CHILD=(\d+)\s+GRANDCHILD=(\d+)`)
	match := re.FindStringSubmatch(out)
	if len(match) != 3 {
		t.Fatalf("expected CHILD and GRANDCHILD PIDs in output, got: %+v", m)
	}
	childPID, _ := strconv.Atoi(match[1])
	grandchildPID, _ := strconv.Atoi(match[2])
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		forceKillPIDForTest(grandchildPID)
		forceKillPIDForTest(childPID)
	})

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && (isProcessAliveWindows(childPID) || isProcessAliveWindows(grandchildPID)) {
		time.Sleep(25 * time.Millisecond)
	}
	if isProcessAliveWindows(childPID) {
		t.Fatalf("detached child helper (PID %d) survived normal sh.exec exit", childPID)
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

func TestWindowsNtQueryParentPIDAndKillCmdProcessTreeAlreadyWaited(t *testing.T) {
	// 1. Verify NtQueryInformationProcess(ProcessBasicInformation) returns the exact parent PID.
	live := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	live.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := live.Start(); err != nil {
		t.Fatalf("start ping.exe: %v", err)
	}
	t.Cleanup(func() {
		_ = live.Process.Kill()
		_ = live.Wait()
	})

	ph, created := pinProcessAndQueryStart(live.Process.Pid, 0)
	if ph == 0 || created == 0 {
		t.Fatalf("pinProcessAndQueryStart(%d) failed: ph=%v created=%d", live.Process.Pid, ph, created)
	}
	defer syscall.CloseHandle(ph)

	ppid, ok := queryHandleParentPID(ph)
	if !ok {
		t.Fatal("queryHandleParentPID failed on live child handle")
	}
	if want := uint32(os.Getpid()); ppid != want {
		t.Fatalf("expected parent PID %d, got %d", want, ppid)
	}

	// 2. Verify killCmdProcessTree returns early when cmd.ProcessState != nil (already waited),
	// so it never reaps or kills a recycled PID.
	doneCmd := exec.Command("cmd.exe", "/c", "exit", "0")
	doneCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := doneCmd.Run(); err != nil {
		t.Fatalf("doneCmd.Run failed: %v", err)
	}
	if doneCmd.ProcessState == nil {
		t.Fatal("expected non-nil ProcessState after Run")
	}
	// Simulate PID reuse: attach the live child's Process onto an already-waited Cmd.
	reused := &exec.Cmd{
		Process:      live.Process,
		ProcessState: doneCmd.ProcessState,
	}
	killCmdProcessTree(reused)
	if !isProcessAliveWindows(live.Process.Pid) {
		t.Fatalf("killCmdProcessTree killed live PID %d despite non-nil ProcessState", live.Process.Pid)
	}

	// 3. Verify pinProcessAndQueryStart returns (0, 0) when rootPID cannot be opened.
	if unpinned, unpinnedStart := pinProcessAndQueryStart(0x7ffffffc, 12345); unpinned != 0 || unpinnedStart != 0 {
		if unpinned != 0 {
			_ = syscall.CloseHandle(unpinned)
		}
		t.Fatalf("expected (0, 0) for nonexistent PID, got (%v, %d)", unpinned, unpinnedStart)
	}
}
