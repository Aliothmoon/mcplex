//go:build windows

package capabilities

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	capKernel32                   = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW          = capKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject   = capKernel32.NewProc("SetInformationJobObject")
	procQueryInformationJobObj    = capKernel32.NewProc("QueryInformationJobObject")
	procAssignProcessToJobObj     = capKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject        = capKernel32.NewProc("TerminateJobObject")
	procOpenProcess               = capKernel32.NewProc("OpenProcess")
	procTerminateProcess          = capKernel32.NewProc("TerminateProcess")
	procQueryFullProcessImageW    = capKernel32.NewProc("QueryFullProcessImageNameW")
	capNtdll                      = syscall.NewLazyDLL("ntdll.dll")
	procNtQueryInformationProcess = capNtdll.NewProc("NtQueryInformationProcess")
)

const (
	jobObjectBasicProcessIdList       = 3
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitBreakawayOK         = 0x00000800
	jobObjectLimitKillOnJobClose      = 0x00002000
	processTerminate                  = 0x0001
	processSetQuota                   = 0x0100
	processQueryLimitedInformation    = 0x1000
	processBasicInformationClass      = 0
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformationStruct struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type jobProcessIdListHeader struct {
	NumberOfAssignedProcesses uint32
	NumberOfProcessIdsInList  uint32
}

type procSnapshotEntry struct {
	pid     uint32
	ppid    uint32
	exeBase string
}

type processBasicInformation struct {
	ExitStatus                   int32
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 int32
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
}

func queryHandleParentPID(ph syscall.Handle) (uint32, bool) {
	if ph == 0 || procNtQueryInformationProcess.Find() != nil {
		return 0, false
	}
	var pbi processBasicInformation
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(ph),
		processBasicInformationClass,
		uintptr(unsafe.Pointer(&pbi)),
		uintptr(unsafe.Sizeof(pbi)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if uint32(status) != 0 {
		return 0, false
	}
	return uint32(pbi.InheritedFromUniqueProcessId), true
}

// sharedHostDaemons lists machine-wide tool daemons (like Android `adb.exe` server, `sccache.exe`,
// and MSVC `mspdbsrv.exe`) that tools auto-spawn lazily via DETACHED_PROCESS without CREATE_BREAKAWAY_FROM_JOB.
// When a command exits normally (not timed out or canceled), preserving these daemons prevents `sh.run`/`sh.exec`
// from killing the machine's active ADB server or compiler cache while still terminating all other orphan children.
var sharedHostDaemons = map[string]bool{
	"adb.exe":      true,
	"sccache.exe":  true,
	"mspdbsrv.exe": true,
}

func setSysProcAttrHide(cmd *exec.Cmd) {
	configureManagedCmd(cmd)
}

func configureManagedCmd(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	// Preserve any existing SysProcAttr.CmdLine (e.g. raw command line for cmd.exe).
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			pid := cmd.Process.Pid
			if ph, created := pinProcessAndQueryStart(pid, 0); ph != 0 {
				defer syscall.CloseHandle(ph)
				if created > 0 {
					reapDescendantsWindows(pid, created, true)
				}
				killProcessTreeWindows(pid)
			}
			return cmd.Process.Kill()
		}
		// Force-close inherited stdout/stderr pipes if any grandchild process still holds handles
		// after process-tree termination so cmd.Run() / cmd.Wait() NEVER blocks forever.
		cmd.WaitDelay = 500 * time.Millisecond
	}
}

// runManagedCmd executes cmd inside a Windows Job Object (KILL_ON_JOB_CLOSE | BREAKAWAY_OK)
// combined with CreateToolhelp32Snapshot descendant reaping to handle MSIX/Store apps
// (such as WindowsApps\pwsh.exe) whose children silently break out of nested Job Objects.
// On timeout or cancellation, descendants and taskkill /T run BEFORE TerminateJobObject so
// broken-away child trees are reaped while the root PID is still alive.
// On normal completion, stray child/grandchild processes (both inside and broken away from the Job)
// are terminated while shared host daemons (`adb.exe`, `sccache.exe`, `mspdbsrv.exe`) are preserved.
func runManagedCmd(cmd *exec.Cmd) error {
	var jobMu sync.Mutex
	var jobHandle syscall.Handle
	var rootHandle syscall.Handle
	var rootPID int
	var rootStart uint64
	jobClosed := false
	canceled := false

	beforeStart := currentFiletimeSlack(100 * time.Millisecond)

	origCancel := cmd.Cancel
	if origCancel != nil {
		cmd.Cancel = func() error {
			jobMu.Lock()
			canceled = true
			pid := rootPID
			created := rootStart
			hasPin := rootHandle != 0
			jobMu.Unlock()

			if !hasPin {
				if pid <= 0 && cmd.Process != nil {
					pid = cmd.Process.Pid
				}
				if pid > 0 {
					var localPin syscall.Handle
					localPin, created = pinProcessAndQueryStart(pid, beforeStart)
					if localPin != 0 {
						hasPin = true
						defer syscall.CloseHandle(localPin)
					}
				}
			}

			// Walk and kill broken-away descendants + run taskkill /T while root PID is pinned and alive,
			// BEFORE TerminateJobObject kills the root PID.
			if hasPin && pid > 0 && created > 0 {
				reapDescendantsWindows(pid, created, true)
			}
			cancelErr := origCancel()

			// Sweep any remaining Job Object members under jobMu so TerminateJobObject never races CloseHandle.
			jobMu.Lock()
			if !jobClosed && jobHandle != 0 {
				_, _, _ = procTerminateJobObject.Call(uintptr(jobHandle), 1)
			}
			jobMu.Unlock()

			// Final sweep for any broken-away child spawned right before root exited.
			if hasPin && pid > 0 && created > 0 {
				reapDescendantsWindows(pid, created, true)
			}
			return cancelErr
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	pid := cmd.Process.Pid
	rh, created := pinProcessAndQueryStart(pid, beforeStart)
	job := attachJobObject(pid)

	jobMu.Lock()
	rootPID = pid
	rootHandle = rh
	rootStart = created
	if job != 0 {
		jobHandle = syscall.Handle(job)
	}
	alreadyCanceled := canceled
	jobMu.Unlock()

	defer func() {
		jobMu.Lock()
		if jobClosed {
			jobMu.Unlock()
			return
		}
		jobClosed = true
		h := jobHandle
		wasCanceled := canceled
		p := rootPID
		cs := rootStart
		pinned := rootHandle
		jobHandle = 0
		rootHandle = 0
		jobMu.Unlock()

		// Keep rootHandle open until after descendant reaping completes so Windows cannot reuse rootPID.
		if pinned != 0 {
			defer syscall.CloseHandle(pinned)
		}

		if wasCanceled {
			if pinned != 0 && p > 0 && cs > 0 {
				reapDescendantsWindows(p, cs, true)
			}
			if h != 0 {
				_, _, _ = procTerminateJobObject.Call(uintptr(h), 1)
				_ = syscall.CloseHandle(h)
			}
			if pinned != 0 && p > 0 && cs > 0 {
				reapDescendantsWindows(p, cs, true)
			}
			return
		}

		if h != 0 {
			finishJobPreservingHostDaemons(h)
		}
		if pinned != 0 && p > 0 && cs > 0 {
			reapDescendantsWindows(p, cs, true)
		}
	}()

	if alreadyCanceled {
		if rh != 0 && pid > 0 {
			if created > 0 {
				reapDescendantsWindows(pid, created, true)
			}
			killProcessTreeWindows(pid)
		}
		_ = cmd.Process.Kill()
		jobMu.Lock()
		if !jobClosed && jobHandle != 0 {
			_, _, _ = procTerminateJobObject.Call(uintptr(jobHandle), 1)
		}
		jobMu.Unlock()
		if rh != 0 && pid > 0 && created > 0 {
			reapDescendantsWindows(pid, created, true)
		}
	}

	return cmd.Wait()
}

func attachJobObject(pid int) uintptr {
	if pid <= 0 {
		return 0
	}
	job, _, _ := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return 0
	}
	var info jobObjectExtendedLimitInformationStruct
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose | jobObjectLimitBreakawayOK
	ok, _, _ := procSetInformationJobObject.Call(
		job,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if ok == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return 0
	}
	ph, _, _ := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if ph == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return 0
	}
	defer syscall.CloseHandle(syscall.Handle(ph))

	assigned, _, _ := procAssignProcessToJobObj.Call(job, ph)
	if assigned == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return 0
	}
	return job
}

func queryJobProcessIDs(job syscall.Handle) ([]uintptr, bool) {
	capacity := 256
	const maxCapacity = 65536
	ptrSize := int(unsafe.Sizeof(uintptr(0)))
	hdrSize := int(unsafe.Sizeof(jobProcessIdListHeader{}))

	for attempt := 0; attempt < 4; attempt++ {
		byteLen := hdrSize + capacity*ptrSize
		// Allocate uint64 backing storage so the buffer is 8-byte aligned on all Windows architectures.
		words := make([]uint64, (byteLen+7)/8)
		var retLen uint32
		ok, _, callErr := procQueryInformationJobObj.Call(
			uintptr(job),
			jobObjectBasicProcessIdList,
			uintptr(unsafe.Pointer(&words[0])),
			uintptr(len(words)*8),
			uintptr(unsafe.Pointer(&retLen)),
		)
		hdr := (*jobProcessIdListHeader)(unsafe.Pointer(&words[0]))
		count := int(hdr.NumberOfProcessIdsInList)
		maxEntries := (len(words)*8 - hdrSize) / ptrSize
		if count > maxEntries {
			count = maxEntries
		}

		if ok == 0 && callErr == syscall.ERROR_MORE_DATA && capacity < maxCapacity && attempt < 3 {
			needed := int(hdr.NumberOfAssignedProcesses)
			if needed > capacity {
				capacity = needed + 64
			} else {
				capacity *= 2
			}
			if capacity > maxCapacity {
				capacity = maxCapacity
			}
			continue
		}

		if count <= 0 {
			return nil, ok != 0
		}
		raw := unsafe.Slice((*uintptr)(unsafe.Add(unsafe.Pointer(&words[0]), hdrSize)), count)
		pids := make([]uintptr, count)
		copy(pids, raw)
		return pids, ok != 0
	}
	return nil, false
}

func finishJobPreservingHostDaemons(job syscall.Handle) {
	pids, ok := queryJobProcessIDs(job)
	if !ok && len(pids) == 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
		_ = syscall.CloseHandle(job)
		return
	}
	if len(pids) == 0 {
		_ = syscall.CloseHandle(job)
		return
	}

	hasDaemon := false
	var nonDaemonHandles []syscall.Handle
	for _, pid := range pids {
		if pid == 0 {
			continue
		}
		ph, _, _ := procOpenProcess.Call(processQueryLimitedInformation|processTerminate|syscall.SYNCHRONIZE, 0, pid)
		if ph == 0 {
			continue
		}
		exeBase := queryProcessBaseNameLower(syscall.Handle(ph))
		if sharedHostDaemons[exeBase] {
			hasDaemon = true
			_ = syscall.CloseHandle(syscall.Handle(ph))
		} else {
			nonDaemonHandles = append(nonDaemonHandles, syscall.Handle(ph))
		}
	}

	if !hasDaemon {
		for _, ph := range nonDaemonHandles {
			_ = syscall.CloseHandle(ph)
		}
		_, _, _ = procTerminateJobObject.Call(uintptr(job), 1)
		_ = syscall.CloseHandle(job)
		return
	}

	// Terminate any non-daemon leftover processes individually, then disarm KILL_ON_JOB_CLOSE
	// so closing the job handle leaves the shared host daemon (`adb.exe`, etc.) alive!
	for _, ph := range nonDaemonHandles {
		_, _, _ = procTerminateProcess.Call(uintptr(ph), 1)
	}
	waitHandlesBounded(nonDaemonHandles, 500*time.Millisecond)
	for _, ph := range nonDaemonHandles {
		_ = syscall.CloseHandle(ph)
	}
	var disarm jobObjectExtendedLimitInformationStruct
	disarm.BasicLimitInformation.LimitFlags = jobObjectLimitBreakawayOK
	_, _, _ = procSetInformationJobObject.Call(
		uintptr(job),
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&disarm)),
		unsafe.Sizeof(disarm),
	)
	_ = syscall.CloseHandle(job)
}

func filetimeToUint64(ft syscall.Filetime) uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

func currentFiletimeSlack(slack time.Duration) uint64 {
	return filetimeToUint64(syscall.NsecToFiletime(time.Now().Add(-slack).UnixNano()))
}

func queryHandleCreationTime(ph syscall.Handle) (uint64, bool) {
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(ph, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return filetimeToUint64(creation), true
}

func queryProcessCreationTimeByPID(pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	ph, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if ph == 0 {
		return 0, false
	}
	defer syscall.CloseHandle(syscall.Handle(ph))
	return queryHandleCreationTime(syscall.Handle(ph))
}

func pinProcessAndQueryStart(pid int, fallbackStart uint64) (syscall.Handle, uint64) {
	if pid <= 0 {
		return 0, 0
	}
	ph, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if ph == 0 {
		return 0, 0
	}
	if ct, ok := queryHandleCreationTime(syscall.Handle(ph)); ok && ct > 0 {
		return syscall.Handle(ph), ct
	}
	return syscall.Handle(ph), fallbackStart
}

func waitHandlesBounded(handles []syscall.Handle, budget time.Duration) {
	if len(handles) == 0 {
		return
	}
	deadline := time.Now().Add(budget)
	for _, ph := range handles {
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		ms := uint32(rem.Milliseconds())
		if ms == 0 {
			ms = 1
		}
		_, _ = syscall.WaitForSingleObject(ph, ms)
	}
}

// reapDescendantsWindows walks active Windows processes via CreateToolhelp32Snapshot to find
// and terminate descendants of rootPID (including processes that silently broke out of a Job Object,
// such as children of MSIX WindowsApps\pwsh.exe). Creation-time and NtQueryInformationProcess
// parent-PID checks on each opened handle guard against PID reuse, and sharedHostDaemons
// (and their children) are skipped when preserveDaemons is true.
func reapDescendantsWindows(rootPID int, rootStart uint64, preserveDaemons bool) {
	if rootPID <= 0 || rootStart == 0 {
		return
	}
	selfPID := uint32(os.Getpid())
	rootU32 := uint32(rootPID)
	parentCreation := map[uint32]uint64{rootU32: rootStart}
	visited := map[uint32]bool{rootU32: true, selfPID: true}

	var keptHandles []syscall.Handle
	defer func() {
		for _, ph := range keptHandles {
			_ = syscall.CloseHandle(ph)
		}
	}()

	for pass := 0; pass < 3; pass++ {
		snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			return
		}
		byPPID := make(map[uint32][]procSnapshotEntry)
		var entry syscall.ProcessEntry32
		entry.Size = uint32(unsafe.Sizeof(entry))
		for eErr := syscall.Process32First(snap, &entry); eErr == nil; eErr = syscall.Process32Next(snap, &entry) {
			if entry.ProcessID == 0 || entry.ProcessID == selfPID {
				continue
			}
			byPPID[entry.ParentProcessID] = append(byPPID[entry.ParentProcessID], procSnapshotEntry{
				pid:     entry.ProcessID,
				ppid:    entry.ParentProcessID,
				exeBase: strings.ToLower(syscall.UTF16ToString(entry.ExeFile[:])),
			})
		}
		_ = syscall.CloseHandle(snap)

		passParentStart := make(map[uint32]uint64, len(parentCreation))
		queue := make([]uint32, 0, len(parentCreation))
		for ppid, start := range parentCreation {
			passParentStart[ppid] = start
			queue = append(queue, ppid)
		}

		var toKill []syscall.Handle
		for len(queue) > 0 {
			ppid := queue[0]
			queue = queue[1:]
			parentStart := passParentStart[ppid]

			for _, child := range byPPID[ppid] {
				if visited[child.pid] {
					continue
				}
				if preserveDaemons && sharedHostDaemons[child.exeBase] {
					visited[child.pid] = true
					continue
				}
				phRaw, _, _ := procOpenProcess.Call(
					processQueryLimitedInformation|processTerminate|syscall.SYNCHRONIZE,
					0,
					uintptr(child.pid),
				)
				if phRaw == 0 {
					visited[child.pid] = true
					// Intermediate child may have exited between snapshot and OpenProcess, or denied
					// PROCESS_TERMINATE. Try a read-only handle to verify & pin if still live; otherwise
					// still traverse its snapshot-time grandchildren in this pass so live grandchildren
					// are not leaked (without persisting an unpinned PID into subsequent passes).
					if qphRaw, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(child.pid)); qphRaw != 0 {
						qph := syscall.Handle(qphRaw)
						actualPPID, ppidOK := queryHandleParentPID(qph)
						childStart, startOK := queryHandleCreationTime(qph)
						exeBase := queryProcessBaseNameLower(qph)
						if exeBase == "" {
							exeBase = child.exeBase
						}
						if preserveDaemons && sharedHostDaemons[exeBase] {
							_ = syscall.CloseHandle(qph)
							continue
						}
						if ppidOK && actualPPID == ppid && startOK && childStart >= parentStart {
							keptHandles = append(keptHandles, qph)
							parentCreation[child.pid] = childStart
							passParentStart[child.pid] = childStart
							queue = append(queue, child.pid)
							continue
						}
						_ = syscall.CloseHandle(qph)
						if ppidOK && actualPPID != ppid && startOK && childStart >= parentStart && len(byPPID[child.pid]) > 0 {
							passParentStart[child.pid] = parentStart
							queue = append(queue, child.pid)
						}
						continue
					}
					if len(byPPID[child.pid]) > 0 {
						passParentStart[child.pid] = parentStart
						queue = append(queue, child.pid)
					}
					continue
				}
				ph := syscall.Handle(phRaw)
				actualPPID, ppidOK := queryHandleParentPID(ph)
				childStart, startOK := queryHandleCreationTime(ph)
				if !ppidOK || actualPPID != ppid || !startOK || childStart < parentStart {
					_ = syscall.CloseHandle(ph)
					visited[child.pid] = true
					if ppidOK && actualPPID != ppid && startOK && childStart >= parentStart && len(byPPID[child.pid]) > 0 {
						passParentStart[child.pid] = parentStart
						queue = append(queue, child.pid)
					}
					continue
				}
				exeBase := queryProcessBaseNameLower(ph)
				if exeBase == "" {
					exeBase = child.exeBase
				}
				if preserveDaemons && sharedHostDaemons[exeBase] {
					_ = syscall.CloseHandle(ph)
					visited[child.pid] = true
					continue
				}

				visited[child.pid] = true
				parentCreation[child.pid] = childStart
				passParentStart[child.pid] = childStart
				queue = append(queue, child.pid)
				toKill = append(toKill, ph)
			}
		}

		if len(toKill) == 0 {
			return
		}
		for _, ph := range toKill {
			_, _, _ = procTerminateProcess.Call(uintptr(ph), 1)
			keptHandles = append(keptHandles, ph)
		}
		waitHandlesBounded(toKill, 500*time.Millisecond)
	}
}

func queryProcessBaseNameLower(ph syscall.Handle) string {
	var buf [1024]uint16
	sz := uint32(len(buf))
	ok, _, _ := procQueryFullProcessImageW.Call(
		uintptr(ph),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&sz)),
	)
	if ok == 0 || sz == 0 {
		return ""
	}
	full := syscall.UTF16ToString(buf[:sz])
	return strings.ToLower(filepath.Base(full))
}

func killCmdProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil || cmd.ProcessState != nil {
		return
	}
	pid := cmd.Process.Pid
	if ph, created := pinProcessAndQueryStart(pid, 0); ph != 0 {
		defer syscall.CloseHandle(ph)
		if created > 0 {
			reapDescendantsWindows(pid, created, true)
		}
		killProcessTreeWindows(pid)
		_ = cmd.Process.Kill()
		if created > 0 {
			reapDescendantsWindows(pid, created, true)
		}
		return
	}
	_ = cmd.Process.Kill()
}

func killProcessTreeWindows(pid int) {
	if pid <= 0 {
		return
	}
	tk := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))
	tk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = tk.Run()
}
