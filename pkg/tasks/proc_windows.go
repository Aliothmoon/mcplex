//go:build windows

package tasks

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
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW          = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject   = kernel32.NewProc("SetInformationJobObject")
	procQueryInformationJobObj    = kernel32.NewProc("QueryInformationJobObject")
	procAssignProcessToJobObj     = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject        = kernel32.NewProc("TerminateJobObject")
	procOpenProcess               = kernel32.NewProc("OpenProcess")
	procTerminateProcess          = kernel32.NewProc("TerminateProcess")
	procQueryFullProcessImageW    = kernel32.NewProc("QueryFullProcessImageNameW")
	ntdll                         = syscall.NewLazyDLL("ntdll.dll")
	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
)

const (
	jobObjectBasicProcessIdList       = 3
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitBreakawayOK         = 0x00000800
	jobObjectLimitKillOnJobClose      = 0x00002000
	processTerminate                  = 0x0001
	processSetQuota                   = 0x0100
	processQueryLimitedInformation    = 0x1000
	taskProcessBasicInformationClass  = 0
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

type taskJobProcessIdListHeader struct {
	NumberOfAssignedProcesses uint32
	NumberOfProcessIdsInList  uint32
}

type taskProcSnapshotEntry struct {
	pid     uint32
	ppid    uint32
	exeBase string
}

type taskProcessBasicInformation struct {
	ExitStatus                   int32
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 int32
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
}

func queryTaskHandleParentPID(ph syscall.Handle) (uint32, bool) {
	if ph == 0 || procNtQueryInformationProcess.Find() != nil {
		return 0, false
	}
	var pbi taskProcessBasicInformation
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(ph),
		taskProcessBasicInformationClass,
		uintptr(unsafe.Pointer(&pbi)),
		uintptr(unsafe.Sizeof(pbi)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if uint32(status) != 0 {
		return 0, false
	}
	return uint32(pbi.InheritedFromUniqueProcessId), true
}

var sharedTaskHostDaemons = map[string]bool{
	"adb.exe":      true,
	"sccache.exe":  true,
	"mspdbsrv.exe": true,
}

// procHandle guards the Win32 Job HANDLE and root PID pin lifecycle with a mutex so
// Kill (TerminateJobObject) and Close (CloseHandle) are strictly mutually exclusive and
// Close is idempotent, preventing TerminateJobObject from ever racing against a closed/recycled OS handle.
type procHandle struct {
	mu         sync.Mutex
	job        syscall.Handle
	rootPID    int
	rootHandle syscall.Handle
	rootRefs   int // 1 while open (if rootHandle != 0), +1 per in-flight killTaskProcessTree
	rootStart  uint64
	killed     bool
	closed     bool
}

func configureTaskCmd(cmd *exec.Cmd) {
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
			if ph, created := pinTaskProcessAndQueryStart(pid, 0); ph != 0 {
				defer syscall.CloseHandle(ph)
				if created > 0 {
					reapTaskDescendants(pid, created, true)
				}
				killWindowsTree(pid)
			}
			return cmd.Process.Kill()
		}
		cmd.WaitDelay = 500 * time.Millisecond
	}
}

// attachProcessHandle binds a started child process to a Windows Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK and pins its root PID +
// kernel creation time so broken-away MSIX descendants can also be reaped safely on kill or exit.
func attachProcessHandle(cmd *exec.Cmd) *procHandle {
	h := &procHandle{}
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return h
	}
	pid := cmd.Process.Pid
	fallbackStart := taskCurrentFiletimeSlack(100 * time.Millisecond)
	rh, created := pinTaskProcessAndQueryStart(pid, fallbackStart)
	h.rootPID = pid
	h.rootHandle = rh
	if rh != 0 {
		h.rootRefs = 1
	}
	h.rootStart = created

	job, _, _ := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return h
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
		return h
	}
	ph, _, _ := procOpenProcess.Call(processSetQuota|processTerminate, 0, uintptr(pid))
	if ph == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return h
	}
	defer syscall.CloseHandle(syscall.Handle(ph))

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return h
	}
	assigned, _, _ := procAssignProcessToJobObj.Call(job, ph)
	if assigned == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return h
	}
	h.job = syscall.Handle(job)
	return h
}

// acquireRootForKill marks the handle as killed and retains a reference on rootHandle so a
// concurrent Close() from reapTask cannot close rootHandle (allowing Windows PID reuse) while
// killTaskProcessTree is still reaping descendants. Returns active=false if already closed.
func (h *procHandle) acquireRootForKill() (pid int, created uint64, pinned bool, active bool, release func()) {
	if h == nil {
		return 0, 0, false, false, nil
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, 0, false, false, nil
	}
	h.killed = true
	pid = h.rootPID
	created = h.rootStart
	pinned = h.rootHandle != 0
	if pinned {
		h.rootRefs++
	}
	h.mu.Unlock()

	if !pinned {
		return pid, created, false, true, func() {}
	}
	var once sync.Once
	return pid, created, true, true, func() {
		once.Do(h.releaseRootRef)
	}
}

func (h *procHandle) releaseRootRef() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.rootRefs > 0 {
		h.rootRefs--
	}
	var toClose syscall.Handle
	if h.rootRefs == 0 && h.rootHandle != 0 {
		toClose = h.rootHandle
		h.rootHandle = 0
	}
	h.mu.Unlock()
	if toClose != 0 {
		_ = syscall.CloseHandle(toClose)
	}
}

// Kill terminates all processes in the Win32 Job Object if still open.
func (h *procHandle) Kill() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.killed = true
	if h.closed || h.job == 0 {
		return
	}
	_, _, _ = procTerminateJobObject.Call(uintptr(h.job), 1)
}

// Close releases the Win32 Job Object handle idempotently, preserving shared host daemons (`adb.exe`, etc.)
// if the task exited normally without Kill(), and reaps any broken-away non-daemon descendants
// while rootHandle remains pinned.
func (h *procHandle) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	job := h.job
	wasKilled := h.killed
	rootPID := h.rootPID
	rootStart := h.rootStart
	pinned := h.rootHandle != 0
	h.job = 0
	h.mu.Unlock()

	if pinned {
		defer h.releaseRootRef()
	}

	if job != 0 {
		if wasKilled {
			_ = syscall.CloseHandle(job)
		} else {
			finishTaskJobPreservingHostDaemons(job)
		}
	}
	if pinned && rootPID > 0 && rootStart > 0 {
		reapTaskDescendants(rootPID, rootStart, true)
	}
}

func queryTaskJobProcessIDs(job syscall.Handle) ([]uintptr, bool) {
	capacity := 256
	const maxCapacity = 65536
	ptrSize := int(unsafe.Sizeof(uintptr(0)))
	hdrSize := int(unsafe.Sizeof(taskJobProcessIdListHeader{}))

	for attempt := 0; attempt < 4; attempt++ {
		byteLen := hdrSize + capacity*ptrSize
		words := make([]uint64, (byteLen+7)/8)
		var retLen uint32
		ok, _, callErr := procQueryInformationJobObj.Call(
			uintptr(job),
			jobObjectBasicProcessIdList,
			uintptr(unsafe.Pointer(&words[0])),
			uintptr(len(words)*8),
			uintptr(unsafe.Pointer(&retLen)),
		)
		hdr := (*taskJobProcessIdListHeader)(unsafe.Pointer(&words[0]))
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

func finishTaskJobPreservingHostDaemons(job syscall.Handle) {
	pids, ok := queryTaskJobProcessIDs(job)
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
		exeBase := queryTaskProcessBaseNameLower(syscall.Handle(ph))
		if sharedTaskHostDaemons[exeBase] {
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
	for _, ph := range nonDaemonHandles {
		_, _, _ = procTerminateProcess.Call(uintptr(ph), 1)
	}
	waitTaskHandlesBounded(nonDaemonHandles, 500*time.Millisecond)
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

func (h *procHandle) release() {
	h.Close()
}

func killTaskProcessTree(cmd *exec.Cmd, h *procHandle) {
	if h != nil {
		pid, created, pinned, active, release := h.acquireRootForKill()
		if !active {
			// Handle already closed (process waited and cleaned up); bail out to avoid acting on a recycled PID.
			return
		}
		defer release()

		// Reap broken-away descendants and run taskkill /T while root PID is pinned and alive,
		// BEFORE TerminateJobObject terminates the root process.
		if pinned && pid > 0 {
			if created > 0 {
				reapTaskDescendants(pid, created, true)
			}
			killWindowsTree(pid)
		}
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		h.Kill()
		if pinned && pid > 0 && created > 0 {
			reapTaskDescendants(pid, created, true)
		}
		return
	}

	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if ph, created := pinTaskProcessAndQueryStart(pid, 0); ph != 0 {
		defer syscall.CloseHandle(ph)
		if created > 0 {
			reapTaskDescendants(pid, created, true)
		}
		killWindowsTree(pid)
		_ = cmd.Process.Kill()
		if created > 0 {
			reapTaskDescendants(pid, created, true)
		}
		return
	}
	_ = cmd.Process.Kill()
}

func taskFiletimeToUint64(ft syscall.Filetime) uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

func taskCurrentFiletimeSlack(slack time.Duration) uint64 {
	return taskFiletimeToUint64(syscall.NsecToFiletime(time.Now().Add(-slack).UnixNano()))
}

func queryTaskHandleCreationTime(ph syscall.Handle) (uint64, bool) {
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(ph, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return taskFiletimeToUint64(creation), true
}

func queryTaskProcessCreationTimeByPID(pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	ph, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if ph == 0 {
		return 0, false
	}
	defer syscall.CloseHandle(syscall.Handle(ph))
	return queryTaskHandleCreationTime(syscall.Handle(ph))
}

func pinTaskProcessAndQueryStart(pid int, fallbackStart uint64) (syscall.Handle, uint64) {
	if pid <= 0 {
		return 0, 0
	}
	ph, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if ph == 0 {
		return 0, 0
	}
	if ct, ok := queryTaskHandleCreationTime(syscall.Handle(ph)); ok && ct > 0 {
		return syscall.Handle(ph), ct
	}
	return syscall.Handle(ph), fallbackStart
}

func queryTaskProcessBaseNameLower(ph syscall.Handle) string {
	var buf [1024]uint16
	sz := uint32(len(buf))
	qok, _, _ := procQueryFullProcessImageW.Call(uintptr(ph), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if qok == 0 || sz == 0 {
		return ""
	}
	return strings.ToLower(filepath.Base(syscall.UTF16ToString(buf[:sz])))
}

func waitTaskHandlesBounded(handles []syscall.Handle, budget time.Duration) {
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

func reapTaskDescendants(rootPID int, rootStart uint64, preserveDaemons bool) {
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
		byPPID := make(map[uint32][]taskProcSnapshotEntry)
		var entry syscall.ProcessEntry32
		entry.Size = uint32(unsafe.Sizeof(entry))
		for eErr := syscall.Process32First(snap, &entry); eErr == nil; eErr = syscall.Process32Next(snap, &entry) {
			if entry.ProcessID == 0 || entry.ProcessID == selfPID {
				continue
			}
			byPPID[entry.ParentProcessID] = append(byPPID[entry.ParentProcessID], taskProcSnapshotEntry{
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
				if preserveDaemons && sharedTaskHostDaemons[child.exeBase] {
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
						actualPPID, ppidOK := queryTaskHandleParentPID(qph)
						childStart, startOK := queryTaskHandleCreationTime(qph)
						exeBase := queryTaskProcessBaseNameLower(qph)
						if exeBase == "" {
							exeBase = child.exeBase
						}
						if preserveDaemons && sharedTaskHostDaemons[exeBase] {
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
				actualPPID, ppidOK := queryTaskHandleParentPID(ph)
				childStart, startOK := queryTaskHandleCreationTime(ph)
				if !ppidOK || actualPPID != ppid || !startOK || childStart < parentStart {
					_ = syscall.CloseHandle(ph)
					visited[child.pid] = true
					if ppidOK && actualPPID != ppid && startOK && childStart >= parentStart && len(byPPID[child.pid]) > 0 {
						passParentStart[child.pid] = parentStart
						queue = append(queue, child.pid)
					}
					continue
				}
				exeBase := queryTaskProcessBaseNameLower(ph)
				if exeBase == "" {
					exeBase = child.exeBase
				}
				if preserveDaemons && sharedTaskHostDaemons[exeBase] {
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
		waitTaskHandlesBounded(toKill, 500*time.Millisecond)
	}
}

func killWindowsTree(pid int) {
	if pid <= 0 {
		return
	}
	tk := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid))
	tk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = tk.Run()
}
