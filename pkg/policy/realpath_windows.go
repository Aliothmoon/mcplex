//go:build windows

package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	winFileShareDelete         = 0x00000004
	winFileFlagBackupSemantics = 0x02000000
	maxRealPathDepth           = 16
)

var (
	policyKernel32                = syscall.NewLazyDLL("kernel32.dll")
	procGetFinalPathNameByHandleW = policyKernel32.NewProc("GetFinalPathNameByHandleW")
)

// evalRealPath resolves symlinks AND Windows NTFS directory junctions / mount points
// (IO_REPARSE_TAG_MOUNT_POINT). Under Go 1.23+, junctions report os.ModeIrregular instead of
// os.ModeSymlink and filepath.EvalSymlinks leaves them unresolved; CreateFileW +
// GetFinalPathNameByHandleW resolves both in the kernel.
func evalRealPath(p string) (string, error) {
	return evalRealPathDepth(p, 0)
}

func evalRealPathDepth(p string, depth int) (string, error) {
	if depth > maxRealPathDepth {
		return "", errors.New("too many levels of symbolic links or junctions")
	}
	if resolved, ok := finalPathByHandle(p); ok {
		return filepath.Clean(resolved), nil
	}
	// If opening the target failed (e.g. dangling junction whose target dir does not exist yet),
	// inspect the reparse point via os.Readlink so filepath.EvalSymlinks cannot return an
	// unresolved junction path on Go 1.23+.
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		target, rlErr := os.Readlink(p)
		if rlErr == nil && target != "" {
			if strings.HasPrefix(target, `\??\`) {
				target = `\\?\` + target[4:]
			}
			if cleaned, blocked := normalizeWindowsExtendedPath(target); !blocked && cleaned != "" {
				target = cleaned
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(p), target)
			}
			return evalSymlinksExistingDepth(filepath.Clean(target), depth+1)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", rlErr
		}
	}
	return filepath.EvalSymlinks(p)
}

func finalPathByHandle(p string) (string, bool) {
	utf16Path, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return "", false
	}
	h, err := syscall.CreateFile(
		utf16Path,
		0,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|winFileShareDelete,
		nil,
		syscall.OPEN_EXISTING,
		winFileFlagBackupSemantics,
		0,
	)
	if err != nil {
		return "", false
	}
	defer syscall.CloseHandle(h)

	buf := make([]uint16, 260)
	for {
		n, _, _ := procGetFinalPathNameByHandleW.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0, // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
		)
		if n == 0 {
			return "", false
		}
		if int(n) < len(buf) {
			raw := syscall.UTF16ToString(buf[:n])
			cleaned, blocked := normalizeWindowsExtendedPath(raw)
			if blocked || cleaned == "" {
				return "", false
			}
			return cleaned, true
		}
		if int(n) > 32768 {
			return "", false
		}
		buf = make([]uint16, int(n)+1)
	}
}
