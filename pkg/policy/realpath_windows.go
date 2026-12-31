//go:build windows

package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	winFileShareDelete         = 0x00000004
	winFileFlagBackupSemantics = 0x02000000
	winLongPathThreshold       = 248
	maxFinalPathAttempts       = 4
	winErrFileNotFound         = syscall.Errno(2)
	winErrPathNotFound         = syscall.Errno(3)
)

var (
	policyKernel32                = syscall.NewLazyDLL("kernel32.dll")
	procGetFinalPathNameByHandleW = policyKernel32.NewProc("GetFinalPathNameByHandleW")
)

func isNotExistRealPathErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == winErrFileNotFound || errno == winErrPathNotFound
	}
	return false
}

// toWin32LongPath applies the \\?\ extended-length prefix for paths >= 248 chars so
// syscall.CreateFile works reliably even when Windows LongPathsEnabled is disabled.
func toWin32LongPath(p string) string {
	clean := filepath.Clean(p)
	if len(clean) < winLongPathThreshold {
		return clean
	}
	if strings.HasPrefix(clean, `\\?\`) || strings.HasPrefix(clean, `\\.\`) {
		return clean
	}
	if !filepath.IsAbs(clean) {
		if abs, err := filepath.Abs(clean); err == nil {
			clean = filepath.Clean(abs)
		}
	}
	if len(clean) < winLongPathThreshold {
		return clean
	}
	if strings.HasPrefix(clean, `\\`) {
		return `\\?\UNC\` + clean[2:]
	}
	if len(clean) >= 3 && isASCIIAlpha(clean[0]) && clean[1] == ':' && clean[2] == '\\' {
		return `\\?\` + clean
	}
	return clean
}

// normalizeWindowsReadlinkTarget normalizes a Windows symlink/junction target and fails closed
// when the target references a raw device namespace or volume GUID mount point.
func normalizeWindowsReadlinkTarget(linkPath, target string) (string, error) {
	if target == "" {
		return "", errors.New("empty symlink or junction target")
	}
	raw := target
	if strings.HasPrefix(raw, `\??\`) {
		raw = `\\?\` + raw[4:]
	}
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, `\device\`) || strings.HasPrefix(low, `\global??\`) {
		return "", fmt.Errorf("%w: %s", errBlockedDevicePath, target)
	}
	cleaned, blocked := normalizeWindowsExtendedPath(raw)
	if blocked {
		return "", fmt.Errorf("%w: %s", errBlockedDevicePath, target)
	}
	if cleaned == "" {
		return "", errors.New("empty normalized symlink or junction target")
	}
	if !filepath.IsAbs(cleaned) {
		cleaned = filepath.Join(filepath.Dir(linkPath), cleaned)
	}
	return filepath.Clean(cleaned), nil
}

// evalRealPath resolves symlinks AND Windows NTFS directory junctions / mount points
// (IO_REPARSE_TAG_MOUNT_POINT). Under Go 1.23+, junctions report os.ModeIrregular instead of
// os.ModeSymlink and filepath.EvalSymlinks leaves them unresolved; CreateFileW +
// GetFinalPathNameByHandleW resolves both in the kernel.
func evalRealPath(p string) (string, error) {
	return evalRealPathDepth(p, 0)
}

func evalRealPathDepth(p string, depth int) (string, error) {
	if depth > maxRealPathDepth {
		return "", errRealPathLoop
	}
	resolved, hErr := finalPathByHandle(p)
	if hErr == nil {
		return filepath.Clean(resolved), nil
	}
	if errors.Is(hErr, errBlockedDevicePath) {
		return "", hErr
	}
	// If opening the target failed with ENOENT, still inspect p via os.Lstat in case p itself
	// is a dangling symlink or NTFS junction whose target directory does not exist yet.
	if isNotExistRealPathErr(hErr) {
		if fi, lErr := os.Lstat(p); lErr == nil && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			target, rlErr := os.Readlink(p)
			if rlErr != nil {
				return "", rlErr
			}
			normTarget, normErr := normalizeWindowsReadlinkTarget(p, target)
			if normErr != nil {
				return "", normErr
			}
			return evalSymlinksExistingDepth(normTarget, depth+1)
		}
		return "", hErr
	}
	// For non-ENOENT failures on an existing path (e.g. ERROR_ACCESS_DENIED on a leaf inside a
	// junction, ERROR_SHARING_VIOLATION, or ERROR_CANT_RESOLVE_FILENAME on a junction loop),
	// resolve ancestor components via os.Lstat + os.Readlink rather than falling back to Go's
	// filepath.EvalSymlinks (which leaves junctions unresolved on Go 1.23+).
	return resolveWindowsPathByComponents(p, hErr, depth)
}

func resolveWindowsPathByComponents(p string, origErr error, depth int) (string, error) {
	if depth > maxRealPathDepth {
		return "", errRealPathLoop
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", origErr
	}
	clean := filepath.Clean(abs)
	vol := filepath.VolumeName(clean)
	if vol == "" {
		return "", origErr
	}
	rest := strings.TrimPrefix(clean, vol)
	rest = strings.TrimLeft(rest, `\/`)
	if rest == "" {
		return "", origErr
	}
	parts := strings.Split(rest, string(filepath.Separator))
	cur := vol + string(filepath.Separator)

	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			return "", lErr
		}
		if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			target, rlErr := os.Readlink(cur)
			if rlErr != nil {
				return "", rlErr
			}
			normTarget, normErr := normalizeWindowsReadlinkTarget(cur, target)
			if normErr != nil {
				return "", normErr
			}
			if i+1 < len(parts) {
				next := filepath.Join(append([]string{normTarget}, parts[i+1:]...)...)
				return evalRealPathDepth(filepath.Clean(next), depth+1)
			}
			return evalSymlinksExistingDepth(normTarget, depth+1)
		}
		if i+1 < len(parts) && !fi.IsDir() {
			return "", origErr
		}
	}

	// All components from volume root through the leaf were verified via os.Lstat as non-links.
	// Canonicalize the parent directory via kernel handle when possible so 8.3 short names expand
	// and blocked mount points are still rejected.
	if parent := filepath.Dir(cur); parent != cur {
		if realParent, pErr := finalPathByHandle(parent); pErr == nil {
			cur = filepath.Join(realParent, filepath.Base(cur))
		} else if errors.Is(pErr, errBlockedDevicePath) {
			return "", pErr
		}
	}
	return filepath.Clean(cur), nil
}

func finalPathByHandle(p string) (string, error) {
	winPath := toWin32LongPath(p)
	utf16Path, err := syscall.UTF16PtrFromString(winPath)
	if err != nil {
		return "", err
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
		return "", err
	}
	defer syscall.CloseHandle(h)

	buf := make([]uint16, 260)
	for attempt := 0; attempt < maxFinalPathAttempts; attempt++ {
		n, _, callErr := procGetFinalPathNameByHandleW.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0, // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
		)
		if n == 0 {
			if callErr != nil && callErr != syscall.Errno(0) {
				return "", callErr
			}
			return "", errors.New("GetFinalPathNameByHandleW returned 0")
		}
		if int(n) < len(buf) {
			return normalizeFinalPathResult(syscall.UTF16ToString(buf[:n]))
		}
		if int(n) > 32768 {
			return "", errors.New("resolved Windows path exceeds maximum length")
		}
		buf = make([]uint16, int(n)+1)
	}
	return "", errors.New("GetFinalPathNameByHandleW buffer size did not stabilize")
}

func normalizeFinalPathResult(raw string) (string, error) {
	if strings.HasPrefix(raw, `\??\`) {
		raw = `\\?\` + raw[4:]
	}
	cleaned, blocked := normalizeWindowsExtendedPath(raw)
	if blocked {
		return "", fmt.Errorf("%w: %s", errBlockedDevicePath, raw)
	}
	if cleaned == "" {
		return "", errors.New("GetFinalPathNameByHandleW returned empty path")
	}
	return cleaned, nil
}
