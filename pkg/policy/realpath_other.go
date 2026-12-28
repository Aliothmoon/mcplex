//go:build !windows

package policy

import "path/filepath"

func evalRealPath(p string) (string, error) {
	return evalRealPathDepth(p, 0)
}

func evalRealPathDepth(p string, _ int) (string, error) {
	return filepath.EvalSymlinks(p)
}
