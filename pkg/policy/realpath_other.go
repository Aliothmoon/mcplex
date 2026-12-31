//go:build !windows

package policy

import (
	"errors"
	"os"
	"path/filepath"
)

func evalRealPath(p string) (string, error) {
	return evalRealPathDepth(p, 0)
}

func evalRealPathDepth(p string, depth int) (string, error) {
	if depth > maxRealPathDepth {
		return "", errRealPathLoop
	}
	return filepath.EvalSymlinks(p)
}

func isNotExistRealPathErr(err error) bool {
	return err != nil && errors.Is(err, os.ErrNotExist)
}
