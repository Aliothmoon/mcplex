package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadOnlyWorkspaceRootsAllowReadAndDenyWriteWithNestedPrecedence(t *testing.T) {
	base := t.TempDir()
	mainDir := filepath.Join(base, "main")
	sdkDir := filepath.Join(base, "sdk")
	nestedRO := filepath.Join(mainDir, "third_party")
	nestedRW := filepath.Join(sdkDir, "scratch")
	for _, d := range []string{mainDir, sdkDir, nestedRO, nestedRW} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sdkDir, "header.h"), []byte("// sdk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedRO, "vendor.c"), []byte("// ro\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Non-strict mode: even with AllowNonWorkspaceAccess, explicit ReadOnlyRoots MUST still deny writes!
	eng := NewEngineWithOptions(mainDir, Options{
		ExtraRoots:    []string{nestedRW},
		ReadOnlyRoots: []string{sdkDir, nestedRO},
	})

	// 1. Reading inside :ro workspace succeeds
	if _, err := eng.ResolveAndCheckRead(mainDir, filepath.Join(sdkDir, "header.h")); err != nil {
		t.Fatalf("expected read in :ro workspace to succeed, got: %v", err)
	}
	// 2. Writing inside :ro workspace is denied
	if _, err := eng.ResolveAndCheckWrite(mainDir, filepath.Join(sdkDir, "new.h")); err == nil || !strings.Contains(err.Error(), "read-only workspace") {
		t.Fatalf("expected write in :ro sdk workspace to be denied, got: %v", err)
	}
	// 3. Deeper :ro inside :rw main repo denies writes
	if _, err := eng.ResolveAndCheckWrite(mainDir, filepath.Join(nestedRO, "vendor.c")); err == nil || !strings.Contains(err.Error(), "read-only workspace") {
		t.Fatalf("expected write in nested :ro third_party dir to be denied, got: %v", err)
	}
	// 4. Normal file in :rw main repo succeeds
	if _, err := eng.ResolveAndCheckWrite(mainDir, filepath.Join(mainDir, "app.go")); err != nil {
		t.Fatalf("expected write in :rw main workspace to succeed, got: %v", err)
	}
	// 5. Deeper :rw inside :ro sdk allows writes
	if _, err := eng.ResolveAndCheckWrite(mainDir, filepath.Join(nestedRW, "tmp.txt")); err != nil {
		t.Fatalf("expected write in deeper :rw subdir inside :ro root to succeed, got: %v", err)
	}

	// 6. Strict mode allows read + strict cwd inside :ro root while still denying write
	strictEng := NewEngineWithOptions(mainDir, Options{
		StrictWorkspace: true,
		ReadOnlyRoots:   []string{sdkDir},
	})
	if _, err := strictEng.ResolveAndCheckRead(mainDir, filepath.Join(sdkDir, "header.h")); err != nil {
		t.Fatalf("strict mode should allow reading :ro root: %v", err)
	}
	if _, err := strictEng.ResolveAndCheckStrictCwd(mainDir, sdkDir); err != nil {
		t.Fatalf("strict mode should allow cwd inside :ro root: %v", err)
	}
	if _, err := strictEng.ResolveAndCheckWrite(mainDir, filepath.Join(sdkDir, "new.h")); err == nil || !strings.Contains(err.Error(), "read-only workspace") {
		t.Fatalf("strict mode should deny write inside :ro root, got: %v", err)
	}
}
