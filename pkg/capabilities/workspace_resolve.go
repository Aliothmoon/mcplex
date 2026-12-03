package capabilities

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

// resolvePathInEnv resolves a guest path against optional `{ workspace }` / `{ ws }` options
// or `@alias/rel/path` prefixes using the active ExecutionEnv's WorkspaceSet.
func resolvePathInEnv(env *sandbox.ExecutionEnv, rawPath string, opts map[string]any) (string, error) {
	wsName := firstString(opts, "workspace", "ws")
	if env != nil && env.Workspaces != nil {
		resolved, _, _, err := env.Workspaces.ResolvePath(env.Cwd, rawPath, wsName)
		if err != nil {
			return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", err.Error())
		}
		return resolved, nil
	}
	if wsName != "" {
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "unknown workspace %q (no workspaces configured)", wsName)
	}
	return rawPath, nil
}

// resolveDirInEnv resolves a directory argument against optional `{ workspace }` / `{ ws }` options,
// `@alias/...`, bare workspace aliases, or cwd-relative paths.
func resolveDirInEnv(env *sandbox.ExecutionEnv, rawDir string, opts map[string]any) (string, error) {
	wsName := firstString(opts, "workspace", "ws")
	if rawDir == "" && opts != nil {
		rawDir = firstString(opts, "cwd", "dir", "repo", "repoPath")
	}
	if env != nil && env.Workspaces != nil {
		resolved, _, err := env.Workspaces.ResolveDir(env.Cwd, rawDir, wsName)
		if err != nil {
			return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", err.Error())
		}
		return resolved, nil
	}
	if wsName != "" {
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "unknown workspace %q (no workspaces configured)", wsName)
	}
	if rawDir == "" && env != nil {
		return env.Cwd, nil
	}
	return rawDir, nil
}

// workspaceNameForPath returns the workspace alias for absPath ONLY when the session has
// multiple workspaces mounted (keeping single-workspace payloads identical with zero extra fields).
func workspaceNameForPath(env *sandbox.ExecutionEnv, absPath string) string {
	if env == nil || env.Workspaces == nil || !env.Workspaces.IsMulti() {
		return ""
	}
	if ws, ok := env.Workspaces.MatchPath(absPath); ok {
		return ws.Name
	}
	return ""
}

// extractWorkspaceList parses `{ workspaces: [...] | "all" }` or `{ workspace: "name" | "all" }`.
func extractWorkspaceList(opts map[string]any) ([]string, bool) {
	if opts == nil {
		return nil, false
	}
	if raw, ok := opts["workspaces"]; ok && raw != nil {
		if s, isStr := raw.(string); isStr {
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				return nil, true
			}
			return []string{trimmed}, true
		}
		return extractStringSlice(raw), true
	}
	if ws := firstString(opts, "workspace", "ws"); ws != "" {
		return []string{ws}, true
	}
	return nil, false
}

// resolveSearchBasesInEnv selects the workspace base directories and effective subpath for
// `search.rg` and `search.glob`. Without explicit `workspace`/`workspaces` or `@alias/`,
// searching remains scoped to the primary workspace only (`env.Cwd`).
func resolveSearchBasesInEnv(env *sandbox.ExecutionEnv, rawPath string, opts map[string]any) ([]string, string, error) {
	wsNames, hasWs := extractWorkspaceList(opts)
	if hasWs {
		if env == nil || env.Workspaces == nil || env.Workspaces.Len() == 0 {
			return nil, "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "workspace selection requires configured workspaces")
		}
		if len(wsNames) == 0 {
			return nil, "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "'workspaces' cannot be empty")
		}
		var bases []string
		seen := map[string]bool{}
		addBase := func(p string) {
			clean := filepath.Clean(p)
			if !seen[clean] {
				seen[clean] = true
				bases = append(bases, clean)
			}
		}
		for _, name := range wsNames {
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				continue
			}
			if strings.EqualFold(trimmed, "all") || trimmed == "*" {
				for _, ws := range env.Workspaces.Workspaces {
					addBase(ws.Path)
				}
				continue
			}
			ws, ok := env.Workspaces.ByName(trimmed)
			if !ok {
				return nil, "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "unknown workspace %q; available: %s", trimmed, strings.Join(env.Workspaces.Names(), ", "))
			}
			addBase(ws.Path)
		}
		if len(bases) == 0 {
			return nil, "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "'workspaces' cannot be empty")
		}
		return bases, rawPath, nil
	}

	if env != nil && env.Workspaces != nil {
		if expanded, ws, ok := env.Workspaces.ExpandAliasPath(env.Cwd, rawPath); ok {
			return []string{ws.Path}, expanded, nil
		}
	}
	cwd := ""
	if env != nil {
		cwd = env.Cwd
	}
	return []string{cwd}, rawPath, nil
}

// resolveSearchRootsInEnv expands workspace selection, `@alias/` prefixes, and `{a,b}` subpath
// braces into validated, deduplicated absolute search roots.
func (b *FSSearchBinder) resolveSearchRootsInEnv(env *sandbox.ExecutionEnv, rawPath string, opts map[string]any) ([]string, error) {
	bases, effPath, err := resolveSearchBasesInEnv(env, rawPath, opts)
	if err != nil {
		return nil, err
	}
	if len(bases) == 1 {
		return b.resolveSearchRoots(bases[0], effPath)
	}
	var roots []string
	seen := map[string]bool{}
	for _, base := range bases {
		subRoots, rErr := b.resolveSearchRoots(base, effPath)
		if rErr != nil {
			var he *sandbox.HostError
			if errors.Is(rErr, os.ErrNotExist) || (errors.As(rErr, &he) && he.Kind == sandbox.KindNotFound) {
				continue
			}
			return nil, rErr
		}
		for _, r := range subRoots {
			clean := filepath.Clean(r)
			if !seen[clean] {
				seen[clean] = true
				roots = append(roots, clean)
			}
		}
	}
	if len(roots) == 0 {
		return nil, sandbox.NewHostError(sandbox.KindNotFound, nil, "%s not found in selected workspaces", rawPath)
	}
	return roots, nil
}
