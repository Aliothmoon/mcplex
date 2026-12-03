package sandbox

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/aliothmoon/mcplex/pkg/workspace"
	"github.com/dop251/goja"
)

// installWorkspacesGlobal exposes the read-only `workspaces` global inside the JS VM:
//   - `workspaces.primary`          -> primary workspace alias (string)
//   - `workspaces.paths`            -> { [alias]: "F:/..." } map of slash-normalized paths
//   - `workspaces.list()`           -> [{ name, path, mode, primary }]
//   - `workspaces.get(name)`        -> { name, path, mode, primary } | null
//   - `workspaces.path(name, ...p)` -> slash-normalized absolute path joined under workspace `name`
func installWorkspacesGlobal(env *ExecutionEnv) error {
	vm := env.VM
	wsSet := env.Workspaces
	if wsSet == nil {
		wsSet = &workspace.WorkspaceSet{}
	}

	wsObj := vm.NewObject()
	_ = wsObj.Set("primary", wsSet.Primary)

	pathsObj := vm.NewObject()
	for _, w := range wsSet.Workspaces {
		_ = pathsObj.Set(w.Name, filepath.ToSlash(w.Path))
	}
	_ = wsObj.Set("paths", pathsObj)

	toInfo := func(w workspace.Workspace) map[string]any {
		return map[string]any{
			"name":    w.Name,
			"path":    filepath.ToSlash(w.Path),
			"mode":    string(w.EffectiveMode()),
			"primary": w.Name == wsSet.Primary,
		}
	}

	_ = wsObj.Set("list", func(call goja.FunctionCall) goja.Value {
		items := make([]any, 0, len(wsSet.Workspaces))
		for _, w := range wsSet.Workspaces {
			items = append(items, toInfo(w))
		}
		return env.toJSValue(items)
	})

	_ = wsObj.Set("get", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 || goja.IsUndefined(call.Arguments[0]) || goja.IsNull(call.Arguments[0]) {
			if pw, ok := wsSet.PrimaryWorkspace(); ok {
				return env.toJSValue(toInfo(pw))
			}
			return goja.Null()
		}
		name := strings.TrimSpace(call.Arguments[0].String())
		if w, ok := wsSet.ByName(name); ok {
			return env.toJSValue(toInfo(w))
		}
		return goja.Null()
	})

	_ = wsObj.Set("path", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 || goja.IsUndefined(call.Arguments[0]) || goja.IsNull(call.Arguments[0]) {
			panic(env.newJSHostError(KindBadArgs, "workspaces.path", "missing workspace name", 0, nil))
		}
		name := strings.TrimSpace(call.Arguments[0].String())
		w, ok := wsSet.ByName(name)
		if !ok {
			msg := fmt.Sprintf("unknown workspace %q", name)
			if names := wsSet.Names(); len(names) > 0 {
				msg += "; available: " + strings.Join(names, ", ")
			}
			panic(env.newJSHostError(KindNotFound, "workspaces.path", msg, 0, nil))
		}
		parts := make([]string, 0, len(call.Arguments))
		parts = append(parts, w.Path)
		for _, arg := range call.Arguments[1:] {
			if goja.IsUndefined(arg) || goja.IsNull(arg) {
				continue
			}
			seg := strings.TrimSpace(arg.String())
			if seg == "" || seg == "." {
				continue
			}
			parts = append(parts, filepath.FromSlash(seg))
		}
		return vm.ToValue(filepath.ToSlash(filepath.Join(parts...)))
	})

	return vm.Set("workspaces", wsObj)
}
