// Package workspace defines multi-workspace sets, naming/disambiguation, read-only vs read-write
// root modes, `@alias/rel/path` resolution, and canonical cache keying for MCPlex.
package workspace

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/aliothmoon/mcplex/pkg/policy"
)

// AccessMode controls whether a mounted workspace allows write operations.
type AccessMode string

const (
	AccessReadWrite AccessMode = "rw"
	AccessReadOnly  AccessMode = "ro"
)

// Workspace represents a single mounted root directory with an optional alias and access mode.
type Workspace struct {
	Name     string     `json:"name"`
	Path     string     `json:"path"`
	RealPath string     `json:"realPath,omitempty"`
	Mode     AccessMode `json:"mode,omitempty"`
	Source   string     `json:"source,omitempty"`
	explicit bool
}

// EffectiveMode returns AccessReadOnly when Mode == AccessReadOnly, otherwise AccessReadWrite.
func (w Workspace) EffectiveMode() AccessMode {
	if w.Mode == AccessReadOnly {
		return AccessReadOnly
	}
	return AccessReadWrite
}

// IsReadOnly reports whether this workspace is mounted read-only.
func (w Workspace) IsReadOnly() bool {
	return w.EffectiveMode() == AccessReadOnly
}

// WorkspaceSet is an ordered, deduplicated collection of workspaces with one designated Primary root.
type WorkspaceSet struct {
	Primary    string
	Workspaces []Workspace
}

// ParseSpec parses a workspace CLI/config specification of the form:
//   - `/path/to/dir` or `F:\Project\Repo`
//   - `alias=/path/to/dir`
//   - `/path/to/dir:ro` or `alias=F:\Project\SDK:ro` (or `:rw`)
//   - `file:///path/to/dir`
func ParseSpec(raw, source string) (Workspace, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Workspace{}, errors.New("workspace spec cannot be empty")
	}

	mode := AccessReadWrite
	lower := strings.ToLower(s)
	if len(s) > 3 && strings.HasSuffix(lower, ":ro") {
		mode = AccessReadOnly
		s = strings.TrimSpace(s[:len(s)-3])
	} else if len(s) > 3 && strings.HasSuffix(lower, ":rw") {
		mode = AccessReadWrite
		s = strings.TrimSpace(s[:len(s)-3])
	}

	explicitName := ""
	if eq := strings.IndexByte(s, '='); eq > 0 {
		candName := strings.TrimSpace(s[:eq])
		rest := strings.TrimSpace(s[eq+1:])
		if rest != "" && isValidAliasName(candName) {
			explicitName = candName
			s = rest
		}
	}

	if strings.HasPrefix(strings.ToLower(s), "file://") {
		if p := FileURIToPath(s); p != "" {
			s = p
		}
	}
	if strings.HasPrefix(s, "~") && (len(s) == 1 || s[1] == '/' || s[1] == '\\') {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			s = filepath.Join(home, s[1:])
		}
	}
	if s == "" {
		return Workspace{}, fmt.Errorf("workspace spec %q has empty path", raw)
	}

	abs, err := filepath.Abs(s)
	if err != nil {
		return Workspace{}, fmt.Errorf("resolve workspace path %q: %w", s, err)
	}
	abs = filepath.Clean(abs)
	realPath := evalSymlinksBestEffort(abs)

	return Workspace{
		Name:     explicitName,
		Path:     abs,
		RealPath: realPath,
		Mode:     mode,
		Source:   source,
		explicit: explicitName != "",
	}, nil
}

// FromPath creates a Workspace from a filesystem path with optional explicit name and mode.
func FromPath(pathStr, name string, mode AccessMode, source string) (Workspace, error) {
	p := strings.TrimSpace(pathStr)
	if p == "" {
		return Workspace{}, errors.New("workspace path cannot be empty")
	}
	if strings.HasPrefix(strings.ToLower(p), "file://") {
		if converted := FileURIToPath(p); converted != "" {
			p = converted
		}
	}
	if strings.HasPrefix(p, "~") && (len(p) == 1 || p[1] == '/' || p[1] == '\\') {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			p = filepath.Join(home, p[1:])
		}
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return Workspace{}, fmt.Errorf("resolve workspace path %q: %w", pathStr, err)
	}
	abs = filepath.Clean(abs)
	realPath := evalSymlinksBestEffort(abs)
	if mode != AccessReadOnly {
		mode = AccessReadWrite
	}
	cleanName := strings.TrimSpace(name)
	explicit := false
	if cleanName != "" && isValidAliasName(cleanName) {
		explicit = true
	} else {
		cleanName = ""
	}
	return Workspace{
		Name:     cleanName,
		Path:     abs,
		RealPath: realPath,
		Mode:     mode,
		Source:   source,
		explicit: explicit,
	}, nil
}

// NewSet builds an ordered, deduplicated WorkspaceSet with unique names and Primary set to Workspaces[0].
func NewSet(items ...Workspace) *WorkspaceSet {
	dedup := make([]Workspace, 0, len(items))
	byPathIdx := make(map[string]int, len(items))

	for _, item := range items {
		p := strings.TrimSpace(item.Path)
		if p == "" {
			continue
		}
		abs := filepath.Clean(p)
		if !filepath.IsAbs(abs) {
			if a, err := filepath.Abs(abs); err == nil {
				abs = filepath.Clean(a)
			}
		}
		realPath := strings.TrimSpace(item.RealPath)
		if realPath == "" {
			realPath = evalSymlinksBestEffort(abs)
		} else {
			realPath = filepath.Clean(realPath)
		}
		item.Path = abs
		item.RealPath = realPath
		item.Mode = item.EffectiveMode()
		item.Name = strings.TrimSpace(item.Name)
		if item.Name != "" && !isValidAliasName(item.Name) {
			item.Name = sanitizeAlias(item.Name)
		}

		key := CanonicalPathKey(realPath)
		if idx, exists := byPathIdx[key]; exists {
			// Prefer explicit name if existing was unnamed/auto-named; preserve more restrictive ro mode if requested.
			if item.explicit && !dedup[idx].explicit && item.Name != "" {
				dedup[idx].Name = item.Name
				dedup[idx].explicit = true
			}
			if item.Mode == AccessReadOnly {
				dedup[idx].Mode = AccessReadOnly
			}
			continue
		}
		byPathIdx[key] = len(dedup)
		dedup = append(dedup, item)
	}

	assignUniqueNames(dedup)

	primary := ""
	if len(dedup) > 0 {
		primary = dedup[0].Name
	}
	return &WorkspaceSet{
		Primary:    primary,
		Workspaces: dedup,
	}
}

func assignUniqueNames(list []Workspace) {
	if len(list) == 0 {
		return
	}
	// First derive base names for any unnamed workspace.
	for i := range list {
		if list[i].Name == "" {
			list[i].Name = deriveBaseName(list[i].Path)
		}
	}
	// Detect collisions (case-insensitive so Windows & JS lookup stay unambiguous).
	counts := make(map[string]int, len(list))
	for _, w := range list {
		counts[strings.ToLower(w.Name)]++
	}
	used := make(map[string]bool, len(list))
	// Reserve non-colliding names first.
	for _, w := range list {
		lk := strings.ToLower(w.Name)
		if counts[lk] == 1 {
			used[lk] = true
		}
	}
	// Disambiguate colliding names: try parent-base first, then numeric suffix.
	for i := range list {
		lk := strings.ToLower(list[i].Name)
		if counts[lk] <= 1 {
			continue
		}
		if list[i].explicit && !used[lk] {
			used[lk] = true
			continue
		}
		parent := sanitizeAlias(filepath.Base(filepath.Dir(list[i].Path)))
		if parent != "" && parent != "." && !strings.EqualFold(parent, list[i].Name) {
			cand := parent + "-" + list[i].Name
			if !used[strings.ToLower(cand)] {
				list[i].Name = cand
				used[strings.ToLower(cand)] = true
				continue
			}
		}
		if !used[lk] {
			used[lk] = true
			continue
		}
		for n := 2; ; n++ {
			cand := fmt.Sprintf("%s-%d", list[i].Name, n)
			if !used[strings.ToLower(cand)] {
				list[i].Name = cand
				used[strings.ToLower(cand)] = true
				break
			}
		}
	}
}

func deriveBaseName(absPath string) string {
	clean := filepath.Clean(absPath)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == "/" || base == `\` {
		vol := strings.TrimSuffix(filepath.VolumeName(clean), ":")
		if vol != "" {
			return "drive-" + strings.ToLower(vol)
		}
		return "root"
	}
	if s := sanitizeAlias(base); s != "" {
		return s
	}
	return "workspace"
}

func isValidAliasName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	if s == "." || s == ".." || strings.EqualFold(s, "all") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func sanitizeAlias(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else if c == ' ' || c == '/' || c == '\\' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" || strings.EqualFold(out, "all") {
		return "ws"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// Clone returns an independent copy of WorkspaceSet.
func (s *WorkspaceSet) Clone() *WorkspaceSet {
	if s == nil {
		return nil
	}
	cp := make([]Workspace, len(s.Workspaces))
	copy(cp, s.Workspaces)
	return &WorkspaceSet{
		Primary:    s.Primary,
		Workspaces: cp,
	}
}

// Len returns the number of mounted workspaces.
func (s *WorkspaceSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Workspaces)
}

// IsMulti reports whether more than one workspace is mounted.
func (s *WorkspaceSet) IsMulti() bool {
	return s.Len() > 1
}

// PrimaryWorkspace returns the designated primary workspace.
func (s *WorkspaceSet) PrimaryWorkspace() (Workspace, bool) {
	if s == nil || len(s.Workspaces) == 0 {
		return Workspace{}, false
	}
	if s.Primary != "" {
		if ws, ok := s.ByName(s.Primary); ok {
			return ws, true
		}
	}
	return s.Workspaces[0], true
}

// PrimaryPath returns the primary workspace path, or "" if empty.
func (s *WorkspaceSet) PrimaryPath() string {
	if ws, ok := s.PrimaryWorkspace(); ok {
		return ws.Path
	}
	return ""
}

// ByName finds a workspace by alias (exact match first, then case-insensitive).
func (s *WorkspaceSet) ByName(name string) (Workspace, bool) {
	if s == nil {
		return Workspace{}, false
	}
	target := strings.TrimPrefix(strings.TrimSpace(name), "@")
	if target == "" {
		return Workspace{}, false
	}
	for _, w := range s.Workspaces {
		if w.Name == target {
			return w, true
		}
	}
	for _, w := range s.Workspaces {
		if strings.EqualFold(w.Name, target) {
			return w, true
		}
	}
	return Workspace{}, false
}

// MatchPath returns the most specific (longest-prefix) workspace containing pathStr.
func (s *WorkspaceSet) MatchPath(pathStr string) (Workspace, bool) {
	if s == nil || len(s.Workspaces) == 0 || strings.TrimSpace(pathStr) == "" {
		return Workspace{}, false
	}
	abs := filepath.Clean(pathStr)
	if !filepath.IsAbs(abs) {
		if a, err := filepath.Abs(abs); err == nil {
			abs = filepath.Clean(a)
		}
	}
	realPath := evalSymlinksBestEffort(abs)

	bestIdx := -1
	bestLen := -1
	for i, w := range s.Workspaces {
		for _, root := range []string{w.RealPath, w.Path} {
			if root == "" {
				continue
			}
			if isPathWithin(realPath, root) || isPathWithin(abs, root) {
				if n := len(CanonicalPathKey(root)); n > bestLen {
					bestLen = n
					bestIdx = i
				}
			}
		}
	}
	if bestIdx < 0 {
		return Workspace{}, false
	}
	return s.Workspaces[bestIdx], true
}

// WithPrimary returns a cloned WorkspaceSet with Primary switched to the workspace matching nameOrPath.
func (s *WorkspaceSet) WithPrimary(nameOrPath string) (*WorkspaceSet, bool) {
	if s == nil || len(s.Workspaces) == 0 {
		return nil, false
	}
	q := strings.TrimSpace(nameOrPath)
	if q == "" {
		return s.Clone(), true
	}
	if ws, ok := s.ByName(q); ok {
		cp := s.Clone()
		cp.Primary = ws.Name
		return cp, true
	}
	if ws, ok := s.MatchPath(q); ok {
		cp := s.Clone()
		cp.Primary = ws.Name
		return cp, true
	}
	return nil, false
}

// ExpandAliasPath resolves `@alias` or `@alias/rel/path` against the WorkspaceSet.
// To avoid hijacking real workspace directories such as `@types/`, expansion is skipped if
// `<primaryCwd>/@<alias>` exists on disk.
func (s *WorkspaceSet) ExpandAliasPath(primaryCwd, rawPath string) (string, Workspace, bool) {
	if s == nil || len(s.Workspaces) == 0 {
		return rawPath, Workspace{}, false
	}
	trimmed := strings.TrimSpace(rawPath)
	if !strings.HasPrefix(trimmed, "@") || len(trimmed) < 2 {
		return rawPath, Workspace{}, false
	}
	rest := trimmed[1:]
	sepIdx := strings.IndexAny(rest, `/\`)
	alias := rest
	sub := ""
	if sepIdx >= 0 {
		alias = rest[:sepIdx]
		sub = strings.TrimLeft(rest[sepIdx+1:], `/\`)
	}
	ws, ok := s.ByName(alias)
	if !ok {
		return rawPath, Workspace{}, false
	}
	// Collision guard: if a real `@<alias>` directory or file exists in primaryCwd, do not hijack it.
	if primaryCwd != "" {
		if _, err := os.Lstat(filepath.Join(primaryCwd, "@"+alias)); err == nil {
			return rawPath, Workspace{}, false
		}
	}
	if sub == "" {
		return ws.Path, ws, true
	}
	return filepath.Join(ws.Path, filepath.FromSlash(sub)), ws, true
}

// ResolvePath resolves rawPath with an optional explicit workspaceName (or `@alias/` prefix).
// Returns (resolvedTargetPath, baseDirForPolicy, matchedWorkspace, error).
func (s *WorkspaceSet) ResolvePath(primaryCwd, rawPath, workspaceName string) (string, string, Workspace, error) {
	wsName := strings.TrimSpace(workspaceName)
	if wsName != "" {
		if s == nil {
			return "", "", Workspace{}, fmt.Errorf("unknown workspace %q (no workspaces configured)", wsName)
		}
		ws, ok := s.ByName(wsName)
		if !ok {
			return "", "", Workspace{}, fmt.Errorf("unknown workspace %q; available: %s", wsName, strings.Join(s.Names(), ", "))
		}
		p := strings.TrimSpace(rawPath)
		if p == "" || p == "." {
			return ws.Path, ws.Path, ws, nil
		}
		if filepath.IsAbs(p) {
			return p, ws.Path, ws, nil
		}
		if expanded, aliasWS, ok := s.ExpandAliasPath(ws.Path, p); ok {
			return expanded, aliasWS.Path, aliasWS, nil
		}
		return filepath.Join(ws.Path, filepath.FromSlash(p)), ws.Path, ws, nil
	}

	if expanded, ws, ok := s.ExpandAliasPath(primaryCwd, rawPath); ok {
		return expanded, ws.Path, ws, nil
	}
	primary, _ := s.PrimaryWorkspace()
	return rawPath, primaryCwd, primary, nil
}

// ResolveDir resolves a directory option (either explicit workspace name, `@alias/...`, or raw cwd).
func (s *WorkspaceSet) ResolveDir(primaryCwd, rawDir, workspaceName string) (string, Workspace, error) {
	wsName := strings.TrimSpace(workspaceName)
	if wsName != "" {
		if s == nil {
			return "", Workspace{}, fmt.Errorf("unknown workspace %q (no workspaces configured)", wsName)
		}
		ws, ok := s.ByName(wsName)
		if !ok {
			return "", Workspace{}, fmt.Errorf("unknown workspace %q; available: %s", wsName, strings.Join(s.Names(), ", "))
		}
		if d := strings.TrimSpace(rawDir); d != "" && d != "." {
			if filepath.IsAbs(d) {
				return d, ws, nil
			}
			if expanded, aliasWS, ok := s.ExpandAliasPath(ws.Path, d); ok {
				return expanded, aliasWS, nil
			}
			return filepath.Join(ws.Path, filepath.FromSlash(d)), ws, nil
		}
		return ws.Path, ws, nil
	}
	d := strings.TrimSpace(rawDir)
	if d == "" {
		primary, _ := s.PrimaryWorkspace()
		return primaryCwd, primary, nil
	}
	if expanded, ws, ok := s.ExpandAliasPath(primaryCwd, d); ok {
		return expanded, ws, nil
	}
	// Bare workspace alias passed directly as dir/cwd (only if no matching local subdir exists).
	if !strings.ContainsAny(d, `/\`) && s != nil {
		if ws, ok := s.ByName(d); ok {
			if primaryCwd == "" {
				return ws.Path, ws, nil
			}
			if _, statErr := os.Stat(filepath.Join(primaryCwd, d)); statErr != nil {
				return ws.Path, ws, nil
			}
		}
	}
	if filepath.IsAbs(d) {
		ws, _ := s.MatchPath(d)
		return d, ws, nil
	}
	joined := filepath.Join(primaryCwd, filepath.FromSlash(d))
	ws, _ := s.MatchPath(joined)
	return joined, ws, nil
}

// Names returns the ordered workspace alias names.
func (s *WorkspaceSet) Names() []string {
	if s == nil || len(s.Workspaces) == 0 {
		return nil
	}
	out := make([]string, len(s.Workspaces))
	for i, w := range s.Workspaces {
		out[i] = w.Name
	}
	return out
}

// Paths returns the ordered workspace absolute paths.
func (s *WorkspaceSet) Paths() []string {
	if s == nil || len(s.Workspaces) == 0 {
		return nil
	}
	out := make([]string, len(s.Workspaces))
	for i, w := range s.Workspaces {
		out[i] = w.Path
	}
	return out
}

// ExtraReadWriteRoots returns all read-write workspace paths other than PrimaryPath.
func (s *WorkspaceSet) ExtraReadWriteRoots() []string {
	if s == nil || len(s.Workspaces) == 0 {
		return nil
	}
	primaryKey := CanonicalPathKey(s.PrimaryPath())
	var out []string
	for _, w := range s.Workspaces {
		if w.IsReadOnly() {
			continue
		}
		if CanonicalPathKey(w.Path) == primaryKey {
			continue
		}
		out = append(out, w.Path)
	}
	return out
}

// ReadOnlyRoots returns all read-only workspace paths.
func (s *WorkspaceSet) ReadOnlyRoots() []string {
	if s == nil || len(s.Workspaces) == 0 {
		return nil
	}
	var out []string
	for _, w := range s.Workspaces {
		if w.IsReadOnly() {
			out = append(out, w.Path)
		}
	}
	return out
}

// CacheKey returns a stable, order-independent cache key for this WorkspaceSet.
// For a single workspace, this matches the legacy single-cwd cache key identically.
func (s *WorkspaceSet) CacheKey() string {
	if s == nil || len(s.Workspaces) == 0 {
		return ""
	}
	if len(s.Workspaces) == 1 {
		return CanonicalPathKey(s.Workspaces[0].Path)
	}
	keys := make([]string, len(s.Workspaces))
	for i, w := range s.Workspaces {
		keys[i] = CanonicalPathKey(w.Path)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\x00")
}

// SummaryLabel returns a short display label for TUI / logs (e.g. "AgyPTC", "AgyPTC + MCPlex", "AgyPTC +2").
func (s *WorkspaceSet) SummaryLabel() string {
	if s == nil || len(s.Workspaces) == 0 {
		return ""
	}
	primary, _ := s.PrimaryWorkspace()
	if len(s.Workspaces) == 1 {
		return primary.Name
	}
	if len(s.Workspaces) == 2 {
		other := s.Workspaces[1].Name
		if s.Workspaces[0].Name != primary.Name {
			other = s.Workspaces[0].Name
		}
		return primary.Name + " + " + other
	}
	return fmt.Sprintf("%s +%d", primary.Name, len(s.Workspaces)-1)
}

// FormatInstructions returns a concise multi-workspace summary for MCP initialize instructions.
func (s *WorkspaceSet) FormatInstructions() string {
	if s == nil || len(s.Workspaces) <= 1 {
		return ""
	}
	parts := make([]string, 0, len(s.Workspaces))
	for _, w := range s.Workspaces {
		tag := string(w.EffectiveMode())
		if w.Name == s.Primary {
			tag += ", primary"
		}
		parts = append(parts, fmt.Sprintf("%s (%s) = %s", w.Name, tag, filepath.ToSlash(w.Path)))
	}
	return "Mounted workspaces: " + strings.Join(parts, "; ") + ". Use workspaces.path(name, rel), { workspace: name }, or @name/rel."
}

// CanonicalPathKey normalizes a filesystem path into a comparison key (lowercased on Windows/macOS).
func CanonicalPathKey(p string) string {
	cleaned := filepath.ToSlash(filepath.Clean(p))
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}

// FileURIToPath converts an MCP `file://` URI to an OS filesystem path.
func FileURIToPath(rawURI string) string {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		return ""
	}
	u, err := url.Parse(rawURI)
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return ""
	}
	p := u.Path
	if runtime.GOOS == "windows" {
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			return filepath.FromSlash("//" + u.Host + p)
		}
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
	}
	return filepath.FromSlash(p)
}

func evalSymlinksBestEffort(abs string) string {
	if realPath, err := policy.EvalSymlinksExisting(abs); err == nil {
		return filepath.Clean(realPath)
	}
	return abs
}

func isPathWithin(target, root string) bool {
	nt := CanonicalPathKey(target)
	nr := strings.TrimRight(CanonicalPathKey(root), "/")
	if nr == "" {
		return strings.HasPrefix(nt, "/")
	}
	return nt == nr || strings.HasPrefix(nt, nr+"/")
}

// Specs unmarshals either a JSON array of workspace specs (`["/a", "sdk=/b:ro"]`)
// or a JSON object map (`{"api": "/a", "sdk": "/b:ro"}`) into normalized spec strings.
type Specs []string

// UnmarshalJSON implements json.Unmarshaler for flexible array-or-object workspace inputs.
func (s *Specs) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var arr []string
		if err := json.Unmarshal(data, &arr); err != nil {
			return err
		}
		*s = Specs(arr)
		return nil
	}
	if trimmed[0] == '{' {
		var obj map[string]string
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]string, 0, len(keys))
		for _, k := range keys {
			val := strings.TrimSpace(obj[k])
			if val == "" {
				continue
			}
			if strings.TrimSpace(k) != "" {
				out = append(out, strings.TrimSpace(k)+"="+val)
			} else {
				out = append(out, val)
			}
		}
		*s = Specs(out)
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil && strings.TrimSpace(single) != "" {
		*s = Specs{single}
		return nil
	}
	return fmt.Errorf("workspaces must be a string[], object map, or string")
}
