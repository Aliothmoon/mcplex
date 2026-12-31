package capabilities

import (
	"container/list"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

const (
	defaultOutlineCacheEntries = 1024
	maxCachedOutlineFileBytes  = 512 * 1024
	defaultASTSearchMaxResults = 100
	hardASTSearchMaxResults    = 500
	maxASTSearchScanFiles      = 4000
)

// OutlineCacheSnapshot reports runtime cache health/hit metrics.
type OutlineCacheSnapshot struct {
	Entries int    `json:"entries"`
	Cap     int    `json:"cap"`
	Hits    uint64 `json:"hits"`
	Misses  uint64 `json:"misses"`
}

type cachedOutlineEntry struct {
	key         string
	size        int64
	modTimeNano int64
	totalLines  int
	symbols     []SymbolInfo
}

type outlineLRUCache struct {
	mu      sync.Mutex
	maxSize int
	items   map[string]*list.Element
	order   *list.List
	hits    atomic.Uint64
	misses  atomic.Uint64
}

func newOutlineLRUCache(maxSize int) *outlineLRUCache {
	if maxSize <= 0 {
		maxSize = defaultOutlineCacheEntries
	}
	return &outlineLRUCache{
		maxSize: maxSize,
		items:   make(map[string]*list.Element, minInt(maxSize, 256)),
		order:   list.New(),
	}
}

var defaultOutlineCache = newOutlineLRUCache(defaultOutlineCacheEntries)

func outlineCacheKey(absPath string) string {
	cleaned := filepath.Clean(absPath)
	if runtime.GOOS == "windows" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}

func cloneSymbols(syms []SymbolInfo) []SymbolInfo {
	if len(syms) == 0 {
		return []SymbolInfo{}
	}
	out := make([]SymbolInfo, len(syms))
	copy(out, syms)
	return out
}

func (c *outlineLRUCache) get(absPath string, size, modTimeNano int64) (int, []SymbolInfo, bool) {
	key := outlineCacheKey(absPath)
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*cachedOutlineEntry)
		if entry.size == size && entry.modTimeNano == modTimeNano {
			c.order.MoveToFront(elem)
			c.hits.Add(1)
			return entry.totalLines, cloneSymbols(entry.symbols), true
		}
		c.order.Remove(elem)
		delete(c.items, key)
	}
	return 0, nil, false
}

func (c *outlineLRUCache) put(absPath string, size, modTimeNano int64, totalLines int, syms []SymbolInfo) {
	if size > maxCachedOutlineFileBytes {
		return
	}
	key := outlineCacheKey(absPath)
	copied := cloneSymbols(syms)
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		entry := elem.Value.(*cachedOutlineEntry)
		entry.size = size
		entry.modTimeNano = modTimeNano
		entry.totalLines = totalLines
		entry.symbols = copied
		c.order.MoveToFront(elem)
		return
	}
	if c.order.Len() >= c.maxSize {
		if back := c.order.Back(); back != nil {
			old := back.Value.(*cachedOutlineEntry)
			delete(c.items, old.key)
			c.order.Remove(back)
		}
	}
	elem := c.order.PushFront(&cachedOutlineEntry{
		key:         key,
		size:        size,
		modTimeNano: modTimeNano,
		totalLines:  totalLines,
		symbols:     copied,
	})
	c.items[key] = elem
}

func (c *outlineLRUCache) invalidate(paths ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		key := outlineCacheKey(p)
		if elem, ok := c.items[key]; ok {
			c.order.Remove(elem)
			delete(c.items, key)
		}
	}
}

func (c *outlineLRUCache) reset() {
	c.mu.Lock()
	c.items = make(map[string]*list.Element, 64)
	c.order.Init()
	c.mu.Unlock()
	c.hits.Store(0)
	c.misses.Store(0)
}

func (c *outlineLRUCache) stats() OutlineCacheSnapshot {
	c.mu.Lock()
	n := len(c.items)
	capN := c.maxSize
	c.mu.Unlock()
	return OutlineCacheSnapshot{
		Entries: n,
		Cap:     capN,
		Hits:    c.hits.Load(),
		Misses:  c.misses.Load(),
	}
}

func (c *outlineLRUCache) getOrParse(workspaceCwd, absPath string) (FileOutline, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return FileOutline{}, err
	}
	if info.IsDir() {
		return FileOutline{}, sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is a directory; pass a file path or use ast.search()", relDisplayPath(workspaceCwd, absPath))
	}
	size := info.Size()
	modNano := info.ModTime().UnixNano()
	if totalLines, syms, hit := c.get(absPath, size, modNano); hit {
		return FileOutline{
			File:       relDisplayPath(workspaceCwd, absPath),
			TotalLines: totalLines,
			Symbols:    syms,
		}, nil
	}
	c.misses.Add(1)
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return FileOutline{}, err
	}
	syms, lines := outlineFromSource(absPath, raw)
	// Only cache when read byte count matches stat size so concurrent mid-write reads aren't pinned.
	if int64(len(raw)) == size {
		c.put(absPath, size, modNano, len(lines), syms)
	}
	return FileOutline{
		File:       relDisplayPath(workspaceCwd, absPath),
		TotalLines: len(lines),
		Symbols:    syms,
	}, nil
}

// InvalidateOutlineCache drops any cached AST outlines for the listed paths.
// Called automatically by file-mutating capabilities (`fs.write`, `edit.apply`, `tx.*`, `fs.rm`, `fs.rename`, `fs.cp`).
func InvalidateOutlineCache(paths ...string) {
	defaultOutlineCache.invalidate(paths...)
}

// OutlineCacheStats returns live hit/miss statistics for the process-wide outline cache.
func OutlineCacheStats() OutlineCacheSnapshot {
	return defaultOutlineCache.stats()
}

// SymbolSearchHit represents one matching symbol returned by `ast.search`.
type SymbolSearchHit struct {
	File      string `json:"file"`
	Workspace string `json:"workspace,omitempty"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Signature string `json:"signature,omitempty"`
	StartLine int    `json:"startLine"`
	EndLine   int    `json:"endLine"`
}

var defaultASTSearchExts = map[string]bool{
	".go": true, ".rs": true,
	".c": true, ".h": true, ".cpp": true, ".cc": true, ".cxx": true, ".hpp": true, ".hh": true, ".hxx": true, ".ino": true,
	".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true,
	".py": true, ".pyw": true, ".star": true,
	".java": true, ".kt": true, ".kts": true, ".cs": true,
	".md": true, ".markdown": true,
	".rb": true, ".php": true, ".swift": true, ".sh": true, ".bash": true, ".ps1": true, ".sql": true, ".proto": true,
}

func parseKindFilter(opts map[string]any) map[string]bool {
	if opts == nil {
		return nil
	}
	raw, ok := opts["kind"]
	if !ok || raw == nil {
		raw, ok = opts["kinds"]
		if !ok || raw == nil {
			return nil
		}
	}
	out := make(map[string]bool)
	add := func(s string) {
		for _, part := range strings.Split(s, ",") {
			if p := strings.ToLower(strings.TrimSpace(part)); p != "" {
				out[p] = true
			}
		}
	}
	switch v := raw.(type) {
	case string:
		add(v)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, s := range v {
			add(s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (b *ASTBinder) searchSymbols(ctx context.Context, env *sandbox.ExecutionEnv, pattern string, opts map[string]any) ([]SymbolSearchHit, error) {
	kindFilter := parseKindFilter(opts)
	if strings.TrimSpace(pattern) == "" && len(kindFilter) == 0 {
		return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "ast.search requires a non-empty 'pattern' or 'kind' filter")
	}

	var re *regexp.Regexp
	if strings.TrimSpace(pattern) != "" {
		expr := pattern
		if optBool(opts, "literal", false) {
			expr = regexp.QuoteMeta(expr)
		}
		if optBool(opts, "ignoreCase", false) {
			expr = "(?i)" + expr
		}
		compiled, err := regexp.Compile(expr)
		if err != nil {
			return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "invalid regex %q: %v (in JS strings/templates escape backslashes as \\\\ or pass { literal: true })", pattern, err)
		}
		re = compiled
	}

	globPat := firstString(opts, "glob")
	var cg *compiledGlob
	if globPat != "" {
		compiled, err := compileGlob(globPat)
		if err != nil {
			return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "invalid glob %q: %v", globPat, err)
		}
		cg = compiled
	}

	maxResults := optInt(opts, "maxResults", defaultASTSearchMaxResults)
	if maxResults <= 0 {
		maxResults = defaultASTSearchMaxResults
	}
	if maxResults > hardASTSearchMaxResults {
		maxResults = hardASTSearchMaxResults
	}

	rawPath := firstString(opts, "path")
	targetDir := env.Cwd
	if rawPath != "" || firstString(opts, "workspace", "ws") != "" {
		resolved, err := resolveDirInEnv(env, rawPath, opts)
		if err != nil {
			return nil, err
		}
		targetDir = resolved
	}
	absRoot, err := b.Policy.ResolveAndCheckRead(env.Cwd, targetDir)
	if err != nil {
		return nil, err
	}
	wsName := workspaceNameForPath(env, absRoot)
	rootInfo, err := os.Stat(absRoot)
	if err != nil {
		return nil, err
	}

	var files []string
	cappedFiles := false
	if !rootInfo.IsDir() {
		files = []string{absRoot}
	} else {
		walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, wErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if wErr != nil {
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if p != absRoot && (skippedWalkDirs[name] || strings.HasPrefix(name, ".")) {
					return filepath.SkipDir
				}
				return nil
			}
			if isSymlinkOrJunction(p, d.Type()) {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(name))
			if cg == nil && !defaultASTSearchExts[ext] {
				return nil
			}
			relFromRoot, rErr := filepath.Rel(absRoot, p)
			if rErr != nil {
				return nil
			}
			relSlash := filepath.ToSlash(relFromRoot)
			if cg != nil && !cg.MatchSimple(relSlash, name) {
				return nil
			}
			if info, sErr := d.Info(); sErr != nil || info.Size() == 0 || info.Size() > maxCachedOutlineFileBytes {
				return nil
			}
			if _, pErr := b.Policy.ResolveAndCheckRead(env.Cwd, p); pErr != nil {
				return nil
			}
			files = append(files, p)
			if len(files) >= maxASTSearchScanFiles {
				cappedFiles = true
				return fs.SkipAll
			}
			return nil
		})
		if walkErr != nil && walkErr != fs.SkipAll {
			return nil, walkErr
		}
	}

	if len(files) == 0 {
		return []SymbolSearchHit{}, nil
	}

	perFileHits := make([][]SymbolSearchHit, len(files))
	processOne := func(idx int, absPath string) {
		if ctx.Err() != nil {
			return
		}
		ol, oErr := defaultOutlineCache.getOrParse(env.Cwd, absPath)
		if oErr != nil || len(ol.Symbols) == 0 {
			return
		}
		sep := symbolSep(ol.File)
		var matched []SymbolSearchHit
		for _, s := range ol.Symbols {
			if len(kindFilter) > 0 && !kindFilter[strings.ToLower(s.Kind)] {
				continue
			}
			qName := qualifiedName(ol.Symbols, s, sep)
			if re != nil && !re.MatchString(s.Name) && !re.MatchString(qName) {
				continue
			}
			hitName := s.Name
			if qName != "" && strings.Contains(qName, sep) && !strings.Contains(s.Name, sep) {
				hitName = qName
			}
			matched = append(matched, SymbolSearchHit{
				File:      ol.File,
				Workspace: wsName,
				Kind:      s.Kind,
				Name:      hitName,
				Signature: s.Signature,
				StartLine: s.StartLine,
				EndLine:   s.EndLine,
			})
		}
		if len(matched) > 0 {
			perFileHits[idx] = matched
		}
	}

	if len(files) == 1 {
		processOne(0, files[0])
	} else {
		workers := minInt(len(files), minInt(8, maxInt(2, runtime.GOMAXPROCS(0))))
		var nextIdx atomic.Int32
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for {
					if ctx.Err() != nil {
						return
					}
					idx := int(nextIdx.Add(1) - 1)
					if idx >= len(files) {
						return
					}
					processOne(idx, files[idx])
				}
			}()
		}
		wg.Wait()
	}

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	var allHits []SymbolSearchHit
	for _, list := range perFileHits {
		allHits = append(allHits, list...)
	}
	sort.Slice(allHits, func(i, j int) bool {
		if allHits[i].File != allHits[j].File {
			return allHits[i].File < allHits[j].File
		}
		if allHits[i].StartLine != allHits[j].StartLine {
			return allHits[i].StartLine < allHits[j].StartLine
		}
		return allHits[i].Name < allHits[j].Name
	})

	if cappedFiles {
		env.AddWarning(fmt.Sprintf("ast.search: scanned first %d files (limit); narrow with { path } or { glob }", maxASTSearchScanFiles))
	}
	if len(allHits) > maxResults {
		total := len(allHits)
		allHits = allHits[:maxResults]
		env.AddWarning(fmt.Sprintf("ast.search: capped at %d of %d matching symbols; narrow path/glob/kind or pass { maxResults }", maxResults, total))
	}
	if allHits == nil {
		allHits = []SymbolSearchHit{}
	}
	return allHits, nil
}
