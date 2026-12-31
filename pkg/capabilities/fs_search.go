package capabilities

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aliothmoon/mcplex/internal/textenc"
	"github.com/aliothmoon/mcplex/pkg/events"
	"github.com/aliothmoon/mcplex/pkg/output"
	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
	"github.com/dlclark/regexp2/v2"
)

const (
	MaxSandboxReadBytes         = 2 * 1024 * 1024  // 2 MB default per file inside sandbox memory
	MaxExplicitSandboxReadBytes = 16 * 1024 * 1024 // 16 MB max when caller passes explicit { maxBytes }
	MaxSearchLineBytes          = 300              // UTF-8-safe per-line preview cap for search.rg (long lines warn)
)

var skippedWalkDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".next":        true,
	".nuxt":        true,
	"dist":         true,
	"build":        true,
	"target":       true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	".gradle":      true,
	".cxx":         true,
	".cache":       true,
}

// SearchHit represents a single structured search match returned to guest TypeScript.
type SearchHit struct {
	File      string   `json:"file"`
	Workspace string   `json:"workspace,omitempty"`
	Line      int      `json:"line"`
	Column    int      `json:"column,omitempty"`
	Text      string   `json:"text"`
	Before    []string `json:"before,omitempty"`
	After     []string `json:"after,omitempty"`
	Subtext   string   `json:"match,omitempty"`
}

// FSSearchBinder exposes `fs.*` and `search.*` to guest programs.
type FSSearchBinder struct {
	Policy    *policy.Engine
	Locks     *FileLockTable
	Events    *events.Hub
	SessionID string
	RunID     string
	hasRg     sync.Once
	rgBin     string
}

func (b *FSSearchBinder) resolveRg() string {
	b.hasRg.Do(func() {
		if p, err := exec.LookPath("rg"); err == nil {
			b.rgBin = p
		}
	})
	return b.rgBin
}

// readText implements fs.read for one path (shared by fs.cat and internal callers).
func (b *FSSearchBinder) readText(cwd, targetPath string, opts map[string]any) (string, error) {
	text, _, err := b.readTextCore(cwd, targetPath, opts)
	return text, err
}

func (b *FSSearchBinder) readTextCore(cwd, targetPath string, opts map[string]any) (string, string, error) {
	absPath, err := b.Policy.ResolveAndCheckRead(cwd, targetPath)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(absPath)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		tryDedup := func(candidate string) bool {
			dedupRel, ok := policy.DedupRepeatedRelativePrefix(candidate, 1)
			if !ok {
				return false
			}
			dAbs, dErr := b.Policy.ResolveAndCheckRead(cwd, dedupRel)
			if dErr != nil {
				return false
			}
			dInfo, dStErr := os.Stat(dAbs)
			if dStErr != nil {
				return false
			}
			absPath = dAbs
			info = dInfo
			err = nil
			return true
		}
		if !tryDedup(targetPath) {
			if rel := relDisplayPath(cwd, absPath); rel != targetPath && !filepath.IsAbs(rel) {
				tryDedup(rel)
			}
		}
	}
	if err != nil {
		return "", "", err
	}
	if info.IsDir() {
		return "", "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is a directory; use fs.list/fs.tree", targetPath)
	}
	startLine := optInt(opts, "startLine", optInt(opts, "offset", 0))
	endLine := optInt(opts, "endLine", 0)
	limit := optInt(opts, "limit", 0)
	hasRange := startLine > 0 || endLine > 0 || limit > 0
	withNumbers := optBool(opts, "lineNumbers", false)
	tail := optInt(opts, "tail", 0)
	explicitMB := optInt(opts, "maxBytes", 0)
	enc := firstString(opts, "encoding")
	if enc != "" {
		if vErr := textenc.ValidateLabel(enc); vErr != nil {
			return "", "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", vErr.Error())
		}
	}
	readCap := MaxSandboxReadBytes
	if explicitMB > 0 {
		readCap = minInt(explicitMB, MaxExplicitSandboxReadBytes)
	}
	if isGzipFile(absPath) {
		txt, gErr := readGzippedText(absPath, targetPath, startLine, endLine, limit, tail, withNumbers, readCap, enc)
		return txt, "", gErr
	}
	if tail > 0 {
		txt, lossy, tErr := readTailLinesWithEncoding(absPath, targetPath, tail, withNumbers, enc)
		warn := ""
		if tErr == nil && lossy > 0 {
			warn = fmt.Sprintf("fs.read: %s had %d invalid byte sequence(s) replaced with U+FFFD; pass { encoding } or fs.bytes()", targetPath, lossy)
		}
		return txt, warn, tErr
	}
	if info.Size() > int64(readCap) {
		if !hasRange {
			// When caller explicitly requests a sub-2MB byte budget (e.g. `{ maxBytes: 16000 }` on a 43KB or 800KB file),
			// stream-slice the requested head preview cleanly on a UTF-8/UTF-16 rune boundary instead of rejecting.
			if explicitMB > 0 && explicitMB < MaxSandboxReadBytes {
				txt, hErr := readBoundedHeadBytes(absPath, targetPath, readCap, withNumbers, enc)
				if hErr != nil {
					return "", "", hErr
				}
				warn := fmt.Sprintf("fs.read: %s truncated to first %d of %d bytes (maxBytes)", targetPath, readCap, info.Size())
				return txt, warn, nil
			}
			if explicitMB <= 0 {
				return "", "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is %d bytes (>2MB); pass { maxBytes } (up to 16MB), { startLine, endLine }, { tail: N }, or use search.rg", targetPath, info.Size())
			}
			if readCap < MaxExplicitSandboxReadBytes && info.Size() <= int64(MaxExplicitSandboxReadBytes) {
				return "", "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is %d bytes (>%dB maxBytes cap); raise { maxBytes } (up to 16MB), pass { startLine, endLine }, { tail: N }, or use search.rg", targetPath, info.Size(), readCap)
			}
			return "", "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is %d bytes (>%dB maxBytes cap); pass { startLine, endLine }, { tail: N }, or use search.rg", targetPath, info.Size(), readCap)
		}
		txt, rErr := readBoundedLineRange(absPath, targetPath, startLine, endLine, limit, withNumbers, enc)
		return txt, "", rErr
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return "", "", err
	}
	dec, ok, dErr := decodeTextBytesWithEncoding(raw, enc)
	if dErr != nil {
		return "", "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
	}
	if !ok {
		return "", "", binaryFileHostError(targetPath)
	}
	lossyWarn := ""
	if dec.LossyCount > 0 {
		lossyWarn = fmt.Sprintf("fs.read: %s had %d invalid byte sequence(s) replaced with U+FFFD; pass { encoding } or fs.bytes()", targetPath, dec.LossyCount)
	}
	text := strings.ReplaceAll(dec.Text, "\r\n", "\n")
	if withNumbers && !hasRange {
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		for i, l := range lines {
			lines[i] = fmt.Sprintf("%d: %s", i+1, l)
		}
		return strings.Join(lines, "\n"), lossyWarn, nil
	}
	if hasRange {
		lines := strings.Split(text, "\n")
		s := maxInt(1, startLine)
		e := len(lines)
		if endLine > 0 && endLine < e {
			e = endLine
		} else if limit > 0 && s+limit-1 < e {
			e = s + limit - 1
		}
		if s > len(lines) {
			return "", lossyWarn, nil
		}
		if e < s {
			return "", "", fmt.Errorf("invalid range: startLine (%d) > endLine (%d)", s, e)
		}
		selected := lines[s-1 : e]
		if withNumbers {
			numbered := make([]string, len(selected))
			for i, l := range selected {
				numbered[i] = fmt.Sprintf("%d: %s", s+i, l)
			}
			return strings.Join(numbered, "\n"), lossyWarn, nil
		}
		return strings.Join(selected, "\n"), lossyWarn, nil
	}
	return text, lossyWarn, nil
}

const maxGzipScanBytes = 64 * 1024 * 1024 // 64 MB streaming gunzip cap for range/tail reads

func isGzipFile(absPath string) bool {
	low := strings.ToLower(absPath)
	if !strings.HasSuffix(low, ".gz") && !strings.HasSuffix(low, ".gzip") {
		return false
	}
	f, err := os.Open(absPath)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [2]byte
	n, err := io.ReadFull(f, hdr[:])
	return err == nil && n == 2 && hdr[0] == 0x1f && hdr[1] == 0x8b
}

func readGzippedText(absPath, targetPath string, startLine, endLine, limit, tail int, withNumbers bool, readCap int, enc string) (string, error) {
	if readCap <= 0 {
		readCap = MaxSandboxReadBytes
	}
	f, err := os.Open(absPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("invalid gzip file %s: %w", targetPath, err)
	}
	defer gr.Close()

	hasRange := startLine > 0 || endLine > 0 || limit > 0
	if tail <= 0 && !hasRange {
		lr := &io.LimitedReader{R: gr, N: int64(readCap) + 1}
		raw, rErr := io.ReadAll(lr)
		if rErr != nil {
			return "", rErr
		}
		if len(raw) > readCap {
			return "", sandbox.NewHostError(sandbox.KindBadArgs, nil,
				"%s decompresses to >2MB; pass { maxBytes } (up to 16MB), { startLine, endLine }, { tail: N }, or use zlib.gunzipSync", targetPath)
		}
		dec, ok, dErr := decodeTextBytesWithEncoding(raw, enc)
		if dErr != nil {
			return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
		}
		if !ok {
			return "", binaryFileHostError(targetPath)
		}
		text := strings.ReplaceAll(dec.Text, "\r\n", "\n")
		if withNumbers {
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			for i, l := range lines {
				lines[i] = fmt.Sprintf("%d: %s", i+1, l)
			}
			return strings.Join(lines, "\n"), nil
		}
		return text, nil
	}

	sc := bufio.NewScanner(&io.LimitedReader{R: gr, N: maxGzipScanBytes})
	sc.Buffer(make([]byte, 64*1024), MaxSandboxReadBytes)

	if tail > 0 {
		if tail > 5000 {
			tail = 5000
		}
		ring := make([]string, tail)
		total := 0
		for sc.Scan() {
			rawLine := sc.Bytes()
			dec, ok, dErr := decodeTextBytesWithEncoding(rawLine, enc)
			if dErr != nil {
				return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
			}
			if !ok {
				return "", binaryFileHostError(targetPath)
			}
			ring[total%tail] = strings.TrimSuffix(dec.Text, "\r")
			total++
		}
		if scanErr := sc.Err(); scanErr != nil {
			return "", scanErr
		}
		if total == 0 {
			return "", nil
		}
		count := minInt(total, tail)
		startIdx := 0
		if total > tail {
			startIdx = total % tail
		}
		firstLineNo := total - count + 1
		out := make([]string, count)
		for i := 0; i < count; i++ {
			line := ring[(startIdx+i)%tail]
			if withNumbers {
				line = fmt.Sprintf("%d: %s", firstLineNo+i, line)
			}
			out[i] = line
		}
		return strings.Join(out, "\n"), nil
	}

	s := maxInt(1, startLine)
	e := endLine
	if e <= 0 && limit > 0 {
		e = s + limit - 1
	}
	if e <= 0 {
		e = s + 499
	}
	if e < s {
		return "", fmt.Errorf("invalid range: startLine (%d) > endLine (%d)", s, e)
	}
	var selected []string
	totalBytes := 0
	lineNum := 0
	for sc.Scan() {
		rawLine := sc.Bytes()
		lineNum++
		dec, ok, dErr := decodeTextBytesWithEncoding(rawLine, enc)
		if dErr != nil {
			return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
		}
		if !ok {
			return "", binaryFileHostError(targetPath)
		}
		if lineNum >= s && lineNum <= e {
			clean := strings.TrimSuffix(dec.Text, "\r")
			if withNumbers {
				clean = fmt.Sprintf("%d: %s", lineNum, clean)
			}
			totalBytes += len(clean) + 1
			if totalBytes > MaxSandboxReadBytes {
				return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "requested line range from '%s' exceeds 2MB sandbox read cap; request fewer lines", targetPath)
			}
			selected = append(selected, clean)
		}
		if lineNum >= e {
			break
		}
	}
	if scanErr := sc.Err(); scanErr != nil {
		return "", scanErr
	}
	return strings.Join(selected, "\n"), nil
}

func (b *FSSearchBinder) Bind(env *sandbox.ExecutionEnv) error {
	readFn := func(_ context.Context, args []any) (any, error) {
		targetPath, opts, err := parsePathAndOpts(args)
		if err != nil {
			return nil, err
		}
		resolvedTarget, err := resolvePathInEnv(env, targetPath, opts)
		if err != nil {
			return nil, err
		}
		text, warn, err := b.readTextCore(env.Cwd, resolvedTarget, opts)
		if err == nil && warn != "" {
			env.AddWarning(warn)
		}
		if err == nil && b.Events.Active() {
			absRead := resolvedTarget
			if !filepath.IsAbs(absRead) {
				absRead = filepath.Join(env.Cwd, absRead)
			}
			emitFileRead(b.Events, b.SessionID, b.RunID, "fs.read", env.Cwd, relDisplayPath(env.Cwd, absRead), filepath.Clean(absRead), formatReadOptsSummary(opts, len(text)), text)
		}
		return text, err
	}
	fsAsync := map[string]sandbox.AsyncHostFunc{
		"read": readFn,
		// fs.cat(paths, opts?) reads many files in parallel like `cat a b c`: unreadable files don't abort the call;
		// they map to null and are listed once under Warnings. Returns { [path]: text | null } in input order.
		// fs.cat("one path") is fs.read: it returns the text itself.
		"cat": func(ctx context.Context, args []any) (any, error) {
			if len(args) > 0 {
				if _, single := args[0].(string); single {
					return readFn(ctx, args)
				}
			}
			paths, ok := pathListArg(args)
			if !ok {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "pass a path or an array of paths")
			}
			var opts map[string]any
			if len(args) > 1 {
				opts, _ = args[1].(map[string]any)
			}
			if len(paths) > maxCatFiles {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "max %d files per call (got %d)", maxCatFiles, len(paths))
			}
			texts := make([]string, len(paths))
			errs := make([]error, len(paths))
			var wg sync.WaitGroup
			sem := make(chan struct{}, 8)
			for i, p := range paths {
				wg.Add(1)
				go func(i int, p string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					resolved, rErr := resolvePathInEnv(env, p, opts)
					if rErr != nil {
						errs[i] = rErr
						return
					}
					texts[i], errs[i] = b.readText(env.Cwd, resolved, opts)
				}(i, p)
			}
			wg.Wait()
			out := &sandbox.OrderedMap{}
			var failed []string
			for i, p := range paths {
				out.Keys = append(out.Keys, p)
				if errs[i] != nil {
					out.Vals = append(out.Vals, nil)
					failed = append(failed, p+" ("+catFailReason(errs[i])+")")
					continue
				}
				out.Vals = append(out.Vals, texts[i])
			}
			if len(failed) > 0 {
				env.AddWarning("fs.cat: null for " + joinLimited(failed, 8))
			}
			return out, nil
		},
		"write": func(ctx context.Context, args []any) (any, error) {
			var targetPath, content, eol string
			var opts map[string]any
			if len(args) >= 1 {
				if m, ok := args[0].(map[string]any); ok {
					opts = m
					targetPath = firstString(m, "path", "file", "file_path")
					content = firstString(m, "content", "text", "contents", "body")
					eol = firstString(m, "eol")
				} else if s, ok := args[0].(string); ok {
					targetPath = s
					if len(args) >= 2 {
						if c, ok := args[1].(string); ok {
							content = c
						}
					}
					opts = optsAt(args, 2)
					eol = firstString(opts, "eol")
				}
			}
			if targetPath == "" {
				return nil, errors.New("fs.write requires path and content")
			}
			resolvedTarget, err := resolvePathInEnv(env, targetPath, opts)
			if err != nil {
				return nil, err
			}
			absPath, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedTarget)
			if err != nil {
				return nil, err
			}
			if b.Locks != nil {
				owner := env.ExecID
				if owner == "" {
					owner = fmt.Sprintf("fswrite:%d", txOwnerSeq.Add(1))
				}
				relLock, lockErr := b.Locks.AcquireIn(ctx, env.Cwd, owner, absPath)
				if lockErr != nil {
					return nil, lockErr
				}
				defer relLock()
			}
			orig, rErr := os.ReadFile(absPath)
			data, err := applyEOL(targetPath, orig, rErr == nil, []byte(content), eol)
			if err != nil {
				return nil, err
			}
			if err := writeFilePreserveMode(absPath, data); err != nil {
				return nil, err
			}
			emitFileDiff(b.Events, b.SessionID, b.RunID, "", "", "fs.write", env.Cwd, relDisplayPath(env.Cwd, absPath), absPath, orig, data, rErr == nil, true)
			return map[string]any{
				"ok":    true,
				"path":  relDisplayPath(env.Cwd, absPath),
				"bytes": len(content),
			}, nil
		},
		// fs.stat(path) -> stat; fs.stat(paths[]) -> { [path]: stat | null } in 1 call (null = missing).
		"stat": func(_ context.Context, args []any) (any, error) {
			paths, isList := pathListArg(args)
			if !isList {
				targetPath, opts, err := parsePathAndOpts(args)
				if err != nil {
					return nil, err
				}
				return b.statPath(env, targetPath, opts)
			}
			if len(paths) > maxStatPaths {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "max %d paths per call (got %d)", maxStatPaths, len(paths))
			}
			opts := optsAt(args, 1)
			out := &sandbox.OrderedMap{Keys: paths, Vals: make([]any, len(paths))}
			var failed []string
			for i, p := range paths {
				st, err := b.statPath(env, p, opts)
				if err == nil {
					out.Vals[i] = st
				} else if !errors.Is(err, os.ErrNotExist) {
					failed = append(failed, p+" ("+catFailReason(err)+")")
				}
			}
			if len(failed) > 0 {
				env.AddWarning("fs.stat: null for " + joinLimited(failed, 8))
			}
			return out, nil
		},
		"list": func(_ context.Context, args []any) (any, error) {
			targetPath := "."
			var opts map[string]any
			if len(args) > 0 && args[0] != nil {
				targetPath, opts, _ = parsePathAndOpts(args)
				if targetPath == "" {
					targetPath = "."
				}
			}
			resolvedTarget, err := resolvePathInEnv(env, targetPath, opts)
			if err != nil {
				return nil, err
			}
			absPath, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedTarget)
			if err != nil {
				return nil, err
			}
			entries, err := os.ReadDir(absPath)
			if err != nil {
				return nil, err
			}
			limit := optInt(opts, "limit", 200)
			detail := optBool(opts, "detail", false)
			names := []any{}
			items := []map[string]any{}
			for _, e := range entries {
				if len(names)+len(items) >= limit {
					env.AddWarning(fmt.Sprintf("fs.list: capped at %d of %d entries; pass { limit }", limit, len(entries)))
					break
				}
				if !detail {
					// Like `ls -p`: plain names, directories end with "/".
					name := e.Name()
					if e.IsDir() {
						name += "/"
					}
					names = append(names, name)
					continue
				}
				info, _ := e.Info()
				var sz, mtimeMs int64
				if info != nil {
					sz = info.Size()
					mtimeMs = info.ModTime().UnixMilli()
				}
				name := e.Name()
				if e.IsDir() {
					name += "/" // same convention as the string form
				}
				items = append(items, map[string]any{
					"name":    name,
					"isDir":   e.IsDir(),
					"size":    sz,
					"mtimeMs": mtimeMs,
				})
			}
			if detail {
				return items, nil
			}
			return names, nil
		},
		"tree": func(_ context.Context, args []any) (any, error) {
			targetPath := "."
			maxDepth := 2
			var opts map[string]any
			if len(args) > 0 && args[0] != nil {
				p, parsedOpts, _ := parsePathAndOpts(args)
				opts = parsedOpts
				if p != "" {
					targetPath = p
				}
				maxDepth = optInt(opts, "depth", optInt(opts, "maxDepth", 2))
			}
			if len(args) > 1 {
				if d, ok := toInt(args[1]); ok && d > 0 {
					maxDepth = d
				}
			}
			if maxDepth < 1 {
				maxDepth = 1
			}
			if maxDepth > 5 {
				maxDepth = 5
			}
			resolvedTarget, err := resolvePathInEnv(env, targetPath, opts)
			if err != nil {
				return nil, err
			}
			absPath, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedTarget)
			if err != nil {
				return nil, err
			}
			tree := buildTreeList(b.Policy, env.Cwd, absPath, maxDepth, treeMaxItems)
			if len(tree) >= treeMaxItems {
				env.AddWarning(fmt.Sprintf("fs.tree: capped at %d entries; lower depth or use search.glob", treeMaxItems))
			}
			return tree, nil
		},
	}

	for name, fn := range b.fileOps(env) {
		fsAsync[name] = fn
	}
	// Sync: fs.exists returns a boolean directly, so `if (fs.exists(p))` works even without `await`.
	existsFn := func(_ context.Context, args []any) (any, error) {
		targetPath, opts, err := parsePathAndOpts(args)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(targetPath) == "" && firstString(opts, "workspace", "ws") == "" {
			return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "argument 'path' must be a non-empty string")
		}
		resolvedTarget, err := resolvePathInEnv(env, targetPath, opts)
		if err != nil {
			return nil, err
		}
		absPath, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedTarget)
		if err != nil {
			return nil, err // Denied / NeedsApproval: don't pretend a blocked path is missing
		}
		_, statErr := os.Stat(absPath)
		return statErr == nil, nil
	}
	fsSync := map[string]sandbox.SyncHostFunc{
		"exists":     existsFn,
		"existsSync": existsFn,
	}
	if err := env.SetNamespace("fs", fsAsync, fsSync); err != nil {
		return err
	}

	searchAsync := map[string]sandbox.AsyncHostFunc{
		"rg": func(ctx context.Context, args []any) (any, error) {
			q, err := parseSearchQuery(args)
			if err != nil {
				return nil, err
			}
			roots, err := b.resolveSearchRootsInEnv(env, q.path, q.opts)
			if err != nil {
				return nil, err
			}
			if q.mode != "" {
				if len(roots) == 1 {
					return b.runListSearch(ctx, env, roots[0], q)
				}
				return b.runListSearchMulti(ctx, env, roots, q)
			}
			hits := []SearchHit{}
			total := 0
			hasUnknownCap := false
			for _, searchRoot := range roots {
				rem := q.maxResults - len(hits)
				if rem <= 0 {
					hasUnknownCap = true
					break
				}
				subQ := q
				subQ.maxResults = rem
				subHits, subTotal, sErr := b.runTextOrRegexSearch(ctx, env.Cwd, searchRoot, subQ)
				if sErr != nil {
					return nil, sErr
				}
				hits = append(hits, subHits...)
				if subTotal < 0 {
					hasUnknownCap = true
				} else {
					total += subTotal
				}
			}
			if env.Workspaces != nil && env.Workspaces.IsMulti() {
				for i := range hits {
					absHit := hits[i].File
					if !filepath.IsAbs(absHit) {
						absHit = filepath.Join(env.Cwd, filepath.FromSlash(absHit))
					}
					hits[i].Workspace = workspaceNameForPath(env, absHit)
				}
			}
			if hasUnknownCap {
				total = -1
			}
			if len(hits) >= q.maxResults && (total < 0 || total > len(hits)) {
				env.AddWarning(fmt.Sprintf("search.rg: capped at %d%s hits; narrow path/glob, pass { maxResults }, or use { count: true } for totals", q.maxResults, ofTotal(total)))
			}
			if cut := countCutLines(hits); cut > 0 {
				env.AddWarning(fmt.Sprintf("search.rg: %d long line(s) cut at %dB; fs.read the line range for full text", cut, MaxSearchLineBytes))
			}
			if b.Events.Active() {
				emitSearchHits(b.Events, b.SessionID, b.RunID, "search.rg", roots[0], q.pattern, hits, total)
			}
			return hits, nil
		},
		"glob": func(ctx context.Context, args []any) (any, error) {
			pat, opts, err := parsePatternAndOpts(args)
			if err != nil {
				return nil, err
			}
			subPath := firstString(opts, "path", "dir", "cwd")
			if subPath == "" {
				subPath = "."
			}
			roots, err := b.resolveSearchRootsInEnv(env, subPath, opts)
			if err != nil {
				return nil, err
			}
			maxResults := optInt(opts, "maxResults", optInt(opts, "limit", 500))
			if maxResults > 20000 {
				maxResults = 20000
			}
			var files []string
			total := 0
			note := ""
			if len(roots) == 1 {
				files, total, note, err = b.runGlobSearch(ctx, env.Cwd, roots[0], pat, maxResults)
				if err != nil {
					return nil, err
				}
			} else {
				seen := map[string]bool{}
				files = []string{}
				for _, root := range roots {
					subFiles, subTotal, subNote, gErr := b.runGlobSearch(ctx, env.Cwd, root, pat, maxResults)
					if gErr != nil {
						return nil, gErr
					}
					if note == "" && subNote != "" {
						note = subNote
					}
					for _, f := range subFiles {
						if seen[f] {
							continue
						}
						seen[f] = true
						files = append(files, f)
					}
					if subTotal > len(subFiles) {
						total += subTotal - len(subFiles)
					}
				}
				sort.Strings(files)
				total += len(files)
				if len(files) > maxResults {
					files = files[:maxResults]
				}
			}
			if total > len(files) {
				env.AddWarning(fmt.Sprintf("search.glob: capped at %d of %d files; narrow path or pass { maxResults }", len(files), total))
			}
			if strings.HasPrefix(note, "scan stopped") {
				env.AddWarning("search.glob: " + note)
			}
			if b.Events.Active() {
				emitSearchFiles(b.Events, b.SessionID, b.RunID, "search.glob", roots[0], pat, files, total)
			}
			if optBool(opts, "detail", false) {
				items := make([]map[string]any, 0, len(files))
				for _, rel := range files {
					abs := rel
					if !filepath.IsAbs(abs) {
						abs = filepath.Join(env.Cwd, filepath.FromSlash(rel))
					}
					var sz, mtimeMs int64
					if st, stErr := os.Stat(abs); stErr == nil {
						sz = st.Size()
						mtimeMs = st.ModTime().UnixMilli()
					}
					item := map[string]any{
						"path":    rel,
						"size":    sz,
						"mtimeMs": mtimeMs,
					}
					if wsName := workspaceNameForPath(env, abs); wsName != "" {
						item["workspace"] = wsName
					}
					items = append(items, item)
				}
				if optBool(opts, "withMeta", false) {
					return map[string]any{"files": items, "note": note}, nil
				}
				return items, nil
			}
			if optBool(opts, "withMeta", false) {
				return map[string]any{"files": files, "note": note}, nil
			}
			return files, nil
		},
	}
	return env.SetNamespace("search", searchAsync, nil)
}

const (
	maxCatFiles         = 200
	maxStatPaths        = 1000
	maxContextLines     = 50
	defaultRgMaxResults = 100
	treeMaxItems        = 300
)

type searchQuery struct {
	pattern       string
	path          string
	glob          string
	literal       bool
	pcre2         bool
	caseSensitive bool
	contextLines  int
	maxResults    int
	mode          string // "" (hits) | "files" (rg -l) | "count" (rg -c)
	opts          map[string]any
}

func parseSearchQuery(args []any) (searchQuery, error) {
	q := searchQuery{
		path:          ".",
		caseSensitive: true,
		maxResults:    defaultRgMaxResults,
	}
	if len(args) == 0 || args[0] == nil {
		return q, sandbox.NewHostError(sandbox.KindBadArgs, nil, "requires a pattern string or options object")
	}
	var opts map[string]any
	if s, ok := args[0].(string); ok {
		q.pattern = s
		if len(args) > 1 {
			if m, ok := args[1].(map[string]any); ok {
				opts = m
			} else if p, ok := args[1].(string); ok && p != "" {
				q.path = p
			}
		}
	} else if m, ok := args[0].(map[string]any); ok {
		opts = m
		q.pattern = firstString(m, "pattern", "query", "regex", "text", "q")
	}
	if q.pattern == "" {
		return q, sandbox.NewHostError(sandbox.KindBadArgs, nil, "'pattern' cannot be empty")
	}
	q.opts = opts
	if opts != nil {
		if p := firstString(opts, "path", "dir", "directory"); p != "" {
			q.path = p
		}
		q.glob = firstString(opts, "glob", "globPattern", "include")
		q.literal = optBool(opts, "literal", optBool(opts, "fixedStrings", false))
		q.pcre2 = optBool(opts, "pcre2", optBool(opts, "P", false))
		if optBool(opts, "ignoreCase", optBool(opts, "ic", false)) {
			q.caseSensitive = false
		} else if v, exists := opts["caseSensitive"]; exists {
			if b, ok := v.(bool); ok {
				q.caseSensitive = b
			}
		}
		q.contextLines = optInt(opts, "contextLines", optInt(opts, "context", optInt(opts, "C", 0)))
		if q.contextLines > maxContextLines {
			q.contextLines = maxContextLines
		}
		switch {
		case optBool(opts, "filesOnly", optBool(opts, "l", optBool(opts, "filesWithMatches", false))):
			q.mode = "files"
		case optBool(opts, "count", optBool(opts, "c", false)):
			q.mode = "count"
		}
		defaultMax := defaultRgMaxResults
		if q.mode != "" {
			defaultMax = defaultRgListResults
		}
		q.maxResults = optInt(opts, "maxResults", optInt(opts, "limit", defaultMax))
		if q.maxResults <= 0 {
			q.maxResults = defaultMax
		}
		if q.maxResults > 2000 {
			q.maxResults = 2000
		}
	}
	return q, nil
}

func invalidRegexError(pattern, detail string) error {
	detail = strings.TrimSpace(detail)
	if strings.Contains(detail, "\n") {
		var kept []string
		for _, l := range strings.Split(detail, "\n") {
			if t := strings.TrimSpace(l); t != "" {
				kept = append(kept, t)
				if len(kept) >= 6 {
					break
				}
			}
		}
		detail = strings.Join(kept, " | ")
	}
	return sandbox.NewHostError(sandbox.KindBadArgs, nil,
		"invalid regex %q: %s (in JS strings/templates escape backslashes as \\\\ or pass { literal: true })",
		pattern, detail)
}

var errRgPCRE2Unavailable = errors.New("ripgrep compiled without PCRE2")

// patternLikelyNeedsPCRE2 detects unescaped ECMAScript/PCRE2 lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`)
// and backreferences (`\1`..`\9`, `\k<`) that Rust's default `regex` crate rejects without `--pcre2`.
func patternLikelyNeedsPCRE2(pat string) bool {
	inClass := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' {
			if i+1 < len(pat) {
				next := pat[i+1]
				if !inClass && ((next >= '1' && next <= '9') || next == 'k') {
					return true
				}
				i++
			}
			continue
		}
		if c == '[' && !inClass {
			inClass = true
			continue
		}
		if c == ']' && inClass {
			inClass = false
			continue
		}
		if !inClass && c == '(' && i+2 < len(pat) && pat[i+1] == '?' {
			switch pat[i+2] {
			case '=', '!':
				return true
			case '<':
				if i+3 < len(pat) && (pat[i+3] == '=' || pat[i+3] == '!') {
					return true
				}
			}
		}
	}
	return false
}

// execRgSearch runs `rg` with automatic `--pcre2` promotion when the regex uses look-around/backreferences
// (either detected upfront or when Rust `regex` reports `"is not supported"`), and returns `errRgPCRE2Unavailable`
// if the installed `rg` binary lacks PCRE2 support so callers seamlessly fall back to Go `regexp2`.
func execRgSearch(ctx context.Context, rgBin string, baseFlags []string, q searchQuery, searchRoot string, maxStdout int) (*limitedSyncBuffer, bool, error) {
	usePCRE2 := !q.literal && (q.pcre2 || patternLikelyNeedsPCRE2(q.pattern))

	runOnce := func(withPCRE2 bool) (*limitedSyncBuffer, string, int, error) {
		args := make([]string, 0, len(baseFlags)+8)
		args = append(args, baseFlags...)
		if q.literal {
			args = append(args, "--fixed-strings")
		} else if withPCRE2 {
			args = append(args, "--pcre2")
		}
		if !q.caseSensitive {
			args = append(args, "--ignore-case")
		} else {
			args = append(args, "--case-sensitive")
		}
		if q.glob != "" {
			args = append(args, "-g", q.glob)
		}
		args = append(args, "--", q.pattern, searchRoot)

		rgCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(rgCtx, rgBin, args...)
		setSysProcAttrHide(cmd)
		stdout := newLimitedSyncBuffer(maxStdout)
		stderr := newLimitedSyncBuffer(128 * 1024)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		err := cmd.Run()
		if err == nil {
			return stdout, "", 0, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && rgCtx.Err() == nil {
			return stdout, strings.TrimSpace(stderr.String()), exitErr.ExitCode(), err
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, "", -1, fmt.Errorf("search.rg canceled: %w", ctx.Err())
		}
		if rgCtx.Err() != nil {
			return nil, "", -1, fmt.Errorf("search.rg timed out: %w", rgCtx.Err())
		}
		return nil, "", -1, err
	}

	stdout, errMsg, code, err := runOnce(usePCRE2)
	if err == nil {
		return stdout, false, nil
	}
	if code == 1 {
		return stdout, true, nil
	}
	if code == 2 && !q.literal {
		low := strings.ToLower(errMsg)
		if !usePCRE2 && strings.Contains(low, "is not supported") {
			stdout, errMsg, code, err = runOnce(true)
			if err == nil {
				return stdout, false, nil
			}
			if code == 1 {
				return stdout, true, nil
			}
			low = strings.ToLower(errMsg)
		}
		if strings.Contains(low, "pcre2 is not available") {
			return nil, false, errRgPCRE2Unavailable
		}
		if strings.Contains(low, "regex") || strings.Contains(low, "pcre2") {
			return nil, false, invalidRegexError(q.pattern, errMsg)
		}
		return nil, false, fmt.Errorf("invalid search pattern: %s", errMsg)
	}
	if code == 2 {
		return nil, false, fmt.Errorf("invalid search pattern: %s", errMsg)
	}
	return nil, false, err
}

// runTextOrRegexSearch returns hits and the total number of matches (-1 when unknown, e.g. Go fallback).
func (b *FSSearchBinder) runTextOrRegexSearch(ctx context.Context, workspaceCwd, searchRoot string, q searchQuery) ([]SearchHit, int, error) {
	if rgBin := b.resolveRg(); rgBin != "" {
		hits, total, err := runRgJSON(ctx, b.Policy, rgBin, workspaceCwd, searchRoot, q)
		if err == nil {
			return hits, total, nil
		}
		if ctx.Err() != nil {
			return nil, -1, ctx.Err()
		}
		var he *sandbox.HostError
		if errors.As(err, &he) {
			return nil, -1, err
		}
	}
	return runGoFallbackSearch(ctx, b.Policy, workspaceCwd, searchRoot, q)
}

func canSearchPath(pol *policy.Engine, workspaceCwd, p string, cache map[string]bool) bool {
	if pol == nil {
		return true
	}
	if cache != nil {
		if allowed, ok := cache[p]; ok {
			return allowed
		}
	}
	_, err := pol.ResolveAndCheckRead(workspaceCwd, p)
	allowed := err == nil
	if cache != nil {
		cache[p] = allowed
	}
	return allowed
}

type cachedRealDir struct {
	realDir string
	ok      bool
}

// fastPathChecker caches symlink-resolved parent directories (`ResolveRealPath` once per unique directory)
// and evaluates `pol.CheckResolvedRead` in memory for regular non-symlink files, avoiding per-file
// `EvalSymlinks` (`CreateFileW` + `GetFinalPathNameByHandleW`) syscall storms on large trees.
type fastPathChecker struct {
	pol          *policy.Engine
	workspaceCwd string
	fileCache    map[string]bool
	dirCache     map[string]cachedRealDir
}

func newFastPathChecker(pol *policy.Engine, workspaceCwd string) *fastPathChecker {
	return &fastPathChecker{
		pol:          pol,
		workspaceCwd: workspaceCwd,
		fileCache:    map[string]bool{},
		dirCache:     map[string]cachedRealDir{},
	}
}

func (c *fastPathChecker) allowFile(p string) bool {
	if c == nil || c.pol == nil {
		return true
	}
	if allowed, ok := c.fileCache[p]; ok {
		return allowed
	}
	var absP string
	if filepath.IsAbs(p) {
		absP = filepath.Clean(p)
	} else {
		absP = filepath.Clean(filepath.Join(c.workspaceCwd, p))
	}
	base := filepath.Base(absP)
	if runtime.GOOS == "windows" && strings.ContainsRune(base, ':') {
		c.fileCache[p] = false
		return false
	}
	dir := filepath.Dir(absP)
	de, ok := c.dirCache[dir]
	if !ok {
		_, realD, err := c.pol.ResolveRealPath(c.workspaceCwd, dir)
		de = cachedRealDir{realDir: realD, ok: err == nil}
		c.dirCache[dir] = de
	}
	var allowed bool
	if de.ok {
		if fi, lerr := os.Lstat(absP); lerr == nil && fi.Mode().Type() == 0 {
			allowed = c.pol.CheckResolvedRead(p, absP, filepath.Join(de.realDir, base)) == nil
		} else {
			_, err := c.pol.ResolveAndCheckRead(c.workspaceCwd, p)
			allowed = err == nil
		}
	} else {
		_, err := c.pol.ResolveAndCheckRead(c.workspaceCwd, p)
		allowed = err == nil
	}
	c.fileCache[p] = allowed
	return allowed
}

func runRgJSON(ctx context.Context, pol *policy.Engine, rgBin, workspaceCwd, searchRoot string, q searchQuery) ([]SearchHit, int, error) {
	baseFlags := []string{"--json", "--line-number", "--column", "--no-heading", "--color=never"}
	if q.contextLines > 0 {
		baseFlags = append(baseFlags, fmt.Sprintf("-C%d", q.contextLines))
	}
	stdout, noMatches, err := execRgSearch(ctx, rgBin, baseFlags, q, searchRoot, 2*1024*1024)
	if err != nil {
		return nil, -1, err
	}
	if noMatches {
		return []SearchHit{}, 0, nil
	}

	type rgEvent struct {
		Type string `json:"type"`
		Data struct {
			Path struct {
				Text string `json:"text"`
			} `json:"path"`
			Lines struct {
				Text string `json:"text"`
			} `json:"lines"`
			LineNumber int `json:"line_number"`
			Submatches []struct {
				Start int `json:"start"`
				Match struct {
					Text string `json:"text"`
				} `json:"match"`
			} `json:"submatches"`
		} `json:"data"`
	}

	hits := []SearchHit{}
	total := 0
	// Context lines arrive as separate "context" events (and adjacent matches double as context),
	// so keep a rolling window for `before` and extend recent hits' `after` as later lines stream in.
	type seenLine struct {
		n    int
		text string
	}
	var window []seenLine
	fileStart := 0 // index in hits of the first hit of the current file
	full := false
	skipFile := false
	checker := newFastPathChecker(pol, workspaceCwd)
	scanner := bufio.NewScanner(strings.NewReader(stdout.String()))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var ev rgEvent
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case "begin":
			window = window[:0]
			fileStart = len(hits)
			skipFile = !checker.allowFile(ev.Data.Path.Text)
			continue
		case "match", "context":
			if skipFile || !checker.allowFile(ev.Data.Path.Text) {
				continue
			}
		default:
			continue
		}
		if ev.Type == "match" {
			total++
		}
		n := ev.Data.LineNumber
		lineText := strings.TrimRight(ev.Data.Lines.Text, "\r\n")
		if len(lineText) > MaxSearchLineBytes {
			lineText = output.SliceUTF8Bytes(lineText, MaxSearchLineBytes) + "..."
		}
		if q.contextLines > 0 {
			for i := fileStart; i < len(hits); i++ {
				if n > hits[i].Line && n <= hits[i].Line+q.contextLines {
					hits[i].After = append(hits[i].After, lineText)
				}
			}
		}
		if ev.Type == "match" && !full {
			col := 1
			sub := ""
			if len(ev.Data.Submatches) > 0 {
				col = ev.Data.Submatches[0].Start + 1
				sub = ev.Data.Submatches[0].Match.Text
			}
			hit := SearchHit{
				File:    relDisplayPath(workspaceCwd, ev.Data.Path.Text),
				Line:    n,
				Column:  col,
				Text:    lineText,
				Subtext: sub,
			}
			for _, w := range window {
				if w.n >= n-q.contextLines && w.n < n {
					hit.Before = append(hit.Before, w.text)
				}
			}
			hits = append(hits, hit)
			full = len(hits) >= q.maxResults
		}
		if q.contextLines > 0 {
			window = append(window, seenLine{n, lineText})
			if len(window) > q.contextLines {
				window = window[1:]
			}
		}
	}
	if stdout.droppedBytes() > 0 {
		total = -1 // rg output overflowed the buffer: true total unknown
	}
	return hits, total, nil
}

func runGoFallbackSearch(ctx context.Context, pol *policy.Engine, workspaceCwd, searchRoot string, q searchQuery) ([]SearchHit, int, error) {
	var re *regexp.Regexp
	var re2 *regexp2.Regexp
	var err error

	pat := q.pattern
	if q.literal {
		pat = regexp.QuoteMeta(pat)
	}
	goPat := pat
	if !q.caseSensitive {
		goPat = "(?i)" + goPat
	}
	if !q.pcre2 && !patternLikelyNeedsPCRE2(q.pattern) {
		re, err = regexp.Compile(goPat)
	} else {
		err = errRgPCRE2Unavailable
	}
	if err != nil {
		opts := regexp2.None
		if !q.caseSensitive {
			opts |= regexp2.IgnoreCase
		}
		var err2 error
		re2, err2 = regexp2.Compile(pat, opts)
		if err2 != nil {
			detail := err.Error()
			if errors.Is(err, errRgPCRE2Unavailable) {
				detail = err2.Error()
			}
			return nil, 0, invalidRegexError(q.pattern, detail)
		}
		re2.MatchTimeout = 100 * time.Millisecond
	}

	matchLine := func(line string) (int, int, bool) {
		if re != nil {
			loc := re.FindStringIndex(line)
			if loc == nil {
				return 0, 0, false
			}
			return loc[0], loc[1], true
		}
		m, mErr := re2.FindStringMatch(line)
		if mErr != nil || m == nil {
			return 0, 0, false
		}
		bOff, bLen := m.ByteRange()
		bOff = maxInt(0, minInt(bOff, len(line)))
		return bOff, minInt(len(line), bOff+maxInt(0, bLen)), true
	}

	var globMatcher *compiledGlob
	if q.glob != "" {
		globMatcher, err = compileGlob(q.glob)
		if err != nil {
			return nil, 0, err
		}
	}

	var files []string
	info, err := os.Stat(searchRoot)
	if err != nil {
		return nil, 0, err
	}
	if !info.IsDir() {
		checker := newFastPathChecker(pol, workspaceCwd)
		if checker.allowFile(searchRoot) {
			files = []string{searchRoot}
		}
	} else {
		skipStd := !pathTouchesSkippedDir(workspaceCwd, searchRoot)
		cand := walkFilesParallel(ctx, pol, workspaceCwd, []string{searchRoot}, skipStd)
		if globMatcher == nil {
			files = cand
		} else {
			for _, p := range cand {
				if globMatcher.MatchSimple(filepath.ToSlash(p), filepath.Base(p)) {
					files = append(files, p)
				}
			}
		}
	}

	hits := []SearchHit{}
	hasMore := false
	for _, f := range files {
		if ctx.Err() != nil || hasMore {
			break
		}
		fi, err := os.Stat(f)
		if err != nil || fi.Size() > MaxSandboxReadBytes {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			continue
		}
		lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		rel := relDisplayPath(workspaceCwd, f)
		for idx, line := range lines {
			bStart, bEnd, ok := matchLine(line)
			if !ok {
				continue
			}
			if len(hits) >= q.maxResults {
				hasMore = true
				break
			}
			var before, after []string
			if q.contextLines > 0 {
				for b := maxInt(0, idx-q.contextLines); b < idx; b++ {
					before = append(before, lines[b])
				}
				for a := idx + 1; a <= minInt(len(lines)-1, idx+q.contextLines); a++ {
					after = append(after, lines[a])
				}
			}
			txt := line
			if len(txt) > MaxSearchLineBytes {
				txt = output.SliceUTF8Bytes(txt, MaxSearchLineBytes) + "..."
			}
			hits = append(hits, SearchHit{
				File:    rel,
				Line:    idx + 1,
				Column:  bStart + 1,
				Text:    txt,
				Before:  before,
				After:   after,
				Subtext: line[bStart:bEnd],
			})
		}
	}
	if hasMore {
		return hits, -1, nil
	}
	return hits, len(hits), nil
}

// runGlobSearch returns up to maxResults files plus the total number of matches.
// Combines literal directory prefix pushdown, ripgrep (`rg --files`) `.gitignore`-aware fast path,
// and a bounded parallel zero-syscall Go walker so even 200k-file C++/Android/AOSP trees resolve in milliseconds.
const (
	defaultGlobScanTimeout = 8 * time.Second
	maxGlobScanTimeout     = 15 * time.Second
	maxGlobWalkEntries     = 250000
)

// globScanBudget bounds a single search.glob call well below the parent VM timeout
// so a broad glob on a massive tree (e.g. D:/Program or huge build intermediates)
// returns partial matches + warning instead of aborting the entire Promise.all turn.
func globScanBudget(parent context.Context) time.Duration {
	deadline, ok := parent.Deadline()
	if !ok {
		return defaultGlobScanTimeout
	}
	rem := time.Until(deadline)
	if rem <= 500*time.Millisecond {
		return rem
	}
	capDur := defaultGlobScanTimeout
	if rem > 25*time.Second {
		capDur = maxGlobScanTimeout
	}
	budget := rem * 60 / 100
	if budget > capDur {
		budget = capDur
	}
	if rem > 3*time.Second && budget > rem-1500*time.Millisecond {
		budget = rem - 1500*time.Millisecond
	}
	if budget < 500*time.Millisecond {
		budget = 500 * time.Millisecond
	}
	return budget
}

// extractRgBasenameGlobs returns a sound superset of filename-only `--glob=` patterns for `rg --files`
// when every expanded branch constrains the basename (e.g. `**/*.so` -> `["*.so"]`,
// `**/llvm-objdump.exe` -> `["llvm-objdump.exe"]`, `**/*.{go,md}` -> `["*.go", "*.md"]`).
// Returns nil when any branch can match arbitrary filenames (e.g. `**/*`, `foo/**`, `[...]`).
func extractRgBasenameGlobs(parts []compiledGlobPart) []string {
	if len(parts) == 0 || len(parts) > 16 {
		return nil
	}
	seen := make(map[string]struct{}, len(parts))
	globs := make([]string, 0, len(parts))
	for _, part := range parts {
		raw := strings.TrimRight(strings.TrimPrefix(part.raw, "./"), "/")
		if raw == "" || strings.HasSuffix(raw, "**") {
			return nil
		}
		base := path.Base(raw)
		if base == "" || base == "." || base == "*" ||
			strings.Contains(base, "**") ||
			strings.HasPrefix(base, "!") ||
			strings.ContainsAny(base, "[]{}") {
			return nil
		}
		if _, ok := seen[base]; ok {
			continue
		}
		seen[base] = struct{}{}
		globs = append(globs, base)
	}
	return globs
}

func (b *FSSearchBinder) runGlobSearch(ctx context.Context, workspaceCwd, searchRoot, pattern string, maxResults int) ([]string, int, string, error) {
	if maxResults <= 0 {
		maxResults = 200
	}
	// Precompile and validate brace expansion caps BEFORE walking the workspace!
	exactGlob, err := compileGlob(pattern)
	if err != nil {
		return nil, 0, "", err
	}

	rootInfo, stErr := os.Stat(searchRoot)
	if stErr != nil {
		return []string{}, 0, "", nil
	}
	if !rootInfo.IsDir() {
		checker := newFastPathChecker(b.Policy, workspaceCwd)
		if checker.allowFile(searchRoot) && exactGlob.Match(filepath.Base(searchRoot)) {
			return []string{relDisplayPath(workspaceCwd, searchRoot)}, 1, "", nil
		}
		return []string{}, 0, "", nil
	}

	type candidateSet struct {
		files     []string
		unchecked bool // true when returned raw from `rg --files` so `checker.allowFile` runs lazily ONLY on glob matches!
	}

	checker := newFastPathChecker(b.Policy, workspaceCwd)
	total := 0
	matchFiles := func(cs candidateSet, cg *compiledGlob) []string {
		matched := []string{}
		total = 0
		for _, abs := range cs.files {
			relToSearch, relErr := filepath.Rel(searchRoot, abs)
			if relErr != nil {
				relToSearch = abs
			}
			relSlash := filepath.ToSlash(relToSearch)
			if cg.Match(relSlash) {
				if cs.unchecked && !checker.allowFile(abs) {
					continue
				}
				total++
				if len(matched) < maxResults {
					matched = append(matched, relDisplayPath(workspaceCwd, abs))
				}
			}
		}
		sort.Strings(matched)
		return matched
	}

	budget := globScanBudget(ctx)
	scanCtx, scanCancel := context.WithTimeout(ctx, budget)
	defer scanCancel()

	explicitSubPath := filepath.Clean(searchRoot) != filepath.Clean(workspaceCwd)
	rootTouchesSkipped := pathTouchesSkippedDir(workspaceCwd, searchRoot)
	rgBin := b.resolveRg()

	collectForGlob := func(cg *compiledGlob, forceNoIgnore bool) (candidateSet, bool, []string, bool, bool) {
		prefixes, patTouchesSkipped := extractGlobDirPrefixes(cg.parts)
		baseGlobs := extractRgBasenameGlobs(cg.parts)
		touchesSkipped := rootTouchesSkipped || patTouchesSkipped
		targetDirs, directFiles := resolveGlobTargets(b.Policy, workspaceCwd, searchRoot, prefixes)
		if len(targetDirs) == 0 {
			return candidateSet{files: directFiles}, false, prefixes, len(baseGlobs) > 0, false
		}
		if rgBin != "" {
			noIgnore := forceNoIgnore || touchesSkipped
			if rgFiles, ok, truncated := runRgFiles(scanCtx, rgBin, workspaceCwd, targetDirs, baseGlobs, noIgnore); ok {
				if len(directFiles) > 0 {
					rgFiles = append(rgFiles, directFiles...)
				}
				return candidateSet{files: rgFiles, unchecked: true}, !noIgnore, prefixes, len(baseGlobs) > 0, truncated
			}
		}
		skipStd := !touchesSkipped && !forceNoIgnore
		walked, truncated := walkFilesParallelBounded(scanCtx, b.Policy, workspaceCwd, targetDirs, skipStd, maxGlobWalkEntries)
		if len(directFiles) > 0 {
			walked = append(walked, directFiles...)
		}
		return candidateSet{files: walked, unchecked: false}, skipStd, prefixes, false, truncated
	}

	allFiles, usedFilteredScan, exactPrefixes, usedBaseGlobs, scanTruncated := collectForGlob(exactGlob, false)
	exact := matchFiles(allFiles, exactGlob)
	// If Pass 1 skipped ignored/standard build directories (via `rg` `.ignore` rules or Go walker `skippedWalkDirs`)
	// when the caller explicitly scoped `path` or a literal prefix, retry unfiltered within the same soft scan budget.
	if len(exact) == 0 && !scanTruncated && scanCtx.Err() == nil && usedFilteredScan && (explicitSubPath || rootTouchesSkipped || !(len(exactPrefixes) == 1 && exactPrefixes[0] == "")) {
		noIgnoreFiles, _, _, _, noIgnoreTrunc := collectForGlob(exactGlob, true)
		exact = matchFiles(noIgnoreFiles, exactGlob)
		if noIgnoreTrunc {
			scanTruncated = true
		}
	}
	if scanTruncated && ctx.Err() == nil {
		return exact, total, fmt.Sprintf("scan stopped after %s on large directory (partial results); narrow path or pattern for complete results", budget.Round(100*time.Millisecond)), nil
	}
	if len(exact) > 0 || ctx.Err() != nil {
		return exact, total, "", nil
	}

	ensureFullRootFiles := func() (candidateSet, bool) {
		if len(exactPrefixes) == 1 && exactPrefixes[0] == "" && !usedBaseGlobs {
			return allFiles, scanTruncated
		}
		fullGlob := &compiledGlob{parts: []compiledGlobPart{{raw: "**/*"}}}
		cs, _, _, _, trunc := collectForGlob(fullGlob, false)
		return cs, trunc
	}

	// Smart fallback 1 (inspired by agy-fast v0.2.2): expand regex alternation `a|b` mistakenly passed to glob
	if strings.Contains(pattern, "|") && !strings.Contains(pattern, "{") && scanCtx.Err() == nil {
		expanded := "*{" + strings.ReplaceAll(pattern, "|", ",") + "}*"
		altGlob, altErr := compileGlob(expanded)
		if altErr != nil {
			return nil, 0, "", altErr
		}
		altFiles, _, _, _, altTrunc := collectForGlob(altGlob, false)
		recovered := matchFiles(altFiles, altGlob)
		if len(recovered) > 0 {
			return recovered, total, fmt.Sprintf("auto-expanded regex '|' to glob '%s'", expanded), nil
		}
		if altTrunc && ctx.Err() == nil {
			return []string{}, 0, fmt.Sprintf("scan stopped after %s on large directory (partial results); narrow path or pattern for complete results", budget.Round(100*time.Millisecond)), nil
		}
	}

	// Smart fallback 2: bare keyword without wildcards, slashes, or extension dots -> substring match
	if !strings.ContainsAny(pattern, "*?[]{}/\\.") && scanCtx.Err() == nil {
		sub := strings.ToLower(pattern)
		fullCS, fullTrunc := ensureFullRootFiles()
		recovered := []string{}
		total = 0
		for _, abs := range fullCS.files {
			rel := relDisplayPath(workspaceCwd, abs)
			if strings.Contains(strings.ToLower(rel), sub) {
				if fullCS.unchecked && !checker.allowFile(abs) {
					continue
				}
				total++
				if len(recovered) < maxResults {
					recovered = append(recovered, rel)
				}
			}
		}
		sort.Strings(recovered)
		if len(recovered) > 0 {
			return recovered, total, fmt.Sprintf("bare keyword matched as '*%s*'", pattern), nil
		}
		if fullTrunc && ctx.Err() == nil {
			return []string{}, 0, fmt.Sprintf("scan stopped after %s on large directory (partial results); narrow path or pattern for complete results", budget.Round(100*time.Millisecond)), nil
		}
	}

	return []string{}, 0, "", nil
}

// extractGlobDirPrefixes extracts static literal directory prefixes from brace-expanded glob branches
// (e.g. `scripts/{staging,guest}/**/*` -> `["scripts/staging", "scripts/guest"]`, `native/**/*.map` -> `["native"]`)
// and reports whether any literal segment explicitly names a `skippedWalkDirs` directory (such as `build` or `dist`).
func extractGlobDirPrefixes(parts []compiledGlobPart) ([]string, bool) {
	if len(parts) == 0 {
		return []string{""}, false
	}
	touchesSkipped := false
	rawPrefixes := make([]string, 0, len(parts))
	hasRootWildcard := false

	for _, part := range parts {
		p := strings.TrimPrefix(part.raw, "./")
		if strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			hasRootWildcard = true
		}
		segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
		for _, seg := range segs {
			if seg != "" && !strings.ContainsAny(seg, "*?[]") && skippedWalkDirs[seg] {
				touchesSkipped = true
			}
		}
		if hasRootWildcard {
			continue
		}
		limit := len(segs) - 1
		if strings.HasSuffix(p, "/") {
			limit = len(segs)
		}
		k := 0
		for k < limit && segs[k] != "" && segs[k] != "." && !strings.ContainsAny(segs[k], "*?[]") {
			k++
		}
		if k == 0 {
			hasRootWildcard = true
		} else {
			rawPrefixes = append(rawPrefixes, strings.Join(segs[:k], "/"))
		}
	}

	if hasRootWildcard || len(rawPrefixes) == 0 {
		return []string{""}, touchesSkipped
	}
	sort.Strings(rawPrefixes)
	collapsed := make([]string, 0, len(rawPrefixes))
	for _, pref := range rawPrefixes {
		if len(collapsed) > 0 {
			prev := collapsed[len(collapsed)-1]
			if pref == prev || strings.HasPrefix(pref, prev+"/") {
				continue
			}
		}
		collapsed = append(collapsed, pref)
	}
	return collapsed, touchesSkipped
}

func pathTouchesSkippedDir(workspaceCwd, targetDir string) bool {
	if workspaceCwd != "" {
		if rel, err := filepath.Rel(workspaceCwd, targetDir); err == nil && !strings.HasPrefix(rel, "..") {
			for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
				if skippedWalkDirs[seg] {
					return true
				}
			}
			return false
		}
	}
	for _, seg := range strings.Split(filepath.ToSlash(filepath.Clean(targetDir)), "/") {
		if skippedWalkDirs[seg] {
			return true
		}
	}
	return false
}

func resolveGlobTargets(pol *policy.Engine, workspaceCwd, searchRoot string, prefixes []string) (targetDirs []string, directFiles []string) {
	checker := newFastPathChecker(pol, workspaceCwd)
	seen := map[string]bool{}
	for _, pref := range prefixes {
		td := searchRoot
		if pref != "" {
			td = filepath.Join(searchRoot, filepath.FromSlash(pref))
		}
		td = filepath.Clean(td)
		if seen[td] {
			continue
		}
		seen[td] = true
		fi, err := os.Stat(td)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			if checker.allowFile(td) {
				directFiles = append(directFiles, td)
			}
			continue
		}
		if pol != nil {
			if _, err := pol.ResolveAndCheckRead(workspaceCwd, td); err != nil {
				continue
			}
		}
		targetDirs = append(targetDirs, td)
	}
	return targetDirs, directFiles
}

// runRgFiles uses `rg --files --hidden -g !.git` to enumerate files in parallel Rust threads.
// Policy checks are deferred lazily to matching candidates so non-matching files incur zero `Lstat` syscalls.
func runRgFiles(ctx context.Context, rgBin, workspaceCwd string, targetDirs []string, baseGlobs []string, noIgnore bool) ([]string, bool, bool) {
	if len(targetDirs) == 0 {
		return []string{}, true, false
	}
	args := make([]string, 0, 8+len(baseGlobs)+len(targetDirs))
	args = append(args, "--files", "--hidden")
	for _, g := range baseGlobs {
		args = append(args, "--glob="+g)
	}
	args = append(args, "--glob=!.git", "--color=never")
	if noIgnore {
		args = append(args, "--no-ignore")
	}
	args = append(args, "--")
	args = append(args, targetDirs...)

	cmd := exec.CommandContext(ctx, rgBin, args...)
	cmd.WaitDelay = 250 * time.Millisecond
	setSysProcAttrHide(cmd)
	stdout := newLimitedSyncBuffer(16 * 1024 * 1024)
	cmd.Stdout = stdout
	err := cmd.Run()
	truncated := stdout.droppedBytes() > 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && ctx.Err() == nil && exitErr.ExitCode() == 1 {
			return []string{}, true, false
		}
		if ctx.Err() != nil {
			// Soft scan deadline (or parent ctx) expired: keep partial matches already emitted
			// instead of falling back to an even slower full Go directory walk.
			truncated = true
		} else {
			return nil, false, false
		}
	}
	rawOut := stdout.String()
	if truncated && len(rawOut) > 0 && rawOut[len(rawOut)-1] != '\n' {
		if idx := strings.LastIndexByte(rawOut, '\n'); idx >= 0 {
			rawOut = rawOut[:idx+1]
		} else {
			rawOut = ""
		}
	}
	out := make([]string, 0, 64)
	sc := bufio.NewScanner(strings.NewReader(rawOut))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		fp := strings.TrimRight(sc.Text(), "\r")
		if fp == "" {
			continue
		}
		if !filepath.IsAbs(fp) {
			fp = filepath.Clean(filepath.Join(workspaceCwd, fp))
		}
		out = append(out, fp)
	}
	if sc.Err() != nil && !truncated {
		return nil, false, false
	}
	return out, true, truncated
}

func collectWorkspaceFiles(ctx context.Context, pol *policy.Engine, workspaceCwd, root string) []string {
	return walkFilesParallel(ctx, pol, workspaceCwd, []string{root}, true)
}

type walkDirWork struct {
	absDir  string
	realDir string
}

// walkFilesParallel traverses targetDirs concurrently across a bounded worker pool using `os.ReadDir`
// and lock-free `pol.CheckResolvedRead` on regular entries (0 per-file `EvalSymlinks` syscalls).
// Symlinks and Windows reparse points still go through full `ResolveAndCheckRead`, and symlinked
// directories are never recursed into so symlink cycles cannot loop.
func walkFilesParallel(ctx context.Context, pol *policy.Engine, workspaceCwd string, targetDirs []string, skipStandardDirs bool) []string {
	files, _ := walkFilesParallelBounded(ctx, pol, workspaceCwd, targetDirs, skipStandardDirs, 0)
	return files
}

func walkFilesParallelBounded(ctx context.Context, pol *policy.Engine, workspaceCwd string, targetDirs []string, skipStandardDirs bool, maxEntries int) ([]string, bool) {
	if len(targetDirs) == 0 || ctx.Err() != nil {
		return nil, ctx.Err() != nil
	}
	queue := make([]walkDirWork, 0, len(targetDirs)*4)
	for _, td := range targetDirs {
		absRoot := filepath.Clean(td)
		realRoot := absRoot
		if pol != nil {
			var err error
			absRoot, realRoot, err = pol.ResolveReadWithReal(workspaceCwd, td)
			if err != nil {
				continue
			}
		} else if r, err := filepath.EvalSymlinks(absRoot); err == nil {
			realRoot = r
		}
		queue = append(queue, walkDirWork{absDir: absRoot, realDir: realRoot})
	}
	if len(queue) == 0 {
		return nil, false
	}

	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	active := 0
	stopped := false
	truncated := false
	visitedEntries := 0
	var allFiles []string

	stopCh := make(chan struct{})
	defer close(stopCh)
	go func() {
		select {
		case <-ctx.Done():
			mu.Lock()
			stopped = true
			truncated = true
			cond.Broadcast()
			mu.Unlock()
		case <-stopCh:
		}
	}()

	workers := minInt(8, maxInt(2, runtime.GOMAXPROCS(0)))
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				for len(queue) == 0 && active > 0 && !stopped {
					cond.Wait()
				}
				if stopped || (len(queue) == 0 && active == 0) {
					cond.Broadcast()
					mu.Unlock()
					return
				}
				item := queue[len(queue)-1]
				queue = queue[:len(queue)-1]
				active++
				mu.Unlock()

				entries, rdErr := os.ReadDir(item.absDir)
				var localFiles []string
				var childDirs []walkDirWork
				if rdErr == nil && ctx.Err() == nil {
					for _, e := range entries {
						name := e.Name()
						if runtime.GOOS == "windows" && strings.ContainsRune(name, ':') {
							continue
						}
						typ := e.Type()
						switch typ {
						case 0: // Plain regular file (no symlink/reparse point) -> 0 syscalls!
							absChild := filepath.Join(item.absDir, name)
							if pol == nil {
								localFiles = append(localFiles, absChild)
							} else {
								realChild := filepath.Join(item.realDir, name)
								if pol.CheckResolvedRead(absChild, absChild, realChild) == nil {
									localFiles = append(localFiles, absChild)
								}
							}
						case fs.ModeDir: // True non-symlink, non-junction directory -> 0 syscalls!
							if name == ".git" || (skipStandardDirs && skippedWalkDirs[name]) {
								continue
							}
							absChild := filepath.Join(item.absDir, name)
							realChild := filepath.Join(item.realDir, name)
							if pol != nil && pol.CheckResolvedRead(absChild, absChild, realChild) != nil {
								continue
							}
							childDirs = append(childDirs, walkDirWork{absDir: absChild, realDir: realChild})
						default: // Symlink, Windows junction, or irregular file -> full symlink evaluation; never recurse into symlinked dirs!
							if name == ".git" {
								continue
							}
							absChild := filepath.Join(item.absDir, name)
							if pol != nil {
								if _, err := pol.ResolveAndCheckRead(workspaceCwd, absChild); err != nil {
									continue
								}
							}
							if fi, stErr := os.Stat(absChild); stErr == nil && !fi.IsDir() {
								localFiles = append(localFiles, absChild)
							}
						}
					}
				}

				mu.Lock()
				if len(localFiles) > 0 {
					allFiles = append(allFiles, localFiles...)
				}
				visitedEntries += len(entries)
				if maxEntries > 0 && visitedEntries >= maxEntries {
					stopped = true
					truncated = true
				}
				if !stopped && len(childDirs) > 0 {
					queue = append(queue, childDirs...)
				}
				active--
				if stopped || len(childDirs) > 0 || (len(queue) == 0 && active == 0) {
					cond.Broadcast()
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return allFiles, truncated
}

const maxGlobBraceExpansions = 64

type compiledGlobPart struct {
	raw      string
	hasSlash bool
	re       *regexp.Regexp
}

type compiledGlob struct {
	parts []compiledGlobPart
}

func compileGlob(pattern string) (*compiledGlob, error) {
	expanded, err := expandBracesChecked(filepath.ToSlash(pattern), maxGlobBraceExpansions)
	if err != nil {
		return nil, err
	}
	parts := make([]compiledGlobPart, 0, len(expanded))
	for _, p := range expanded {
		re, cErr := compileSingleGlobRegex(p)
		if cErr != nil {
			continue
		}
		parts = append(parts, compiledGlobPart{
			raw:      p,
			hasSlash: strings.Contains(p, "/"),
			re:       re,
		})
	}
	return &compiledGlob{parts: parts}, nil
}

func (cg *compiledGlob) Match(relSlash string) bool {
	if cg == nil {
		return false
	}
	base := path.Base(relSlash)
	for _, p := range cg.parts {
		if !p.hasSlash {
			if p.re != nil && p.re.MatchString(base) {
				return true
			}
			if strings.Contains(p.raw, `\`) { // backslash escapes
				if ok, _ := path.Match(p.raw, base); ok {
					return true
				}
			}
		}
		if p.re != nil && p.re.MatchString(relSlash) {
			return true
		}
	}
	return false
}

func (cg *compiledGlob) MatchSimple(fullSlash, baseName string) bool {
	return cg.Match(fullSlash) || cg.Match(baseName)
}

func expandBracesChecked(pat string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = maxGlobBraceExpansions
	}
	queue := []string{pat}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		closeIdx := strings.IndexByte(cur, '}')
		open := -1
		if closeIdx > 0 {
			open = strings.LastIndexByte(cur[:closeIdx], '{')
		}
		if open < 0 || closeIdx < 0 {
			out = append(out, cur)
			if len(out) > limit {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "glob pattern %q exceeds max %d brace expansions", pat, limit)
			}
			continue
		}
		prefix := cur[:open]
		suffix := cur[closeIdx+1:]
		alts := strings.Split(cur[open+1:closeIdx], ",")
		if len(out)+len(queue)+len(alts) > limit {
			return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "glob pattern %q exceeds max %d brace expansions", pat, limit)
		}
		for _, a := range alts {
			queue = append(queue, prefix+strings.TrimSpace(a)+suffix)
		}
	}
	return out, nil
}

func expandBraces(pat string) []string {
	out, err := expandBracesChecked(pat, maxGlobBraceExpansions)
	if err != nil {
		return nil
	}
	return out
}

// compileSingleGlobRegex compiles a glob where `[...]` matches either as a character class (`[ab]`, `[!a]`, `[0-9]`)
// or literally, so both `src/[ab]*.go` and Next.js routes such as `app/[id]/page.tsx` work.
func compileSingleGlobRegex(pat string) (*regexp.Regexp, error) {
	literal, _ := globRegexBody(pat, false)
	if class, hasClass := globRegexBody(pat, true); hasClass {
		if re, err := regexp.Compile("^(?:" + literal + "|" + class + ")$"); err == nil {
			return re, nil
		}
	}
	return regexp.Compile("^(?:" + literal + ")$")
}

func globRegexBody(pat string, classes bool) (body string, hasClass bool) {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch c {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				if i+2 < len(pat) && pat[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		case '[':
			if classes {
				if class, end := globClass(pat, i); end > 0 {
					b.WriteString(class)
					i = end
					hasClass = true
					continue
				}
			}
			b.WriteString(`\[`)
		case '.', '+', '(', ')', '|', '^', '$', ']', '{', '}', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), hasClass
}

// globClass translates the class opening at pat[i] and returns the index of its `]`, or 0 when it is not a class.
// A class never matches "/".
func globClass(pat string, i int) (string, int) {
	j := i + 1
	var b strings.Builder
	b.WriteByte('[')
	if j < len(pat) && (pat[j] == '!' || pat[j] == '^') {
		b.WriteString("^/")
		j++
	}
	for first := true; j < len(pat); j, first = j+1, false {
		switch c := pat[j]; {
		case c == ']' && !first:
			b.WriteByte(']')
			return b.String(), j
		case c == '/':
			return "", 0
		case c == '[' || c == ']' || c == '^' || c == '\\' || c == '&' || c == '~':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return "", 0
}

func buildTreeList(pol *policy.Engine, workspaceCwd, root string, maxDepth, maxItems int) []string {
	out := []string{}
	absRoot := filepath.Clean(root)
	realRoot := absRoot
	if pol != nil {
		var err error
		absRoot, realRoot, err = pol.ResolveReadWithReal(workspaceCwd, root)
		if err != nil {
			return out
		}
	} else if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		realRoot = r
	}
	var walk func(absDir, realDir, relPrefix string, depth int)
	walk = func(absDir, realDir, relPrefix string, depth int) {
		if depth > maxDepth || len(out) >= maxItems {
			return
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if len(out) >= maxItems {
				return
			}
			name := e.Name()
			if runtime.GOOS == "windows" && strings.ContainsRune(name, ':') {
				continue
			}
			typ := e.Type()
			if typ == fs.ModeDir && skippedWalkDirs[name] {
				continue
			}
			fullPath := filepath.Join(absDir, name)
			childReal := filepath.Join(realDir, name)
			isDir := false
			switch typ {
			case 0:
				if pol != nil && pol.CheckResolvedRead(fullPath, fullPath, childReal) != nil {
					continue
				}
			case fs.ModeDir:
				if pol != nil && pol.CheckResolvedRead(fullPath, fullPath, childReal) != nil {
					continue
				}
				isDir = true
			default:
				if name == ".git" || skippedWalkDirs[name] {
					continue
				}
				if pol != nil {
					var rErr error
					_, childReal, rErr = pol.ResolveReadWithReal(workspaceCwd, fullPath)
					if rErr != nil {
						continue
					}
				}
				if fi, stErr := os.Stat(fullPath); stErr == nil && fi.IsDir() {
					isDir = true
				}
			}
			rel := name
			if relPrefix != "" {
				rel = relPrefix + "/" + name
			}
			if isDir {
				out = append(out, rel+"/")
				if depth < maxDepth && typ == fs.ModeDir {
					walk(fullPath, childReal, rel, depth+1)
				}
			} else {
				out = append(out, rel)
			}
		}
	}
	walk(absRoot, realRoot, "", 1)
	return out
}

func readBoundedLineRange(absPath, targetPath string, startLine, endLine, limit int, withNumbers bool, enc string) (string, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	s := maxInt(1, startLine)
	e := endLine
	if e <= 0 && limit > 0 {
		e = s + limit - 1
	}
	if e <= 0 {
		e = s + 499
	}
	if e < s {
		return "", fmt.Errorf("invalid range: startLine (%d) > endLine (%d)", s, e)
	}

	var reader io.Reader = f
	if utf16R, isUTF16, uErr := openUTF16StreamReader(f); uErr != nil {
		return "", uErr
	} else if isUTF16 {
		reader = utf16R
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), MaxSandboxReadBytes)
	var selected []string
	totalBytes := 0
	lineNum := 0
	for scanner.Scan() {
		rawLine := scanner.Bytes()
		lineNum++
		var cleanLine string
		if bytes.IndexByte(rawLine, 0) >= 0 {
			return "", binaryFileHostError(targetPath)
		}
		if utf8.Valid(rawLine) && (enc == "" || strings.EqualFold(enc, "auto") || strings.EqualFold(enc, "utf-8") || strings.EqualFold(enc, "utf8")) {
			cleanLine = string(rawLine)
		} else {
			dec, ok, dErr := decodeTextBytesWithEncoding(rawLine, enc)
			if dErr != nil {
				return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
			}
			if !ok {
				return "", binaryFileHostError(targetPath)
			}
			cleanLine = dec.Text
		}
		if lineNum >= s && lineNum <= e {
			clean := strings.TrimSuffix(cleanLine, "\r")
			if withNumbers {
				clean = fmt.Sprintf("%d: %s", lineNum, clean)
			}
			totalBytes += len(clean) + 1
			if totalBytes > MaxSandboxReadBytes {
				return "", fmt.Errorf("requested line range from '%s' exceeds 2MB sandbox read cap; request fewer lines", targetPath)
			}
			selected = append(selected, clean)
		}
		if lineNum >= e {
			break
		}
	}
	if scanErr := scanner.Err(); scanErr != nil {
		if errors.Is(scanErr, errUTF16Binary) {
			return "", binaryFileHostError(targetPath)
		}
		if errors.Is(scanErr, bufio.ErrTooLong) {
			return "", fmt.Errorf("line %d in '%s' exceeds 2MB sandbox line cap; use search.rg()", lineNum+1, targetPath)
		}
		return "", scanErr
	}
	if len(selected) == 0 {
		return "", nil
	}
	return strings.Join(selected, "\n"), nil
}

// pathListArg returns args[0] as a path list when it is an array.
func pathListArg(args []any) ([]string, bool) {
	if len(args) == 0 {
		return nil, false
	}
	switch args[0].(type) {
	case []any, []string:
		return extractStringSlice(args[0]), true
	}
	return nil, false
}

func (b *FSSearchBinder) statPath(env *sandbox.ExecutionEnv, targetPath string, opts map[string]any) (map[string]any, error) {
	if strings.TrimSpace(targetPath) == "" && firstString(opts, "workspace", "ws") == "" {
		return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "argument 'path' must be a non-empty string")
	}
	resolvedTarget, err := resolvePathInEnv(env, targetPath, opts)
	if err != nil {
		return nil, err
	}
	absPath, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedTarget)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"path":    relDisplayPath(env.Cwd, absPath),
		"size":    info.Size(),
		"isDir":   info.IsDir(),
		"modTime": info.ModTime().UTC().Format("2006-01-02T15:04:05Z"),
		"mtimeMs": info.ModTime().UnixMilli(),
	}, nil
}

// catFailReason is a short per-file reason for fs.cat warnings.
func catFailReason(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "not found"
	case policy.IsApprovalRequired(err):
		return "needs approval"
	}
	var pe *policy.PolicyError
	if errors.As(err, &pe) {
		return "denied"
	}
	msg := err.Error()
	if r := []rune(msg); len(r) > 60 {
		msg = string(r[:60]) + "…"
	}
	return msg
}

// countCutLines counts hit/context lines shortened to MaxSearchLineBytes (they end with "...").
func countCutLines(hits []SearchHit) int {
	n := 0
	cut := func(s string) bool { return len(s) > MaxSearchLineBytes && strings.HasSuffix(s, "...") }
	for _, h := range hits {
		if cut(h.Text) {
			n++
		}
		for _, l := range h.Before {
			if cut(l) {
				n++
			}
		}
		for _, l := range h.After {
			if cut(l) {
				n++
			}
		}
	}
	return n
}

// ofTotal renders " of N" for cap warnings when the total is known.
func ofTotal(total int) string {
	if total < 0 {
		return ""
	}
	return fmt.Sprintf(" of %d", total)
}

func binaryFileHostError(display string) error {
	return sandbox.NewHostError(
		sandbox.KindBadArgs,
		nil,
		"%s is binary; use fs.bytes(path) for raw bytes or fs.cat(paths) to skip binary files as null",
		display,
	)
}

func readBoundedHeadBytes(absPath, targetPath string, maxBytes int, withNumbers bool, enc string) (string, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil {
		return "", err
	}
	slicedAtCap := len(raw) == maxBytes
	raw = trimPartialTrailingRuneBytes(raw)
	dec, ok, dErr := decodeTextBytesWithEncoding(raw, enc)
	if dErr != nil {
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
	}
	// If maxBytes sliced mid-character in a 2-byte legacy encoding (e.g. GBK/Shift-JIS/Big5),
	// drop 1 trailing high byte and retry decoding cleanly.
	if slicedAtCap && len(raw) > 1 && raw[len(raw)-1] >= 0x80 && (!ok || (dec.UsedFallback && dec.LossyCount > 0 && strings.HasSuffix(dec.Text, "\uFFFD"))) {
		if retryDec, retryOk, retryErr := decodeTextBytesWithEncoding(raw[:len(raw)-1], enc); retryErr == nil && retryOk && retryDec.LossyCount <= dec.LossyCount {
			dec, ok = retryDec, retryOk
		}
	}
	if !ok {
		return "", binaryFileHostError(targetPath)
	}
	text := strings.ReplaceAll(dec.Text, "\r\n", "\n")
	if withNumbers {
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		for i, l := range lines {
			lines[i] = fmt.Sprintf("%d: %s", i+1, l)
		}
		return strings.Join(lines, "\n"), nil
	}
	return text, nil
}

// trimPartialTrailingRuneBytes strips an incomplete trailing UTF-8 rune (or odd byte / split surrogate on UTF-16 BOM)
// when a file is sliced at an arbitrary byte count via `{ maxBytes: N }`.
func trimPartialTrailingRuneBytes(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	if isUTF16, bigEndian := detectUTF16BOM(raw); isUTF16 {
		if len(raw)%2 != 0 {
			raw = raw[:len(raw)-1]
		}
		if len(raw) >= 4 {
			var last uint16
			if bigEndian {
				last = uint16(raw[len(raw)-2])<<8 | uint16(raw[len(raw)-1])
			} else {
				last = uint16(raw[len(raw)-1])<<8 | uint16(raw[len(raw)-2])
			}
			if last >= 0xD800 && last <= 0xDBFF {
				raw = raw[:len(raw)-2]
			}
		}
		return raw
	}
	for back := 1; back <= 3 && back <= len(raw); back++ {
		idx := len(raw) - back
		b := raw[idx]
		if b < 0x80 {
			return raw
		}
		if utf8.RuneStart(b) {
			r, width := utf8.DecodeRune(raw[idx:])
			if r == utf8.RuneError && width == 1 {
				return raw[:idx]
			}
			return raw
		}
	}
	return raw
}

// expandSearchSubpaths expands single- or multi-group `{a,b,c}` brace expressions in a search.rg `path`
// (up to 32 targets) when the literal path does not exist on disk.
func expandSearchSubpaths(rawPath string) []string {
	if !strings.Contains(rawPath, "{") || !strings.Contains(rawPath, "}") {
		return []string{rawPath}
	}
	results := []string{rawPath}
	for {
		changed := false
		var next []string
		for _, item := range results {
			openIdx := strings.IndexByte(item, '{')
			if openIdx < 0 {
				next = append(next, item)
				continue
			}
			closeRel := strings.IndexByte(item[openIdx:], '}')
			if closeRel < 0 {
				next = append(next, item)
				continue
			}
			closeIdx := openIdx + closeRel
			inner := item[openIdx+1 : closeIdx]
			if !strings.Contains(inner, ",") || strings.Contains(inner, "{") {
				next = append(next, item)
				continue
			}
			parts := strings.Split(inner, ",")
			prefix := item[:openIdx]
			suffix := item[closeIdx+1:]
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if p == "" {
					continue
				}
				next = append(next, prefix+p+suffix)
				if len(next) > 32 {
					return []string{rawPath}
				}
			}
			changed = true
		}
		results = next
		if !changed {
			break
		}
	}
	if len(results) == 0 {
		return []string{rawPath}
	}
	return results
}

func (b *FSSearchBinder) resolveSearchRoots(cwd, rawPath string) ([]string, error) {
	candidates := expandSearchSubpaths(rawPath)
	if len(candidates) == 1 {
		root, err := b.Policy.ResolveAndCheckRead(cwd, rawPath)
		if err != nil {
			return nil, err
		}
		if _, stErr := os.Stat(root); stErr != nil {
			return nil, stErr
		}
		return []string{root}, nil
	}
	// If literal path with braces happens to exist on disk, prefer it directly.
	if litRoot, litErr := b.Policy.ResolveAndCheckRead(cwd, rawPath); litErr == nil {
		if _, stErr := os.Stat(litRoot); stErr == nil {
			return []string{litRoot}, nil
		}
	}
	var valid []string
	seen := map[string]bool{}
	for _, c := range candidates {
		abs, err := b.Policy.ResolveAndCheckRead(cwd, c)
		if err != nil {
			return nil, err
		}
		clean := filepath.Clean(abs)
		if seen[clean] {
			continue
		}
		if _, stErr := os.Stat(clean); stErr == nil {
			seen[clean] = true
			valid = append(valid, clean)
		}
	}
	if len(valid) == 0 {
		return nil, sandbox.NewHostError(sandbox.KindNotFound, nil, "%s not found", rawPath)
	}
	return valid, nil
}

func (b *FSSearchBinder) runListSearchMulti(ctx context.Context, env *sandbox.ExecutionEnv, roots []string, q searchQuery) (any, error) {
	mergedIdx := map[string]int{}
	var counts []fileCount
	for _, root := range roots {
		subQ := q
		subQ.maxResults = 200000
		var subCounts []fileCount
		var err error
		if rgBin := b.resolveRg(); rgBin != "" {
			var overflow bool
			subCounts, overflow, err = runRgCounts(ctx, b.Policy, rgBin, env.Cwd, root, subQ)
			if overflow {
				env.AddWarning("search.rg: count output exceeded 8MB, some files are missing; narrow path/glob")
			}
			var he *sandbox.HostError
			if err != nil && errors.As(err, &he) {
				return nil, err
			}
		}
		if subCounts == nil && (err == nil || ctx.Err() == nil) {
			fq := subQ
			fq.contextLines = 0
			hits, _, ferr := runGoFallbackSearch(ctx, b.Policy, env.Cwd, root, fq)
			if ferr != nil {
				return nil, ferr
			}
			for _, h := range hits {
				subCounts = append(subCounts, fileCount{h.File, 1})
			}
		} else if err != nil {
			return nil, err
		}
		for _, c := range subCounts {
			if i, ok := mergedIdx[c.file]; ok {
				counts[i].count += c.count
			} else {
				mergedIdx[c.file] = len(counts)
				counts = append(counts, c)
			}
		}
	}
	if q.mode == "files" {
		sort.Slice(counts, func(i, j int) bool { return counts[i].file < counts[j].file })
	} else {
		sort.SliceStable(counts, func(i, j int) bool {
			if counts[i].count != counts[j].count {
				return counts[i].count > counts[j].count
			}
			return counts[i].file < counts[j].file
		})
	}
	if len(counts) > q.maxResults {
		env.AddWarning(fmt.Sprintf("search.rg: capped at %d of %d files; narrow path/glob or pass { maxResults }", q.maxResults, len(counts)))
		counts = counts[:q.maxResults]
	}
	if q.mode == "files" {
		files := make([]any, len(counts))
		for i, c := range counts {
			files[i] = c.file
		}
		return files, nil
	}
	out := &sandbox.OrderedMap{}
	for _, c := range counts {
		out.Keys = append(out.Keys, c.file)
		out.Vals = append(out.Vals, c.count)
	}
	return out, nil
}
