package capabilities

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aliothmoon/mcplex/internal/textenc"
	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

const maxCopyFiles = 5000

// applyEOL picks line endings for written text. eol: "lf" | "crlf" | "" (keep the existing file's style;
// new .bat/.cmd files get CRLF because cmd.exe misparses LF-only batch files).
func applyEOL(path string, orig []byte, existed bool, next []byte, eol string) ([]byte, error) {
	switch strings.ToLower(eol) {
	case "lf":
		return lf(next), nil
	case "crlf":
		return bytes.ReplaceAll(lf(next), []byte("\n"), []byte("\r\n")), nil
	case "", "keep", "preserve":
		if ext := strings.ToLower(filepath.Ext(path)); ext == ".bat" || ext == ".cmd" {
			return bytes.ReplaceAll(lf(next), []byte("\n"), []byte("\r\n")), nil
		}
		if existed {
			return keepLineEndings(orig, next), nil
		}
		return next, nil
	}
	return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "eol must be \"lf\" or \"crlf\" (got %q)", eol)
}

// fileOps returns fs.mkdir / fs.rm / fs.rename / fs.cp (Node names; `mv` and `copy` are aliases in the bootstrap).
// They act immediately (not transactional); use t.write / t.rm inside a tx for rollback-able changes.
func (b *FSSearchBinder) fileOps(env *sandbox.ExecutionEnv) map[string]sandbox.AsyncHostFunc {
	return map[string]sandbox.AsyncHostFunc{
		// raw fs._bytes; the bootstrap exposes fs.bytes(path, opts) returning a Buffer.
		"_bytes": func(_ context.Context, args []any) (any, error) {
			return b.readBytes(env, args)
		},
		// fs.hash(path, algoOrOpts?): streams a file through Go crypto hash (sha256 default; sha512, sha1, md5)
		// without loading it into JS memory (works on arbitrarily large binaries).
		"hash": func(ctx context.Context, args []any) (any, error) {
			return b.hashFile(ctx, env, args)
		},
		// fs.mkdir(path): creates parents too (like mkdir -p); no error if it exists.
		"mkdir": func(_ context.Context, args []any) (any, error) {
			p, opts, err := parsePathAndOpts(args)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(p) == "" {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "argument 'path' must be a non-empty string")
			}
			resolvedP, err := resolvePathInEnv(env, p, opts)
			if err != nil {
				return nil, err
			}
			abs, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedP)
			if err != nil {
				return nil, err
			}
			if mkErr := os.MkdirAll(abs, 0o755); mkErr != nil {
				return nil, mkErr
			}
			emitDirCreate(b.Events, b.SessionID, b.RunID, "fs.mkdir", env.Cwd, relDisplayPath(env.Cwd, abs), abs)
			return nil, nil
		},
		// fs.rm(path, { force? }): removes a file, symlink or empty dir. Non-empty dirs need approval (recursive delete).
		"rm": func(ctx context.Context, args []any) (any, error) {
			p, opts, err := parsePathAndOpts(args)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(p) == "" {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "argument 'path' must be a non-empty string")
			}
			resolvedP, err := resolvePathInEnv(env, p, opts)
			if err != nil {
				return nil, err
			}
			abs, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedP)
			if err != nil {
				return nil, err
			}
			if b.Locks != nil {
				relLock, lockErr := b.Locks.AcquireIn(ctx, env.Cwd, lockOwnerForEnv(env), abs)
				if lockErr != nil {
					return nil, lockErr
				}
				defer relLock()
			}
			info, err := os.Lstat(abs)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) && optBool(opts, "force", false) {
					return nil, nil
				}
				return nil, err
			}
			remove := os.Remove
			if info.IsDir() {
				if entries, _ := os.ReadDir(abs); len(entries) > 0 {
					if b.Policy != nil && b.Policy.IsDisposableTempDir(abs) {
						if !optBool(opts, "recursive", false) {
							return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is a non-empty dir; pass { recursive: true }", p)
						}
						remove = os.RemoveAll // unlinks nested symlinks and junctions without descending into them
					} else {
						if b.Policy != nil && !b.Policy.NativeEscalationHint() {
							return nil, sandbox.NewHostError(sandbox.KindNeedsApproval, nil, "%s is a non-empty dir — recursive delete requires host confirmation", p)
						}
						return nil, sandbox.NewHostError(sandbox.KindNeedsApproval, nil, "%s is a non-empty dir — recursive delete; run it via native run_command", p)
					}
				}
			}
			var preBytes []byte
			captureDel := b.Events.Active() && !info.IsDir() && info.Size() <= 256*1024
			if captureDel {
				preBytes, _ = os.ReadFile(abs)
			}
			if rmErr := remove(abs); rmErr != nil {
				return nil, rmErr
			}
			InvalidateOutlineCache(abs)
			if b.Events.Active() {
				emitFileDiff(b.Events, b.SessionID, b.RunID, "", "", "fs.rm", env.Cwd, relDisplayPath(env.Cwd, abs), abs, preBytes, nil, true, false)
			}
			return nil, nil
		},
		// fs.rename(from, to): moves/renames a file or dir, creating the target's parent; overwrites files like Node.
		"rename": func(ctx context.Context, args []any) (any, error) {
			from, err := requireStringArg(args, 0, "from")
			if err != nil {
				return nil, err
			}
			to, err := requireStringArg(args, 1, "to")
			if err != nil {
				return nil, err
			}
			opts := optsAt(args, 2)
			resolvedFrom, err := resolvePathInEnv(env, from, opts)
			if err != nil {
				return nil, err
			}
			resolvedTo, err := resolvePathInEnv(env, to, opts)
			if err != nil {
				return nil, err
			}
			absFrom, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedFrom)
			if err != nil {
				return nil, err
			}
			absTo, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedTo)
			if err != nil {
				return nil, err
			}
			if b.Locks != nil {
				relLock, lockErr := b.Locks.AcquireIn(ctx, env.Cwd, lockOwnerForEnv(env), absFrom, absTo)
				if lockErr != nil {
					return nil, lockErr
				}
				defer relLock()
			}
			if _, err := os.Lstat(absFrom); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(filepath.Dir(absTo), 0o755); err != nil {
				return nil, err
			}
			if mvErr := os.Rename(absFrom, absTo); mvErr != nil {
				return nil, mvErr
			}
			InvalidateOutlineCache(absFrom, absTo)
			emitFileRename(b.Events, b.SessionID, b.RunID, "", "", "fs.rename", env.Cwd, relDisplayPath(env.Cwd, absFrom), absFrom, relDisplayPath(env.Cwd, absTo), absTo)
			return nil, nil
		},
		// fs.cp(from, to, { recursive? }): copies a file, or a directory tree with { recursive: true } (like Node fs.cp).
		"cp": func(ctx context.Context, args []any) (any, error) {
			from, err := requireStringArg(args, 0, "from")
			if err != nil {
				return nil, err
			}
			to, err := requireStringArg(args, 1, "to")
			if err != nil {
				return nil, err
			}
			opts := optsAt(args, 2)
			resolvedFrom, err := resolvePathInEnv(env, from, opts)
			if err != nil {
				return nil, err
			}
			resolvedTo, err := resolvePathInEnv(env, to, opts)
			if err != nil {
				return nil, err
			}
			absFrom, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedFrom)
			if err != nil {
				return nil, err
			}
			info, err := os.Stat(absFrom)
			if err != nil {
				return nil, err
			}
			if !info.IsDir() {
				absTo, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedTo)
				if err != nil {
					return nil, err
				}
				if b.Locks != nil {
					relLock, lockErr := b.Locks.AcquireIn(ctx, env.Cwd, lockOwnerForEnv(env), absTo)
					if lockErr != nil {
						return nil, lockErr
					}
					defer relLock()
				}
				var beforeDst []byte
				var dstExisted bool
				if b.Events.Active() {
					if st, stErr := os.Stat(absTo); stErr == nil && !st.IsDir() && st.Size() <= 256*1024 {
						dstExisted = true
						beforeDst, _ = os.ReadFile(absTo)
					}
				}
				defer InvalidateOutlineCache(absTo)
				if cpErr := copyFile(absFrom, absTo); cpErr != nil {
					return nil, cpErr
				}
				if b.Events.Active() {
					var afterDst []byte
					if info.Size() <= 256*1024 {
						afterDst, _ = os.ReadFile(absTo)
					}
					emitFileDiff(b.Events, b.SessionID, b.RunID, "", "", "fs.cp", env.Cwd, relDisplayPath(env.Cwd, absTo), absTo, beforeDst, afterDst, dstExisted, true)
				}
				return nil, nil
			}
			if !optBool(opts, "recursive", false) {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is a directory; pass { recursive: true }", from)
			}
			absTo, err := b.Policy.ResolveAndCheckWrite(env.Cwd, resolvedTo)
			if err != nil {
				return nil, err
			}
			if isSameOrDescendantDir(absFrom, absTo) {
				return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "cannot copy directory %s into itself (%s)", from, to)
			}
			type copyPair struct{ src, dst string }
			var pairs []copyPair
			var dstPaths []string
			visitedDirs := map[string]bool{}
			startDir := absFrom
			if realRoot, rErr := policy.EvalRealPath(absFrom); rErr == nil {
				startDir = realRoot
				visitedDirs[normalizeLockKey(realRoot)] = true
			} else {
				visitedDirs[normalizeLockKey(absFrom)] = true
			}

			var collectDir func(srcRoot, relBase string) error
			collectDir = func(srcRoot, relBase string) error {
				return filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, walkErr error) error {
					if walkErr != nil {
						return walkErr
					}
					if _, pErr := b.Policy.ResolveAndCheckRead(env.Cwd, p); pErr != nil {
						return pErr
					}
					relSub, _ := filepath.Rel(srcRoot, p)
					rel := relSub
					if relBase != "" {
						if relSub == "." {
							rel = relBase
						} else {
							rel = filepath.Join(relBase, relSub)
						}
					}
					isLink := d.Type()&os.ModeSymlink != 0
					var linkDest string
					if !isLink && d.Type()&os.ModeIrregular != 0 {
						if target, rlErr := os.Readlink(p); rlErr == nil && target != "" {
							isLink = true
							linkDest = target
						}
					}
					if isLink {
						if _, lErr := os.Lstat(p); lErr != nil {
							return lErr
						}
						if linkDest == "" {
							var rlErr error
							linkDest, rlErr = os.Readlink(p)
							if rlErr != nil {
								return rlErr
							}
						}
						resolvedLink := linkDest
						if !filepath.IsAbs(resolvedLink) {
							resolvedLink = filepath.Join(filepath.Dir(p), linkDest)
						}
						if _, pErr := b.Policy.ResolveAndCheckRead(filepath.Dir(p), resolvedLink); pErr != nil {
							return pErr
						}
						evalTarget, evalErr := policy.EvalRealPath(p)
						if evalErr != nil {
							return evalErr
						}
						if _, pErr := b.Policy.ResolveAndCheckRead(env.Cwd, evalTarget); pErr != nil {
							return pErr
						}
						tInfo, stErr := os.Stat(evalTarget)
						if stErr != nil {
							return stErr
						}
						if tInfo.IsDir() {
							dirKey := normalizeLockKey(evalTarget)
							if visitedDirs[dirKey] {
								return sandbox.NewHostError(sandbox.KindBadArgs, nil, "symlink/junction cycle detected copying %s", p)
							}
							visitedDirs[dirKey] = true
							defer delete(visitedDirs, dirKey)
							return collectDir(evalTarget, rel)
						}
						dst, wErr := b.Policy.ResolveAndCheckWrite(env.Cwd, filepath.Join(absTo, rel))
						if wErr != nil {
							return wErr
						}
						pairs = append(pairs, copyPair{src: evalTarget, dst: dst})
						dstPaths = append(dstPaths, dst)
						if len(pairs) > maxCopyFiles {
							return sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s has more than %d files; use sh.run", from, maxCopyFiles)
						}
						return nil
					}
					if d.IsDir() {
						return nil
					}
					dst, wErr := b.Policy.ResolveAndCheckWrite(env.Cwd, filepath.Join(absTo, rel))
					if wErr != nil {
						return wErr
					}
					pairs = append(pairs, copyPair{src: p, dst: dst})
					dstPaths = append(dstPaths, dst)
					if len(pairs) > maxCopyFiles {
						return sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s has more than %d files; use sh.run", from, maxCopyFiles)
					}
					return nil
				})
			}
			if walkErr := collectDir(startDir, ""); walkErr != nil {
				return nil, walkErr
			}
			if b.Locks != nil && len(dstPaths) > 0 {
				relLock, lockErr := b.Locks.AcquireIn(ctx, env.Cwd, lockOwnerForEnv(env), dstPaths...)
				if lockErr != nil {
					return nil, lockErr
				}
				defer relLock()
			}
			if err := os.MkdirAll(absTo, 0o755); err != nil {
				return nil, err
			}
			copiedDsts := make([]string, 0, len(pairs))
			defer func() {
				if len(copiedDsts) > 0 {
					InvalidateOutlineCache(copiedDsts...)
				}
			}()
			for _, pair := range pairs {
				copiedDsts = append(copiedDsts, pair.dst)
				if err := copyFile(pair.src, pair.dst); err != nil {
					return nil, err
				}
			}
			return nil, nil
		},
	}
}

func isSameOrDescendantDir(src, dst string) bool {
	check := func(s, d string) bool {
		sn := strings.TrimSuffix(normalizeLockKey(s), "/")
		dn := strings.TrimSuffix(normalizeLockKey(d), "/")
		return dn == sn || strings.HasPrefix(dn, sn+"/")
	}
	if check(src, dst) {
		return true
	}
	realSrc := evalDeepestExisting(src)
	realDst := evalDeepestExisting(dst)
	return check(realSrc, realDst)
}

func evalDeepestExisting(absPath string) string {
	if resolved, err := policy.EvalSymlinksExisting(absPath); err == nil {
		return resolved
	}
	return filepath.Clean(absPath)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func optsAt(args []any, i int) map[string]any {
	if len(args) > i {
		if m, ok := args[i].(map[string]any); ok {
			return m
		}
	}
	return nil
}

// readTailLines returns the last n lines by reading backwards in blocks (no full scan; fine for huge logs).
func readTailLines(absPath, display string, n int, withNumbers bool) (string, error) {
	txt, _, err := readTailLinesWithEncoding(absPath, display, n, withNumbers, "")
	return txt, err
}

func readTailLinesWithEncoding(absPath, display string, n int, withNumbers bool, enc string) (string, int, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if info.Size() >= 2 {
		var hdr [4]byte
		hn, _ := f.ReadAt(hdr[:], 0)
		if isUTF16, bigEndian := detectUTF16BOM(hdr[:hn]); isUTF16 {
			txt, uErr := readTailLinesUTF16(f, info.Size(), display, n, withNumbers, bigEndian)
			return txt, 0, uErr
		}
	}
	const block = 64 * 1024
	pos := info.Size()
	var buf []byte
	for pos > 0 && len(buf) < MaxSandboxReadBytes {
		size := int64(block)
		if pos < size {
			size = pos
		}
		pos -= size
		chunk := make([]byte, size)
		if _, err := f.ReadAt(chunk, pos); err != nil && err != io.EOF {
			return "", 0, err
		}
		buf = append(chunk, buf...)
		if bytes.Count(bytes.TrimRight(buf, "\r\n"), []byte("\n")) >= n {
			break
		}
	}
	if textenc.LooksBinary(buf) {
		return "", 0, binaryFileHostError(display)
	}
	dec, dErr := textenc.DecodeStream(buf, enc)
	if dErr != nil {
		return "", 0, sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s", dErr.Error())
	}
	text := strings.TrimRight(strings.ReplaceAll(dec.Text, "\r\n", "\n"), "\n")
	lines := strings.Split(text, "\n")
	if pos > 0 && len(lines) > 0 {
		lines = lines[1:] // first line may be partial
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if withNumbers {
		total, err := countLines(f)
		if err != nil {
			return "", 0, err
		}
		first := total - len(lines) + 1
		for i := range lines {
			lines[i] = fmt.Sprintf("%d: %s", first+i, lines[i])
		}
	}
	return strings.Join(lines, "\n"), dec.LossyCount, nil
}

// countLines counts lines in f (a final line without a trailing newline counts too).
func countLines(f *os.File) (int, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	buf := make([]byte, 256*1024)
	count, last := 0, byte('\n')
	for {
		k, err := f.Read(buf)
		if k > 0 {
			count += bytes.Count(buf[:k], []byte("\n"))
			last = buf[k-1]
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
	}
	if last != '\n' {
		count++
	}
	return count, nil
}

// readBytes implements fs.bytes(path, { offset?, length? }) -> base64 (wrapped into a Buffer in the bootstrap).
// A negative offset counts from the end of the file; length defaults to the rest, capped at 2MB.
func (b *FSSearchBinder) readBytes(env *sandbox.ExecutionEnv, args []any) (any, error) {
	p, opts, err := parsePathAndOpts(args)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(p) == "" {
		return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "argument 'path' must be a non-empty string")
	}
	resolvedP, err := resolvePathInEnv(env, p, opts)
	if err != nil {
		return nil, err
	}
	abs, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedP)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is a directory", p)
	}
	size := info.Size()
	off := int64(optInt(opts, "offset", 0))
	if off < 0 {
		off = max(0, size+off)
	}
	if off > size {
		off = size
	}
	length := int64(optInt(opts, "length", optInt(opts, "maxBytes", 0)))
	if length <= 0 || off+length > size {
		length = size - off
	}
	if length > MaxSandboxReadBytes {
		return nil, sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s: %d bytes requested (>2MB); pass { offset, length } (or use fs.hash(path) for checksums)", p, length)
	}
	data := make([]byte, length)
	if _, err := f.ReadAt(data, off); err != nil && err != io.EOF {
		return nil, err
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

// hashFile implements streaming fs.hash(path, algoOrOpts?) -> hex/base64 digest string.
func (b *FSSearchBinder) hashFile(ctx context.Context, env *sandbox.ExecutionEnv, args []any) (string, error) {
	if len(args) == 0 || args[0] == nil {
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "missing required argument 'path'")
	}
	var p, algo, encoding string
	var opts map[string]any
	if m, ok := args[0].(map[string]any); ok {
		opts = m
		p = firstString(m, "path", "file", "file_path")
		algo = firstString(m, "algo", "algorithm")
		encoding = firstString(m, "encoding")
	} else if s, ok := args[0].(string); ok {
		p = strings.TrimSpace(s)
		if len(args) > 1 && args[1] != nil {
			switch second := args[1].(type) {
			case string:
				algo = strings.TrimSpace(second)
			case map[string]any:
				opts = second
				algo = firstString(second, "algo", "algorithm")
				encoding = firstString(second, "encoding")
			}
		}
		if len(args) > 2 && args[2] != nil {
			switch third := args[2].(type) {
			case string:
				if encoding == "" {
					encoding = strings.TrimSpace(third)
				}
			case map[string]any:
				if opts == nil {
					opts = third
				}
			}
		}
	}
	if p == "" {
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "missing required argument 'path'")
	}

	var h hash.Hash
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(algo)), "-", "") {
	case "", "sha256":
		h = sha256.New()
	case "sha512":
		h = sha512.New()
	case "sha1":
		h = sha1.New()
	case "md5":
		h = md5.New()
	default:
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "unsupported hash algorithm %q (supported: sha256, sha512, sha1, md5)", algo)
	}

	enc := strings.ToLower(strings.TrimSpace(encoding))
	if enc == "" {
		enc = "hex"
	}
	switch enc {
	case "hex", "base64", "base64url":
	default:
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "unsupported encoding %q (supported: hex, base64, base64url)", encoding)
	}

	resolvedP, err := resolvePathInEnv(env, p, opts)
	if err != nil {
		return "", err
	}
	abs, err := b.Policy.ResolveAndCheckRead(env.Cwd, resolvedP)
	if err != nil {
		return "", err
	}
	f, err := os.Open(abs)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s is a directory", p)
	}

	buf := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, rErr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return "", rErr
		}
	}
	sum := h.Sum(nil)
	switch enc {
	case "base64":
		return base64.StdEncoding.EncodeToString(sum), nil
	case "base64url":
		return base64.RawURLEncoding.EncodeToString(sum), nil
	default:
		return hex.EncodeToString(sum), nil
	}
}
