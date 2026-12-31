package capabilities

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

func runCaps(t *testing.T, ws, code string) *sandbox.ExecResult {
	t.Helper()
	return runCapsWith(t, policy.NewEngineWithOptions(ws, policy.Options{StrictWorkspace: true}), ws, nil, code)
}

func runCapsWith(t *testing.T, pol *policy.Engine, ws string, payloads map[string]string, code string) *sandbox.ExecResult {
	t.Helper()
	sh := &ShellGitBinder{Policy: pol}
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{Code: code, Payloads: payloads, Cwd: ws, Timeout: 15 * time.Second},
		&FSSearchBinder{Policy: pol}, &ASTBinder{Policy: pol}, &EditTxBinder{Policy: pol, ShellRunner: sh}, sh,
		&StateBinder{Store: NewStateStore("", ws)})
	if err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	return res
}

func TestTextFormRoundTrip(t *testing.T) {
	const text = "héllo 世界 😀\r\nb\n"
	for _, f := range []textForm{formPlain, formUTF8BOM, formUTF16LE, formUTF16BE} {
		raw := f.encode([]byte(text))
		body, got, ok := splitTextForm(raw)
		if !ok || got != f || string(body) != text {
			t.Fatalf("form %d: got form=%d ok=%v body=%q", f, got, ok, body)
		}
		if again := f.encode(append([]byte(bomRune), text...)); f != formPlain && !bytes.Equal(again, raw) {
			t.Fatalf("form %d: BOM in the text must not be doubled", f)
		}
	}
	for name, raw := range map[string][]byte{
		"odd length":     {0xFF, 0xFE, 'a', 0, 'b'},
		"NUL unit":       {0xFF, 0xFE, 'a', 0, 0, 0},
		"lone surrogate": {0xFF, 0xFE, 0x00, 0xD8, 'a', 0},
	} {
		if _, _, ok := splitTextForm(raw); ok {
			t.Fatalf("%s: must be rejected instead of rewritten lossily", name)
		}
	}
}

func TestEditsKeepEncodingAndBOM(t *testing.T) {
	const src = "function A() {\r\n  return 1;\r\n}\r\n\r\nfunction B() {\r\n  return \"世界\";\r\n}\r\n"
	for name, f := range map[string]textForm{"plain": formPlain, "utf8bom": formUTF8BOM, "utf16le": formUTF16LE, "utf16be": formUTF16BE} {
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			write := func(p, s string) {
				if err := os.WriteFile(filepath.Join(ws, p), f.encode([]byte(s)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range []string{"sym.js", "apply.js", "append.js", "tx.js", "write.js"} {
				write(p, src)
			}
			res := runCaps(t, ws, `
				await edit.replaceSymbol("sym.js", "A", "function A() {\n  return 2;\n}");
				await edit.apply([{ path: "apply.js", target: "function A() {", replacement: "function A2() {" }]);
				await edit.append("append.js", "// 末尾\n");
				const t = await tx.begin();
				await t.edit("tx.js", [{ target: "return 1;", replacement: "return 3;" }]);
				const diff = await t.diff();
				await t.commit();
				await fs.write("write.js", "let x = 1;\nlet y = 2;\n");
				return { diff, names: (await ast.outline("sym.js")).symbols.map((s) => s.name), first: (await ast.read("sym.js", "A")).text };
			`)
			m := res.Value.(map[string]any)
			if d := m["diff"].(string); !strings.Contains(d, "-  return 1;") || !strings.Contains(d, "+  return 3;") {
				t.Fatalf("diff must show text, got %q", d)
			}
			if names := m["names"].([]any); len(names) != 2 || names[0] != "A" || names[1] != "B" {
				t.Fatalf("outline names = %v", names)
			}
			if first := m["first"].(string); !strings.HasPrefix(first, "function A()") {
				t.Fatalf("ast.read text = %q", first)
			}
			for p, want := range map[string]string{
				"sym.js":    strings.Replace(src, "return 1;", "return 2;", 1),
				"apply.js":  strings.Replace(src, "A()", "A2()", 1),
				"append.js": src + "\r\n// 末尾\r\n",
				"tx.js":     strings.Replace(src, "return 1;", "return 3;", 1),
				"write.js":  "let x = 1;\r\nlet y = 2;\r\n",
			} {
				got, err := os.ReadFile(filepath.Join(ws, p))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, f.encode([]byte(want))) {
					t.Errorf("%s: got % x\nwant % x", p, got, f.encode([]byte(want)))
				}
			}
		})
	}
}

func TestEditRejectsBrokenUTF16WithoutWriting(t *testing.T) {
	ws := t.TempDir()
	raw := []byte{0xFF, 0xFE, 'a', 0, 'b'}
	p := filepath.Join(ws, "bad.txt")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res := runCaps(t, ws, `try { await edit.append("bad.txt", "x"); return "wrote"; } catch (e) { return e.name; }`)
	if res.Value != "BadArgs" {
		t.Fatalf("got %v", res.Value)
	}
	if got, _ := os.ReadFile(p); !bytes.Equal(got, raw) {
		t.Fatalf("file changed: % x", got)
	}
}

func TestReadFileDirectDecodesUTF16(t *testing.T) {
	ws := t.TempDir()
	pol := policy.NewEngine(ws)
	for name, f := range map[string]textForm{"le.txt": formUTF16LE, "be.txt": formUTF16BE} {
		if err := os.WriteFile(filepath.Join(ws, name), f.encode([]byte("one\r\n二\r\nthree\r\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		res, err := ReadFileDirect(pol, ws, DirectReadRequest{Path: name, StartLine: 1, EndLine: 2})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(res.Text, "1: one\n2: 二") || strings.Contains(res.Text, "three") {
			t.Fatalf("%s: %q", name, res.Text)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, "bin.txt"), []byte{0xFF, 0xFE, 'a', 0, 0, 0, 'b', 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileDirect(pol, ws, DirectReadRequest{Path: "bin.txt"}); err == nil || !strings.Contains(err.Error(), "binary") {
		t.Fatalf("NUL units must stay binary, got %v", err)
	}
}
