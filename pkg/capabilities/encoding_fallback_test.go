package capabilities

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/internal/textenc"
	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestEncodingFallbackForFilesAndReadDirect(t *testing.T) {
	ws := t.TempDir()
	zhText := "第一行：中文配置\n第二行：编译成功 100%\n第三行：完成\n"
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(zhText))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "gbk.log"), gbkBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(gbkBytes)
	_ = gw.Close()
	if err := os.WriteFile(filepath.Join(ws, "gbk.log.gz"), gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	jaText := "日本語のログ出力\n"
	sjisBytes, err := japanese.ShiftJIS.NewEncoder().Bytes([]byte(jaText))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sjis.txt"), sjisBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Binary file must still be rejected even with fallback encoding active.
	if err := os.WriteFile(filepath.Join(ws, "raw.bin"), []byte{0x00, 0x01, 0xFF, 0xFE, 0x00}, 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv(textenc.EnvFallbackEncoding, "gbk")
	pol := policy.NewEngine(ws)
	fsBinder := &FSSearchBinder{Policy: pol}

	// ReadFileDirect should decode real Chinese text instead of U+FFFD replacement runes.
	directRes, err := ReadFileDirect(pol, ws, DirectReadRequest{Path: "gbk.log"})
	if err != nil {
		t.Fatalf("ReadFileDirect gbk.log failed: %v", err)
	}
	if !strings.Contains(directRes.Text, "中文配置") || !strings.Contains(directRes.Text, "编译成功") || strings.Contains(directRes.Text, "\uFFFD") {
		t.Fatalf("expected clean Chinese decoding in ReadFileDirect, got: %q", directRes.Text)
	}

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			const full = await fs.read("gbk.log");
			const range = await fs.read("gbk.log", { startLine: 2, endLine: 2 });
			const tail = await fs.read("gbk.log", { tail: 1 });
			const head = await fs.read("gbk.log", { maxBytes: 4096 });
			const gz = await fs.read("gbk.log.gz");
			const ja = await fs.read("sjis.txt", { encoding: "shift_jis" });
			const rawBuf = await fs.bytes("gbk.log");
			let badEncErr = "";
			try { await fs.read("gbk.log", { encoding: "definitely_invalid_enc" }); } catch (e) { badEncErr = e.name + ":" + e.message; }
			let binErr = "";
			try { await fs.read("raw.bin"); } catch (e) { binErr = e.name + ":" + e.message; }
			return { full, range, tail, head, gz, ja, rawHex: rawBuf.toString("hex"), badEncErr, binErr };
		`,
	}, fsBinder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m, ok := res.Value.(map[string]any)
	if !ok {
		t.Fatalf("expected map result, got %T: %+v", res.Value, res.Value)
	}
	if got := m["full"].(string); got != zhText {
		t.Errorf("fs.read full = %q, want %q", got, zhText)
	}
	if got := m["range"].(string); got != "第二行：编译成功 100%" {
		t.Errorf("fs.read range = %q", got)
	}
	if got := m["tail"].(string); got != "第三行：完成" {
		t.Errorf("fs.read tail = %q", got)
	}
	if got := m["head"].(string); got != zhText {
		t.Errorf("fs.read head = %q", got)
	}
	if got := m["gz"].(string); got != zhText {
		t.Errorf("fs.read gz = %q", got)
	}
	if got := m["ja"].(string); got != jaText {
		t.Errorf("fs.read sjis = %q, want %q", got, jaText)
	}
	// fs.bytes MUST remain untouched raw GBK bytes.
	if got, want := m["rawHex"].(string), strings.ToLower(bytesToHex(gbkBytes)); got != want {
		t.Errorf("fs.bytes altered raw bytes: got %s want %s", got, want)
	}
	if !strings.HasPrefix(m["badEncErr"].(string), "BadArgs:") {
		t.Errorf("expected BadArgs on invalid encoding, got %q", m["badEncErr"])
	}
	if !strings.Contains(m["binErr"].(string), "is binary") {
		t.Errorf("expected binary error on raw.bin, got %q", m["binErr"])
	}
}

func TestShellRunAndExecEncodingFallback(t *testing.T) {
	ws := t.TempDir()
	wantZH := "构建完成：无错误"
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(wantZH + "\r\n"))
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv(textenc.EnvFallbackEncoding, "gbk")
	got, lossy := cleanStreamWithEncoding(string(gbkBytes), "")
	if got != wantZH || lossy != 0 {
		t.Fatalf("cleanStreamWithEncoding(gbk) = (%q, %d), want (%q, 0)", got, lossy, wantZH)
	}

	// Explicit override disables fallback -> reports lossy replacements.
	t.Setenv(textenc.EnvFallbackEncoding, "none")
	gotLossy, lossyCount := cleanStreamWithEncoding(string(gbkBytes), "")
	if lossyCount == 0 || !strings.Contains(gotLossy, "\uFFFD") {
		t.Fatalf("expected lossy replacement when fallback=none, got (%q, %d)", gotLossy, lossyCount)
	}

	// Explicit encoding option on sh.run / sh.exec rejects unknown encoding with BadArgs.
	pol := policy.NewEngine(ws)
	shBinder := &ShellGitBinder{Policy: pol}
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			let runErr = "", execErr = "";
			try { await sh.run("echo", ["hi"], { encoding: "bad_charset" }); } catch (e) { runErr = e.name + ":" + e.message; }
			try { await sh.exec("echo hi", { encoding: "bad_charset" }); } catch (e) { execErr = e.name + ":" + e.message; }
			return { runErr, execErr };
		`,
	}, shBinder)
	if err != nil {
		t.Fatalf("sandbox.Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if !strings.HasPrefix(m["runErr"].(string), "BadArgs:") || !strings.HasPrefix(m["execErr"].(string), "BadArgs:") {
		t.Fatalf("expected BadArgs for invalid encoding in sh.run/sh.exec, got %+v", m)
	}
}

func bytesToHex(b []byte) string {
	const hexChars = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexChars[c>>4]
		out[i*2+1] = hexChars[c&0x0f]
	}
	return string(out)
}

// TestHelperEmitGBK is invoked as a real child subprocess by TestRealSubprocessGBKOutput.
func TestHelperEmitGBK(t *testing.T) {
	if os.Getenv("MCPLEX_TEST_EMIT_GBK") != "1" {
		return
	}
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("子进程中文输出：OK\r\n"))
	if err != nil {
		os.Exit(2)
	}
	_, _ = os.Stdout.Write(gbkBytes)
	os.Exit(0)
}

func TestRealSubprocessGBKOutput(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	pol := policy.NewEngine(ws)
	shBinder := &ShellGitBinder{Policy: pol}

	// 1. With MCPLEX_FALLBACK_ENCODING=gbk, real child GBK stdout decodes cleanly with zero warnings.
	t.Setenv(textenc.EnvFallbackEncoding, "gbk")
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			const r = await sh.run(P.exe, ["-test.run=^TestHelperEmitGBK$"], { env: { MCPLEX_TEST_EMIT_GBK: "1" } });
			return { ok: r.ok, stdout: r.stdout };
		`,
		Payloads: map[string]string{"exe": exe},
	}, shBinder)
	if err != nil {
		t.Fatalf("sandbox.Execute(gbk) failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if ok, _ := m["ok"].(bool); !ok {
		t.Fatalf("expected child ok=true, got %+v", m)
	}
	if got := m["stdout"].(string); !strings.Contains(got, "子进程中文输出：OK") || strings.Contains(got, "\uFFFD") {
		t.Fatalf("expected clean GBK child stdout, got %q", got)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected 0 warnings when GBK decoded cleanly, got %v", res.Warnings)
	}

	// 2. With MCPLEX_FALLBACK_ENCODING=none, invalid UTF-8 emits a single concise lossy warning.
	t.Setenv(textenc.EnvFallbackEncoding, "none")
	resLossy, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     ws,
		Timeout: 10 * time.Second,
		Code: `
			const r = await sh.run(P.exe, ["-test.run=^TestHelperEmitGBK$"], { env: { MCPLEX_TEST_EMIT_GBK: "1" } });
			return { ok: r.ok, stdout: r.stdout };
		`,
		Payloads: map[string]string{"exe": exe},
	}, shBinder)
	if err != nil {
		t.Fatalf("sandbox.Execute(none) failed: %v", err)
	}
	hasLossyWarn := false
	for _, w := range resLossy.Warnings {
		if strings.Contains(w, "U+FFFD") {
			hasLossyWarn = true
		}
	}
	if !hasLossyWarn {
		t.Fatalf("expected U+FFFD lossy warning when fallback=none, got warnings=%v", resLossy.Warnings)
	}
}
