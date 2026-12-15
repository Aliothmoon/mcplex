package textenc

import (
	"strings"
	"testing"

	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestDecodeStreamUTF8FastPath(t *testing.T) {
	in := []byte("hello 世界\nline 2")
	res, err := DecodeStream(in, "")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.Text != string(in) || res.Encoding != "utf-8" || res.UsedFallback || res.LossyCount != 0 {
		t.Fatalf("unexpected fast-path result: %+v", res)
	}
}

func TestDecodeStreamGBKAndShiftJIS(t *testing.T) {
	wantZH := "中文测试: 编译成功 100%"
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(wantZH))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvFallbackEncoding, "gbk")
	res, err := DecodeStream(gbkBytes, "")
	if err != nil {
		t.Fatalf("DecodeStream gbk failed: %v", err)
	}
	if res.Text != wantZH || !res.UsedFallback || res.LossyCount != 0 {
		t.Fatalf("got %+v, want text=%q UsedFallback=true LossyCount=0", res, wantZH)
	}

	// Explicit per-call encoding overrides env fallback.
	wantJA := "日本語テスト確認"
	sjisBytes, err := japanese.ShiftJIS.NewEncoder().Bytes([]byte(wantJA))
	if err != nil {
		t.Fatal(err)
	}
	resJA, err := DecodeStream(sjisBytes, "shift_jis")
	if err != nil {
		t.Fatalf("DecodeStream shift_jis failed: %v", err)
	}
	if resJA.Text != wantJA || resJA.Encoding != "shift_jis" || resJA.LossyCount != 0 {
		t.Fatalf("got %+v, want %q", resJA, wantJA)
	}
}

func TestDecodeStreamEnvNoneDisablesFallbackAndReportsLossy(t *testing.T) {
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("中文输出"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvFallbackEncoding, "none")
	res, err := DecodeStream(gbkBytes, "")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.UsedFallback {
		t.Fatalf("expected UsedFallback=false when MCPLEX_FALLBACK_ENCODING=none, got %+v", res)
	}
	if res.LossyCount == 0 || !strings.Contains(res.Text, "\uFFFD") {
		t.Fatalf("expected lossy replacement count > 0, got %+v", res)
	}
}

func TestDecodeFileTextGBKAndBinaryRejection(t *testing.T) {
	want := "日志: 服务启动成功\r\n"
	gbkBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(want))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvFallbackEncoding, "cp936")
	res, ok, err := DecodeFileText(gbkBytes, "")
	if err != nil || !ok {
		t.Fatalf("expected GBK file to decode, ok=%v err=%v", ok, err)
	}
	if res.Text != want || !res.UsedFallback || res.LossyCount != 0 {
		t.Fatalf("unexpected GBK file decode: %+v", res)
	}

	// Binary data with NUL must still be rejected even with fallback encoding configured.
	bin := []byte{'P', 'K', 0x03, 0x04, 0x00, 0xFF, 0x10}
	if _, ok, err := DecodeFileText(bin, ""); err != nil || ok {
		t.Fatalf("expected binary file rejected (ok=false), got ok=%v err=%v", ok, err)
	}

	// High control-byte ratio without NUL must also be rejected.
	ctrl := make([]byte, 64)
	for i := range ctrl {
		ctrl[i] = byte(1 + (i % 7))
	}
	if _, ok, err := DecodeFileText(ctrl, ""); err != nil || ok {
		t.Fatalf("expected high-control-byte payload rejected, got ok=%v err=%v", ok, err)
	}

	// Unknown explicit encoding returns clear error.
	if _, _, err := DecodeFileText([]byte("abc"), "not-a-real-charset"); err == nil {
		t.Fatalf("expected error for unknown encoding")
	}
}

func TestEncodingForWindowsCodePage(t *testing.T) {
	cases := []struct {
		cp   uint32
		want string
	}{
		{936, "gbk"},
		{932, "shift_jis"},
		{949, "euc-kr"},
		{950, "big5"},
		{1252, "windows-1252"},
		{866, "ibm866"},
	}
	for _, tc := range cases {
		enc, name, ok := EncodingForWindowsCodePage(tc.cp)
		if !ok || enc == nil || name != tc.want {
			t.Errorf("cp %d: got (%v, %q, %v), want %q", tc.cp, enc != nil, name, ok, tc.want)
		}
	}
}

func utf16LE(s string, bom bool) []byte {
	var out []byte
	if bom {
		out = append(out, 0xFF, 0xFE)
	}
	for _, r := range s {
		if r > 0xFFFF {
			panic("test helper handles BMP only")
		}
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

func TestExplicitUTF16Labels(t *testing.T) {
	for _, label := range []string{"utf16le", "utf-16le", "UTF_16LE", "utf16", "utf-16be", "utf16be"} {
		if err := ValidateLabel(label); err != nil {
			t.Errorf("ValidateLabel(%q) = %v", label, err)
		}
	}
	want := "hi 世界\n"
	for _, bom := range []bool{false, true} {
		res, err := DecodeStream(utf16LE(want, bom), "utf16le")
		if err != nil || res.Text != want || res.Encoding != "utf-16le" {
			t.Fatalf("DecodeStream(utf16le, bom=%v) = %+v, %v", bom, res, err)
		}
	}
	be := []byte{0x00, 'o', 0x00, 'k'}
	if res, err := DecodeStream(be, "utf-16be"); err != nil || res.Text != "ok" {
		t.Fatalf("DecodeStream(utf-16be) = %+v, %v", res, err)
	}
	// BOM-less UTF-16 files are full of NUL bytes; an explicit label must not reject them as binary.
	res, ok, err := DecodeFileText(utf16LE(want, false), "utf-16le")
	if err != nil || !ok || res.Text != want {
		t.Fatalf("DecodeFileText(utf-16le) = %+v, ok=%v, err=%v", res, ok, err)
	}
}
