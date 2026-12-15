package textenc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/encoding/unicode"
)

// EnvFallbackEncoding overrides automatic non-UTF-8 fallback decoding.
// Set to an encoding name (e.g. "gbk", "shift_jis", "windows-1252") or "none" to disable.
const EnvFallbackEncoding = "MCPLEX_FALLBACK_ENCODING"

// DecodeResult describes the result of decoding raw bytes to UTF-8 text.
type DecodeResult struct {
	Text         string
	Encoding     string
	UsedFallback bool
	LossyCount   int
}

// FallbackDetails describes the currently active non-UTF-8 fallback configuration.
type FallbackDetails struct {
	Source   string // "env", "windows-codepage", "disabled", "none"
	Encoding string
	CodePage uint32
}

// ValidateLabel checks whether a user-supplied encoding option is empty, "auto", a disable keyword, or a known charset.
func ValidateLabel(label string) error {
	s := strings.TrimSpace(label)
	if s == "" || strings.EqualFold(s, "auto") || isDisableValue(s) {
		return nil
	}
	if _, _, ok := Lookup(s); !ok {
		return fmt.Errorf("unsupported encoding %q (try utf-8, utf-16le, gbk, shift_jis, euc-kr, big5, windows-1252, ibm866, or none)", label)
	}
	return nil
}

// Lookup resolves a user-supplied charset label to a Go text encoding and canonical name.
func Lookup(label string) (encoding.Encoding, string, bool) {
	norm := strings.ToLower(strings.TrimSpace(label))
	norm = strings.NewReplacer("_", "-", " ", "").Replace(norm)
	switch norm {
	case "", "auto", "utf-8", "utf8":
		return nil, "utf-8", true
	// A BOM, when present, overrides the byte order (e.g. wsl.exe / PowerShell emit BOM-less UTF-16LE).
	case "utf-16le", "utf16le", "utf-16", "utf16":
		return unicode.UTF16(unicode.LittleEndian, unicode.UseBOM), "utf-16le", true
	case "utf-16be", "utf16be":
		return unicode.UTF16(unicode.BigEndian, unicode.UseBOM), "utf-16be", true
	case "gbk", "gb2312", "gb18030", "cp936", "ms936", "windows-936", "x-gbk":
		return simplifiedchinese.GB18030, "gbk", true
	case "shift-jis", "shiftjis", "sjis", "cp932", "ms932", "windows-31j":
		return japanese.ShiftJIS, "shift_jis", true
	case "euc-jp", "eucjp":
		return japanese.EUCJP, "euc-jp", true
	case "euc-kr", "euckr", "cp949", "ms949", "windows-949", "ks-c-5601-1987":
		return korean.EUCKR, "euc-kr", true
	case "big5", "big5-hkscs", "cp950", "ms950", "windows-950":
		return traditionalchinese.Big5, "big5", true
	case "windows-1250", "cp1250":
		return charmap.Windows1250, "windows-1250", true
	case "windows-1251", "cp1251":
		return charmap.Windows1251, "windows-1251", true
	case "windows-1252", "cp1252", "latin1", "latin-1", "iso-8859-1", "iso8859-1":
		return charmap.Windows1252, "windows-1252", true
	case "windows-1253", "cp1253":
		return charmap.Windows1253, "windows-1253", true
	case "windows-1254", "cp1254":
		return charmap.Windows1254, "windows-1254", true
	case "windows-1255", "cp1255":
		return charmap.Windows1255, "windows-1255", true
	case "windows-1256", "cp1256":
		return charmap.Windows1256, "windows-1256", true
	case "windows-1257", "cp1257":
		return charmap.Windows1257, "windows-1257", true
	case "windows-1258", "cp1258":
		return charmap.Windows1258, "windows-1258", true
	case "ibm866", "cp866", "866":
		return charmap.CodePage866, "ibm866", true
	case "cp437", "ibm437", "437":
		return charmap.CodePage437, "cp437", true
	case "cp850", "ibm850", "850":
		return charmap.CodePage850, "cp850", true
	case "koi8-r", "koi8r":
		return charmap.KOI8R, "koi8-r", true
	case "koi8-u", "koi8u":
		return charmap.KOI8U, "koi8-u", true
	default:
		return nil, "", false
	}
}

// EncodingForWindowsCodePage maps a Windows codepage number to a Go text encoding.
func EncodingForWindowsCodePage(cp uint32) (encoding.Encoding, string, bool) {
	switch cp {
	case 936, 54936:
		return simplifiedchinese.GB18030, "gbk", true
	case 932:
		return japanese.ShiftJIS, "shift_jis", true
	case 949:
		return korean.EUCKR, "euc-kr", true
	case 950:
		return traditionalchinese.Big5, "big5", true
	case 1250:
		return charmap.Windows1250, "windows-1250", true
	case 1251:
		return charmap.Windows1251, "windows-1251", true
	case 1252:
		return charmap.Windows1252, "windows-1252", true
	case 1253:
		return charmap.Windows1253, "windows-1253", true
	case 1254:
		return charmap.Windows1254, "windows-1254", true
	case 1255:
		return charmap.Windows1255, "windows-1255", true
	case 1256:
		return charmap.Windows1256, "windows-1256", true
	case 1257:
		return charmap.Windows1257, "windows-1257", true
	case 1258:
		return charmap.Windows1258, "windows-1258", true
	case 866:
		return charmap.CodePage866, "ibm866", true
	case 437:
		return charmap.CodePage437, "cp437", true
	case 850:
		return charmap.CodePage850, "cp850", true
	default:
		return nil, "", false
	}
}

func isDisableValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "none", "off", "false", "0", "disabled":
		return true
	default:
		return false
	}
}

// ActiveFallback returns the effective fallback encoding and metadata.
func ActiveFallback() (encoding.Encoding, FallbackDetails) {
	if rawEnv, set := os.LookupEnv(EnvFallbackEncoding); set && strings.TrimSpace(rawEnv) != "" {
		if isDisableValue(rawEnv) {
			return nil, FallbackDetails{Source: "disabled", Encoding: "none"}
		}
		if enc, name, ok := Lookup(rawEnv); ok && enc != nil {
			return enc, FallbackDetails{Source: "env", Encoding: name}
		}
	}
	if enc, name, cp := systemFallbackEncoding(); enc != nil {
		return enc, FallbackDetails{Source: "windows-codepage", Encoding: name, CodePage: cp}
	}
	return nil, FallbackDetails{Source: "none", Encoding: "utf-8"}
}

// LooksBinary reports whether data contains NUL bytes or a high ratio (>10%) of non-text control bytes.
// Legacy non-UTF-8 text (GBK, Shift-JIS, Big5, CP1252) has no NUL bytes and low control-byte ratio.
func LooksBinary(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	if len(data) < 16 {
		return false
	}
	ctrl := 0
	for _, c := range data {
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != '\v' && c != 0x1b) || c == 0x7f {
			ctrl++
		}
	}
	return ctrl*10 > len(data)
}

func detectUTF16BOM(b []byte) (isUTF16 bool, bigEndian bool) {
	if len(b) < 2 {
		return false, false
	}
	if b[0] == 0xFF && b[1] == 0xFE {
		if len(b) >= 4 && b[2] == 0x00 && b[3] == 0x00 {
			return false, false
		}
		return true, false
	}
	if b[0] == 0xFE && b[1] == 0xFF {
		return true, true
	}
	return false, false
}

func decodeUTF16Units(payload []byte, bigEndian bool) (string, bool) {
	if len(payload)%2 != 0 {
		return "", false
	}
	u16s := make([]uint16, len(payload)/2)
	for i := range u16s {
		var u uint16
		if bigEndian {
			u = binary.BigEndian.Uint16(payload[i*2:])
		} else {
			u = binary.LittleEndian.Uint16(payload[i*2:])
		}
		if u == 0 {
			return "", false
		}
		u16s[i] = u
	}
	return string(utf16.Decode(u16s)), true
}

func countReplacementRunes(s string) int {
	return strings.Count(s, "\uFFFD")
}

func decodeUTF8Lossy(raw []byte) DecodeResult {
	origRepl := strings.Count(string(raw), "\uFFFD")
	cleaned := strings.ToValidUTF8(string(raw), "\uFFFD")
	added := strings.Count(cleaned, "\uFFFD") - origRepl
	if added < 0 {
		added = 0
	}
	return DecodeResult{
		Text:       cleaned,
		Encoding:   "utf-8",
		LossyCount: added,
	}
}

// DecodeStream decodes child-process stdout/stderr bytes into valid UTF-8.
// Valid UTF-8 takes a zero-conversion fast path; invalid UTF-8 falls back to explicitEncoding
// or the active fallback encoding (Windows console/OEM/ACP code page or MCPLEX_FALLBACK_ENCODING).
func DecodeStream(raw []byte, explicitEncoding string) (DecodeResult, error) {
	if len(raw) == 0 {
		return DecodeResult{Text: "", Encoding: "utf-8"}, nil
	}
	exp := strings.TrimSpace(explicitEncoding)
	if exp != "" && !strings.EqualFold(exp, "auto") {
		if isDisableValue(exp) {
			if utf8.Valid(raw) {
				return DecodeResult{Text: string(raw), Encoding: "utf-8"}, nil
			}
			return decodeUTF8Lossy(raw), nil
		}
		enc, name, ok := Lookup(exp)
		if !ok {
			return DecodeResult{}, fmt.Errorf("unsupported encoding %q (try utf-8, utf-16le, gbk, shift_jis, euc-kr, big5, windows-1252, ibm866)", explicitEncoding)
		}
		if enc == nil {
			// Explicit utf-8
			if utf8.Valid(raw) {
				return DecodeResult{Text: string(raw), Encoding: "utf-8"}, nil
			}
			return decodeUTF8Lossy(raw), nil
		}
		dec, dErr := enc.NewDecoder().Bytes(raw)
		if dErr != nil {
			return decodeUTF8Lossy(raw), nil
		}
		text := string(dec)
		return DecodeResult{
			Text:         text,
			Encoding:     name,
			UsedFallback: true,
			LossyCount:   countReplacementRunes(text),
		}, nil
	}

	// Fast path: already valid UTF-8.
	if utf8.Valid(raw) {
		return DecodeResult{Text: string(raw), Encoding: "utf-8"}, nil
	}

	// UTF-16 BOM streams (e.g. PowerShell redirection or legacy Windows utilities).
	if isUTF16, bigEndian := detectUTF16BOM(raw); isUTF16 {
		if decoded, ok := decodeUTF16Units(raw[2:], bigEndian); ok {
			name := "utf-16le"
			if bigEndian {
				name = "utf-16be"
			}
			return DecodeResult{Text: decoded, Encoding: name, UsedFallback: true}, nil
		}
	}

	if enc, info := ActiveFallback(); enc != nil {
		if dec, err := enc.NewDecoder().Bytes(raw); err == nil {
			text := string(dec)
			return DecodeResult{
				Text:         text,
				Encoding:     info.Encoding,
				UsedFallback: true,
				LossyCount:   countReplacementRunes(text),
			}, nil
		}
	}
	return decodeUTF8Lossy(raw), nil
}

// DecodeFileText decodes a text file while still rejecting binary payloads (ok=false).
// UTF-16 BOM and valid UTF-8 are handled first; non-UTF-8 text without NUL/binary control bytes
// falls back to explicitEncoding or ActiveFallback() when available.
func DecodeFileText(raw []byte, explicitEncoding string) (DecodeResult, bool, error) {
	exp := strings.TrimSpace(explicitEncoding)
	if exp != "" && !strings.EqualFold(exp, "auto") && !strings.EqualFold(exp, "utf-8") && !strings.EqualFold(exp, "utf8") {
		if isDisableValue(exp) {
			if isUTF16, bigEndian := detectUTF16BOM(raw); isUTF16 {
				if decoded, ok := decodeUTF16Units(raw[2:], bigEndian); ok {
					return DecodeResult{Text: decoded, Encoding: "utf-16"}, true, nil
				}
				return DecodeResult{}, false, nil
			}
			if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
				return DecodeResult{}, false, nil
			}
			return DecodeResult{Text: string(raw), Encoding: "utf-8"}, true, nil
		}
		enc, name, ok := Lookup(exp)
		if !ok {
			return DecodeResult{}, false, fmt.Errorf("unsupported encoding %q (try utf-8, utf-16le, gbk, shift_jis, euc-kr, big5, windows-1252, ibm866)", explicitEncoding)
		}
		// UTF-16 text is full of NUL bytes, so the binary sniff only applies to byte-oriented charsets.
		if !strings.HasPrefix(name, "utf-16") && LooksBinary(raw) {
			return DecodeResult{}, false, nil
		}
		dec, dErr := enc.NewDecoder().Bytes(raw)
		if dErr != nil {
			return DecodeResult{}, false, nil
		}
		text := string(dec)
		return DecodeResult{
			Text:         text,
			Encoding:     name,
			UsedFallback: true,
			LossyCount:   countReplacementRunes(text),
		}, true, nil
	}

	if isUTF16, bigEndian := detectUTF16BOM(raw); isUTF16 {
		decoded, ok := decodeUTF16Units(raw[2:], bigEndian)
		if !ok {
			return DecodeResult{}, false, nil
		}
		name := "utf-16le"
		if bigEndian {
			name = "utf-16be"
		}
		return DecodeResult{Text: decoded, Encoding: name}, true, nil
	}

	if LooksBinary(raw) {
		return DecodeResult{}, false, nil
	}
	if utf8.Valid(raw) {
		return DecodeResult{Text: string(raw), Encoding: "utf-8"}, true, nil
	}
	if strings.EqualFold(exp, "utf-8") || strings.EqualFold(exp, "utf8") {
		return DecodeResult{}, false, nil
	}

	enc, info := ActiveFallback()
	if enc == nil {
		return DecodeResult{}, false, nil
	}
	dec, err := enc.NewDecoder().Bytes(raw)
	if err != nil {
		return DecodeResult{}, false, nil
	}
	text := string(dec)
	repl := countReplacementRunes(text)
	// Reject random binary noise that happened to lack NUL bytes when fallback decoding produces
	// excessive replacement runes (>5% of decoded runes).
	if repl > 0 {
		totalRunes := utf8.RuneCountInString(text)
		if totalRunes == 0 || repl*20 > totalRunes {
			return DecodeResult{}, false, nil
		}
	}
	return DecodeResult{
		Text:         text,
		Encoding:     info.Encoding,
		UsedFallback: true,
		LossyCount:   repl,
	}, true, nil
}
