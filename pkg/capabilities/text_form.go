package capabilities

import (
	"bytes"
	"encoding/binary"
	"strings"
	"unicode/utf16"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

// textForm is a text file's on-disk byte form. Edits decode to BOM-less UTF-8, then encode back to the same form.
type textForm int

const (
	formPlain textForm = iota
	formUTF8BOM
	formUTF16LE
	formUTF16BE
)

const bomRune = "\uFEFF"

// splitTextForm decodes raw into BOM-less UTF-8 bytes plus its form. ok is false when a UTF-16 BOM file
// cannot be decoded and re-encoded byte-for-byte (odd length, NUL units, lone surrogates).
func splitTextForm(raw []byte) (body []byte, form textForm, ok bool) {
	if bytes.HasPrefix(raw, utf8BOM) {
		return raw[len(utf8BOM):], formUTF8BOM, true
	}
	isUTF16, bigEndian := detectUTF16BOM(raw)
	if !isUTF16 {
		return raw, formPlain, true
	}
	form = formUTF16LE
	if bigEndian {
		form = formUTF16BE
	}
	text, decOK := decodeUTF16Units(raw[2:], bigEndian)
	if !decOK || !bytes.Equal(form.encode([]byte(text)), raw) {
		return nil, form, false
	}
	return []byte(text), form, true
}

// encode converts UTF-8 text to the form, writing exactly one BOM.
func (f textForm) encode(text []byte) []byte {
	if f == formPlain {
		return text
	}
	text = bytes.TrimPrefix(text, utf8BOM)
	if f == formUTF8BOM {
		return append(append(make([]byte, 0, len(text)+len(utf8BOM)), utf8BOM...), text...)
	}
	units := utf16.Encode([]rune(string(text)))
	var order binary.AppendByteOrder = binary.LittleEndian
	if f == formUTF16BE {
		order = binary.BigEndian
	}
	out := order.AppendUint16(make([]byte, 0, 2+2*len(units)), 0xFEFF)
	for _, u := range units {
		out = order.AppendUint16(out, u)
	}
	return out
}

// hunkText normalizes hunk text to the BOM-less LF form that edits match against.
func (f textForm) hunkText(s string) string {
	if f != formPlain {
		s = strings.TrimPrefix(s, bomRune)
	}
	return strings.ReplaceAll(s, "\r\n", "\n")
}

// displayText returns BOM-less UTF-8 for outlines and diffs; undecodable UTF-16 is returned unchanged.
func displayText(raw []byte) []byte {
	if body, _, ok := splitTextForm(raw); ok {
		return body
	}
	return raw
}

func badUTF16Error(path string) error {
	return sandbox.NewHostError(sandbox.KindBadArgs, nil, "%s: invalid UTF-16 text", path)
}
