package compiler

import (
	"strings"
	"testing"
)

func TestCompileWindowsBackslashAndOctalEscapeHints(t *testing.T) {
	cases := []struct {
		name     string
		code     string
		mustHave []string
	}{
		{
			name: "invalid unicode escape from windows path in template",
			code: "const py = `root = r\"C:\\dev\\umbrella-app\\data\"`;\nreturn py;",
			mustHave: []string{
				`Syntax error "m"`,
				"Windows backslash paths",
				"forward slashes (C:/...)",
				"payloads",
			},
		},
		{
			name: "invalid hex escape from windows path in string",
			code: "const p = \"C:\\data\\xml\\file.txt\";\nreturn p;",
			mustHave: []string{
				`Syntax error "m"`,
				"Windows backslash paths",
				"String.raw",
			},
		},
		{
			name: "legacy octal escape from numeric path segment",
			code: "const py = `p = r\"C:\\work\\0948f\\log.txt\"`;\nreturn py;",
			mustHave: []string{
				"Legacy octal escape",
				"Windows backslash paths",
				"payloads",
			},
		},
		{
			name: "unescaped backticks inside template literal",
			code: "const ps = `\n$msg = \"hello `n world\"\n`;\nreturn ps;",
			mustHave: []string{
				"unescaped backticks",
				"payloads",
				"P.script",
			},
		},
		{
			name: "inline markdown backticks inside template literal",
			code: "const py = `# check `foo` here`;\nreturn py;",
			mustHave: []string{
				"unescaped backticks",
				"payloads",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.code, nil)
			if err == nil {
				t.Fatalf("expected compile error for %s", tc.name)
			}
			msg := err.Error()
			for _, want := range tc.mustHave {
				if !strings.Contains(msg, want) {
					t.Fatalf("expected %q in compile error, got:\n%s", want, msg)
				}
			}
		})
	}
}

func TestCompileNoSpuriousWindowsOrBacktickHintsOnNormalSyntaxErrors(t *testing.T) {
	code := "const ok = `clean template`;\nconst broken = [1 2];\nreturn broken;"
	_, err := Compile(code, nil)
	if err == nil {
		t.Fatal("expected syntax error")
	}
	msg := err.Error()
	if strings.Contains(msg, "Windows backslash paths") || strings.Contains(msg, "unescaped backticks") {
		t.Fatalf("unexpected Windows/backtick hint on unrelated syntax error:\n%s", msg)
	}
}

func TestCompileBackslashAndBacktickHeuristicsAvoidFalsePositives(t *testing.T) {
	// 1. Valid \u / \x escapes earlier on the same line must NOT trigger the Windows backslash hint
	// for an unrelated syntax error later on that line.
	noEscapeCases := []struct {
		name string
		code string
	}{
		{
			name: "valid unicode escape before unrelated syntax error",
			code: "const s = \"\\u0041\"; const bad = @;\nreturn s;",
		},
		{
			name: "valid hex escape before unrelated syntax error",
			code: "const s = \"\\x41\"; const bad = @;\nreturn s;",
		},
	}
	for _, tc := range noEscapeCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.code, nil)
			if err == nil {
				t.Fatalf("expected compile error for %s", tc.name)
			}
			if strings.Contains(err.Error(), "Windows backslash paths") {
				t.Fatalf("unexpected Windows backslash hint for %s:\n%s", tc.name, err.Error())
			}
		})
	}

	// 2. Multi-digit invalid \u escape right before column STILL triggers the hint.
	for _, tc := range []struct {
		name string
		code string
	}{
		{"invalid 4-digit unicode escape after hex digits", "const p = \"C:\\dev\\u123z\";\nreturn p;"},
		{"invalid braced unicode escape", "const p = \"C:\\dev\\u{12z}\";\nreturn p;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.code, nil)
			if err == nil {
				t.Fatalf("expected compile error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), "Windows backslash paths") {
				t.Fatalf("expected Windows backslash hint for %s, got:\n%s", tc.name, err.Error())
			}
		})
	}

	// 3. Backticks inside quoted strings, // comments, /* */ comments, and ${"..."} must NOT trigger
	// the unescaped-backticks hint on unrelated syntax errors.
	noBacktickCases := []struct {
		name string
		code string
	}{
		{
			name: "double-quoted string containing backticks on error line",
			code: "const msg = \"use `foo` here\"; const bad = [1 2];\nreturn bad;",
		},
		{
			name: "single-quoted stray backtick on earlier line",
			code: "const ch = '`';\nconst bad = [1 2];\nreturn bad;",
		},
		{
			name: "line comment with odd backtick before error",
			code: "// stray ` backtick in comment\nconst bad = [1 2]; // inline `tick`\nreturn bad;",
		},
		{
			name: "block comment with stray backtick before error",
			code: "/* stray ` in block comment */\nconst bad = [1 2];\nreturn bad;",
		},
		{
			name: "template interpolation with quoted single backtick before error",
			code: "const s = `val=${\"`\"}`;\nconst bad = [1 2];\nreturn bad;",
		},
	}
	for _, tc := range noBacktickCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.code, nil)
			if err == nil {
				t.Fatalf("expected compile error for %s", tc.name)
			}
			if strings.Contains(err.Error(), "unescaped backticks") {
				t.Fatalf("unexpected unescaped-backticks hint for %s:\n%s", tc.name, err.Error())
			}
		})
	}
}
