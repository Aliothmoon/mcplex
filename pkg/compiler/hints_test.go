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
