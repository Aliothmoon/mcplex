package compiler

import (
	"strings"
	"testing"
)

func TestMultilineAndCombinedBuiltinImports(t *testing.T) {
	for name, tc := range map[string]struct {
		code string
		want []string
	}{
		"multiline named": {"import {\n  join, // it's a comment\n  basename as base,\n} from \"node:path\";\nreturn join(base(\"x\"), \"b\");",
			[]string{"const { join, basename: base } = globalThis.path"}},
		"default and named":     {`import path, { join } from "node:path"; return join(path.sep, "b");`, []string{"{ join } = globalThis.path", "return join"}},
		"default and namespace": {`import p, * as ns from 'path'` + "\nreturn [p, ns];", []string{"const p = globalThis.path", "const ns = globalThis.path"}},
		"default as":            {`import { default as p, join } from "path"` + "\nreturn p;", []string{"const p = globalThis.path", "{ join }"}},
		"global stays global":   {"import {\n  Buffer\n} from \"node:buffer\";\nreturn Buffer.from(\"a\");", []string{`return Buffer.from("a")`}},
		"multiline type":        {"import type {\n  Foo,\n  Bar\n} from \"./types\";\nconst x: Foo = 1 as any;\nreturn x;", []string{"const x = 1"}},
		"default named type":    {"import type, { join } from \"node:path\";\nreturn [type, join];", []string{"const type = globalThis.path"}},
	} {
		res, err := Compile(tc.code, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(res.JSCode, w) {
				t.Errorf("%s: missing %q in\n%s", name, w, res.JSCode)
			}
		}
	}
}

func TestMultilineImportKeepsLineNumbers(t *testing.T) {
	_, err := Compile("import {\n  join,\n  sep\n} from \"node:path\";\nconst ok = 1;\nconst broken = { a: ;\n", nil)
	if err == nil || !strings.Contains(err.Error(), "line 6:") {
		t.Fatalf("expected error on user line 6, got %v", err)
	}
}

func TestImportRewriteLeavesOtherCodeAlone(t *testing.T) {
	for _, code := range []string{
		"import {\n  x\n} from \"lodash\";\nreturn x;",
		"import path, { join } from \"./local\";\nreturn join;",
	} {
		if _, err := Compile(code, nil); err == nil || !strings.Contains(err.Error(), "external npm packages") {
			t.Errorf("external import must keep its hint: %v", err)
		}
	}
	res, err := Compile("const s = `\nimport {\n  join\n} from \"node:path\";\n`;\nconst m = await import(\"node:path\");\nreturn [s, m];", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.JSCode, "import {\n  join\n} from \"node:path\";") {
		t.Fatalf("template literal was rewritten:\n%s", res.JSCode)
	}
}
