package compiler

import (
	"regexp"
	"strings"
)

const maxImportLines = 200

var (
	importStartRegex = regexp.MustCompile(`^\s*import\b`)
	// The clause may not contain quotes, parens or semicolons, so a match can never run past one statement.
	importStmtRegex     = regexp.MustCompile(`^\s*import\b([^;"'()\x60]*?)\bfrom\s*(?:"([^"\n]+)"|'([^'\n]+)')[ \t]*;?`)
	importTypeRegex     = regexp.MustCompile(`^type\b\s*[^\s,]`)
	importCommentRegex  = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	importNamedRegex    = regexp.MustCompile(`^\{([^{}]*)\}$`)
	importBindingRegex  = regexp.MustCompile(`^(?:\*\s+as\s+)?[A-Za-z_$][\w$]*$`)
	importDefaultAsName = regexp.MustCompile(`^default\s+as\s+([A-Za-z_$][\w$]*)$`)
)

// rewriteImportStatement rewrites an import statement starting at lines[0] that the single-line forms do not cover:
// clauses spanning several lines, `import path, { join } from "node:path"`, and code after the import on its last line.
// It returns replacements for exactly the consumed lines, so line numbers never shift.
func rewriteImportStatement(lines []string) ([]string, bool) {
	if !importStartRegex.MatchString(lines[0]) {
		return nil, false
	}
	stmt, count := "", 0
	var m []int
	for count < len(lines) && count < maxImportLines {
		if count > 0 {
			stmt += "\n"
		}
		// Comments may hold quotes; blank them inside the clause but keep a trailing one after the statement.
		stmt += lines[count]
		count++
		clean := importCommentRegex.ReplaceAllStringFunc(stmt, blankKeepNewlines)
		if m = importStmtRegex.FindStringSubmatchIndex(clean); m != nil {
			rest := stmt[m[1]:]
			mod := submatch(clean, m, 2)
			if mod == "" {
				mod = submatch(clean, m, 3)
			}
			code, ok := importReplacement(strings.TrimSpace(submatch(clean, m, 1)), mod)
			if !ok {
				return nil, false
			}
			out := make([]string, count)
			out[0] = code
			out[count-1] += rest
			return out, true
		}
		if i := strings.IndexAny(clean, ";\"'()`"); i >= 0 {
			return nil, false
		}
	}
	return nil, false
}

// blankKeepNewlines keeps byte offsets intact.
func blankKeepNewlines(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c != '\n' {
			b[i] = ' '
		}
	}
	return string(b)
}

func submatch(s string, m []int, i int) string {
	if m[2*i] < 0 {
		return ""
	}
	return s[m[2*i]:m[2*i+1]]
}

// importReplacement returns the statement that replaces `import <clause> from "<mod>"`.
func importReplacement(clause, mod string) (string, bool) {
	if importTypeRegex.MatchString(clause) {
		return "", true
	}
	var parts []string
	if i := strings.IndexByte(clause, '{'); i >= 0 {
		m := importNamedRegex.FindStringSubmatch(clause[i:])
		if m == nil {
			return "", false
		}
		if head := strings.TrimSpace(clause[:i]); head != "" {
			def, ok := strings.CutSuffix(head, ",")
			if !ok {
				return "", false
			}
			parts = append(parts, strings.TrimSpace(def))
		}
		var named []string
		for _, spec := range strings.Split(m[1], ",") {
			spec = strings.Join(strings.Fields(spec), " ")
			if d := importDefaultAsName.FindStringSubmatch(spec); d != nil {
				parts = append(parts, d[1])
			} else if spec != "" {
				named = append(named, spec)
			}
		}
		if len(named) > 0 {
			parts = append(parts, "{ "+strings.Join(named, ", ")+" }")
		}
	} else {
		for _, p := range strings.Split(clause, ",") {
			parts = append(parts, strings.Join(strings.Fields(p), " "))
		}
	}
	var code []string
	for _, p := range parts {
		if p[:min(1, len(p))] != "{" && !importBindingRegex.MatchString(p) {
			return "", false
		}
		r, ok := rewriteBuiltinImportLine("import " + p + ` from "` + mod + `"`)
		if !ok {
			return "", false
		}
		if !strings.HasPrefix(r, "//") {
			code = append(code, r)
		}
	}
	return strings.Join(code, " "), true
}
