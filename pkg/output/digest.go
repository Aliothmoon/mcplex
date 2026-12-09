package output

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// FenceTracker tracks CommonMark fenced code blocks (backticks or tildes, >= 3 chars, <= 3 leading spaces)
// so truncation and preview slicing never leave an unclosed code fence that corrupts downstream Markdown rendering.
type FenceTracker struct {
	activeChar byte
	activeLen  int
}

func parseFenceMarker(line string) (ch byte, count int, rest string, ok bool) {
	trimmed := strings.TrimLeft(line, " ")
	indent := len(line) - len(trimmed)
	if indent > 3 || len(trimmed) < 3 {
		return 0, 0, "", false
	}
	first := trimmed[0]
	if first != '`' && first != '~' {
		return 0, 0, "", false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == first {
		n++
	}
	if n < 3 {
		return 0, 0, "", false
	}
	return first, n, trimmed[n:], true
}

// FeedLine advances the tracker by one line and reports whether the line sits inside an open fenced block
// (including its opening/closing fence lines).
func (f *FenceTracker) FeedLine(line string) bool {
	ch, count, rest, ok := parseFenceMarker(line)
	if f.activeChar == 0 {
		if ok {
			// CommonMark §4.5: backtick fence info strings cannot contain backticks.
			if ch == '`' && strings.IndexByte(rest, '`') >= 0 {
				return false
			}
			f.activeChar = ch
			f.activeLen = count
			return true
		}
		return false
	}
	if ok && ch == f.activeChar && count >= f.activeLen && strings.Trim(rest, " \t\r") == "" {
		f.activeChar = 0
		f.activeLen = 0
		return true
	}
	return true
}

// ClosingFence returns the matching closing fence string (e.g. "```" or "~~~~") if a fence is currently open.
func (f *FenceTracker) ClosingFence() string {
	if f.activeChar == 0 || f.activeLen < 3 {
		return ""
	}
	return strings.Repeat(string(f.activeChar), f.activeLen)
}

// OpenFenceClosing scans text line-by-line and returns the closing fence needed if text ends inside an open code block.
func OpenFenceClosing(text string) string {
	if !strings.Contains(text, "```") && !strings.Contains(text, "~~~") {
		return ""
	}
	var ft FenceTracker
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		ft.FeedLine(line)
	}
	return ft.ClosingFence()
}

var (
	digestWarnLineRE = regexp.MustCompile(`(?i)\b(?:warn|warning|deprecated)\b`)
	atxHeadingRE     = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*$`)
)

// SpillDigest builds a compact structural navigation map (within maxBytes) for an auto-spilled payload
// so the model can jump directly to buried Markdown sections, build/test error lines, or JSON fields
// without paging linearly through intermediate pages. Returns "" when no clear structure is detected.
func SpillDigest(payload any, maxBytes int) string {
	if maxBytes < 120 {
		return ""
	}
	s, ok := payload.(string)
	if !ok || len(s) < 512 {
		return ""
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}

	// 1. Raw JSON string (e.g. fs.read("big.json") or JSON CLI output printed as text).
	if (trimmed[0] == '{' || trimmed[0] == '[') && len(trimmed) <= 8*1024*1024 {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			if shape := Shape(parsed); shape != "" {
				return TruncateWithByteNotice("Digest (json): "+shape, maxBytes)
			}
		}
	}

	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")

	// 2. Markdown / structured document headings (outside code fences).
	if md := digestMarkdownHeadings(lines, maxBytes); md != "" {
		return md
	}

	// 3. Build / compiler / test log signals (errors, failures, warnings with 1-based line numbers).
	if logDig := digestLogSignals(lines, maxBytes); logDig != "" {
		return logDig
	}

	return ""
}

func digestMarkdownHeadings(lines []string, maxBytes int) string {
	var ft FenceTracker
	type heading struct {
		line  int
		level int
		title string
	}
	var headings []heading
	for i, raw := range lines {
		if ft.FeedLine(raw) {
			continue
		}
		m := atxHeadingRE.FindStringSubmatch(strings.TrimSpace(raw))
		if m == nil {
			continue
		}
		title := strings.TrimSpace(m[2])
		if title == "" {
			continue
		}
		if len(title) > 64 {
			title = SliceUTF8Bytes(title, 61) + "..."
		}
		headings = append(headings, heading{
			line:  i + 1,
			level: len(m[1]),
			title: m[1] + " " + title,
		})
	}
	if len(headings) < 2 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Digest (markdown, %d headings):", len(headings))
	shown := 0
	for _, h := range headings {
		entry := fmt.Sprintf(" L%d %s", h.line, h.title)
		if shown > 0 {
			entry = " |" + entry
		}
		if sb.Len()+len(entry)+24 > maxBytes {
			fmt.Fprintf(&sb, " | +%d more", len(headings)-shown)
			break
		}
		sb.WriteString(entry)
		shown++
	}
	return sb.String()
}

func digestLogSignals(lines []string, maxBytes int) string {
	type sigLine struct {
		line int
		text string
	}
	var errLines []sigLine
	warnCount := 0
	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == "" || isNoiseLine(t) {
			continue
		}
		if rootCauseHeaderRegex.MatchString(t) || errorLineRegex.MatchString(t) {
			if len(errLines) < 200 {
				clip := t
				if len(clip) > 110 {
					clip = SliceUTF8Bytes(clip, 107) + "..."
				}
				errLines = append(errLines, sigLine{line: i + 1, text: clip})
			}
			continue
		}
		if digestWarnLineRE.MatchString(t) {
			warnCount++
		}
	}
	if len(errLines) == 0 {
		return ""
	}
	// Avoid false-triggering on source code files that merely define Error/Fail types or error strings
	// unless error density looks like an actual log or there is a strong test/compiler header.
	hasStrongLogHeader := false
	for _, e := range errLines {
		if rootCauseHeaderRegex.MatchString(e.text) || strings.Contains(e.text, ".go:") || strings.Contains(e.text, "error[E") || strings.HasPrefix(e.text, "FAIL") || strings.Contains(e.text, "panic:") || strings.Contains(e.text, "Traceback") {
			hasStrongLogHeader = true
			break
		}
	}
	if !hasStrongLogHeader && len(lines) > 20 && len(errLines)*5 > len(lines) {
		return ""
	}
	if !hasStrongLogHeader && len(errLines) < 2 {
		return ""
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Digest (log: %d error line(s)", len(errLines))
	if warnCount > 0 {
		fmt.Fprintf(&sb, ", %d warning(s)", warnCount)
	}
	sb.WriteString("):")

	// Show up to 8 distinct signal lines (first 5 + last 3 when many) so buried root causes surface immediately.
	picks := errLines
	omitted := 0
	if len(errLines) > 8 {
		picks = make([]sigLine, 0, 8)
		picks = append(picks, errLines[:5]...)
		picks = append(picks, errLines[len(errLines)-3:]...)
		omitted = len(errLines) - 8
	}
	shown := 0
	for idx, e := range picks {
		if omitted > 0 && idx == 5 {
			sep := fmt.Sprintf(" | ...+%d...", omitted)
			if sb.Len()+len(sep) < maxBytes {
				sb.WriteString(sep)
			}
		}
		entry := fmt.Sprintf("\n  L%d: %s", e.line, e.text)
		if sb.Len()+len(entry) > maxBytes {
			break
		}
		sb.WriteString(entry)
		shown++
	}
	if shown == 0 {
		return ""
	}
	return sb.String()
}
