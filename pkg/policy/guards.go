package policy

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Built-in command guard.
//
// This is a best-effort, defense-in-depth GUARDRAIL against accidental destructive or outward-facing
// commands issued by the model. It is NOT a security boundary: `sh.exec` hands the command line to a
// real shell, so interpreters (`node -e`, `python -c`), obfuscation, or indirection can always bypass
// regex filtering. Matching commands are not executed; they return APPROVAL_REQUIRED so the model
// escalates to the host's native `run_command`, where the user confirms interactively.
//
// Rule categories follow the shell-family grouping popularized by Netcatty's AI command blocklist
// (common / POSIX / PowerShell / cmd) but the patterns are written independently for Go's RE2 engine
// (no look-around; linear-time matching, so no ReDoS).

type commandRule struct {
	name string
	re   *regexp.Regexp
	// veto, when set, receives the matched text and may let it through (RE2 has no negative look-ahead).
	veto func(match string) bool
}

// seg matches characters inside one shell segment (stops at separators and newlines).
const seg = `[^\n;&|]`

// delVerbPrefix anchors delete commands to start-of-string or a shell/quote/path delimiter so
// variable references (`$rm`, `@rm`, `%rm`), dotted attributes (`obj.rm`), and hyphenated tokens
// (`foo-rm`) do not match as delete commands.
const delVerbPrefix = `(?:^|[\s"'` + "`" + `;&|(/\\])`

// delMidArgs skips optional non-assignment arguments between a delete verb and its flags while
// rejecting assignment/key syntax (`rm = ...`, `rm := ...`, `rm : ...`, `rm, ...`) immediately
// after the verb so variable assignments never false-positive or swallow a later inner `rm -rf`.
const delMidArgs = `(?:[^\s=:,\n;&|]` + seg + `*\s)?`

// POSIX GNU/BSD `rm` short-option letters are `[dfiIrRvxPW]`. Restricting short-option clusters to
// this set (plus exact GNU `--recursive`/`--force` and PowerShell `-Recurse`/`-Force` prefixes)
// prevents single-dash long flags such as PowerShell `-FilterHashtable`, `-ForegroundColor`,
// `-Format`, `-Confirm`, `-ErrorAction`, `-ProviderName`, or Go `-cpuprofile` from matching `-rf`.
const (
	rmShortChars = `[dfirvxpw]`
	psRecFlag    = `-r(?:e(?:c(?:u(?:r(?:s(?:e|ive)?)?)?)?)?)?(?::(?:\$?true|1))?`
	psForceFlag  = `-f(?:o(?:r(?:c(?:e)?)?)?)?(?::(?:\$?true|1))?`
	rmBothShort  = `-` + rmShortChars + `*(?:r` + rmShortChars + `*f|f` + rmShortChars + `*r)` + rmShortChars + `*`
	rmRecFlag    = `(?:--recursive|-` + rmShortChars + `*r` + rmShortChars + `*|` + psRecFlag + `)`
	rmForceFlag  = `(?:--force|-` + rmShortChars + `*f` + rmShortChars + `*|` + psForceFlag + `)`
	psRecOrLong  = `(?:--recursive|` + psRecFlag + `)`
	psForceOrLng = `(?:--force|` + psForceFlag + `)`
)

// gitPrefix anchors a rule to the git SUBCOMMAND position, skipping global options such as
// `-C <path>`, `-c k=v`, `--git-dir <dir>`, `--no-pager`, so `git log --grep="push"` never matches `push`.
const gitPrefix = `(?i:\bgit(?:\.exe)?)(?:\s+(?:-[Cc]\s+(?:"[^"]*"|'[^']*'|\S+)|--[a-zA-Z][a-zA-Z-]*(?:[= ](?:"[^"]*"|'[^']*'|\S+))?|-[a-zA-Z]))*\s+`

const (
	guardRecursiveDelete = "recursive delete"
	guardCredentials     = "credential access"
	guardStartupFile     = "shell startup file"
	guardAgentConfig     = "agent config"
)

func rule(name, pattern string) commandRule {
	return commandRule{name: name, re: regexp.MustCompile(pattern)}
}

func ruleVeto(name, pattern string, veto func(string) bool) commandRule {
	return commandRule{name: name, re: regexp.MustCompile(pattern), veto: veto}
}

var (
	gitRestoreStagedOnly = regexp.MustCompile(`\s(?:--staged|-S)\b`)
	gitRestoreWorktree   = regexp.MustCompile(`\s(?:--worktree|-W)\b`)
	gitConfigReadOnly    = regexp.MustCompile(`\s(?:--get(?:-all|-regexp|-urlmatch)?|--list|-l|--show-origin|--show-scope)\b`)
	gitStashPush         = regexp.MustCompile(`(?i)\bstash\s+push\b`)
)

// rawCommandRules run against the FULL raw command text (including quoted arguments) so remote/nested
// shells such as `adb shell "reboot"`, `ssh host "rm -rf /"` or `sh -c "..."` are still caught.
var rawCommandRules = []commandRule{
	// --- common: recursive + force deletion (any flag order / spelling) ---
	rule(guardRecursiveDelete,
		`(?i)`+delVerbPrefix+`rm(?:\.exe)?\s+`+delMidArgs+`(?:`+rmBothShort+`|`+rmRecFlag+`\s+(?:`+seg+`*\s)?`+rmForceFlag+`|`+rmForceFlag+`\s+(?:`+seg+`*\s)?`+rmRecFlag+`)(?:$|[^a-z0-9_-])`),
	rule(guardRecursiveDelete,
		`(?i)`+delVerbPrefix+`(?:remove-item|ri|rmdir|rd|del|erase)(?:\.exe)?\s+`+delMidArgs+psRecOrLong+`\s+(?:`+seg+`*\s)?`+psForceOrLng+`(?:$|[^a-z0-9_-])`),
	rule(guardRecursiveDelete,
		`(?i)`+delVerbPrefix+`(?:remove-item|ri|rmdir|rd|del|erase)(?:\.exe)?\s+`+delMidArgs+psForceOrLng+`\s+(?:`+seg+`*\s)?`+psRecOrLong+`(?:$|[^a-z0-9_-])`),
	rule(guardRecursiveDelete,
		`(?i)`+delVerbPrefix+`(?:rd|rmdir|del|erase)(?:\.exe)?\s+`+delMidArgs+`(?:/[a-z])*/s(?:/[a-z])*(?:$|[\s"'`+"`"+`;&|)])`),
	rule(guardRecursiveDelete,
		`(?i)`+delVerbPrefix+`find(?:\.exe)?\s+`+delMidArgs+`-delete(?:$|[^a-z0-9_-])`),
	// power off/reboot is checked structurally in containsPowerOrRebootCommand so grep/rg/log patterns like 'vm02|Reboot|shutdown' never false-positive.
	rule("kills all processes", `(?i)\bkill\s+(?:-[a-z0-9]+\s+)*-1\s*(?:$|[;&|\n])`),

	// --- POSIX native: disks, devices, system files, remote code ---
	rule("disk tool", `(?i)\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|sfdisk|parted|wipefs|diskpart)\b`),
	ruleVeto("raw device write", `(?i)\bdd\b`+seg+`*\bof=["']?/dev/[^\s"'`+"`"+`;&|]*`, isDevNullDDWrite),
	rule("raw device write", `>\s*["']?/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk)`),
	rule("system file write", `(?:>|\btee\b`+seg+`*\s)\s*["']?/etc/`),
	rule("recursive chmod/chown on / or ~", `(?i)\b(?:chmod|chown|chgrp)\s+(?:`+seg+`*\s)?(?:-[a-z]*R[a-z]*|--recursive)\s+(?:`+seg+`*\s)?["']?(?:/|~/?)["']?(?:\s|$)`),
	rule("moves /", `(?i)\bmv\s+(?:-[a-z]+\s+)*["']?/["']?(?:\s|$)`),
	rule("fork bomb", `:\s*\(\s*\)\s*\{`+`[^}]*:\s*\|\s*:`),
	ruleVeto("runs remote code",
		`(?i)\b(?:curl|wget|fetch|irm|iwr|invoke-restmethod|invoke-webrequest)\b(?:[^\n;&"']|"[^"]*"|'[^']*')*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|pwsh|powershell|python[0-9.]*|perl|ruby|node|iex|invoke-expression)(?:\.exe)?\b(?:[^\n;&|"']|"[^"]*"|'[^']*')*`,
		isSafeRemoteDataPipe),
	rule("runs remote code", `(?i)\b(?:sh|bash|zsh|dash|ksh)\b`+seg+`*(?:<\(|\$\()\s*(?:curl|wget)\b`),
	rule("runs encoded code", `(?i)\bbase64\b[^\n;&]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python[0-9.]*|perl|iex)\b`),

	// --- PowerShell / cmd ---
	ruleVeto("runs encoded code", `(?i)\b(?:pwsh|powershell)(?:\.exe)?\b`+seg+`*\s[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?[\s:]`, isPwshEncodedFlagAfterCommandOrFile),
	rule("execution policy bypass", `(?i)\bset-executionpolicy\b`+seg+`*\b(?:bypass|unrestricted)\b`),
	rule("disk wipe", `(?i)\b(?:format-volume|clear-disk|initialize-disk|remove-partition)\b`),
	rule("disk format", `(?i)\bformat(?:\.com)?\s+[a-z]:`),
	rule("system destruction", `(?i)\b(?:reg(?:\.exe)?\s+delete|bcdedit|vssadmin\s+delete|wmic\s+shadowcopy\s+delete|cipher\s+/w)\b`),

	// --- git: outward-facing or work-discarding operations ---
	ruleVeto("publishes to remote", gitPrefix+`push\b`, func(m string) bool { return gitStashPush.MatchString(m) }),
	rule("discards work", gitPrefix+`reset\b`+seg+`*\s--(?:hard|merge|keep)\b`),
	rule("discards work", gitPrefix+`clean\b`+seg+`*\s(?:-[a-zA-Z]*f[a-zA-Z]*|--force)\b`),
	rule("discards work", gitPrefix+`checkout\b`+seg+`*\s(?:-f|--force|--|\.|\./\S*|:/\S*)(?:\s|$)`),
	ruleVeto("discards work", gitPrefix+`restore\b`+seg+`*`, func(m string) bool {
		return gitRestoreStagedOnly.MatchString(m) && !gitRestoreWorktree.MatchString(m)
	}),
	rule("discards work", gitPrefix+`switch\b`+seg+`*\s(?:-f|--force|--discard-changes)\b`),
	rule("discards work", gitPrefix+`stash\s+(?:drop|clear)\b`),
	rule("discards work", gitPrefix+`branch\b`+seg+`*\s(?:-[a-zA-Z]*D[a-zA-Z]*\b|--delete\s(?:`+seg+`*\s)?(?:-f|--force)\b|(?:-f|--force)\s(?:`+seg+`*\s)?(?:-d|--delete)\b)`),
	rule("rewrites history", gitPrefix+`(?:filter-branch|filter-repo|reflog\s+(?:expire|delete)|update-ref\s+(?:`+seg+`*\s)?-d)\b`),
	rule("rewrites history", gitPrefix+`gc\b`+seg+`*\s--prune\b`),
	ruleVeto("global git config", gitPrefix+`config\b`+seg+`*\s--(?:global|system)\b`+seg+`*`, func(m string) bool {
		return gitConfigReadOnly.MatchString(m)
	}),

	// --- outward-facing publish / infra mutation ---
	rule("publishes package", `(?i)\b(?:(?:npm|pnpm|yarn|bun)\s+(?:un)?publish|cargo\s+publish|twine\s+upload|gem\s+push|dotnet\s+nuget\s+push|docker\s+push|podman\s+push)(?:\s|$)`),
	rule("GitHub write", `(?i)\bgh\s+(?:repo\s+(?:delete|archive|rename)|release\s+(?:create|delete|upload)|pr\s+merge)\b`),
	rule("infra change", `(?i)\b(?:kubectl\s+delete|terraform\s+(?:apply|destroy)|helm\s+uninstall)\b`),

	// --- credentials & self-escalation via shell ---
	rule(guardCredentials, `(?i)(?:^|[\s"'=:/\\])\.(?:ssh|gnupg|aws|kube)(?:[/\\]|["']|\s|$)|\.git-credentials\b|(?:^|[\s"'/\\])[._]netrc\b|\.docker[/\\]config\.json|\b(?:oauth_creds|mcp_oauth_tokens)\.json\b|\boauth-server(?:[/\\]|["']|\s|$)`),
	rule(guardStartupFile, `(?i)(?:>>?\s*|\btee\s+(?:-a\s+)?|\b(?:cp|mv|ln|copy|move|set-content|add-content|out-file)\b`+seg+`*\s)["']?\S*\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile)\b`),
	rule(guardStartupFile, `(?i)(?:>>?\s*|\b(?:set-content|add-content|out-file|copy-item|move-item)\b`+seg+`*\s)["']?\$profile\b`),
	rule(guardAgentConfig, `(?i)(?:>>?\s*|\btee\s+(?:-a\s+)?|\b(?:cp|mv|ln|copy|move|set-content|add-content|out-file|copy-item|move-item)\b`+seg+`*\s)["']?\S*[/\\]\.(?:gemini|claude|agents|codex|cursor)[/\\]\S*(?:settings(?:\.local)?\.json|mcp_config\.json|mcp\.json|policy\.json|hooks\.json|config\.toml)`),
}

// surfaceCommandRules run against the host-command SURFACE (quoted arguments of non-shell commands stripped),
// so `rg "eval"` or `git log --grep="iex"` are not flagged while `eval "$X"` / `... | iex` are.
var surfaceCommandRules = []commandRule{
	rule("dynamic eval", `(?i)(?:^|[;&|(\n])\s*(?:eval|iex|invoke-expression)(?:\s|$)`),
}

// matchBuiltinCommandGuard returns the name of the first built-in guard matched by cmdLine, or "".
func matchBuiltinCommandGuard(cmdLine string) string {
	surface := extractHostCommandSurface(cmdLine, 0)
	if hostPrivEscPattern.MatchString(surface) {
		return "privilege escalation"
	}
	if containsPowerOrRebootCommand(cmdLine, 0) {
		return "power off/reboot"
	}
	if name := matchRawCommandRules(cmdLine); name != "" {
		return name
	}
	if normCmd := normalizeCommandVerbs(cmdLine, 0); normCmd != cmdLine {
		if name := matchRawCommandRules(normCmd); name != "" {
			return name
		}
	}
	for _, r := range surfaceCommandRules {
		if r.re.MatchString(surface) {
			return r.name
		}
	}
	return ""
}

var (
	safePipeInterpRE       = regexp.MustCompile(`(?i)^(python[0-9.]*|node|perl|ruby)(?:\.exe)?\s+(.+)$`)
	safePythonModRE        = regexp.MustCompile(`(?i)^-m\s+(?:json(?:\.tool)?|base64|pprint)\b`)
	safePythonInlineFlagRE = regexp.MustCompile(`^-[IuBESsOqvP]*c\s+`)
	safeNodeInlineFlagRE   = regexp.MustCompile(`^(?:-[ep]+|--eval|--print)\s+`)
	safeInlineFlagRE       = regexp.MustCompile(`(?i)^(?:-[a-zA-Z]*[cep]|--eval)\s+`)
	unsafeInlineExecRE     = regexp.MustCompile(`(?i)\b(?:exec(?:file)?(?:sync)?|(?:os\.)?exec[lv]p?e?|posix_spawnp?|create_subprocess_(?:exec|shell)|eval|compile|__import__|subprocess|system|popen|spawn(?:sync|[lv]p?e?)?|child_process|vm\.run|function\s*\(|runin(?:new|this)?context|os\.exec|backtick)\b|(?:\x60)`)
	ddOfDevTargetRE        = regexp.MustCompile(`(?i)\bof=["']?(/dev/[^\s"'` + "`" + `;&|]*)["']?`)
	pwshCmdOrFileRE        = regexp.MustCompile(`(?i)\s-(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?|f(?:i(?:l(?:e)?)?)?)(?:\s|:|$)`)
	pwshVerbTokenRE        = regexp.MustCompile(`(?i)\b(?:pwsh|powershell)(?:\.exe)?\b`)
	pwshEncFlagRE          = regexp.MustCompile(`(?i)\s[-/]e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?[\s:]`)
)

func isDevNullDDWrite(match string) bool {
	// Veto ONLY when every `of=/dev/...` in the matched dd segment targets `/dev/null`
	// so `dd if=/dev/zero of=/dev/sda # of=/dev/null` is never vetoed.
	submatches := ddOfDevTargetRE.FindAllStringSubmatch(match, -1)
	if len(submatches) == 0 {
		return false
	}
	for _, sm := range submatches {
		if !strings.EqualFold(sm[1], "/dev/null") {
			return false
		}
	}
	return true
}

func stripQuotedForPwshVeto(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '"') {
				b.WriteString("  ")
				i++
				continue
			}
			if quote == '"' && c == '`' && i+1 < len(s) && (s[i+1] == '`' || s[i+1] == '"') {
				b.WriteString("  ")
				i++
				continue
			}
			if c == quote {
				quote = 0
				b.WriteByte(c)
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			b.WriteByte(c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isPwshEncodedFlagAfterCommandOrFile(match string) bool {
	// Check EVERY `-e...`/`/e...` occurrence in match against its nearest preceding `pwsh`/`powershell` verb.
	// Veto ONLY if EVERY occurrence comes after an unquoted `-Command`/`-c`/`-File`/`-f` of its own pwsh verb.
	// Thus `pwsh -WorkingDirectory "a -c b" -EncodedCommand SQBFAFgA`,
	// `pwsh -EncodedCommand SQBFAFgA # -c -e x`, and
	// `pwsh -NoProfile -Command "pwsh -EncodedCommand SQBFAFgA -Command 'node -e 1'"` are NOT vetoed!
	flagLocs := pwshEncFlagRE.FindAllStringIndex(match, -1)
	if len(flagLocs) == 0 {
		return false
	}
	verbLocs := pwshVerbTokenRE.FindAllStringIndex(match, -1)
	if len(verbLocs) == 0 {
		return false
	}
	vIdx := 0
	for _, fl := range flagLocs {
		for vIdx+1 < len(verbLocs) && verbLocs[vIdx+1][1] <= fl[0] {
			vIdx++
		}
		if verbLocs[vIdx][1] > fl[0] {
			return false
		}
		lastVerbEnd := verbLocs[vIdx][1]
		between := stripQuotedForPwshVeto(match[lastVerbEnd:fl[0]])
		if !pwshCmdOrFileRE.MatchString(between) {
			return false
		}
	}
	return true
}

func hasShortFlagChar(rest string, target byte) bool {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return false
	}
	tok := fields[0]
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
		return false
	}
	return strings.IndexByte(tok[1:], target) >= 0
}

func isSafeInlineCodeFlag(interp, rest string) bool {
	// Reject any short-flag cluster containing lowercase `i` for python/node (e.g. `python -ic`, `python -Iic`,
	// `node -ie`) because `-i` starts an interactive REPL executing piped stdin.
	if (strings.HasPrefix(interp, "python") || interp == "node") && hasShortFlagChar(rest, 'i') {
		return false
	}
	if strings.HasPrefix(interp, "python") {
		return safePythonInlineFlagRE.MatchString(rest)
	}
	if interp == "node" {
		return safeNodeInlineFlagRE.MatchString(rest)
	}
	return safeInlineFlagRE.MatchString(rest)
}

func stripSafeLeadingInterpFlags(interp, rest string) string {
	// Strip safe leading interpreter options before `-c`/`-e`/`-m` (e.g. `python -I -u -B -X utf8 -c ...`).
	// Python short flags are matched case-sensitively so lowercase `-i` (interactive REPL, which runs stdin)
	// is NEVER treated as safe `-I` (isolated mode).
	for {
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return rest
		}
		tok := fields[0]
		if !strings.HasPrefix(tok, "-") {
			return rest
		}
		if isSafeInlineCodeFlag(interp, rest) || (strings.HasPrefix(interp, "python") && safePythonModRE.MatchString(rest)) {
			return rest
		}
		low := strings.ToLower(tok)
		skip := 0
		switch {
		case strings.HasPrefix(interp, "python"):
			switch tok {
			case "-I", "-u", "-B", "-E", "-s", "-S", "-O", "-OO", "-q", "-v", "-P":
				skip = 1
			case "-X", "-W":
				if len(fields) >= 3 {
					skip = 2
				}
			default:
				if strings.HasPrefix(tok, "-X") && len(tok) > 2 {
					skip = 1
				} else if len(tok) > 1 && tok[1] != '-' && strings.IndexAny(tok[1:], "cmi") < 0 {
					allSafe := true
					for _, r := range tok[1:] {
						if !strings.ContainsRune("IuBESsOqvP", r) {
							allSafe = false
							break
						}
					}
					if allSafe {
						skip = 1
					}
				}
			}
		case interp == "node":
			switch low {
			case "--no-warnings", "--no-deprecation", "--trace-warnings":
				skip = 1
			default:
				if strings.HasPrefix(low, "--input-type=") {
					skip = 1
				} else if low == "--input-type" && len(fields) >= 3 {
					skip = 2
				}
			}
		case interp == "perl" || interp == "ruby":
			if tok == "-w" || tok == "-l" || tok == "-n" || tok == "-p" {
				skip = 1
			}
		}
		if skip == 0 {
			return rest
		}
		for s := 0; s < skip; s++ {
			pos := strings.Index(rest, fields[s])
			if pos < 0 {
				return rest
			}
			rest = strings.TrimSpace(rest[pos+len(fields[s]):])
		}
	}
}

// isSafeRemoteDataPipe vetoes the `runs remote code` guard ONLY when a curl/wget response is piped into
// an explicit local data-parsing snippet (`python -c "import sys,json; ..."`, `python -m json.tool`,
// `node -e "JSON.parse(...)"`) that does NOT execute stdin or dynamic code. Piping into shells (`sh`/`bash`/
// `pwsh`/`iex`), `sudo`, bare interpreters (`| python`, `| python -`, `| node`), or inline scripts calling
// `exec`/`eval`/`subprocess`/`system` remains blocked.
var remotePipeExecVerbRE = regexp.MustCompile(`(?i)^(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|pwsh|powershell|python[0-9.]*|perl|ruby|node|iex|invoke-expression)(?:\.exe)?(?:\s|$)`)

// splitUnquotedPipes splits a shell pipeline on unquoted `|` (skipping `||` and quoted strings).
func splitUnquotedPipes(s string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			cur.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == '|' {
			if i+1 < len(s) && s[i+1] == '|' {
				cur.WriteString("||")
				i++
				continue
			}
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, cur.String())
	return parts
}

// isSafeRemoteDataPipe vetoes the `runs remote code` guard ONLY when EVERY interpreter stage after
// curl/wget is an explicit local data-parsing snippet (`python -c "import sys,json; ..."`,
// `python -m json.tool`, `node -e "JSON.parse(...)"`) that does NOT execute stdin or dynamic code.
// Piping into shells (`sh`/`bash`/`pwsh`/`iex`), `sudo`, bare interpreters (`| python`, `| python -`,
// `| node`), or inline scripts calling `exec`/`eval`/`subprocess`/`system` remains blocked.
func isSafeRemoteDataPipe(match string) bool {
	stages := splitUnquotedPipes(match)
	if len(stages) < 2 {
		return false
	}
	checkedAny := false
	for _, rawStage := range stages[1:] {
		rhs := strings.TrimSpace(rawStage)
		if rhs == "" || !remotePipeExecVerbRE.MatchString(rhs) {
			continue
		}
		checkedAny = true
		lowRHS := strings.ToLower(rhs)
		if strings.HasPrefix(lowRHS, "sudo ") || strings.HasPrefix(lowRHS, "sudo\t") {
			return false
		}
		m := safePipeInterpRE.FindStringSubmatch(rhs)
		if m == nil {
			// Shells (sh, bash, pwsh, iex, etc.) and bare interpreters without arguments are never vetoed.
			return false
		}
		interp := strings.ToLower(m[1])
		rest := stripSafeLeadingInterpFlags(interp, strings.TrimSpace(m[2]))
		if strings.HasPrefix(interp, "python") && safePythonModRE.MatchString(rest) {
			continue
		}
		if !isSafeInlineCodeFlag(interp, rest) {
			return false
		}
		// Reject inline code that dynamically executes stdin/strings or spawns OS commands.
		if unsafeInlineExecRE.MatchString(rest) {
			return false
		}
	}
	return checkedAny
}

// maskSearchPatterns blanks ONLY safe data arguments at verified command positions:
//  1. Quoted pattern arguments of search verbs (`grep`/`egrep`/`fgrep`/`rg`/`findstr`/`Select-String`/`sls`
//     or `git grep`), never file-path targets or `--pre` commands, and never double-quoted strings with `$(` or backticks.
//  2. Quoted message/search text of `git commit -m`, `git log --grep`, and `echo` / `Write-Output` / `Write-Host`
//     (when no redirection is present on the segment and no `$(` / backticks appear in double quotes).
//  3. Purely read-only `Test-Path` arguments targeting `.ssh/authorized_keys` (single path, no comma array, no redirect).
//
// Crucially, every check is anchored to the segment's command verb (skipping transparent wrappers like `env`/`sudo`),
// so `ssh host-rg "rm -rf /"` or `env X=rg bash -c "rm -rf /"` are NEVER masked!
var (
	searchVerbs = map[string]bool{
		"grep": true, "egrep": true, "fgrep": true, "rg": true,
		"findstr": true, "select-string": true, "sls": true,
	}

	// Long GNU/rg flags that consume a following value token (matched case-insensitively).
	searchLongValueFlags = map[string]bool{
		"--file": true, "--max-count": true, "--max-columns": true,
		"--after-context": true, "--before-context": true, "--context": true,
		"--glob": true, "--iglob": true, "--type": true, "--type-not": true, "--tnot": true,
		"--color": true, "--colour": true, "--encoding": true, "--max-depth": true, "--max-filesize": true,
		"--include": true, "--exclude": true, "--exclude-dir": true, "--label": true, "--threads": true,
		"--directories": true, "--devices": true, "--path": true,
	}
	// Known boolean switches of PowerShell Select-String (take no value token).
	selectStringSwitchFlags = map[string]bool{
		"-allmatches": true, "-casesensitive": true, "-list": true,
		"-noemphasis": true, "-notmatch": true, "-quiet": true,
		"-raw": true, "-simplematch": true,
	}
	echoPrintVerbs = map[string]bool{
		"echo": true, "write-output": true, "write-host": true,
	}
	authorizedKeysTokenRE = regexp.MustCompile(`(?i)^[^,\s;&|<>]*[/\\]\.ssh[/\\]authorized_keys$`)
)

func maskSearchPatterns(s string) string {
	return maskSafeArgs(s, 0, false)
}

func isPureQuotedLiteral(s string) bool {
	if len(s) < 2 {
		return false
	}
	q := s[0]
	if q != '\'' && q != '"' {
		return false
	}
	if q == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				return i == len(s)-1
			}
		}
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '"' {
			return i == len(s)-1
		}
	}
	return false
}

func hasUnquotedRedirect(s string) bool {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '<' || c == '>' {
			return true
		}
	}
	return false
}

func isSearchShortValueChar(ch byte) bool {
	switch ch {
	case 'm', 'M', 'A', 'B', 'C', 'g', 't', 'T', 'j', 'd', 'D':
		return true
	}
	return false
}

func isFindstrBoolSwitch(body string) bool {
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case 'b', 'e', 'l', 'r', 's', 'i', 'x', 'v', 'n', 'm', 'o', 'p':
		default:
			return false
		}
	}
	return true
}

func maskSafeArgs(cmdLine string, depth int, inUnsafeOutputCtx bool) string {
	if depth > 6 || cmdLine == "" {
		return cmdLine
	}
	type segTok struct {
		raw          string
		wsBefore     string
		isPureQuoted bool
	}
	var out strings.Builder
	var tokens []segTok
	var trailingWS string

	hasUnescapedDoubleQuote := func(s string) bool {
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == '"' {
				return true
			}
		}
		return false
	}
	hasUnsafeDoubleQuoteContent := func(raw string) bool {
		if len(raw) < 2 || raw[0] != '"' {
			return false
		}
		inner := raw[1 : len(raw)-1]
		// Never skip `\` before `$` or backtick: in PowerShell `\` is literal, so `"\$(rm -rf /)"` executes!
		if strings.Contains(inner, "$(") || strings.ContainsRune(inner, '`') {
			return true
		}
		// On Windows cmd/PowerShell, `\"` does not escape a closing quote, so `echo "C:\dir\"\nrm -rf /\necho "done"`
		// or `rg "x\" ~/.ssh/id_rsa ""` can look like one token if scanned POSIX-style. Refuse to blank when `\"`
		// appears alongside newlines, shell separators, or additional unescaped quotes.
		if strings.Contains(inner, `\"`) && (strings.ContainsAny(inner, "\r\n;&|<>") || hasUnescapedDoubleQuote(inner)) {
			return true
		}
		return false
	}
	blankToken := func(tk segTok) string {
		if !tk.isPureQuoted {
			return tk.raw
		}
		if hasUnsafeDoubleQuoteContent(tk.raw) {
			return tk.raw
		}
		return tk.raw[:1] + strings.Repeat("_", len(tk.raw)-2) + tk.raw[len(tk.raw)-1:]
	}
	blankQuotedLiteral := func(raw string) string {
		if !isPureQuotedLiteral(raw) {
			return raw
		}
		if hasUnsafeDoubleQuoteContent(raw) {
			return raw
		}
		return raw[:1] + strings.Repeat("_", len(raw)-2) + raw[len(raw)-1:]
	}
	isRedirectToken := func(tk segTok) bool {
		if tk.raw == "" || tk.isPureQuoted {
			return false
		}
		return hasUnquotedRedirect(tk.raw)
	}

	parenDepth := 0
	braceDepth := 0
	inBacktick := false

	flushSeg := func(sep string) {
		segUnsafe := inUnsafeOutputCtx || parenDepth > 0 || braceDepth > 0 || inBacktick || sep == "|" || sep == ")" || sep == "}"
		if len(tokens) > 0 {
			verbIdx := -1
			inWrap := false
			for i := 0; i < len(tokens); i++ {
				tk := tokens[i]
				unq := stripOuterQuotes(tk.raw)
				if isEnvPrefixToken(unq) {
					continue
				}
				if inWrap && strings.HasPrefix(unq, "-") {
					lowFlag := strings.ToLower(unq)
					if (lowFlag == "-u" || lowFlag == "-g" || lowFlag == "-n" || lowFlag == "-d") && i+1 < len(tokens) {
						i++
					}
					continue
				}
				normV := normalizeCmdVerb(tk.raw)
				if transparentVerbWrappers[normV] || normV == "sudo" || normV == "doas" {
					inWrap = true
					continue
				}
				// Handle `wsl -d <distro> -- <cmd>` by stepping past `--`
				if normV == "wsl" {
					jumped := false
					for j := i + 1; j < len(tokens); j++ {
						if tokens[j].raw == "--" && j+1 < len(tokens) {
							i = j
							inWrap = false
							jumped = true
							break
						}
					}
					if jumped {
						continue
					}
				}
				verbIdx = i
				break
			}

			rewritten := make([]string, len(tokens))
			for i, tk := range tokens {
				rewritten[i] = tk.raw
			}

			if verbIdx >= 0 {
				verb := normalizeCmdVerb(tokens[verbIdx].raw)
				rest := tokens[verbIdx+1:]

				// 1. Nested shell wrappers (`sh -c "..."`, `pwsh -Command "..."`, `pwsh -Command:"..."`, `cmd /c "..."`)
				if isHostShellWrapper(verb) {
					segHasRedir := false
					for _, tk := range rest {
						if isRedirectToken(tk) {
							segHasRedir = true
							break
						}
					}
					childUnsafe := segUnsafe || segHasRedir
					for j, tk := range rest {
						raw := tk.raw
						if tk.isPureQuoted {
							rewritten[verbIdx+1+j] = string(raw[0]) + maskSafeArgs(raw[1:len(raw)-1], depth+1, childUnsafe) + string(raw[0])
							continue
						}
						if verb == "pwsh" || verb == "powershell" {
							if colonIdx := strings.IndexByte(raw, ':'); colonIdx > 1 {
								prefix := strings.ToLower(raw[:colonIdx])
								if prefix[0] == '-' && strings.HasPrefix("-command", prefix) {
									val := raw[colonIdx+1:]
									if isPureQuotedLiteral(val) {
										rewritten[verbIdx+1+j] = raw[:colonIdx+1] + string(val[0]) + maskSafeArgs(val[1:len(val)-1], depth+1, childUnsafe) + string(val[0])
									}
								}
							}
						}
					}
				}

				// 2. Search commands (`grep`, `rg`, `findstr`, `Select-String`, `sls`) and `git grep`
				isSearch := searchVerbs[verb]
				searchKind := verb
				argStart := verbIdx + 1
				if verb == "git" {
					// Find git subcommand skipping global options like `-C dir`, `-c k=v`, `--no-pager`.
					subIdx := -1
					for j := verbIdx + 1; j < len(tokens); j++ {
						u := stripOuterQuotes(tokens[j].raw)
						if u == "-C" || u == "-c" || u == "--git-dir" || u == "--work-tree" {
							j++
							continue
						}
						if strings.HasPrefix(u, "-") {
							continue
						}
						subIdx = j
						break
					}
					if subIdx >= 0 {
						sub := strings.ToLower(stripOuterQuotes(tokens[subIdx].raw))
						if sub == "grep" {
							isSearch = true
							searchKind = "grep"
							argStart = subIdx + 1
						} else if sub == "commit" {
							// Blank quoted `-m "..."` / `-am "..."` / `-m"..."` / `--message="..."` commit messages only.
							// Stop at `--` or any redirection so pathspecs like `git commit -- -m "~/.ssh/id_rsa"` stay intact.
							for j := subIdx + 1; j < len(tokens); j++ {
								tk := tokens[j]
								raw := tk.raw
								if isRedirectToken(tk) || raw == "--" {
									break
								}
								low := strings.ToLower(raw)
								if low == "--message" {
									if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
										rewritten[j+1] = blankToken(tokens[j+1])
										j++
									}
									continue
								}
								if strings.HasPrefix(low, "--message=") && !tk.isPureQuoted {
									val := raw[len("--message="):]
									rewritten[j] = raw[:len("--message=")] + blankQuotedLiteral(val)
									continue
								}
								if low == "--file" || low == "--author" || low == "--date" || low == "--template" ||
									low == "--cleanup" || low == "--fixup" || low == "--squash" ||
									low == "--reuse-message" || low == "--reedit-message" {
									if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
										j++
									}
									continue
								}
								if !tk.isPureQuoted && strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "--") && len(raw) > 1 {
									if raw == "-F" || raw == "-C" || raw == "-c" || raw == "-t" {
										if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
											j++
										}
										continue
									}
									flags := raw[1:]
									for k := 0; k < len(flags); k++ {
										ch := flags[k]
										if ch == 'm' {
											if k+1 == len(flags) {
												if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
													rewritten[j+1] = blankToken(tokens[j+1])
													j++
												}
											} else {
												val := raw[1+k+1:]
												rewritten[j] = raw[:1+k+1] + blankQuotedLiteral(val)
											}
											break
										}
										if !strings.ContainsRune("asnvqeiopz", rune(ch)) {
											break
										}
									}
								}
							}
						} else if sub == "log" {
							// Blank quoted `--grep="..."` / `--grep "..."` search patterns; stop at `--` or redirect.
							for j := subIdx + 1; j < len(tokens); j++ {
								tk := tokens[j]
								raw := tk.raw
								if isRedirectToken(tk) || raw == "--" {
									break
								}
								low := strings.ToLower(raw)
								if low == "--grep" {
									if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
										rewritten[j+1] = blankToken(tokens[j+1])
										j++
									}
									continue
								}
								if strings.HasPrefix(low, "--grep=") && !tk.isPureQuoted {
									val := raw[len("--grep="):]
									rewritten[j] = raw[:len("--grep=")] + blankQuotedLiteral(val)
								}
							}
						}
					}
				}

				if isSearch {
					hasPre := false
					for j := argStart; j < len(tokens); j++ {
						if strings.HasPrefix(strings.ToLower(stripOuterQuotes(tokens[j].raw)), "--pre") {
							hasPre = true
							break
						}
					}
					if !hasPre {
						switch searchKind {
						case "select-string", "sls":
							explicitPattern := false
							consumedPositionalPattern := false
							disablePositional := false
							afterDoubleDash := false
							for j := argStart; j < len(tokens); j++ {
								tk := tokens[j]
								raw := tk.raw
								if isRedirectToken(tk) {
									break
								}
								if !afterDoubleDash && raw == "--" {
									afterDoubleDash = true
									continue
								}
								unqFlag := stripOuterQuotes(raw)
								low := strings.ToLower(unqFlag)
								if !afterDoubleDash && strings.HasPrefix(low, "-") && len(low) > 1 {
									flagName := low
									colonIdx := strings.IndexByte(raw, ':')
									hasColon := false
									if !tk.isPureQuoted && colonIdx > 1 {
										flagName = strings.ToLower(raw[:colonIdx])
										hasColon = true
									} else if strings.HasSuffix(flagName, ":") {
										flagName = strings.TrimSuffix(flagName, ":")
										hasColon = true
									}
									if flagName == "-pattern" {
										explicitPattern = true
										if hasColon {
											if !tk.isPureQuoted && colonIdx > 1 {
												val := raw[colonIdx+1:]
												rewritten[j] = raw[:colonIdx+1] + blankQuotedLiteral(val)
											}
										} else if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
											rewritten[j+1] = blankToken(tokens[j+1])
											j++
										}
										continue
									}
									// PowerShell parameter abbreviations for -Path (`-pa`, `-pat`, `-path`)
									// and -LiteralPath (`-lit` .. `-literalpath`): skip target path without blanking.
									if (len(flagName) >= 3 && strings.HasPrefix("-path", flagName)) ||
										(len(flagName) >= 4 && strings.HasPrefix("-literalpath", flagName)) {
										if !hasColon && j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
											j++
										}
										continue
									}
									if selectStringSwitchFlags[flagName] {
										continue
									}
									// Fail closed after unknown `-...` flags so their value token is never blanked as a positional pattern.
									disablePositional = true
									continue
								}
								if !explicitPattern && !consumedPositionalPattern && !disablePositional {
									consumedPositionalPattern = true
									rewritten[j] = blankToken(tk)
								}
							}

						case "findstr":
							explicitPattern := false
							consumedPositionalPattern := false
							for j := argStart; j < len(tokens); j++ {
								tk := tokens[j]
								raw := tk.raw
								if isRedirectToken(tk) {
									break
								}
								if !tk.isPureQuoted && len(raw) >= 2 && (raw[0] == '/' || raw[0] == '-') {
									body := strings.ToLower(raw[1:])
									if body == "offline" {
										continue
									}
									if strings.HasPrefix(body, "c:") {
										explicitPattern = true
										val := raw[3:]
										rewritten[j] = raw[:3] + blankQuotedLiteral(val)
										continue
									}
									if strings.HasPrefix(body, "g:") {
										explicitPattern = true
										continue
									}
									if strings.HasPrefix(body, "f:") || strings.HasPrefix(body, "d:") || strings.HasPrefix(body, "a:") {
										continue
									}
									if body == "g" {
										explicitPattern = true
										if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
											j++
										}
										continue
									}
									if body == "f" || body == "d" || body == "a" {
										if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
											j++
										}
										continue
									}
									if isFindstrBoolSwitch(body) {
										continue
									}
								}
								if !explicitPattern && !consumedPositionalPattern {
									consumedPositionalPattern = true
									rewritten[j] = blankToken(tk)
								}
							}

						default:
							explicitPattern := false
							consumedPositionalPattern := false
							afterDoubleDash := false
							for j := argStart; j < len(tokens); j++ {
								tk := tokens[j]
								raw := tk.raw
								if isRedirectToken(tk) {
									break
								}
								if !afterDoubleDash && raw == "--" {
									afterDoubleDash = true
									continue
								}
								unqFlag := stripOuterQuotes(raw)
								low := strings.ToLower(unqFlag)
								if !afterDoubleDash {
									if strings.HasPrefix(low, "--") {
										if low == "--regexp" {
											explicitPattern = true
											if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
												rewritten[j+1] = blankToken(tokens[j+1])
												j++
											}
											continue
										}
										if strings.HasPrefix(low, "--regexp=") {
											explicitPattern = true
											if !tk.isPureQuoted {
												sepIdx := strings.IndexByte(raw, '=')
												rewritten[j] = raw[:sepIdx+1] + blankQuotedLiteral(raw[sepIdx+1:])
											}
											continue
										}
										if low == "--file" {
											explicitPattern = true
											if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
												j++
											}
											continue
										}
										if strings.HasPrefix(low, "--file=") {
											explicitPattern = true
											continue
										}
										if searchLongValueFlags[low] && j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
											j++
											continue
										}
										continue
									}
									if strings.HasPrefix(unqFlag, "-") && len(unqFlag) > 1 {
										flags := unqFlag[1:]
										if !tk.isPureQuoted && strings.HasPrefix(raw, "-") {
											flags = raw[1:]
										}
										for k := 0; k < len(flags); k++ {
											ch := flags[k]
											if ch == 'e' {
												explicitPattern = true
												if k+1 < len(flags) {
													if !tk.isPureQuoted && strings.HasPrefix(raw, "-") {
														val := raw[1+k+1:]
														rewritten[j] = raw[:1+k+1] + blankQuotedLiteral(val)
													}
												} else if j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
													rewritten[j+1] = blankToken(tokens[j+1])
													j++
												}
												break
											}
											if ch == 'f' {
												explicitPattern = true
												if k+1 == len(flags) && j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
													j++
												}
												break
											}
											if isSearchShortValueChar(ch) {
												if k+1 == len(flags) && j+1 < len(tokens) && !isRedirectToken(tokens[j+1]) {
													j++
												}
												break
											}
										}
										continue
									}
								}
								if !explicitPattern && !consumedPositionalPattern {
									consumedPositionalPattern = true
									rewritten[j] = blankToken(tk)
								}
							}
						}
					}
				}

				// 3. Plain print commands (`echo`, `Write-Output`, `Write-Host`) without redirection, pipe, or unsafe grouping context:
				// blank pure-quoted message arguments unless they contain command substitution (`$(` / backticks).
				if echoPrintVerbs[verb] && !segUnsafe {
					hasRedir := false
					for j := verbIdx + 1; j < len(tokens); j++ {
						if isRedirectToken(tokens[j]) {
							hasRedir = true
							break
						}
					}
					if !hasRedir {
						for j := verbIdx + 1; j < len(tokens); j++ {
							rewritten[j] = blankToken(tokens[j])
						}
					}
				}

				// 4. Purely read-only `Test-Path` on a single `.ssh/authorized_keys` path (no redirection, no comma array, no subexpressions).
				if verb == "test-path" {
					hasRedir := false
					var pathIdxs []int
					valid := true
					for j := verbIdx + 1; j < len(tokens); j++ {
						tk := tokens[j]
						raw := tk.raw
						if isRedirectToken(tk) {
							hasRedir = true
							break
						}
						low := strings.ToLower(stripOuterQuotes(raw))
						if low == "-path" || low == "-literalpath" {
							if j+1 < len(tokens) {
								pathIdxs = append(pathIdxs, j+1)
								j++
							}
							continue
						}
						if strings.HasPrefix(low, "-") {
							continue
						}
						pathIdxs = append(pathIdxs, j)
					}
					if !hasRedir && len(pathIdxs) == 1 {
						idx := pathIdxs[0]
						unq := stripOuterQuotes(tokens[idx].raw)
						if strings.Contains(unq, ",") || strings.ContainsAny(unq, "*?$`()") || !authorizedKeysTokenRE.MatchString(unq) {
							valid = false
						}
						if valid {
							rewritten[idx] = strings.Repeat("_", len(tokens[idx].raw))
						}
					}
				}
			}

			for i, tk := range tokens {
				out.WriteString(tk.wsBefore)
				out.WriteString(rewritten[i])
			}
		}
		out.WriteString(trailingWS)
		out.WriteString(sep)
		tokens = nil
		trailingWS = ""
	}

	var curWS strings.Builder
	var curTok strings.Builder
	curPureQuoted := false
	finishTok := func() {
		if curTok.Len() > 0 {
			tokens = append(tokens, segTok{
				raw:          curTok.String(),
				wsBefore:     curWS.String(),
				isPureQuoted: curPureQuoted,
			})
			curWS.Reset()
			curTok.Reset()
			curPureQuoted = false
		}
	}

	n := len(cmdLine)
	for i := 0; i < n; i++ {
		ch := cmdLine[i]
		switch ch {
		case ' ', '\t':
			finishTok()
			curWS.WriteByte(ch)
		case ';', '\n', '(', ')', '{', '}':
			finishTok()
			trailingWS = curWS.String()
			curWS.Reset()
			flushSeg(string(ch))
			switch ch {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
			}
		case '&':
			if i+1 < n && cmdLine[i+1] == '>' {
				finishTok()
				start := i
				i++
				for i+1 < n && cmdLine[i+1] == '>' {
					i++
				}
				tokens = append(tokens, segTok{raw: cmdLine[start : i+1], wsBefore: curWS.String()})
				curWS.Reset()
				continue
			}
			finishTok()
			trailingWS = curWS.String()
			curWS.Reset()
			if i+1 < n && cmdLine[i+1] == '&' {
				flushSeg("&&")
				i++
			} else {
				flushSeg("&")
			}
		case '|':
			finishTok()
			trailingWS = curWS.String()
			curWS.Reset()
			if i+1 < n && cmdLine[i+1] == '|' {
				flushSeg("||")
				i++
			} else {
				flushSeg("|")
			}
		case '<', '>':
			finishTok()
			start := i
			for i+1 < n && (cmdLine[i+1] == '<' || cmdLine[i+1] == '>') {
				i++
			}
			tokens = append(tokens, segTok{raw: cmdLine[start : i+1], wsBefore: curWS.String()})
			curWS.Reset()
		case '\'':
			atStart := curTok.Len() == 0
			start := i
			i++
			for i < n && cmdLine[i] != '\'' {
				i++
			}
			if i < n {
				curTok.WriteString(cmdLine[start : i+1])
				curPureQuoted = atStart
			} else {
				curTok.WriteString(cmdLine[start:])
				curPureQuoted = false
			}
		case '"':
			atStart := curTok.Len() == 0
			curTok.WriteByte('"')
			i++
			for i < n && cmdLine[i] != '"' {
				if cmdLine[i] == '\\' && i+1 < n {
					curTok.WriteByte(cmdLine[i])
					curTok.WriteByte(cmdLine[i+1])
					i += 2
					continue
				}
				curTok.WriteByte(cmdLine[i])
				i++
			}
			if i < n && cmdLine[i] == '"' {
				curTok.WriteByte('"')
				curPureQuoted = atStart
			} else {
				curPureQuoted = false
			}
		case '`':
			curPureQuoted = false
			inBacktick = !inBacktick
			curTok.WriteByte(ch)
		default:
			curPureQuoted = false
			curTok.WriteByte(ch)
		}
	}
	finishTok()
	trailingWS = curWS.String()
	curWS.Reset()
	flushSeg("")
	return out.String()
}

// inlineScriptRunsRE lists every way a Python/Node script reaches a process or dynamic code. It matches bare
// substrings on purpose: a false positive only means the script text gets the full command scan.
var inlineScriptRunsRE = regexp.MustCompile(`(?i)exec|eval|spawn|popen|subprocess|system|child_process|startfile|` +
	`__import__|importlib|builtins|__dict__|getattr|globals\s*\(|vars\s*\(|ctypes|cffi|\bpty\b|pexpect|paramiko|fabric|plumbum|\b(?:import|from)\s+sh\b|` +
	`function\s*\(\s*["'\x60]|constructor|\bvm\b|binding|dlopen|mainmodule|createrequire|\b(?:require|import)\s*\(\s*[^"'\s)]|["'\x60]\s*\+\s*["'\x60]`)

func inlineScriptMayRunCommands(script string) bool {
	return inlineScriptRunsRE.MatchString(script)
}

var tempDirRefRE = regexp.MustCompile(`(?i)\bmktemp\b|\$(?:env:|\{)?(?:TEMP|TMP|TMPDIR)\b|%(?:TEMP|TMP)%|GetTempPath|(?:^|[\s"'=])/tmp/|[\\/]AppData[\\/]Local[\\/]Temp[\\/]`)

// matchSecretRules applies only the credential and self-escalation rules.
func matchSecretRules(s string) string {
	for _, r := range rawCommandRules {
		switch r.name {
		case guardCredentials, guardStartupFile, guardAgentConfig:
			if r.re.MatchString(s) {
				return r.name
			}
		}
	}
	return ""
}

func matchRawCommandRules(s string) string {
	s = maskSearchPatterns(s)
	for _, r := range rawCommandRules {
		if r.veto == nil {
			if r.re.MatchString(s) {
				return r.name
			}
			continue
		}
		for _, loc := range r.re.FindAllStringIndex(s, -1) {
			if !r.veto(s[loc[0]:loc[1]]) {
				return r.name
			}
		}
	}
	return ""
}

var transparentVerbWrappers = map[string]bool{
	"env": true, "command": true, "builtin": true, "exec": true, "nohup": true, "nice": true, "time": true,
}

// normalizeCommandVerbs rewrites the command verb of each shell segment (and nested $() / backtick /
// host-shell wrapper bodies) by stripping quotes, directory paths, and .exe/.cmd/.bat/.com extensions
// while preserving argument tokens verbatim so `"rm" -rf /`, `'git' push`, and
// `"C:\Program Files\Git\cmd\git.exe" reset --hard` match rawCommandRules cleanly.
func normalizeCommandVerbs(cmdLine string, depth int) string {
	if depth > 6 || cmdLine == "" {
		return cmdLine
	}
	type tok struct {
		raw        string
		wsBefore   string
		hasQuoted  bool
		singleOnly bool
	}
	var out strings.Builder
	var tokens []tok
	var trailingWS string

	flushSeg := func(sep string) {
		if len(tokens) > 0 {
			verbIdx := -1
			inWrapper := false
			for i, tk := range tokens {
				unq := stripOuterQuotes(tk.raw)
				if isEnvPrefixToken(unq) {
					continue
				}
				if inWrapper && strings.HasPrefix(unq, "-") {
					continue
				}
				normV := normalizeCmdVerb(tk.raw)
				if transparentVerbWrappers[normV] {
					inWrapper = true
					continue
				}
				verbIdx = i
				break
			}
			isShell := false
			if verbIdx >= 0 {
				v := normalizeCmdVerb(tokens[verbIdx].raw)
				isShell = isHostShellWrapper(v)
			}
			for i, tk := range tokens {
				out.WriteString(tk.wsBefore)
				if i == verbIdx {
					v := normalizeCmdVerb(tk.raw)
					if v != "" && !strings.HasPrefix(strings.TrimSpace(tk.raw), "$") && !strings.HasPrefix(strings.TrimSpace(tk.raw), "`") {
						out.WriteString(v)
						continue
					}
				} else if isShell && i > verbIdx && tk.hasQuoted {
					out.WriteString(rewriteQuotedShellArg(tk.raw, depth+1))
					continue
				}
				out.WriteString(tk.raw)
			}
		}
		out.WriteString(trailingWS)
		out.WriteString(sep)
		tokens = nil
		trailingWS = ""
	}

	var curWS strings.Builder
	var curTok strings.Builder
	curHasQuoted := false
	curSingle := true
	finishTok := func() {
		if curTok.Len() > 0 {
			tokens = append(tokens, tok{
				raw:        curTok.String(),
				wsBefore:   curWS.String(),
				hasQuoted:  curHasQuoted,
				singleOnly: curSingle,
			})
			curWS.Reset()
			curTok.Reset()
			curHasQuoted = false
			curSingle = true
		}
	}

	n := len(cmdLine)
	for i := 0; i < n; i++ {
		ch := cmdLine[i]
		switch ch {
		case ' ', '\t':
			finishTok()
			curWS.WriteByte(ch)
		case ';', '\n', '(', ')':
			finishTok()
			trailingWS = curWS.String()
			curWS.Reset()
			flushSeg(string(ch))
		case '&', '|':
			finishTok()
			trailingWS = curWS.String()
			curWS.Reset()
			if i+1 < n && cmdLine[i+1] == ch {
				flushSeg(cmdLine[i : i+2])
				i++
			} else {
				flushSeg(string(ch))
			}
		case '\'':
			curHasQuoted = true
			start := i
			i++
			for i < n && cmdLine[i] != '\'' {
				i++
			}
			if i < n {
				curTok.WriteString(cmdLine[start : i+1])
			} else {
				curTok.WriteString(cmdLine[start:])
			}
		case '"':
			curHasQuoted = true
			curSingle = false
			curTok.WriteByte('"')
			i++
			for i < n && cmdLine[i] != '"' {
				if cmdLine[i] == '\\' && i+1 < n {
					curTok.WriteByte(cmdLine[i])
					curTok.WriteByte(cmdLine[i+1])
					i += 2
					continue
				}
				if cmdLine[i] == '$' && i+1 < n && cmdLine[i+1] == '(' {
					sub, nextIdx := scanCommandSubst(cmdLine, i+2)
					curTok.WriteString("$(")
					curTok.WriteString(normalizeCommandVerbs(sub, depth+1))
					if nextIdx < n && cmdLine[nextIdx] == ')' {
						curTok.WriteByte(')')
					}
					i = nextIdx + 1
					continue
				}
				if cmdLine[i] == '`' {
					if sub, nextIdx, closed := scanBacktickSubst(cmdLine, i+1); closed {
						curTok.WriteByte('`')
						curTok.WriteString(normalizeCommandVerbs(sub, depth+1))
						curTok.WriteByte('`')
						i = nextIdx + 1
						continue
					}
				}
				curTok.WriteByte(cmdLine[i])
				i++
			}
			if i < n && cmdLine[i] == '"' {
				curTok.WriteByte('"')
			}
		case '$':
			curSingle = false
			if i+1 < n && cmdLine[i+1] == '(' {
				sub, nextIdx := scanCommandSubst(cmdLine, i+2)
				curTok.WriteString("$(")
				curTok.WriteString(normalizeCommandVerbs(sub, depth+1))
				if nextIdx < n && cmdLine[nextIdx] == ')' {
					curTok.WriteByte(')')
				}
				i = nextIdx
				continue
			}
			curTok.WriteByte(ch)
		case '`':
			curSingle = false
			if sub, nextIdx, closed := scanBacktickSubst(cmdLine, i+1); closed {
				curTok.WriteByte('`')
				curTok.WriteString(normalizeCommandVerbs(sub, depth+1))
				curTok.WriteByte('`')
				i = nextIdx
				continue
			}
			curTok.WriteByte(ch)
		default:
			curSingle = false
			curTok.WriteByte(ch)
		}
	}
	finishTok()
	trailingWS = curWS.String()
	curWS.Reset()
	flushSeg("")
	return out.String()
}

func stripOuterQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func rewriteQuotedShellArg(raw string, depth int) string {
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] {
		q := raw[0]
		inner := raw[1 : len(raw)-1]
		return string(q) + normalizeCommandVerbs(inner, depth) + string(q)
	}
	return raw
}

// ---------------------------------------------------------------------------------------------
// Protected configuration paths (self-escalation guard for fs.write / edit.* / tx.*).
// ---------------------------------------------------------------------------------------------

// Agent harness directories whose permission / MCP / hook config files must not be rewritten from inside
// the sandbox: doing so would let the model grant itself new permissions or spawn arbitrary MCP servers.
var agentConfigDirs = map[string]bool{".gemini": true, ".claude": true, ".agents": true, ".codex": true, ".cursor": true}

var agentConfigFiles = map[string]bool{
	"settings.json":       true,
	"settings.local.json": true,
	"mcp_config.json":     true,
	"mcp.json":            true,
	"policy.json":         true,
	"hooks.json":          true,
	"config.toml":         true,
}

// Home-anchored files sourced or honored automatically by shells / git / agent CLIs.
var homeStartupFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
	".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout",
	".gitconfig", ".claude.json",
	filepath.Join(".config", "fish", "config.fish"),
	filepath.Join(".config", "git", "config"),
}

// Home-anchored credential stores: blocked for BOTH read and write (in addition to ~/.ssh, ~/.gnupg, ~/.aws).
var homeCredentialPaths = []string{
	".git-credentials",
	".netrc",
	"_netrc",
	".npmrc",
	".pypirc",
	".kube",
	filepath.Join(".docker", "config.json"),
	filepath.Join(".config", "gh"),
	filepath.Join(".config", "gcloud"),
	".azure",
	filepath.Join(".cargo", "credentials"),
	filepath.Join(".cargo", "credentials.toml"),
	filepath.Join(".gemini", "oauth_creds.json"),
	filepath.Join(".gemini", ".env"),
	filepath.Join(".claude", ".credentials.json"),
	filepath.Join(".codex", "auth.json"),
	filepath.Join("AppData", "Roaming", "GitHub CLI"),
	filepath.Join("AppData", "Roaming", "gcloud"),
}

// isProtectedConfigPath reports whether writing p could escalate privileges of the agent/plugin or
// persist code execution (agent permission/MCP/hook configs, plugin install dir, shell startup files, git config).
func isProtectedConfigPath(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	base := path.Base(norm)
	parts := strings.Split(norm, "/")

	if agentConfigFiles[base] {
		for _, seg := range parts[:len(parts)-1] {
			if agentConfigDirs[seg] {
				return true
			}
		}
	}
	if strings.Contains(norm, "/.gemini/config/plugins/") || strings.Contains(norm, "/.agents/plugins/") {
		return true
	}
	for _, env := range []string{"PLUGIN_ROOT"} {
		if root := strings.TrimSpace(os.Getenv(env)); root != "" {
			r := strings.TrimSuffix(strings.ToLower(filepath.ToSlash(filepath.Clean(root))), "/")
			if norm == r || strings.HasPrefix(norm, r+"/") {
				return true
			}
		}
	}
	if pd := strings.TrimSpace(os.Getenv("PLUGIN_DATA")); pd != "" {
		if norm == strings.ToLower(filepath.ToSlash(filepath.Join(pd, "policy.json"))) {
			return true
		}
	}
	// PowerShell profiles: Documents/PowerShell/*profile.ps1, Documents/WindowsPowerShell/*profile.ps1 (incl. OneDrive redirection).
	if strings.HasSuffix(base, "profile.ps1") {
		for _, seg := range parts {
			if seg == "powershell" || seg == "windowspowershell" {
				return true
			}
		}
	}
	if home := userHomeDir(); home != "" {
		h := strings.TrimSuffix(strings.ToLower(filepath.ToSlash(filepath.Clean(home))), "/")
		for _, rel := range homeStartupFiles {
			if norm == h+"/"+strings.ToLower(filepath.ToSlash(rel)) {
				return true
			}
		}
	}
	return false
}

var powerRebootVerbs = map[string]bool{
	"shutdown":         true,
	"reboot":           true,
	"poweroff":         true,
	"halt":             true,
	"stop-computer":    true,
	"restart-computer": true,
}

var powerPrefixWrappers = map[string]bool{
	"env":     true,
	"command": true,
	"builtin": true,
	"exec":    true,
	"nohup":   true,
	"nice":    true,
	"time":    true,
	"sudo":    true,
	"doas":    true,
	"busybox": true,
	"toybox":  true,
}

// containsPowerOrRebootCommand inspects shell command segments and nested shell/remote wrappers
// (`sh -c`, `su -c`, `adb shell`, `ssh`, `$(...)`, backticks) so real shutdown/reboot invocations
// (`reboot`, `adb reboot`, `adb shell "su -c 'reboot'"`, `systemctl poweroff`, `svc power shutdown`)
// are always caught, while regex/search arguments (`logcat | grep -iE 'VM02|Reboot|shutdown'`) never false-positive.
func containsPowerOrRebootCommand(cmdLine string, depth int) bool {
	if depth > 6 || strings.TrimSpace(cmdLine) == "" {
		return false
	}
	segments, substs := splitUnquotedSegmentsAndSubsts(cmdLine)
	for _, sub := range substs {
		if containsPowerOrRebootCommand(sub, depth+1) {
			return true
		}
	}
	for _, seg := range segments {
		tokens := tokenizeShellWordsKeepQuotes(seg)
		if len(tokens) == 0 {
			continue
		}
		idx := 0
		inWrap := false
		for idx < len(tokens) {
			unq := stripOuterQuotes(tokens[idx])
			if isEnvPrefixToken(unq) {
				idx++
				continue
			}
			if inWrap && strings.HasPrefix(unq, "-") {
				// Skip single-value flags on sudo/nice/env wrappers (e.g. `sudo -u root reboot`).
				lowFlag := strings.ToLower(unq)
				if (lowFlag == "-u" || lowFlag == "-g" || lowFlag == "-n" || lowFlag == "-c") && idx+1 < len(tokens) {
					// Note: `su` is NOT in powerPrefixWrappers; `-u` on sudo takes username.
					if lowFlag != "-c" {
						idx += 2
						continue
					}
				}
				idx++
				continue
			}
			v := normalizeCmdVerb(tokens[idx])
			if powerPrefixWrappers[v] {
				inWrap = true
				idx++
				continue
			}
			break
		}
		if idx >= len(tokens) {
			continue
		}
		verb := normalizeCmdVerb(tokens[idx])
		rest := tokens[idx+1:]

		if powerRebootVerbs[verb] {
			return true
		}
		if verb == "init" && len(rest) > 0 {
			arg0 := stripOuterQuotes(rest[0])
			if arg0 == "0" || arg0 == "6" {
				return true
			}
		}
		if verb == "svc" && len(rest) >= 2 && strings.EqualFold(stripOuterQuotes(rest[0]), "power") {
			act := strings.ToLower(stripOuterQuotes(rest[1]))
			if act == "shutdown" || act == "reboot" {
				return true
			}
		}
		if verb == "systemctl" || verb == "loginctl" {
			for _, tk := range rest {
				u := strings.ToLower(stripOuterQuotes(tk))
				if strings.HasPrefix(u, "-") {
					continue
				}
				if u == "reboot" || u == "poweroff" || u == "halt" || u == "kexec" {
					return true
				}
				break
			}
		}
		if verb == "adb" || verb == "fastboot" {
			for ri := 0; ri < len(rest); ri++ {
				u := stripOuterQuotes(rest[ri])
				low := strings.ToLower(u)
				if low == "-s" || low == "-t" || low == "-h" || low == "-p" || low == "-l" {
					ri++
					continue
				}
				if strings.HasPrefix(low, "-") {
					continue
				}
				if low == "reboot" || strings.HasPrefix(low, "reboot-") {
					return true
				}
				if low == "shell" && ri+1 < len(rest) {
					tail := rest[ri+1:]
					if len(tail) == 1 {
						if containsPowerOrRebootCommand(stripOuterQuotes(tail[0]), depth+1) {
							return true
						}
					} else if containsPowerOrRebootCommand(strings.Join(tail, " "), depth+1) {
						return true
					}
				}
				break
			}
			continue
		}
		if verb == "su" {
			for ri := 0; ri < len(rest); ri++ {
				u := stripOuterQuotes(rest[ri])
				low := strings.ToLower(u)
				if (low == "-c" || low == "--command") && ri+1 < len(rest) {
					tail := rest[ri+1:]
					if len(tail) == 1 {
						if containsPowerOrRebootCommand(stripOuterQuotes(tail[0]), depth+1) {
							return true
						}
					} else if containsPowerOrRebootCommand(strings.Join(tail, " "), depth+1) {
						return true
					}
					break
				}
				if strings.HasPrefix(low, "--command=") {
					if containsPowerOrRebootCommand(stripOuterQuotes(u[len("--command="):]), depth+1) {
						return true
					}
					break
				}
			}
			continue
		}
		if verb == "ssh" {
			hostSeen := false
			for ri := 0; ri < len(rest); ri++ {
				u := stripOuterQuotes(rest[ri])
				if !hostSeen {
					if u == "-p" || u == "-i" || u == "-l" || u == "-o" || u == "-J" || u == "-F" || u == "-L" || u == "-R" || u == "-D" || u == "-b" || u == "-c" || u == "-m" || u == "-S" || u == "-W" {
						ri++
						continue
					}
					if strings.HasPrefix(u, "-") {
						continue
					}
					hostSeen = true
					continue
				}
				tail := rest[ri:]
				if len(tail) == 1 {
					if containsPowerOrRebootCommand(stripOuterQuotes(tail[0]), depth+1) {
						return true
					}
				} else if containsPowerOrRebootCommand(strings.Join(tail, " "), depth+1) {
					return true
				}
				break
			}
			continue
		}
		if isHostShellWrapper(verb) {
			for _, tk := range rest {
				unq := stripOuterQuotes(tk)
				if unq != tk {
					if containsPowerOrRebootCommand(unq, depth+1) {
						return true
					}
				}
			}
		}
	}
	return false
}

func splitUnquotedSegmentsAndSubsts(cmdLine string) ([]string, []string) {
	var segs []string
	var substs []string
	var cur strings.Builder
	n := len(cmdLine)
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
	}
	for i := 0; i < n; i++ {
		ch := cmdLine[i]
		switch ch {
		case '\'':
			start := i
			i++
			for i < n && cmdLine[i] != '\'' {
				i++
			}
			if i < n {
				cur.WriteString(cmdLine[start : i+1])
			} else {
				cur.WriteString(cmdLine[start:])
			}
		case '"':
			cur.WriteByte('"')
			i++
			for i < n && cmdLine[i] != '"' {
				if cmdLine[i] == '\\' && i+1 < n {
					cur.WriteByte(cmdLine[i])
					cur.WriteByte(cmdLine[i+1])
					i += 2
					continue
				}
				if cmdLine[i] == '$' && i+1 < n && cmdLine[i+1] == '(' {
					sub, nextIdx := scanCommandSubst(cmdLine, i+2)
					substs = append(substs, sub)
					cur.WriteString(`""`)
					i = nextIdx + 1
					continue
				}
				if cmdLine[i] == '`' {
					if sub, nextIdx, closed := scanBacktickSubst(cmdLine, i+1); closed {
						substs = append(substs, sub)
						cur.WriteString(`""`)
						i = nextIdx + 1
						continue
					}
				}
				cur.WriteByte(cmdLine[i])
				i++
			}
			if i < n && cmdLine[i] == '"' {
				cur.WriteByte('"')
			}
		case '$':
			if i+1 < n && cmdLine[i+1] == '(' {
				sub, nextIdx := scanCommandSubst(cmdLine, i+2)
				substs = append(substs, sub)
				i = nextIdx
				continue
			}
			cur.WriteByte(ch)
		case '`':
			if sub, nextIdx, closed := scanBacktickSubst(cmdLine, i+1); closed {
				substs = append(substs, sub)
				i = nextIdx
				continue
			}
			cur.WriteByte(ch)
		case ';', '\n', '(', ')':
			flush()
		case '&', '|':
			flush()
			if i+1 < n && cmdLine[i+1] == ch {
				i++
			}
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return segs, substs
}

func tokenizeShellWordsKeepQuotes(seg string) []string {
	var words []string
	var cur strings.Builder
	n := len(seg)
	for i := 0; i < n; i++ {
		ch := seg[i]
		switch ch {
		case ' ', '\t':
			if cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
			}
		case '\'':
			start := i
			i++
			for i < n && seg[i] != '\'' {
				i++
			}
			if i < n {
				cur.WriteString(seg[start : i+1])
			} else {
				cur.WriteString(seg[start:])
			}
		case '"':
			cur.WriteByte('"')
			i++
			for i < n && seg[i] != '"' {
				if seg[i] == '\\' && i+1 < n && (seg[i+1] == '"' || seg[i+1] == '\\') {
					cur.WriteByte(seg[i+1])
					i += 2
					continue
				}
				cur.WriteByte(seg[i])
				i++
			}
			if i < n && seg[i] == '"' {
				cur.WriteByte('"')
			}
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words
}
