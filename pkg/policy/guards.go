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
	rule("recursive delete",
		`(?i)`+delVerbPrefix+`rm(?:\.exe)?\s+`+delMidArgs+`(?:`+rmBothShort+`|`+rmRecFlag+`\s+(?:`+seg+`*\s)?`+rmForceFlag+`|`+rmForceFlag+`\s+(?:`+seg+`*\s)?`+rmRecFlag+`)(?:$|[^a-z0-9_-])`),
	rule("recursive delete",
		`(?i)`+delVerbPrefix+`(?:remove-item|ri|rmdir|rd|del|erase)(?:\.exe)?\s+`+delMidArgs+psRecOrLong+`\s+(?:`+seg+`*\s)?`+psForceOrLng+`(?:$|[^a-z0-9_-])`),
	rule("recursive delete",
		`(?i)`+delVerbPrefix+`(?:remove-item|ri|rmdir|rd|del|erase)(?:\.exe)?\s+`+delMidArgs+psForceOrLng+`\s+(?:`+seg+`*\s)?`+psRecOrLong+`(?:$|[^a-z0-9_-])`),
	rule("recursive delete",
		`(?i)`+delVerbPrefix+`(?:rd|rmdir|del|erase)(?:\.exe)?\s+`+delMidArgs+`(?:/[a-z])*/s(?:/[a-z])*(?:$|[\s"'`+"`"+`;&|)])`),
	rule("recursive delete",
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
	ruleVeto("runs encoded code", `(?i)\b(?:pwsh|powershell)(?:\.exe)?\b`+seg+`*\s-e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?[\s:]`, isPwshEncodedFlagAfterCommandOrFile),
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
	rule("credential access", `(?i)(?:^|[\s"'=:/\\])\.(?:ssh|gnupg|aws|kube)(?:[/\\]|["']|\s|$)|\.git-credentials\b|(?:^|[\s"'/\\])[._]netrc\b|\.docker[/\\]config\.json|\b(?:oauth_creds|mcp_oauth_tokens)\.json\b|\boauth-server(?:[/\\]|["']|\s|$)`),
	rule("shell startup file", `(?i)(?:>>?\s*|\btee\s+(?:-a\s+)?|\b(?:cp|mv|ln|copy|move|set-content|add-content|out-file)\b`+seg+`*\s)["']?\S*\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile)\b`),
	rule("shell startup file", `(?i)(?:>>?\s*|\b(?:set-content|add-content|out-file|copy-item|move-item)\b`+seg+`*\s)["']?\$profile\b`),
	rule("agent config", `(?i)(?:>>?\s*|\btee\s+(?:-a\s+)?|\b(?:cp|mv|ln|copy|move|set-content|add-content|out-file|copy-item|move-item)\b`+seg+`*\s)["']?\S*[/\\]\.(?:gemini|claude|agents|codex|cursor)[/\\]\S*(?:settings(?:\.local)?\.json|mcp_config\.json|mcp\.json|policy\.json|hooks\.json|config\.toml)`),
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
	safePipeInterpRE   = regexp.MustCompile(`(?i)^(python[0-9.]*|node|perl|ruby)(?:\.exe)?\s+(.+)$`)
	safePythonModRE    = regexp.MustCompile(`(?i)^-m\s+(?:json(?:\.tool)?|base64|pprint)\b`)
	safeInlineFlagRE   = regexp.MustCompile(`(?i)^(?:-[a-zA-Z]*[cep]|--eval)\s+`)
	unsafeInlineExecRE = regexp.MustCompile(`(?i)\b(?:exec|eval|compile|__import__|subprocess|system|popen|spawn|child_process|vm\.run|function\s*\(|runin(?:new|this)?context|os\.exec|backtick)\b|(?:\x60)`)
	ddOfDevTargetRE    = regexp.MustCompile(`(?i)\bof=["']?(/dev/[^\s"'` + "`" + `;&|]*)["']?`)
	pwshCmdOrFileRE    = regexp.MustCompile(`(?i)\s-(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?|f(?:i(?:l(?:e)?)?)?)(?:\s|$)`)
	pwshVerbTokenRE    = regexp.MustCompile(`(?i)\b(?:pwsh|powershell)(?:\.exe)?\b`)
	pwshEncFlagRE      = regexp.MustCompile(`(?i)\s-e(?:c|n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?[\s:]`)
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

func isPwshEncodedFlagAfterCommandOrFile(match string) bool {
	// Check EVERY `-e...` occurrence in match against its nearest preceding `pwsh`/`powershell` verb.
	// Veto ONLY if EVERY `-e...` occurrence comes after `-Command`/`-c`/`-File`/`-f` of its own pwsh verb.
	// Thus `pwsh -EncodedCommand SQBFAFgA # -c -e x` and
	// `pwsh -NoProfile -Command "pwsh -EncodedCommand SQBFAFgA -Command 'node -e 1'"` are NOT vetoed!
	flagLocs := pwshEncFlagRE.FindAllStringIndex(match, -1)
	if len(flagLocs) == 0 {
		return false
	}
	for _, fl := range flagLocs {
		beforeFlag := match[:fl[0]]
		verbLocs := pwshVerbTokenRE.FindAllStringIndex(beforeFlag, -1)
		if len(verbLocs) == 0 {
			return false
		}
		lastVerbEnd := verbLocs[len(verbLocs)-1][1]
		if !pwshCmdOrFileRE.MatchString(beforeFlag[lastVerbEnd:]) {
			return false
		}
	}
	return true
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
		if safeInlineFlagRE.MatchString(rest) || (strings.HasPrefix(interp, "python") && safePythonModRE.MatchString(rest)) {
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
		if !safeInlineFlagRE.MatchString(rest) {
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
	searchPatternValueFlags = map[string]bool{
		"-e": true, "--regexp": true, "-pattern": true,
	}
	// Single-dash POSIX/rg short flags that consume a following value token (matched case-sensitively so
	// boolean `-F`, `-a`, `-b`, `-c` are NEVER confused with value-taking `-f`, `-A`, `-B`, `-C`).
	searchShortValueFlags = map[string]bool{
		"-f": true, "-m": true, "-M": true,
		"-A": true, "-B": true, "-C": true,
		"-g": true, "-t": true, "-T": true, "-j": true,
	}
	// Long GNU/rg/PowerShell flags that consume a following value token (matched case-insensitively).
	searchLongValueFlags = map[string]bool{
		"--file": true, "--max-count": true, "--max-columns": true,
		"--after-context": true, "--before-context": true, "--context": true,
		"--glob": true, "--iglob": true, "--type": true, "--type-not": true, "--tnot": true,
		"--color": true, "--colour": true, "--encoding": true, "--max-depth": true, "--max-filesize": true,
		"--include": true, "--exclude": true, "--exclude-dir": true, "--label": true, "--threads": true,
		"--path": true, "-path": true, "-literalpath": true,
	}
	echoPrintVerbs = map[string]bool{
		"echo": true, "write-output": true, "write-host": true,
	}
	authorizedKeysTokenRE = regexp.MustCompile(`(?i)^[^,\s;&|<>]*[/\\]\.ssh[/\\]authorized_keys$`)
)

func maskSearchPatterns(s string) string {
	return maskSafeArgs(s, 0)
}

func maskSafeArgs(cmdLine string, depth int) string {
	if depth > 6 || cmdLine == "" {
		return cmdLine
	}
	type segTok struct {
		raw      string
		wsBefore string
	}
	var out strings.Builder
	var tokens []segTok
	var trailingWS string

	hasUnsafeDoubleQuoteContent := func(raw string) bool {
		if len(raw) < 2 || raw[0] != '"' {
			return false
		}
		inner := raw[1 : len(raw)-1]
		// Never skip `\` before `$` or backtick: in PowerShell `\` is literal, so `"\$(rm -rf /)"` executes!
		if strings.Contains(inner, "$(") || strings.ContainsRune(inner, '`') {
			return true
		}
		// On Windows cmd/PowerShell, `\"` does not escape a closing quote, so `echo "C:\dir\" ; rm -rf / ; echo "done"`
		// can look like one token if scanned POSIX-style. Refuse to blank when `\"` appears alongside shell
		// separators or additional unescaped quotes.
		if strings.Contains(inner, `\"`) && strings.ContainsAny(inner, ";&|<>") {
			return true
		}
		return false
	}
	blankQuoted := func(raw string) string {
		if len(raw) >= 2 && (raw[0] == '\'' || raw[0] == '"') && raw[len(raw)-1] == raw[0] {
			if hasUnsafeDoubleQuoteContent(raw) {
				return raw
			}
			return raw[:1] + strings.Repeat("_", len(raw)-2) + raw[len(raw)-1:]
		}
		return raw
	}
	isRedirectToken := func(raw string) bool {
		if raw == "" {
			return false
		}
		u := stripOuterQuotes(raw)
		if u != raw {
			return false
		}
		return strings.ContainsAny(raw, "<>")
	}

	flushSeg := func(sep string) {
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

				// 1. Nested shell wrappers (`sh -c "..."`, `pwsh -Command "..."`, `cmd /c "..."`)
				if isHostShellWrapper(verb) {
					for j, tk := range rest {
						raw := tk.raw
						if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] {
							rewritten[verbIdx+1+j] = string(raw[0]) + maskSafeArgs(raw[1:len(raw)-1], depth+1) + string(raw[0])
						}
					}
				}

				// 2. Search commands (`grep`, `rg`, `findstr`, `Select-String`, `sls`) and `git grep`
				isSearch := searchVerbs[verb]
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
							argStart = subIdx + 1
						} else if sub == "commit" {
							// Blank quoted `-m "..."` / `--message="..."` commit message strings only.
							for j := subIdx + 1; j < len(tokens); j++ {
								raw := tokens[j].raw
								low := strings.ToLower(raw)
								if (low == "-m" || low == "--message") && j+1 < len(tokens) {
									rewritten[j+1] = blankQuoted(tokens[j+1].raw)
									j++
									continue
								}
								if strings.HasPrefix(low, "--message=") {
									val := raw[len("--message="):]
									rewritten[j] = raw[:len("--message=")] + blankQuoted(val)
								}
							}
						} else if sub == "log" {
							// Blank quoted `--grep="..."` / `--grep "..."` search patterns.
							for j := subIdx + 1; j < len(tokens); j++ {
								raw := tokens[j].raw
								low := strings.ToLower(raw)
								if low == "--grep" && j+1 < len(tokens) {
									rewritten[j+1] = blankQuoted(tokens[j+1].raw)
									j++
									continue
								}
								if strings.HasPrefix(low, "--grep=") {
									val := raw[len("--grep="):]
									rewritten[j] = raw[:len("--grep=")] + blankQuoted(val)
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
						explicitPattern := false
						consumedPositionalPattern := false
						afterDoubleDash := false
						for j := argStart; j < len(tokens); j++ {
							raw := tokens[j].raw
							if isRedirectToken(raw) {
								break
							}
							if !afterDoubleDash && raw == "--" {
								afterDoubleDash = true
								continue
							}
							unqFlag := stripOuterQuotes(raw)
							low := strings.ToLower(unqFlag)
							if !afterDoubleDash {
								if (unqFlag == "-e" || searchPatternValueFlags[low] && low != "-e") && j+1 < len(tokens) {
									explicitPattern = true
									rewritten[j+1] = blankQuoted(tokens[j+1].raw)
									j++
									continue
								}
								if strings.HasPrefix(low, "--regexp=") || strings.HasPrefix(low, "-pattern:") {
									sepIdx := strings.IndexAny(raw, "=:")
									if sepIdx > 0 {
										explicitPattern = true
										rewritten[j] = raw[:sepIdx+1] + blankQuoted(raw[sepIdx+1:])
										continue
									}
								}
								if (searchShortValueFlags[unqFlag] || searchLongValueFlags[low]) && j+1 < len(tokens) {
									j++
									continue
								}
								if strings.HasPrefix(raw, "-") && len(raw) > 1 {
									continue
								}
							}
							if !explicitPattern && !consumedPositionalPattern {
								consumedPositionalPattern = true
								rewritten[j] = blankQuoted(raw)
							}
						}
					}
				}

				// 3. Plain print commands (`echo`, `Write-Output`, `Write-Host`) without redirection or pipe:
				// blank quoted message arguments unless they contain command substitution (`$(` / backticks).
				if echoPrintVerbs[verb] && sep != "|" {
					hasRedir := false
					for j := verbIdx + 1; j < len(tokens); j++ {
						if isRedirectToken(tokens[j].raw) {
							hasRedir = true
							break
						}
					}
					if !hasRedir {
						for j := verbIdx + 1; j < len(tokens); j++ {
							rewritten[j] = blankQuoted(tokens[j].raw)
						}
					}
				}

				// 4. Purely read-only `Test-Path` on a single `.ssh/authorized_keys` path (no redirection, no comma array, no subexpressions).
				if verb == "test-path" {
					hasRedir := false
					var pathIdxs []int
					valid := true
					for j := verbIdx + 1; j < len(tokens); j++ {
						raw := tokens[j].raw
						if isRedirectToken(raw) {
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
	finishTok := func() {
		if curTok.Len() > 0 {
			tokens = append(tokens, segTok{raw: curTok.String(), wsBefore: curWS.String()})
			curWS.Reset()
			curTok.Reset()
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
			}
		default:
			curTok.WriteByte(ch)
		}
	}
	finishTok()
	trailingWS = curWS.String()
	curWS.Reset()
	flushSeg("")
	return out.String()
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
