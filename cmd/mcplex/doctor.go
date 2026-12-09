package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aliothmoon/mcplex/internal/textenc"
	"github.com/aliothmoon/mcplex/pkg/audit"
	"github.com/aliothmoon/mcplex/pkg/capabilities"
	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
	"github.com/aliothmoon/mcplex/pkg/version"
)

// DoctorCheck records one self-diagnostic or micro-benchmark check from `mcplex doctor`.
type DoctorCheck struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // "ok" | "warn" | "fail"
	Detail     string `json:"detail"`
	DurationMs int64  `json:"durationMs,omitempty"`
}

// DoctorReport is the structured output of `mcplex doctor`.
type DoctorReport struct {
	OK      bool          `json:"ok"`
	Version string        `json:"version"`
	OS      string        `json:"os"`
	Arch    string        `json:"arch"`
	Go      string        `json:"go"`
	CPUs    int           `json:"cpus"`
	Checks  []DoctorCheck `json:"checks"`
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "Data directory")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	report := collectDoctorReport(*dataDir)
	if *asJSON {
		raw, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(raw))
	} else {
		fmt.Printf("mcplex doctor — v%s (%s/%s, %s, %d CPUs)\n", report.Version, report.OS, report.Arch, report.Go, report.CPUs)
		for _, c := range report.Checks {
			tag := "[OK]  "
			switch c.Status {
			case "warn":
				tag = "[WARN]"
			case "fail":
				tag = "[FAIL]"
			}
			lat := ""
			if c.DurationMs > 0 {
				lat = fmt.Sprintf(" (%dms)", c.DurationMs)
			}
			fmt.Printf("  %s %-14s %s%s\n", tag, c.Name, c.Detail, lat)
		}
		if report.OK {
			fmt.Println("Overall: HEALTHY")
		} else {
			fmt.Println("Overall: UNHEALTHY (see [FAIL] items above)")
		}
	}
	if !report.OK {
		return 1
	}
	return 0
}

func collectDoctorReport(dataDir string) DoctorReport {
	rep := DoctorReport{
		OK:      true,
		Version: version.Version,
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		Go:      runtime.Version(),
		CPUs:    runtime.NumCPU(),
	}

	add := func(c DoctorCheck) {
		if c.Status == "fail" {
			rep.OK = false
		}
		rep.Checks = append(rep.Checks, c)
	}

	// 1. Console / non-UTF-8 fallback encoding status
	_, fb := textenc.ActiveFallback()
	encDetail := fmt.Sprintf("utf-8 primary; fallback=%s (%s)", fb.Encoding, fb.Source)
	if fb.CodePage > 0 {
		encDetail = fmt.Sprintf("utf-8 primary; fallback=%s (Windows CP%d)", fb.Encoding, fb.CodePage)
	}
	add(DoctorCheck{Name: "encoding", Status: "ok", Detail: encDetail})

	// 2. ripgrep (rg)
	add(checkExternalTool("ripgrep", "rg", "--version", "optional; search.rg falls back to Go walker without rg"))

	// 3. git
	add(checkExternalTool("git", "git", "--version", "optional; required for git.* capabilities"))

	// 4. Sandbox VM round-trip micro-benchmark (esbuild TS transpile + Goja execution)
	add(benchSandboxVM())

	// 5. AST outline cold -> warm cache + ast.search micro-benchmark
	add(benchASTCacheAndSearch())

	// 6. Audit logs & local savings snapshot
	add(checkAuditDir(dataDir))

	return rep
}

func checkExternalTool(name, bin, verFlag, missingHint string) DoctorCheck {
	t0 := time.Now()
	p, err := exec.LookPath(bin)
	if err != nil {
		return DoctorCheck{
			Name:   name,
			Status: "warn",
			Detail: fmt.Sprintf("%s not found on PATH (%s)", bin, missingHint),
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, vErr := exec.CommandContext(ctx, p, verFlag).Output()
	firstLine := ""
	if vErr == nil {
		if idx := strings.IndexAny(string(out), "\r\n"); idx >= 0 {
			firstLine = strings.TrimSpace(string(out[:idx]))
		} else {
			firstLine = strings.TrimSpace(string(out))
		}
	}
	detail := p
	if firstLine != "" {
		detail = fmt.Sprintf("%s (%s)", firstLine, p)
	}
	return DoctorCheck{
		Name:       name,
		Status:     "ok",
		Detail:     detail,
		DurationMs: time.Since(t0).Milliseconds(),
	}
}

func benchSandboxVM() DoctorCheck {
	tmp, err := os.MkdirTemp("", "mcplex-doctor-vm-*")
	if err != nil {
		return DoctorCheck{Name: "sandbox_vm", Status: "fail", Detail: err.Error()}
	}
	defer os.RemoveAll(tmp)

	t0 := time.Now()
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     tmp,
		Timeout: 5 * time.Second,
		Code:    `const add = (a: number, b: number): number => a + b; return { sum: add(19, 23) };`,
	})
	dur := time.Since(t0)
	if err != nil {
		return DoctorCheck{Name: "sandbox_vm", Status: "fail", Detail: err.Error(), DurationMs: dur.Milliseconds()}
	}
	m, _ := res.Value.(map[string]any)
	if fmt.Sprint(m["sum"]) != "42" {
		return DoctorCheck{Name: "sandbox_vm", Status: "fail", Detail: fmt.Sprintf("unexpected result %+v", res.Value), DurationMs: dur.Milliseconds()}
	}
	return DoctorCheck{
		Name:       "sandbox_vm",
		Status:     "ok",
		Detail:     fmt.Sprintf("TS transpile + Goja round-trip OK in %.2fms", float64(dur.Microseconds())/1000.0),
		DurationMs: dur.Milliseconds(),
	}
}

func benchASTCacheAndSearch() DoctorCheck {
	tmp, err := os.MkdirTemp("", "mcplex-doctor-ast-*")
	if err != nil {
		return DoctorCheck{Name: "ast_cache", Status: "fail", Detail: err.Error()}
	}
	defer os.RemoveAll(tmp)

	var sb strings.Builder
	sb.WriteString("package demo\n\ntype Service struct{}\n\nfunc (s *Service) HandleCheck() bool { return true }\n")
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&sb, "func helper_%02d(x int) int { return x + %d }\n", i, i)
	}
	sample := sb.String()
	samplePath := filepath.Join(tmp, "service.go")
	if err := os.WriteFile(samplePath, []byte(sample), 0o644); err != nil {
		return DoctorCheck{Name: "ast_cache", Status: "fail", Detail: err.Error()}
	}
	defer capabilities.InvalidateOutlineCache(samplePath)

	pol := policy.NewEngine(tmp)
	astBinder := &capabilities.ASTBinder{Policy: pol}

	before := capabilities.OutlineCacheStats()
	t0 := time.Now()
	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     tmp,
		Timeout: 5 * time.Second,
		Code: `
			const t1 = performance.now();
			const o1 = await ast.outline("service.go");
			const coldMs = performance.now() - t1;
			const t2 = performance.now();
			let o2 = o1;
			for (let i = 0; i < 5; i++) o2 = await ast.outline("service.go");
			const warmMs = (performance.now() - t2) / 5;
			const hits = await ast.search("HandleCheck");
			return { syms: o1.symbols.length, same: o2.symbols.length === o1.symbols.length, hits: hits.length, coldMs, warmMs };
		`,
	}, astBinder)
	dur := time.Since(t0)
	if err != nil {
		return DoctorCheck{Name: "ast_cache", Status: "fail", Detail: err.Error(), DurationMs: dur.Milliseconds()}
	}
	after := capabilities.OutlineCacheStats()
	m, _ := res.Value.(map[string]any)
	coldMs, _ := m["coldMs"].(float64)
	warmMs, _ := m["warmMs"].(float64)
	hitDelta := after.Hits - before.Hits
	if fmt.Sprint(m["hits"]) != "1" || hitDelta < 1 {
		return DoctorCheck{
			Name:       "ast_cache",
			Status:     "fail",
			Detail:     fmt.Sprintf("unexpected ast benchmark result: %+v (cache hits delta=%d)", m, hitDelta),
			DurationMs: dur.Milliseconds(),
		}
	}
	return DoctorCheck{
		Name:       "ast_cache",
		Status:     "ok",
		Detail:     fmt.Sprintf("outline cold %.2fms -> warm %.2fms; ast.search matched %v symbol(s) (%d cache hit(s))", coldMs, warmMs, m["hits"], hitDelta),
		DurationMs: dur.Milliseconds(),
	}
}

func checkAuditDir(dataDir string) DoctorCheck {
	entries, files, err := audit.LoadEntries(dataDir, false)
	if err != nil {
		return DoctorCheck{Name: "audit_logs", Status: "warn", Detail: fmt.Sprintf("unable to read %s: %v", dataDir, err)}
	}
	if len(entries) == 0 {
		return DoctorCheck{Name: "audit_logs", Status: "ok", Detail: fmt.Sprintf("%s (0 recorded runs yet)", filepath.Join(dataDir, "logs"))}
	}
	s := audit.ComputeStats(entries)
	return DoctorCheck{
		Name:   "audit_logs",
		Status: "ok",
		Detail: fmt.Sprintf("%d file(s), %d runs, %d turns saved, ~%s tokens trimmed", len(files), s.TotalRuns, s.TurnsSaved, formatDoctorInt(s.EstTokensSaved)),
	}
}

func formatDoctorInt(n int64) string {
	if n >= 1_000_000 {
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000.0)
	}
	if n >= 1_000 {
		return fmt.Sprintf("%.1fK", float64(n)/1_000.0)
	}
	return fmt.Sprintf("%d", n)
}
