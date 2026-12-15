// Package runtime coordinates workspace capability bindings, sandbox execution,
// inline-safe response budgeting, live TUI status updates, and audit logging.
package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	stdruntime "runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aliothmoon/mcplex/pkg/audit"
	"github.com/aliothmoon/mcplex/pkg/capabilities"
	"github.com/aliothmoon/mcplex/pkg/events"
	"github.com/aliothmoon/mcplex/pkg/oauthserver"
	"github.com/aliothmoon/mcplex/pkg/output"
	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
	"github.com/aliothmoon/mcplex/pkg/tasks"
	"github.com/aliothmoon/mcplex/pkg/workspace"
)

// LiveStatus is written atomically to `${PLUGIN_DATA}/live-status.json` for `agy-ptc statusline`.
type LiveStatus struct {
	Active       bool   `json:"active"`
	Title        string `json:"title,omitempty"`
	CurrentOp    string `json:"currentOp,omitempty"`
	TotalRuns    int64  `json:"totalRuns"`
	TotalHostOps int64  `json:"totalHostOps"`
	LastDurMs    int64  `json:"lastDurationMs"`
	LastStatus   string `json:"lastStatus"`
	UpdatedAt    string `json:"updatedAt"`
}

// EngineOptions configures a runtime Engine for either standalone MCPlex or Antigravity plugin mode.
type EngineOptions struct {
	DataDir               string
	DefaultCwd            string
	Workspaces            []workspace.Workspace // ordered multi-workspace mounts (first is primary; supersedes DefaultCwd when set)
	DefaultMaxOutputBytes int                   // 0 -> output.DefaultInlineMaxBytes (9600)
	StrictWorkspace       bool                  // confine all file/shell access strictly to workspace + ExtraRoots
	ExtraRoots            []string
	PolicyFiles           []string
	MCPConfigPaths        []string
	TrustWorkspaceMCP     bool
	AntigravityMode       bool // true for agy-ptc plugin; false for standalone generic mcplex
	EnableTasks           bool // enable background tasks manager & sandbox tasks.* namespace
	EnableEvents          bool // record live CRUD & execution events for TUI / HTTP SSE
	PersistEvents         bool // persist live events to <dataDir>/logs/events.jsonl for cross-process TUI
	EventHistory          int  // ring buffer capacity for EventHub (default 500)
}

type Engine struct {
	dataDir               string
	defaultCwd            string
	explicitDefaultCwd    bool
	defaultWorkspaces     *workspace.WorkspaceSet
	sessionWorkspaces     map[string]*workspace.WorkspaceSet
	defaultMaxOutputBytes int
	strictWorkspace       bool
	extraRoots            []string
	policyFiles           []string
	mcpConfigPaths        []string
	trustWorkspaceMCP     bool
	antigravityMode       bool
	enableTasks           bool
	taskMgr               *tasks.Manager
	auditor               *audit.Logger
	mu                    sync.Mutex
	statusMu              sync.Mutex
	lastStatusWrite       time.Time
	stores                map[string]*capabilities.StateStore
	bridges               map[string]*capabilities.MCPBridge
	storeOrder            []string
	wsRefs                map[string]int // in-flight execs per workspace cache key; referenced entries are never evicted
	fileLocks             *capabilities.FileLockTable
	events                *events.Hub
	runSeq                atomic.Int64
	totalRuns             atomic.Int64
	totalHostOps          atomic.Int64
	statusSeq             atomic.Int64
}

// NewEngine creates a PTC runtime engine with Antigravity plugin defaults.
func NewEngine(dataDir, defaultCwd string) *Engine {
	return NewEngineWithOptions(EngineOptions{
		DataDir:         dataDir,
		DefaultCwd:      defaultCwd,
		AntigravityMode: true,
		PersistEvents:   true,
	})
}

// NewEngineWithOptions creates a runtime engine with explicit host profile options.
func NewEngineWithOptions(opts EngineOptions) *Engine {
	var initList []workspace.Workspace
	for _, w := range opts.Workspaces {
		if strings.TrimSpace(w.Path) != "" && !isPluginInstallDir(w.Path) {
			initList = append(initList, w)
		}
	}
	explicitDefaultCwd := len(initList) > 0 || (strings.TrimSpace(opts.DefaultCwd) != "" && !isPluginInstallDir(opts.DefaultCwd))
	defaultCwd := opts.DefaultCwd
	if defaultCwd == "" && len(initList) > 0 {
		defaultCwd = initList[0].Path
	}
	if defaultCwd == "" {
		defaultCwd, _ = os.Getwd()
	}
	if strings.TrimSpace(opts.DefaultCwd) != "" && !isPluginInstallDir(opts.DefaultCwd) {
		if w, err := workspace.FromPath(opts.DefaultCwd, "", workspace.AccessReadWrite, "flag"); err == nil {
			initList = append(initList, w)
		}
	}
	for _, er := range opts.ExtraRoots {
		if strings.TrimSpace(er) == "" {
			continue
		}
		if w, err := workspace.ParseSpec(er, "flag"); err == nil {
			initList = append(initList, w)
		}
	}
	var defaultWS *workspace.WorkspaceSet
	if len(initList) > 0 {
		defaultWS = workspace.NewSet(initList...)
		if p := defaultWS.PrimaryPath(); p != "" {
			defaultCwd = p
		}
	} else if defaultCwd != "" && !isPluginInstallDir(defaultCwd) {
		if w, err := workspace.FromPath(defaultCwd, "", workspace.AccessReadWrite, "default"); err == nil {
			defaultWS = workspace.NewSet(w)
		}
	}

	dataDir := opts.DataDir
	if dataDir == "" && opts.AntigravityMode {
		if envDir := os.Getenv("PLUGIN_DATA"); envDir != "" {
			dataDir = envDir
		}
	}
	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0o755)
	}
	auditor := audit.NewLogger(dataDir)
	hub := events.NewHub(opts.EventHistory)
	if opts.EnableEvents {
		hub.SetAlwaysRecord(true)
	}
	if opts.PersistEvents && auditor.Enabled() {
		hub.SetSink(auditor.RecordEvent)
	}
	return &Engine{
		dataDir:               dataDir,
		defaultCwd:            defaultCwd,
		explicitDefaultCwd:    explicitDefaultCwd,
		defaultWorkspaces:     defaultWS,
		sessionWorkspaces:     map[string]*workspace.WorkspaceSet{},
		defaultMaxOutputBytes: opts.DefaultMaxOutputBytes,
		strictWorkspace:       opts.StrictWorkspace,
		extraRoots:            append([]string(nil), opts.ExtraRoots...),
		policyFiles:           append([]string(nil), opts.PolicyFiles...),
		mcpConfigPaths:        append([]string(nil), opts.MCPConfigPaths...),
		trustWorkspaceMCP:     opts.TrustWorkspaceMCP,
		antigravityMode:       opts.AntigravityMode,
		enableTasks:           opts.EnableTasks,
		auditor:               auditor,
		stores:                map[string]*capabilities.StateStore{},
		bridges:               map[string]*capabilities.MCPBridge{},
		wsRefs:                map[string]int{},
		fileLocks:             capabilities.NewFileLockTable(),
		events:                hub,
	}
}

func (e *Engine) nextExecRunID() string {
	n := e.runSeq.Add(1)
	inst := e.events.InstanceID()
	if len(inst) > 4 {
		inst = inst[:4]
	}
	if e.antigravityMode {
		if inst != "" {
			return fmt.Sprintf("ptc_%s_%s_%03d", time.Now().Format("20060102_150405"), inst, n)
		}
		return fmt.Sprintf("ptc_%s_%03d", time.Now().Format("20060102_150405"), n)
	}
	if inst != "" {
		return fmt.Sprintf("run_%s_%d", inst, n)
	}
	return fmt.Sprintf("run_%d", n)
}

func (e *Engine) eventSessionForCwd(sid, cwd string) string {
	return e.eventSessionForWorkspaces(sid, nil, cwd)
}

func (e *Engine) eventSessionForWorkspaces(sid string, wsSet *workspace.WorkspaceSet, cwd string) string {
	if strings.TrimSpace(sid) != "" {
		return sid
	}
	if wsSet != nil && wsSet.Len() > 0 {
		key := wsSet.CacheKey()
		if lbl := wsSet.SummaryLabel(); lbl != "" {
			e.events.SetSessionLabel(key, lbl)
		}
		return key
	}
	clean := strings.TrimSpace(cwd)
	if clean == "" {
		return ""
	}
	norm := workspaceCacheKey(clean)
	lbl := filepath.Base(filepath.Clean(clean))
	if lbl != "" && lbl != "." && lbl != "/" && lbl != "\\" {
		e.events.SetSessionLabel(norm, lbl)
	}
	return norm
}

type sessionCtxKey struct{}

// WithSessionID attaches an MCP session identifier (e.g. HTTP Mcp-Session-Id) to ctx for task isolation.
func WithSessionID(ctx context.Context, sessionID string) context.Context {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return ctx
	}
	return context.WithValue(ctx, sessionCtxKey{}, sid)
}

// SessionIDFromContext extracts the MCP session identifier from ctx, or "" for stdio/default sessions.
func SessionIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(sessionCtxKey{}).(string); ok {
		return v
	}
	return ""
}

func (e *Engine) ensureTaskManager() *tasks.Manager {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.taskMgr == nil {
		e.taskMgr = tasks.NewManager(e.dataDir)
		e.taskMgr.SetEventHub(e.events)
	}
	return e.taskMgr
}

// CloseSession terminates any running background tasks started by sessionID and clears session-scoped workspaces/spills.
func (e *Engine) CloseSession(sessionID string) int {
	sid := strings.TrimSpace(sessionID)
	e.mu.Lock()
	tm := e.taskMgr
	if sid != "" {
		delete(e.sessionWorkspaces, sid)
		for _, st := range e.stores {
			st.ClearSessionSpills(sid)
		}
	}
	e.mu.Unlock()
	if tm == nil {
		return 0
	}
	return tm.CloseSession(sessionID)
}

// Close shuts down pooled external MCP processes and terminates all running background tasks.
func (e *Engine) Close() {
	e.mu.Lock()
	tm := e.taskMgr
	for _, br := range e.bridges {
		br.Close()
	}
	for _, st := range e.stores {
		st.Flush()
	}
	e.mu.Unlock()
	if tm != nil {
		tm.Close()
	}
}

// ExecInput represents the flat MCP arguments passed to `exec`.
type ExecInput struct {
	Code           string            `json:"code"`
	Payloads       map[string]string `json:"payloads,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	Workspace      string            `json:"workspace,omitempty"`
	Workspaces     workspace.Specs   `json:"workspaces,omitempty"`
	Namespace      string            `json:"namespace,omitempty"`
	SessionKey     string            `json:"sessionKey,omitempty"`
	Title          string            `json:"title,omitempty"`
	TimeoutMs      int               `json:"timeoutMs,omitempty"`
	TimeoutSec     int               `json:"timeoutSec,omitempty"`
	MaxOutputBytes int               `json:"maxOutputBytes,omitempty"`
}

func (e *Engine) isStrictMode() bool {
	return e.strictWorkspace || os.Getenv("AGY_PTC_STRICT_WORKSPACE") == "1" || os.Getenv("MCPLEX_STRICT_WORKSPACE") == "1"
}

func (e *Engine) newPolicyForCwd(cwd string) *policy.Engine {
	return e.newPolicyForWorkspaces(cwd, nil)
}

func (e *Engine) newPolicyForWorkspaces(cwd string, wsSet *workspace.WorkspaceSet) *policy.Engine {
	pFiles := append([]string(nil), e.policyFiles...)
	protected := append([]string(nil), e.mcpConfigPaths...)
	if e.dataDir != "" {
		dp := filepath.Join(e.dataDir, "policy.json")
		protected = append(protected, dp)
		if fi, err := os.Stat(dp); err == nil && !fi.IsDir() {
			already := false
			for _, existing := range pFiles {
				if filepath.Clean(existing) == filepath.Clean(dp) {
					already = true
					break
				}
			}
			if !already {
				pFiles = append(pFiles, dp)
			}
		}
	}
	extraRW := append([]string(nil), e.extraRoots...)
	var roRoots []string
	if wsSet != nil {
		extraRW = append(extraRW, wsSet.ExtraReadWriteRoots()...)
		roRoots = append(roRoots, wsSet.ReadOnlyRoots()...)
	}
	return policy.NewEngineWithOptions(cwd, policy.Options{
		ExtraRoots:            extraRW,
		ReadOnlyRoots:         roRoots,
		StrictWorkspace:       e.strictWorkspace,
		TrustWorkspaceMCP:     e.trustWorkspaceMCP,
		PolicyFiles:           pFiles,
		ProtectedFiles:        protected,
		LoadAntigravityConfig: e.antigravityMode,
		NativeEscalationHint:  e.antigravityMode,
		SensitivePaths:        e.sensitiveStatePaths(),
	})
}

// sensitiveStatePaths lists MCPlex-owned secret stores the sandbox must never read or write (OAuth server tokens).
func (e *Engine) sensitiveStatePaths() []string {
	if e.dataDir == "" {
		return nil
	}
	return []string{oauthserver.StateDir(e.dataDir)}
}

// EventHub returns the real-time event hub for TUI and HTTP SSE consumers.
func (e *Engine) EventHub() *events.Hub {
	if e == nil {
		return nil
	}
	return e.events
}

// RunReadTool executes the standalone MCP `read` tool (line-range/tail/byteOffset text + native images).
func (e *Engine) RunReadTool(ctx context.Context, req capabilities.DirectReadRequest) (*capabilities.DirectReadResult, error) {
	start := time.Now()
	sid := SessionIDFromContext(ctx)
	runID := fmt.Sprintf("read_%d", e.runSeq.Add(1))
	wsSet, cwd, pol, err := e.resolveWorkspacesAndPolicy(ctx, req.Cwd, req.Workspace, req.Workspaces)
	if err != nil {
		return nil, err
	}
	if wsSet != nil {
		resolvedTarget, baseDir, _, rErr := wsSet.ResolvePath(cwd, req.Path, "")
		if rErr == nil {
			req.Path = resolvedTarget
			if baseDir != "" {
				cwd = baseDir
			}
		}
	}
	res, err := capabilities.ReadFileDirect(pol, cwd, req)
	if e.events.Active() {
		evSid := e.eventSessionForWorkspaces(sid, wsSet, cwd)
		absTarget := req.Path
		if !filepath.IsAbs(absTarget) {
			absTarget = filepath.Join(cwd, absTarget)
		}
		wsName := ""
		if wsSet != nil {
			if m, ok := wsSet.MatchPath(absTarget); ok {
				wsName = m.Name
			} else {
				wsName = wsSet.Primary
			}
		}
		ev := events.Event{
			Kind:       events.KindFileRead,
			SessionID:  evSid,
			RunID:      runID,
			Tool:       "read",
			Cwd:        filepath.ToSlash(filepath.Clean(cwd)),
			Workspace:  wsName,
			Path:       req.Path,
			AbsPath:    filepath.ToSlash(filepath.Clean(absTarget)),
			DurationMs: time.Since(start).Milliseconds(),
		}
		if err != nil {
			ev.Status = "error"
			ev.Error = err.Error()
		} else {
			ev.Status = "ok"
			if res.IsImage {
				ev.Summary = res.Text
				ev.Detail = res.Text
				ev.DetailKind = "image"
			} else {
				firstLine, _, _ := strings.Cut(res.Text, "\n")
				ev.Summary = strings.TrimSpace(firstLine)
				ev.Detail, ev.Truncated = events.CapPreview(res.Text, events.DefaultReadPreview)
				ev.DetailKind = "text"
			}
		}
		e.events.Emit(ev)
	}
	return res, err
}

// RunTaskSpawn executes the standalone MCP `spawn` tool to run long commands or daemons.
func (e *Engine) RunTaskSpawn(ctx context.Context, req tasks.StartRequest) (*tasks.StartResult, string, error) {
	start := time.Now()
	wsSet, cwd, pol, err := e.resolveWorkspacesAndPolicy(ctx, req.Cwd, req.Workspace, req.Workspaces)
	if err != nil {
		return nil, "", err
	}
	req.Cwd = cwd
	if req.SessionID == "" {
		req.SessionID = SessionIDFromContext(ctx)
	}
	res, err := e.ensureTaskManager().Start(ctx, pol, req)
	if err != nil {
		if e.events.Active() {
			wsName := ""
			if wsSet != nil {
				wsName = wsSet.Primary
			}
			e.events.Emit(events.Event{
				Kind:       events.KindTask,
				SessionID:  req.SessionID,
				RunID:      fmt.Sprintf("spawn_%d", e.runSeq.Add(1)),
				Tool:       "spawn",
				Cwd:        filepath.ToSlash(filepath.Clean(cwd)),
				Workspace:  wsName,
				Title:      req.Command,
				Status:     "error",
				DurationMs: time.Since(start).Milliseconds(),
				Error:      err.Error(),
			})
		}
		return nil, "", err
	}
	formatted := tasks.FormatStartResult(res)
	return res, formatted, nil
}

// RunTaskManage executes the standalone MCP `task` tool (list, status, logs, wait, input, kill, kill_all).
func (e *Engine) RunTaskManage(ctx context.Context, req tasks.ManageRequest) (*tasks.ManageResult, string, error) {
	start := time.Now()
	if req.SessionID == "" {
		req.SessionID = SessionIDFromContext(ctx)
	}
	res, err := e.ensureTaskManager().Manage(ctx, req)
	if err != nil {
		return nil, "", err
	}
	formatted := tasks.FormatManageResult(res)
	if e.events.Active() {
		det, trunc := events.CapPreview(formatted, events.DefaultShellPreview)
		title := req.Action
		if req.TaskID != "" {
			title += " " + req.TaskID
		}
		e.events.Emit(events.Event{
			Kind:       events.KindTask,
			SessionID:  req.SessionID,
			RunID:      fmt.Sprintf("task_%d", e.runSeq.Add(1)),
			Tool:       "task",
			Title:      title,
			Status:     "ok",
			DurationMs: time.Since(start).Milliseconds(),
			Detail:     det,
			DetailKind: "shell",
			Truncated:  trunc,
		})
	}
	return res, formatted, nil
}

// SetClientWorkspace records a workspace root reported by a default/stdio MCP client during `initialize`.
func (e *Engine) SetClientWorkspace(ws string) {
	e.SetSessionClientWorkspace("", ws)
}

// SetSessionClientWorkspace records a single workspace root reported by a specific MCP session.
func (e *Engine) SetSessionClientWorkspace(sessionID, ws string) {
	ws = strings.TrimSpace(ws)
	if ws == "" {
		return
	}
	w, err := workspace.FromPath(ws, "", workspace.AccessReadWrite, "init")
	if err != nil {
		return
	}
	e.SetSessionWorkspaces(sessionID, w)
}

// SetSessionWorkspaces records the ordered workspace roots reported by an MCP session
// (via `initialize.workspaceFolders` or `roots/list` / `notifications/roots/list_changed`).
func (e *Engine) SetSessionWorkspaces(sessionID string, items ...workspace.Workspace) {
	if len(items) == 0 {
		return
	}
	set := workspace.NewSet(items...)
	if set.Len() == 0 {
		return
	}
	sid := strings.TrimSpace(sessionID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sessionWorkspaces) >= 256 {
		if _, exists := e.sessionWorkspaces[sid]; !exists {
			for k := range e.sessionWorkspaces {
				if k != "" {
					delete(e.sessionWorkspaces, k)
					break
				}
			}
		}
	}
	e.sessionWorkspaces[sid] = set
}

// SessionWorkspaces returns a copy of the session-reported WorkspaceSet, or nil if unset.
func (e *Engine) SessionWorkspaces(sessionID string) *workspace.WorkspaceSet {
	return e.sessionClientWorkspaceSet(sessionID)
}

// DefaultWorkspaces returns a copy of the server-configured WorkspaceSet, or nil if unset.
func (e *Engine) DefaultWorkspaces() *workspace.WorkspaceSet {
	if e == nil || e.defaultWorkspaces == nil {
		return nil
	}
	return e.defaultWorkspaces.Clone()
}

// EffectiveWorkspaces returns the effective WorkspaceSet for sessionID (server defaults + session roots).
func (e *Engine) EffectiveWorkspaces(sessionID string) *workspace.WorkspaceSet {
	if e == nil {
		return nil
	}
	if e.isStrictMode() {
		if e.defaultWorkspaces != nil {
			return e.defaultWorkspaces.Clone()
		}
		if sw := e.sessionClientWorkspaceSet(sessionID); sw != nil && sw.Len() > 0 {
			return sw
		}
		return nil
	}
	var items []workspace.Workspace
	appendSet := func(set *workspace.WorkspaceSet) {
		if set == nil {
			return
		}
		items = append(items, set.Workspaces...)
	}
	if e.explicitDefaultCwd && e.defaultWorkspaces != nil {
		appendSet(e.defaultWorkspaces)
	}
	if sw := e.sessionClientWorkspaceSet(sessionID); sw != nil {
		appendSet(sw)
	}
	if !e.explicitDefaultCwd && len(items) == 0 && e.defaultWorkspaces != nil {
		appendSet(e.defaultWorkspaces)
	}
	if len(items) == 0 && e.antigravityMode {
		appendSet(e.readWorkspaceHintSet())
	}
	if len(items) == 0 {
		return nil
	}
	return workspace.NewSet(items...)
}

// RunMCPExec executes a PTC TypeScript program and returns an inline-safe (`<= 9,600 B` UTF-8 by default) formatted response.
func (e *Engine) RunMCPExec(ctx context.Context, in ExecInput) (text string, isError bool) {
	wsSet, cwd, pol, cwdErr := e.resolveWorkspacesAndPolicy(ctx, in.Cwd, in.Workspace, in.Workspaces)
	if cwdErr != nil {
		msg := "[ptc workspace error]\n" + cwdErr.Error()
		e.auditor.Record(audit.Entry{
			Title:         in.Title,
			Status:        "runtime_error",
			ErrorCategory: "missing_workspace_cwd",
			ErrorMessage:  cwdErr.Error(),
			Code:          in.Code,
		})
		return msg, true
	}

	store, bridge, releaseWorkspace := e.workspaceResourcesForSet(wsSet, cwd, pol)
	defer releaseWorkspace()
	defer store.Flush() // state writes (state.set, auto-spills) hit disk once per exec

	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "vm_exec"
	}
	sid := SessionIDFromContext(ctx)
	evSid := e.eventSessionForWorkspaces(sid, wsSet, cwd)
	runID := e.nextExecRunID()
	var wsPrimary string
	var wsNames []string
	if wsSet != nil {
		wsPrimary = wsSet.Primary
		if wsSet.IsMulti() {
			wsNames = wsSet.Names()
		}
	}
	if e.events.Active() {
		codePrev, codeTrunc := events.CapPreview(in.Code, events.DefaultCodePreview)
		e.events.Emit(events.Event{
			Kind:       events.KindExecStart,
			SessionID:  evSid,
			RunID:      runID,
			Tool:       "exec",
			Cwd:        filepath.ToSlash(filepath.Clean(cwd)),
			Workspace:  wsPrimary,
			Workspaces: wsNames,
			Title:      title,
			Status:     "running",
			Detail:     codePrev,
			DetailKind: "code",
			Truncated:  codeTrunc,
		})
	}

	fsSearch := &capabilities.FSSearchBinder{Policy: pol, Locks: e.fileLocks, Events: e.events, SessionID: evSid, RunID: runID}
	astBinder := &capabilities.ASTBinder{Policy: pol}
	shellGit := &capabilities.ShellGitBinder{Policy: pol, Events: e.events, SessionID: evSid, RunID: runID}
	editTx := &capabilities.EditTxBinder{Policy: pol, ShellRunner: shellGit, Locks: e.fileLocks, Events: e.events, SessionID: evSid, RunID: runID}
	rawNS := strings.TrimSpace(in.Namespace)
	if rawNS == "" {
		rawNS = strings.TrimSpace(in.SessionKey)
	}
	normNS, nsErr := capabilities.ValidateStateNamespace(rawNS)
	if nsErr != nil {
		return "BadArgs: " + nsErr.Error(), true
	}
	stateBinder := &capabilities.StateBinder{Store: store, SessionID: sid, Namespace: normNS}

	var timeout time.Duration
	if in.TimeoutMs > 0 {
		timeout = time.Duration(in.TimeoutMs) * time.Millisecond
	} else if in.TimeoutSec > 0 {
		timeout = time.Duration(in.TimeoutSec) * time.Second
	}

	e.writeLiveStatus(LiveStatus{
		Active:       true,
		Title:        title,
		CurrentOp:    "compiling",
		TotalRuns:    e.totalRuns.Load(),
		TotalHostOps: e.totalHostOps.Load(),
		LastStatus:   "running",
	})

	req := sandbox.ExecRequest{
		Title:      title,
		Code:       in.Code,
		Payloads:   in.Payloads,
		Cwd:        cwd,
		Workspaces: wsSet,
		Timeout:    timeout,
		OnOpStart: func(capability, target string, seq int) {
			cur := capability
			if target != "" {
				cur += "(" + target + ")"
			}
			e.writeLiveStatusThrottled(LiveStatus{
				Active:       true,
				Title:        title,
				CurrentOp:    fmt.Sprintf("#%d %s", seq, cur),
				TotalRuns:    e.totalRuns.Load(),
				TotalHostOps: e.totalHostOps.Load() + int64(seq),
				LastStatus:   "running",
			})
		},
	}

	reqMaxOut := in.MaxOutputBytes
	if reqMaxOut <= 0 && e.defaultMaxOutputBytes > 0 {
		reqMaxOut = e.defaultMaxOutputBytes
	}
	maxOutBytes := output.EffectiveInlineMaxBytes(reqMaxOut)
	binders := []sandbox.Binder{fsSearch, astBinder, shellGit, editTx, stateBinder, bridge}
	if e.enableTasks {
		binders = append(binders, &capabilities.TasksBinder{
			Manager:   e.ensureTaskManager(),
			Policy:    pol,
			SessionID: SessionIDFromContext(ctx),
		})
	}
	res, execErr := sandbox.Execute(ctx, req, binders...)
	runs := e.totalRuns.Add(1)

	if execErr != nil {
		var ee *sandbox.ExecutionError
		if errors.As(execErr, &ee) {
			ops := e.totalHostOps.Add(int64(len(ee.Traces)))
			failedOps := countFailedTraces(ee.Traces)
			formatted := formatErrorEnvelope(ee, maxOutBytes, e.antigravityMode)
			statusTag := ee.Phase + "_error"
			if ee.Phase == "timeout" || ee.Phase == "canceled" {
				statusTag = ee.Phase
			}
			e.auditor.Record(audit.Entry{
				ID:            runID,
				Cwd:           cwd,
				Workspace:     wsPrimary,
				Workspaces:    wsNames,
				Title:         title,
				Status:        statusTag,
				ErrorCategory: audit.ClassifyError(ee.Phase, ee.Message, ee.Traces),
				ErrorMessage:  ee.Message,
				DurationMs:    ee.DurationMs,
				HostOps:       len(ee.Traces),
				FailedOps:     failedOps,
				ResponseBytes: len(formatted),
				PayloadKeys:   audit.PayloadKeyLengths(in.Payloads),
				Traces:        ee.Traces,
				Logs:          ee.Logs,
				Warnings:      ee.Warnings,
				Code:          in.Code,
			})
			if e.events.Active() {
				det, trunc := events.CapPreview(formatted, events.DefaultReadPreview)
				e.events.Emit(events.Event{
					Kind:       events.KindExecEnd,
					SessionID:  evSid,
					RunID:      runID,
					Tool:       "exec",
					Cwd:        filepath.ToSlash(filepath.Clean(cwd)),
					Workspace:  wsPrimary,
					Workspaces: wsNames,
					Title:      title,
					Status:     statusTag,
					DurationMs: ee.DurationMs,
					HostOps:    len(ee.Traces),
					Ops:        tracesToOpItems(ee.Traces),
					Error:      ee.Message,
					Detail:     det,
					DetailKind: "text",
					Truncated:  trunc,
				})
			}
			e.writeLiveStatus(LiveStatus{
				Active:       false,
				Title:        title,
				TotalRuns:    runs,
				TotalHostOps: ops,
				LastDurMs:    ee.DurationMs,
				LastStatus:   "error",
			})
			return formatted, true
		}
		formatted := output.TruncateWithByteNotice("Error: "+execErr.Error(), maxOutBytes)
		e.auditor.Record(audit.Entry{
			ID:            runID,
			Cwd:           cwd,
			Workspace:     wsPrimary,
			Workspaces:    wsNames,
			Title:         title,
			Status:        "runtime_error",
			ErrorCategory: audit.ClassifyError("runtime", execErr.Error(), nil),
			ErrorMessage:  execErr.Error(),
			ResponseBytes: len(formatted),
			PayloadKeys:   audit.PayloadKeyLengths(in.Payloads),
			Code:          in.Code,
		})
		if e.events.Active() {
			det, trunc := events.CapPreview(formatted, events.DefaultReadPreview)
			e.events.Emit(events.Event{
				Kind:       events.KindExecEnd,
				SessionID:  evSid,
				RunID:      runID,
				Tool:       "exec",
				Cwd:        filepath.ToSlash(filepath.Clean(cwd)),
				Workspace:  wsPrimary,
				Workspaces: wsNames,
				Title:      title,
				Status:     "runtime_error",
				Error:      execErr.Error(),
				Detail:     det,
				DetailKind: "text",
				Truncated:  trunc,
			})
		}
		e.writeLiveStatus(LiveStatus{
			Active:       false,
			Title:        title,
			TotalRuns:    runs,
			TotalHostOps: e.totalHostOps.Load(),
			LastStatus:   "error",
		})
		return formatted, true
	}

	ops := e.totalHostOps.Add(int64(len(res.Traces)))
	failedOps := countFailedTraces(res.Traces)
	formatted, autoSpilled := formatSuccessEnvelope(res, store, sid, maxOutBytes)

	statusTag := "ok"
	errCat, errMsg := "", ""
	if failedOps > 0 {
		// Even if guest JS caught the error via try/catch, record it as partial_op_error so friction is visible!
		statusTag = "partial_op_error"
		errCat = audit.ClassifyError("", "", res.Traces)
		errMsg = audit.SummarizeFailedOps(res.Traces)
	}
	e.auditor.Record(audit.Entry{
		ID:            runID,
		Cwd:           cwd,
		Workspace:     wsPrimary,
		Workspaces:    wsNames,
		Title:         title,
		Status:        statusTag,
		ErrorCategory: errCat,
		ErrorMessage:  errMsg,
		DurationMs:    res.DurationMs,
		HostOps:       len(res.Traces),
		FailedOps:     failedOps,
		ResponseBytes: len(formatted),
		AutoSpilled:   autoSpilled,
		PayloadKeys:   audit.PayloadKeyLengths(in.Payloads),
		Traces:        res.Traces,
		Logs:          res.Logs,
		Warnings:      res.Warnings,
		Code:          in.Code,
		ResultPreview: formatted,
	})

	if e.events.Active() {
		det, trunc := events.CapPreview(formatted, events.DefaultReadPreview)
		e.events.Emit(events.Event{
			Kind:       events.KindExecEnd,
			SessionID:  evSid,
			RunID:      runID,
			Tool:       "exec",
			Cwd:        filepath.ToSlash(filepath.Clean(cwd)),
			Workspace:  wsPrimary,
			Workspaces: wsNames,
			Title:      title,
			Status:     statusTag,
			Error:      errMsg,
			DurationMs: res.DurationMs,
			HostOps:    len(res.Traces),
			Ops:        tracesToOpItems(res.Traces),
			Detail:     det,
			DetailKind: "text",
			Truncated:  trunc,
		})
	}
	e.writeLiveStatus(LiveStatus{
		Active:       false,
		Title:        title,
		TotalRuns:    runs,
		TotalHostOps: ops,
		LastDurMs:    res.DurationMs,
		LastStatus:   "ok",
	})

	return formatted, false
}

func countFailedTraces(traces []sandbox.OpTrace) int {
	n := 0
	for _, t := range traces {
		if t.Status == "error" {
			n++
		}
	}
	return n
}

func tracesToOpItems(traces []sandbox.OpTrace) []events.OpItem {
	if len(traces) == 0 {
		return nil
	}
	out := make([]events.OpItem, 0, len(traces))
	for _, tr := range traces {
		out = append(out, events.OpItem{
			Seq:        tr.Seq,
			Wave:       tr.Wave,
			Capability: tr.Capability,
			Target:     tr.Target,
			StartMs:    tr.StartMs,
			DurationMs: tr.DurationMs,
			Status:     tr.Status,
			Error:      tr.Error,
		})
	}
	return out
}

const maxCachedWorkspaces = 32

func (e *Engine) sessionClientWorkspaceSet(sessionID string) *workspace.WorkspaceSet {
	sid := strings.TrimSpace(sessionID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if ws := e.sessionWorkspaces[sid]; ws != nil {
		return ws.Clone()
	}
	return nil
}

func (e *Engine) sessionClientWorkspace(sessionID string) string {
	if ws := e.sessionClientWorkspaceSet(sessionID); ws != nil {
		return ws.PrimaryPath()
	}
	return ""
}

func (e *Engine) resolveAnchoredServerSet(sessionID string) (*workspace.WorkspaceSet, error) {
	if e.defaultWorkspaces != nil && e.defaultWorkspaces.Len() > 0 {
		return e.defaultWorkspaces.Clone(), nil
	}
	if e.defaultCwd != "" && !isPluginInstallDir(e.defaultCwd) {
		if w, err := workspace.FromPath(e.defaultCwd, "", workspace.AccessReadWrite, "default"); err == nil {
			return workspace.NewSet(w), nil
		}
	}
	if e.antigravityMode {
		if hinted := e.readWorkspaceHintSet(); hinted != nil && hinted.Len() > 0 {
			return hinted, nil
		}
	}
	if ws := e.sessionClientWorkspaceSet(sessionID); ws != nil && ws.Len() > 0 {
		return ws, nil
	}
	return nil, errors.New("WorkspaceError: --strict-root is enabled, workspace root could not be anchored; start server with --workspace <dir> or --cwd <dir>")
}

func (e *Engine) resolveCwdAndPolicy(ctx context.Context, explicitCwd string) (string, *policy.Engine, error) {
	_, cwd, pol, err := e.resolveWorkspacesAndPolicy(ctx, explicitCwd, "", nil)
	return cwd, pol, err
}

func (e *Engine) resolveWorkspacesAndPolicy(ctx context.Context, explicitCwd, explicitWorkspace string, explicitWorkspaces []string) (*workspace.WorkspaceSet, string, *policy.Engine, error) {
	sid := SessionIDFromContext(ctx)
	if e.isStrictMode() {
		baseSet, err := e.resolveAnchoredServerSet(sid)
		if err != nil {
			return nil, "", nil, err
		}
		baseRoot := baseSet.PrimaryPath()
		pol := e.newPolicyForWorkspaces(baseRoot, baseSet)

		for _, rawSpec := range explicitWorkspaces {
			spec := strings.TrimSpace(rawSpec)
			if spec == "" {
				continue
			}
			if _, ok := baseSet.ByName(spec); ok {
				continue
			}
			w, pErr := workspace.ParseSpec(spec, "call")
			if pErr != nil {
				return nil, "", nil, pErr
			}
			if _, cErr := pol.ResolveAndCheckStrictCwd(baseRoot, w.Path); cErr != nil {
				return nil, "", nil, cErr
			}
		}

		activeSet := baseSet.Clone()
		target := baseRoot
		if wsName := strings.TrimSpace(explicitWorkspace); wsName != "" {
			ws, ok := activeSet.ByName(wsName)
			if !ok {
				return nil, "", nil, fmt.Errorf("WorkspaceError: unknown workspace %q; available: %s", wsName, strings.Join(activeSet.Names(), ", "))
			}
			activeSet.Primary = ws.Name
			target = ws.Path
			if c := strings.TrimSpace(explicitCwd); c != "" {
				if filepath.IsAbs(c) {
					target = c
				} else {
					target = filepath.Join(ws.Path, c)
				}
			}
		} else if c := strings.TrimSpace(explicitCwd); c != "" {
			if ws, ok := activeSet.ByName(c); ok {
				activeSet.Primary = ws.Name
				target = ws.Path
			} else if expanded, ws, ok := activeSet.ExpandAliasPath(baseRoot, c); ok {
				activeSet.Primary = ws.Name
				target = expanded
			} else if filepath.IsAbs(c) {
				target = c
			} else {
				target = filepath.Join(baseRoot, c)
			}
		} else if !e.explicitDefaultCwd {
			if clientWs := e.sessionClientWorkspace(sid); clientWs != "" {
				if checked, cErr := pol.ResolveAndCheckStrictCwd(baseRoot, clientWs); cErr == nil {
					target = checked
				}
			}
		}

		checkedCwd, pErr := pol.ResolveAndCheckStrictCwd(baseRoot, target)
		if pErr != nil {
			return nil, "", nil, pErr
		}
		if matched, ok := activeSet.MatchPath(checkedCwd); ok {
			activeSet.Primary = matched.Name
		}
		return activeSet, checkedCwd, pol, nil
	}

	var items []workspace.Workspace
	appendSet := func(set *workspace.WorkspaceSet) {
		if set == nil {
			return
		}
		items = append(items, set.Workspaces...)
	}

	if e.explicitDefaultCwd && e.defaultWorkspaces != nil {
		appendSet(e.defaultWorkspaces)
	}
	if clientSet := e.sessionClientWorkspaceSet(sid); clientSet != nil {
		appendSet(clientSet)
	}
	if !e.explicitDefaultCwd && len(items) == 0 && e.defaultWorkspaces != nil {
		appendSet(e.defaultWorkspaces)
	}
	if len(items) == 0 && e.antigravityMode {
		appendSet(e.readWorkspaceHintSet())
	}

	for _, rawSpec := range explicitWorkspaces {
		spec := strings.TrimSpace(rawSpec)
		if spec == "" {
			continue
		}
		w, pErr := workspace.ParseSpec(spec, "call")
		if pErr != nil {
			return nil, "", nil, pErr
		}
		items = append(items, w)
	}

	activeSet := workspace.NewSet(items...)
	var resolvedCwd string

	if wsName := strings.TrimSpace(explicitWorkspace); wsName != "" {
		ws, ok := activeSet.ByName(wsName)
		if !ok {
			return nil, "", nil, fmt.Errorf("WorkspaceError: unknown workspace %q; available: %s", wsName, strings.Join(activeSet.Names(), ", "))
		}
		activeSet.Primary = ws.Name
		resolvedCwd = ws.Path
		if c := strings.TrimSpace(explicitCwd); c != "" {
			if filepath.IsAbs(c) {
				resolvedCwd = filepath.Clean(c)
			} else {
				resolvedCwd = filepath.Clean(filepath.Join(ws.Path, c))
			}
		}
	} else if c := strings.TrimSpace(explicitCwd); c != "" {
		if ws, ok := activeSet.ByName(c); ok && !strings.ContainsAny(c, `/\`) {
			activeSet.Primary = ws.Name
			resolvedCwd = ws.Path
		} else if expanded, ws, ok := activeSet.ExpandAliasPath(activeSet.PrimaryPath(), c); ok {
			activeSet.Primary = ws.Name
			resolvedCwd = filepath.Clean(expanded)
		} else {
			abs, aErr := filepath.Abs(c)
			if aErr == nil {
				resolvedCwd = filepath.Clean(abs)
			} else {
				resolvedCwd = c
			}
			if matched, ok := activeSet.MatchPath(resolvedCwd); ok {
				activeSet.Primary = matched.Name
			} else if w, wErr := workspace.FromPath(resolvedCwd, "", workspace.AccessReadWrite, "call"); wErr == nil {
				combined := make([]workspace.Workspace, 0, len(activeSet.Workspaces)+1)
				combined = append(combined, w)
				combined = append(combined, activeSet.Workspaces...)
				activeSet = workspace.NewSet(combined...)
				resolvedCwd = activeSet.PrimaryPath()
			}
		}
	} else if activeSet.Len() > 0 {
		resolvedCwd = activeSet.PrimaryPath()
	}

	if resolvedCwd == "" {
		if e.antigravityMode {
			return nil, "", nil, errors.New("WorkspaceError: 'cwd' parameter was omitted and MCP process working directory is the plugin folder (~/.gemini/config/plugins/agy-ptc). Pass your active workspace path in 'cwd' (e.g. cwd: 'F:/Project/...') so relative paths resolve against your project.")
		}
		return nil, "", nil, errors.New("WorkspaceError: could not resolve workspace directory; start server with --workspace <dir> / --cwd <dir> or pass 'cwd' in tool arguments")
	}

	if activeSet.Len() == 0 {
		if w, wErr := workspace.FromPath(resolvedCwd, "", workspace.AccessReadWrite, "call"); wErr == nil {
			activeSet = workspace.NewSet(w)
		}
	}

	return activeSet, resolvedCwd, e.newPolicyForWorkspaces(resolvedCwd, activeSet), nil
}

func (e *Engine) resolveEffectiveCwd(explicitCwd string) (string, error) {
	_, cwd, _, err := e.resolveWorkspacesAndPolicy(context.Background(), explicitCwd, "", nil)
	return cwd, err
}

func (e *Engine) readWorkspaceHint() string {
	if set := e.readWorkspaceHintSet(); set != nil {
		return set.PrimaryPath()
	}
	return ""
}

func (e *Engine) readWorkspaceHintSet() *workspace.WorkspaceSet {
	var dirs []string
	if e.dataDir != "" {
		dirs = append(dirs, e.dataDir)
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		dirs = append(dirs,
			filepath.Join(h, ".gemini", "antigravity-cli", "plugin_data", "agy-ptc"),
			filepath.Join(h, ".gemini", "antigravity", "plugin_data", "agy-ptc"),
		)
	}
	for _, d := range dirs {
		raw, err := os.ReadFile(filepath.Join(d, "active-workspace.json"))
		if err != nil {
			continue
		}
		var parsed struct {
			Cwd        string          `json:"cwd"`
			Workspaces workspace.Specs `json:"workspaces"`
		}
		if json.Unmarshal(raw, &parsed) != nil {
			continue
		}
		var items []workspace.Workspace
		if c := strings.TrimSpace(parsed.Cwd); c != "" {
			if fi, stErr := os.Stat(c); stErr == nil && fi.IsDir() && !isPluginInstallDir(c) {
				if w, wErr := workspace.FromPath(c, "", workspace.AccessReadWrite, "hint"); wErr == nil {
					items = append(items, w)
				}
			}
		}
		for _, spec := range parsed.Workspaces {
			if w, wErr := workspace.ParseSpec(spec, "hint"); wErr == nil {
				if fi, stErr := os.Stat(w.Path); stErr == nil && fi.IsDir() && !isPluginInstallDir(w.Path) {
					items = append(items, w)
				}
			}
		}
		if len(items) > 0 {
			return workspace.NewSet(items...)
		}
	}
	return nil
}

func isPluginInstallDir(p string) bool {
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	if pr := strings.TrimSpace(os.Getenv("PLUGIN_ROOT")); pr != "" {
		normPR := strings.ToLower(filepath.ToSlash(filepath.Clean(pr)))
		if norm == normPR || strings.HasPrefix(norm, normPR+"/") {
			return true
		}
	}
	return strings.Contains(norm, "/.gemini/config/plugins/agy-ptc") || strings.Contains(norm, "/.agents/plugins/agy-ptc")
}

func workspaceCacheKey(cwd string) string {
	cleaned := filepath.ToSlash(filepath.Clean(cwd))
	if stdruntime.GOOS == "windows" || stdruntime.GOOS == "darwin" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}

func (e *Engine) touchWorkspaceOrderLocked(key string) {
	for i, k := range e.storeOrder {
		if k == key {
			if i == len(e.storeOrder)-1 {
				return
			}
			e.storeOrder = append(e.storeOrder[:i], e.storeOrder[i+1:]...)
			break
		}
	}
	e.storeOrder = append(e.storeOrder, key)
}

type evictedWorkspace struct {
	store  *capabilities.StateStore
	bridge *capabilities.MCPBridge
}

// evictIdleWorkspacesLocked drops least-recently-used cache entries above maxCachedWorkspaces, skipping entries
// still referenced by an in-flight exec: closing a bridge mid-call would fail that exec's mcp.* calls, and a
// second StateStore for the same workspace would overwrite the first one's writes. The cap may be exceeded
// temporarily while every entry is busy; release() re-runs eviction.
func (e *Engine) evictIdleWorkspacesLocked() []evictedWorkspace {
	var out []evictedWorkspace
	for i := 0; len(e.storeOrder) > maxCachedWorkspaces && i < len(e.storeOrder); {
		key := e.storeOrder[i]
		if e.wsRefs[key] > 0 {
			i++
			continue
		}
		e.storeOrder = append(e.storeOrder[:i], e.storeOrder[i+1:]...)
		out = append(out, evictedWorkspace{store: e.stores[key], bridge: e.bridges[key]})
		delete(e.stores, key)
		delete(e.bridges, key)
	}
	return out
}

func closeEvictedWorkspaces(list []evictedWorkspace) {
	for _, ev := range list {
		if ev.store != nil {
			ev.store.Flush()
		}
		if ev.bridge != nil {
			ev.bridge.Close()
		}
	}
}

// workspaceResources returns the cached state store and MCP bridge for wsSet/cwd plus a release func that must be
// called when the exec using them finishes. Multi-workspace sets share one StateStore and MCPBridge across primary switches.
func (e *Engine) workspaceResources(cwd string, pol *policy.Engine) (*capabilities.StateStore, *capabilities.MCPBridge, func()) {
	return e.workspaceResourcesForSet(nil, cwd, pol)
}

func (e *Engine) workspaceResourcesForSet(wsSet *workspace.WorkspaceSet, cwd string, pol *policy.Engine) (*capabilities.StateStore, *capabilities.MCPBridge, func()) {
	key := workspaceCacheKey(cwd)
	var wsDirs []string
	if wsSet != nil && wsSet.Len() > 0 {
		key = wsSet.CacheKey()
		wsDirs = wsSet.Paths()
	}

	e.mu.Lock()
	st, ok := e.stores[key]
	if !ok {
		st = capabilities.NewStateStoreForKey(e.dataDir, key)
		e.stores[key] = st
	}
	br, ok := e.bridges[key]
	if !ok {
		selfName := "mcplex"
		if e.antigravityMode {
			selfName = "agy-ptc"
		}
		br = capabilities.NewMCPBridgeWithOptions(pol, cwd, capabilities.MCPBridgeOptions{
			ConfigPaths:             e.mcpConfigPaths,
			WorkspaceDirs:           wsDirs,
			IncludeAntigravityPaths: e.antigravityMode,
			SelfName:                selfName,
		})
		e.bridges[key] = br
	} else {
		br.SetPolicy(pol)
	}
	e.touchWorkspaceOrderLocked(key)
	e.wsRefs[key]++
	evicted := e.evictIdleWorkspacesLocked()
	e.mu.Unlock()
	closeEvictedWorkspaces(evicted)

	var once sync.Once
	release := func() {
		once.Do(func() {
			e.mu.Lock()
			if e.wsRefs[key] > 1 {
				e.wsRefs[key]--
			} else {
				delete(e.wsRefs, key)
			}
			later := e.evictIdleWorkspacesLocked()
			e.mu.Unlock()
			closeEvictedWorkspaces(later)
		})
	}
	return st, br, release
}

const liveStatusMinInterval = 120 * time.Millisecond

func (e *Engine) writeLiveStatus(st LiveStatus) {
	e.writeLiveStatusInternal(st, true)
}

func (e *Engine) writeLiveStatusThrottled(st LiveStatus) {
	e.writeLiveStatusInternal(st, false)
}

func (e *Engine) writeLiveStatusInternal(st LiveStatus, force bool) {
	if e.dataDir == "" {
		return
	}
	e.statusMu.Lock()
	defer e.statusMu.Unlock()
	now := time.Now()
	if !force && !e.lastStatusWrite.IsZero() && now.Sub(e.lastStatusWrite) < liveStatusMinInterval {
		return
	}
	e.lastStatusWrite = now
	st.UpdatedAt = now.UTC().Format(time.RFC3339)
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	p := filepath.Join(e.dataDir, "live-status.json")
	tmp := fmt.Sprintf("%s.tmp.%d.%d", p, os.Getpid(), e.statusSeq.Add(1))
	if os.WriteFile(tmp, raw, 0o600) == nil {
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
		}
	}
}

func formatSuccessEnvelope(res *sandbox.ExecResult, store *capabilities.StateStore, sessionID string, maxOutBytes int) (string, bool) {
	if maxOutBytes <= 0 {
		maxOutBytes = output.DefaultInlineMaxBytes
	}
	warn := formatWarnings(res.Warnings)
	if warn == "" {
		return formatSuccessBody(res, store, sessionID, maxOutBytes)
	}
	body, spilled := formatSuccessBody(res, store, sessionID, max(1600, maxOutBytes-len(warn)-2))
	if i := strings.Index(body, "\n\n"); i >= 0 {
		return body[:i] + "\n\n" + warn + body[i:], spilled
	}
	return body + "\n\n" + warn, spilled
}

func formatWarnings(ws []string) string {
	if len(ws) == 0 {
		return ""
	}
	return output.TruncateWithByteNotice("Warnings:\n  - "+strings.Join(ws, "\n  - "), 1600)
}

func formatSuccessBody(res *sandbox.ExecResult, store *capabilities.StateStore, sessionID string, maxOutBytes int) (string, bool) {
	header := fmt.Sprintf("[ptc ok | %d host ops | %dms]", len(res.Traces), res.DurationMs)
	var sections []string
	sections = append(sections, header)

	if !res.HasValue && len(res.Logs) > 0 {
		stdout := strings.Join(res.Logs, "\n")
		avail := maxOutBytes - len(header) - 24
		if avail < 800 {
			avail = 800
		}
		autoSpilled := false
		if len(stdout) <= avail {
			sections = append(sections, stdout)
		} else {
			autoSpilled = true
			spillKey := store.SaveAutoSpillForSession(sessionID, stdout)
			if spillKey == "" {
				sections = append(sections, output.TruncateHeadTailBytes(stdout, avail, ""))
			} else {
				sections[0], _ = spillHeader(res, spillKey, stdout)
				avail = maxOutBytes - len(sections[0]) - 24
				if avail < 800 {
					avail = 800
				}
				sections = append(sections, pagedPreview(stdout, avail, spillKey))
			}
		}
		joined := strings.Join(sections, "\n\n")
		if len(joined) <= maxOutBytes {
			return joined, autoSpilled
		}
		return output.TruncateWithByteNotice(joined, maxOutBytes), autoSpilled
	}

	totalAvail := maxOutBytes - len(header) - 24
	if totalAvail < 800 {
		totalAvail = 800
	}

	rawLogs := ""
	logSection := ""
	if len(res.Logs) > 0 {
		rawLogs = strings.Join(res.Logs, "\n")
		logSection = "Logs:\n" + rawLogs
	}
	serialized := output.MarshalResultForBudget(res.Value, totalAvail-8)
	resSection := "Result:\n" + serialized

	autoSpilled := false
	if logSection == "" {
		if len(resSection) <= totalAvail {
			sections = append(sections, resSection)
		} else {
			autoSpilled = true
			spillKey := store.SaveAutoSpillForSession(sessionID, res.Value)
			hint := ""
			avail := totalAvail
			if spillKey != "" {
				sections[0], hint = spillHeader(res, spillKey, res.Value)
				avail = maxOutBytes - len(sections[0]) - 24
				if avail < 800 {
					avail = 800
				}
			}
			if s, isText := res.Value.(string); isText && spillKey != "" {
				sections = append(sections, "Result:\n"+pagedPreview(s, avail-8, spillKey))
			} else {
				sections = append(sections, output.TruncateHeadTailBytes(resSection, avail, hint))
			}
		}
	} else if len(logSection)+2+len(resSection) <= totalAvail {
		sections = append(sections, logSection, resSection)
	} else {
		autoSpilled = true
		var spillPayload any
		if len(resSection) > totalAvail/2 && len(logSection) > totalAvail/2 {
			spillPayload = map[string]any{"logs": rawLogs, "result": res.Value}
		} else if len(resSection) > len(logSection) {
			spillPayload = res.Value
		} else {
			spillPayload = rawLogs
		}
		spillKey := store.SaveAutoSpillForSession(sessionID, spillPayload)
		hint := ""
		avail := totalAvail
		if spillKey != "" {
			sections[0], hint = spillHeader(res, spillKey, spillPayload)
			avail = maxOutBytes - len(sections[0]) - 24
			if avail < 800 {
				avail = 800
			}
		}

		var logBudget, resBudget int
		minShare := max(800, avail/3)
		switch {
		case len(resSection)+2 <= avail-minShare:
			resBudget = len(resSection)
			logBudget = avail - resBudget - 2
		case len(logSection)+2 <= avail-minShare:
			logBudget = len(logSection)
			resBudget = avail - logBudget - 2
		default:
			logBudget = max(1200, avail/3)
			resBudget = avail - logBudget - 2
		}

		if len(logSection) <= logBudget {
			sections = append(sections, logSection)
		} else {
			sections = append(sections, output.TruncateHeadTailBytes(logSection, logBudget, hint))
		}
		if len(resSection) <= resBudget {
			sections = append(sections, resSection)
		} else {
			sections = append(sections, output.TruncateHeadTailBytes(resSection, resBudget, hint))
		}
	}

	joined := strings.Join(sections, "\n\n")
	if len(joined) <= maxOutBytes {
		return joined, autoSpilled
	}
	return output.TruncateWithByteNotice(joined, maxOutBytes), autoSpilled
}

func formatErrorEnvelope(ee *sandbox.ExecutionError, maxOutBytes int, antigravityMode bool) string {
	if maxOutBytes <= 0 {
		maxOutBytes = output.DefaultInlineMaxBytes
	}
	header := fmt.Sprintf("[ptc %s error | %d ops | %dms]\n%s", ee.Phase, len(ee.Traces), ee.DurationMs, ee.Message)
	var sections []string
	sections = append(sections, output.TruncateWithByteNotice(header, max(5400, maxOutBytes*2/3)))
	if warn := formatWarnings(ee.Warnings); warn != "" {
		sections = append(sections, warn)
	}

	if ee.Phase == "timeout" {
		var culprits []string
		for _, op := range ee.TimedOutOps {
			culprits = append(culprits, "  - "+op)
		}
		for _, t := range ee.Traces {
			low := strings.ToLower(t.Error)
			if t.Status == "error" && (t.Kind == sandbox.KindTimeout || strings.Contains(low, "timed out") || strings.Contains(low, "deadline") || strings.Contains(low, "canceled")) {
				culprits = append(culprits, fmt.Sprintf("  - %s [%dms]: %s", opLabel(t), t.DurationMs, output.TruncateWithByteNotice(t.Error, 300)))
			}
		}
		if len(culprits) > 0 {
			sections = append(sections, "Interrupted (process trees killed):\n"+strings.Join(culprits, "\n"))
		}
		if antigravityMode {
			sections = append(sections, "Hint: raise timeoutMs (max 120000) or run long jobs via native run_command + manage_task.")
		} else {
			sections = append(sections, "Hint: raise timeoutMs (max 120000) or split long jobs into smaller steps.")
		}
	}

	// Only ops that may have changed state are listed, so the model does not blindly repeat them;
	// read-only ops are omitted to save tokens, and tx rollbacks are reported under Warnings.
	var effects []string
	for _, t := range ee.Traces {
		if t.Status == "ok" && sandbox.IsSideEffectOp(t.Capability) {
			effects = append(effects, opLabel(t))
		}
	}
	if len(effects) > 0 {
		if len(effects) > 10 {
			effects = append(effects[:10], fmt.Sprintf("+%d more", len(effects)-10))
		}
		sections = append(sections, "Side effects before error: "+strings.Join(effects, ", "))
	}

	if len(ee.Logs) > 0 {
		sections = append(sections, output.TruncateWithByteNotice("Logs:\n"+strings.Join(ee.Logs, "\n"), 1400))
	}

	return output.FitSectionsToByteBudget(sections, maxOutBytes, "\n\n")
}

func opLabel(t sandbox.OpTrace) string {
	if t.Target == "" {
		return t.Capability
	}
	return t.Capability + "(" + t.Target + ")"
}

// spillHeader is the header (with the spilled value's shape) and truncation hint for an auto-spilled result.
func spillHeader(res *sandbox.ExecResult, key string, payload any) (string, string) {
	header := fmt.Sprintf("[ptc ok | %d host ops | %dms | truncated; full value: state.get('%s')]\nShape: %s",
		len(res.Traces), res.DurationMs, key, output.TruncateWithByteNotice(output.Shape(payload), 600))
	if top := largestResults(res.Traces, 3, 2048); top != "" {
		header += "\nLargest results: " + top
	}
	if digest := output.SpillDigest(payload, 900); digest != "" {
		header += "\n" + digest
	}
	return header, fmt.Sprintf("; full value: state.get('%s')", key)
}

// largestResults names the host calls that brought the most data into the program (top n, each >= minBytes),
// so a truncated response says which API to filter next time.
func largestResults(traces []sandbox.OpTrace, n, minBytes int) string {
	big := make([]sandbox.OpTrace, 0, len(traces))
	for _, t := range traces {
		if t.Status == "ok" && t.Bytes >= minBytes {
			big = append(big, t)
		}
	}
	sort.SliceStable(big, func(i, j int) bool { return big[i].Bytes > big[j].Bytes })
	if len(big) > n {
		big = big[:n]
	}
	parts := make([]string, len(big))
	for i, t := range big {
		parts[i] = opLabel(t) + " " + output.HumanBytes(t.Bytes)
	}
	return strings.Join(parts, ", ")
}

// pagedPreview shows page 1 of a long text plus a footer pointing at state.page(key, n). The default budget uses
// output.PageBytes; smaller or larger explicit budgets get a page size that fits (passed back in the footer).
func pagedPreview(text string, avail int, key string) string {
	size := output.PageBytes
	switch {
	case avail < output.PageBytes+200:
		size = max(500, (avail-200)/500*500)
	case avail > 2*output.PageBytes:
		size = (avail - 200) / 1000 * 1000
	}
	pages := output.Paginate(text, size)
	pageText := pages[0].Text
	if closing := output.OpenFenceClosing(pageText); closing != "" {
		pageText += "\n" + closing
	}
	return pageText + "\n" + output.PageFooter(pages[0], 1, len(pages), pages[len(pages)-1].LastLine, size, key)
}
