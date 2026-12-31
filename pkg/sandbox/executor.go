// Package sandbox executes compiled TypeScript programs inside isolated goja JavaScript VMs
// with concurrent host Promise bridging, operation budgets, and deadline enforcement.
package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aliothmoon/mcplex/pkg/compiler"
	"github.com/aliothmoon/mcplex/pkg/output"
	"github.com/aliothmoon/mcplex/pkg/workspace"
	"github.com/dop251/goja"
)

const (
	DefaultTimeout   = 20 * time.Second
	MaxTimeout       = 120 * time.Second
	DefaultMaxOps    = 400
	MaxLogEntries    = 2000
	MaxLogBytes      = 256 * 1024
	maxLogReentrancy = 4
)

// EffectiveDefaultTimeout returns DefaultTimeout (20s) unless overridden via AGY_PTC_DEFAULT_TIMEOUT_MS.
func EffectiveDefaultTimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("AGY_PTC_DEFAULT_TIMEOUT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 500 {
			d := time.Duration(ms) * time.Millisecond
			if d > EffectiveMaxTimeout() {
				return EffectiveMaxTimeout()
			}
			return d
		}
	}
	return DefaultTimeout
}

// EffectiveMaxTimeout returns MaxTimeout (120s) unless overridden via AGY_PTC_MAX_TIMEOUT_MS.
func EffectiveMaxTimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("AGY_PTC_MAX_TIMEOUT_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 1000 && ms <= 600000 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return MaxTimeout
}

const (
	maxOpsLimit = 5000
	maxStateOps = 4000 // state.* is in-memory, so it never eats the host I/O budget
)

// EffectiveMaxOps returns DefaultMaxOps (400) unless overridden via AGY_PTC_MAX_OPS (1..5000).
func EffectiveMaxOps() int {
	if raw := strings.TrimSpace(os.Getenv("AGY_PTC_MAX_OPS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 {
			return min(n, maxOpsLimit)
		}
	}
	return DefaultMaxOps
}

// OpTrace records a single host capability call executed by a guest program.
type OpTrace struct {
	Seq        int    `json:"seq"`
	Wave       int    `json:"wave,omitempty"` // parallel execution wave ID; ops sharing a Wave overlapped in flight (e.g. Promise.all)
	Capability string `json:"capability"`
	Target     string `json:"target,omitempty"`
	StartMs    int64  `json:"startMs,omitempty"` // offset in ms from exec start
	DurationMs int64  `json:"durationMs"`
	Status     string `json:"status"` // "ok" | "error"
	Kind       string `json:"kind,omitempty"`
	Error      string `json:"error,omitempty"`
	Bytes      int    `json:"bytes,omitempty"` // approximate size of the result handed to the program
}

// AsyncHostFunc is a thread-safe Go function invoked asynchronously from guest JS.
// Arguments have already been exported on the VM thread before running in a goroutine.
type AsyncHostFunc func(ctx context.Context, args []any) (any, error)

// SyncHostFunc runs synchronously on the VM thread.
type SyncHostFunc func(ctx context.Context, args []any) (any, error)

// Binder allows capability packages to register namespaces onto an ExecutionEnv.
type Binder interface {
	Bind(env *ExecutionEnv) error
}

// ExecRequest describes a single PTC program invocation.
type ExecRequest struct {
	Title      string
	Code       string
	Payloads   map[string]string
	Cwd        string
	Workspaces *workspace.WorkspaceSet
	Timeout    time.Duration
	MaxOps     int
	OnOpStart  func(capability, target string, seq int)
}

// ExecResult contains the outcome, logs, and operation trace of a PTC execution.
type ExecResult struct {
	Value      any       `json:"value"`
	HasValue   bool      `json:"hasValue,omitempty"`
	Logs       []string  `json:"logs,omitempty"`
	Warnings   []string  `json:"warnings,omitempty"`
	Traces     []OpTrace `json:"traces,omitempty"`
	DurationMs int64     `json:"durationMs"`
}

// ExecutionError wraps compile or runtime failures along with partial logs and completed traces.
type ExecutionError struct {
	Phase       string // "compile" | "runtime" | "timeout"
	Message     string
	TimedOutOps []string
	Logs        []string
	Warnings    []string
	Traces      []OpTrace
	DurationMs  int64
}

func (e *ExecutionError) Error() string {
	return e.Message
}

type loopAction struct {
	run func()
}

type inFlightEntry struct {
	seq        int
	capability string
	target     string
	startedAt  time.Time
}

var sandboxExecSeq atomic.Int64

// ExecutionEnv represents one isolated VM run and provides safe host binding helpers.
type ExecutionEnv struct {
	ExecID          string
	Ctx             context.Context
	deadlineCtx     *extendableDeadlineCtx
	Cwd             string
	Workspaces      *workspace.WorkspaceSet
	VM              *goja.Runtime
	loopCh          chan loopAction
	deliverFn       goja.Callable
	makeErrFn       goja.Callable
	hostObjProto    *goja.Object
	tapStateObj     *goja.Object
	opSeq           atomic.Int32
	maxOps          int
	ioOps           int            // VM-thread only: calls charged to maxOps (everything except state.*)
	stateOps        int            // VM-thread only: state.* calls, charged to maxStateOps
	opCounts        map[string]int // VM-thread only: count of dispatched ops per capability within budget
	budgetRejectOps int            // VM-thread only: count of recorded op-budget rejection traces
	onOpStart       func(capability, target string, seq int)
	tracesMu        sync.Mutex
	traces          []OpTrace
	inFlightMu      sync.Mutex
	inFlight        map[int]inFlightEntry
	asyncWG         sync.WaitGroup
	logsMu          sync.Mutex
	logs            []string
	logBytes        int
	logDepth        int // VM-thread only: guards console.log re-entrancy via property getters
	pendingOps      atomic.Int32
	vmActiveAsync   int // VM-thread only: count of unsettled async ops
	loopTurn        int // VM-thread only: increments on each loopCh turn
	asyncWaveTurn   int // VM-thread only: loopTurn in which the active parallel async wave started
	waveSeq         int // VM-thread only: increments whenever a new serial step or parallel wave starts
	startedAt       time.Time
	cleanupFns      []func()
	warnMu          sync.Mutex
	warnings        []string
	warnCount       map[string]int
	compiled        *compiler.CompileResult
	asyncErr        error // VM-thread only: first exception/interrupt raised outside the main promise chain

	timersMu      sync.Mutex
	timers        map[int64]*timerEntry
	nextTimerID   int64
	timerWake     chan struct{}
	timerDone     chan struct{}
	timerOnce     sync.Once
	timerStopOnce sync.Once
	timersClosed  bool
}

// RegisterCleanup registers a function to run when the VM execution finishes (e.g. rolling back uncommitted transactions).
// Cleanup functions may call AddWarning; warnings are attached to the returned ExecResult / ExecutionError.
func (env *ExecutionEnv) RegisterCleanup(fn func()) {
	env.cleanupFns = append(env.cleanupFns, fn)
}

// AddWarning records a host-side notice that must reach the model even when the program succeeded
// (e.g. an uncommitted transaction was auto-rolled back, or a rollback could not restore a file).
// Identical messages are collapsed into one line with a `(×N)` suffix.
func (env *ExecutionEnv) AddWarning(msg string) {
	env.warnMu.Lock()
	defer env.warnMu.Unlock()
	if env.warnCount == nil {
		env.warnCount = map[string]int{}
	}
	if env.warnCount[msg] == 0 {
		env.warnings = append(env.warnings, msg)
	}
	env.warnCount[msg]++
}

func (env *ExecutionEnv) getWarnings() []string {
	env.warnMu.Lock()
	defer env.warnMu.Unlock()
	if len(env.warnings) == 0 {
		return nil
	}
	out := make([]string, len(env.warnings))
	for i, w := range env.warnings {
		if n := env.warnCount[w]; n > 1 {
			w = fmt.Sprintf("%s (×%d)", w, n)
		}
		out[i] = w
	}
	return out
}

// userCallSite returns the user source line of the innermost user frame on the current JS stack (0 if none).
// Host calls are invoked synchronously from guest code, so this pins async failures to the line that issued them.
func (env *ExecutionEnv) userCallSite() int {
	if env.compiled == nil {
		return 0
	}
	for _, f := range env.VM.CaptureCallStack(8, nil) {
		if f.SrcName() == compiler.ProgramName {
			return env.compiled.UserLine(f.Position().Line, f.Position().Column)
		}
	}
	return 0
}

// hostFailure converts a Go error into a trace entry and a guest JS error object.
func (env *ExecutionEnv) hostFailure(seq int, capability, target string, dur int64, line int, err error) (OpTrace, func() goja.Value) {
	kind, msg, data := env.classifyHostError(err)
	status := "error"
	if kind == KindCanceled || (env.Ctx != nil && errors.Is(env.Ctx.Err(), context.Canceled) && isCanceledOpMessage(msg)) {
		kind = KindCanceled
		status = "canceled"
	}
	tr := OpTrace{Seq: seq, Capability: capability, Target: target, DurationMs: dur, Status: status, Kind: kind, Error: msg}
	return tr, func() goja.Value { return env.newJSHostError(kind, capability, msg, line, data) }
}

func isCanceledOpMessage(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(low, "context canceled") ||
		strings.Contains(low, "outer execution already ended") ||
		strings.Contains(low, "outer program ended") ||
		strings.HasPrefix(low, "canceled after ") ||
		strings.Contains(low, " canceled after ") ||
		strings.HasSuffix(low, ": canceled")
}

// SetNamespace creates or replaces a global object with the given async and sync methods.
func (env *ExecutionEnv) SetNamespace(ns string, asyncMethods map[string]AsyncHostFunc, syncMethods map[string]SyncHostFunc) error {
	obj := env.VM.NewObject()
	for name, fn := range asyncMethods {
		fullCap := PublicOpName(ns + "." + name)
		bound := env.wrapAsync(fullCap, fn)
		if err := obj.Set(name, bound); err != nil {
			return err
		}
	}
	for name, fn := range syncMethods {
		fullCap := PublicOpName(ns + "." + name)
		bound := env.wrapSync(fullCap, fn)
		if err := obj.Set(name, bound); err != nil {
			return err
		}
	}
	return env.VM.Set(ns, obj)
}

const maxBudgetRejectionTraces = 5

// chargeOp counts one call against its budget and returns the rejection message when it is exhausted ("" = allowed).
// VM-thread only.
func (env *ExecutionEnv) chargeOp(capability string) string {
	if strings.HasPrefix(capability, "state.") {
		env.stateOps++
		if env.stateOps > maxStateOps {
			return fmt.Sprintf("op budget exceeded (%d state calls); store one object instead of many keys", maxStateOps)
		}
		return ""
	}
	env.ioOps++
	if env.ioOps > env.maxOps {
		return opBudgetMessage(capability, env.maxOps, env.opCounts)
	}
	if env.opCounts == nil {
		env.opCounts = map[string]int{}
	}
	env.opCounts[capability]++
	return ""
}

func (env *ExecutionEnv) wrapSync(capability string, fn SyncHostFunc) func(goja.FunctionCall) goja.Value {
	return func(call goja.FunctionCall) goja.Value {
		seq := int(env.opSeq.Add(1))
		line := env.userCallSite()
		if msg := env.chargeOp(capability); msg != "" {
			if env.budgetRejectOps < maxBudgetRejectionTraces {
				env.budgetRejectOps++
				if env.vmActiveAsync == 0 || env.asyncWaveTurn != env.loopTurn {
					env.waveSeq++
				}
				env.recordTrace(OpTrace{
					Seq:        seq,
					Wave:       env.waveSeq,
					Capability: capability,
					StartMs:    time.Since(env.startedAt).Milliseconds(),
					DurationMs: 0,
					Status:     "error",
					Kind:       KindError,
					Error:      msg,
				})
			}
			panic(env.newJSHostError(KindError, capability, msg, line, nil))
		}
		exported, argErr := safeExportArgs(env.VM, call.Arguments)
		if argErr != nil {
			rethrowIfInterrupted(argErr)
			panic(env.newJSHostError(KindBadArgs, capability, safeErrString(argErr), line, nil))
		}
		target := summarizeTarget(exported)
		if env.onOpStart != nil {
			env.onOpStart(capability, target, seq)
		}
		if env.vmActiveAsync == 0 || env.asyncWaveTurn != env.loopTurn {
			env.waveSeq++
		}
		wave := env.waveSeq
		start := time.Now()
		startMs := start.Sub(env.startedAt).Milliseconds()
		res, err := fn(env.Ctx, exported)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			tr, jsErr := env.hostFailure(seq, capability, target, dur, line, err)
			tr.Wave = wave
			tr.StartMs = startMs
			env.recordTrace(tr)
			panic(jsErr())
		}
		env.recordTrace(OpTrace{Seq: seq, Wave: wave, Capability: capability, Target: target, StartMs: startMs, DurationMs: dur, Status: "ok", Bytes: approxSize(res)})
		return env.toJSValue(res)
	}
}

func (env *ExecutionEnv) resolveHostPromise(resolve func(any) error, val goja.Value) error {
	if env.tapStateObj != nil {
		_ = env.tapStateObj.Set("suspendThen", true)
		defer func() { _ = env.tapStateObj.Set("suspendThen", false) }()
	}
	return resolve(val)
}

func (env *ExecutionEnv) wrapAsync(capability string, fn AsyncHostFunc) func(goja.FunctionCall) goja.Value {
	return func(call goja.FunctionCall) goja.Value {
		seq := int(env.opSeq.Add(1))
		line := env.userCallSite()
		if msg := env.chargeOp(capability); msg != "" {
			if env.budgetRejectOps < maxBudgetRejectionTraces {
				env.budgetRejectOps++
				if env.vmActiveAsync == 0 || env.asyncWaveTurn != env.loopTurn {
					env.waveSeq++
					env.asyncWaveTurn = env.loopTurn
				}
				env.recordTrace(OpTrace{
					Seq:        seq,
					Wave:       env.waveSeq,
					Capability: capability,
					StartMs:    time.Since(env.startedAt).Milliseconds(),
					DurationMs: 0,
					Status:     "error",
					Kind:       KindError,
					Error:      msg,
				})
			}
			promise, _, reject := env.VM.NewPromise()
			errVal := env.newJSHostError(KindError, capability, msg, line, nil)
			if rErr := reject(errVal); rErr != nil {
				env.setAsyncErr(rErr)
			} else if _, dErr := env.deliverFn(goja.Undefined()); dErr != nil {
				env.setAsyncErr(dErr)
			}
			return env.VM.ToValue(promise)
		}
		exported, argErr := safeExportArgs(env.VM, call.Arguments)
		if argErr != nil {
			rethrowIfInterrupted(argErr)
			promise, _, reject := env.VM.NewPromise()
			errVal := env.newJSHostError(KindBadArgs, capability, safeErrString(argErr), line, nil)
			if rErr := reject(errVal); rErr != nil {
				env.setAsyncErr(rErr)
			} else if _, dErr := env.deliverFn(goja.Undefined()); dErr != nil {
				env.setAsyncErr(dErr)
			}
			return env.VM.ToValue(promise)
		}
		target := summarizeTarget(exported)
		if env.onOpStart != nil {
			env.onOpStart(capability, target, seq)
		}

		promise, resolve, reject := env.VM.NewPromise()
		if env.vmActiveAsync == 0 || env.asyncWaveTurn != env.loopTurn {
			env.waveSeq++
			env.asyncWaveTurn = env.loopTurn
		}
		wave := env.waveSeq
		env.vmActiveAsync++
		env.pendingOps.Add(1)
		env.asyncWG.Add(1)
		start := time.Now()
		startMs := start.Sub(env.startedAt).Milliseconds()
		env.trackInFlightStart(seq, capability, target, start)

		go func() {
			defer env.asyncWG.Done()
			res, err := func() (val any, fnErr error) {
				defer func() {
					if r := recover(); r != nil {
						fnErr = fmt.Errorf("host capability panic in %s: %v", capability, safeErrString(recoveredToError(nil, r)))
					}
				}()
				return fn(env.Ctx, exported)
			}()
			dur := time.Since(start).Milliseconds()
			env.trackInFlightDone(seq)
			if env.Ctx.Err() == nil && !env.hasInFlightCapability(capability) {
				env.deadlineCtx.clearClippedNote(capability)
			}
			var jsErr func() goja.Value
			if err != nil {
				var tr OpTrace
				tr, jsErr = env.hostFailure(seq, capability, target, dur, line, err)
				tr.Wave = wave
				tr.StartMs = startMs
				env.recordTrace(tr)
			} else {
				env.recordTrace(OpTrace{Seq: seq, Wave: wave, Capability: capability, Target: target, StartMs: startMs, DurationMs: dur, Status: "ok", Bytes: approxSize(res)})
			}

			select {
			case env.loopCh <- loopAction{
				run: func() {
					defer env.pendingOps.Add(-1)
					defer func() {
						if r := recover(); r != nil {
							env.setAsyncErr(recoveredToError(env.VM, r))
						}
					}()
					// Decrement vmActiveAsync BEFORE settling the Promise so a sequential `await`
					// resuming inside resolve/deliverFn starts a fresh wave instead of joining this one.
					if env.vmActiveAsync > 0 {
						env.vmActiveAsync--
					}
					if err != nil {
						if rErr := reject(jsErr()); rErr != nil {
							env.setAsyncErr(rErr)
							return
						}
						if _, dErr := env.deliverFn(goja.Undefined()); dErr != nil {
							env.setAsyncErr(dErr)
						}
						return
					}
					val := env.toJSValue(res)
					if rErr := env.resolveHostPromise(resolve, val); rErr != nil {
						env.setAsyncErr(rErr)
						return
					}
					if _, dErr := env.deliverFn(goja.Undefined()); dErr != nil {
						env.setAsyncErr(dErr)
					}
				},
			}:
			case <-env.Ctx.Done():
				env.pendingOps.Add(-1)
			}
		}()

		return env.VM.ToValue(promise)
	}
}

func (env *ExecutionEnv) trackInFlightStart(seq int, capability, target string, startedAt time.Time) {
	env.inFlightMu.Lock()
	defer env.inFlightMu.Unlock()
	if env.inFlight == nil {
		env.inFlight = map[int]inFlightEntry{}
	}
	env.inFlight[seq] = inFlightEntry{seq: seq, capability: capability, target: target, startedAt: startedAt}
}

func (env *ExecutionEnv) trackInFlightDone(seq int) {
	env.inFlightMu.Lock()
	defer env.inFlightMu.Unlock()
	delete(env.inFlight, seq)
}

func (env *ExecutionEnv) hasInFlightCapability(capability string) bool {
	env.inFlightMu.Lock()
	defer env.inFlightMu.Unlock()
	for _, entry := range env.inFlight {
		if entry.capability == capability {
			return true
		}
	}
	return false
}

func (env *ExecutionEnv) snapshotInFlight() []string {
	env.inFlightMu.Lock()
	defer env.inFlightMu.Unlock()
	if len(env.inFlight) == 0 {
		return nil
	}
	items := make([]inFlightEntry, 0, len(env.inFlight))
	for _, v := range env.inFlight {
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seq < items[j].seq })
	now := time.Now()
	out := make([]string, len(items))
	for i, it := range items {
		label := fmt.Sprintf("#%d %s", it.seq, it.capability)
		if it.target != "" {
			label += "(" + it.target + ")"
		}
		out[i] = fmt.Sprintf("%s [running %dms]", label, now.Sub(it.startedAt).Milliseconds())
	}
	return out
}

func (env *ExecutionEnv) waitAsyncDrain(maxWait time.Duration) {
	done := make(chan struct{})
	go func() {
		env.asyncWG.Wait()
		close(done)
	}()
	t := time.NewTimer(maxWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

func (env *ExecutionEnv) toJSValue(v any) goja.Value {
	if v == nil {
		return goja.Null()
	}
	if gv, ok := v.(goja.Value); ok {
		return gv
	}
	if om, ok := v.(*OrderedMap); ok {
		val := env.orderedToJS(om)
		if env.hostObjProto != nil {
			if obj := val.ToObject(env.VM); obj != nil {
				_ = obj.SetPrototype(env.hostObjProto)
			}
		}
		return val
	}
	// Round-trip structs via JSON into clean JS objects/arrays so Object.keys, destructuring, camelCase JSON tags,
	// and exact runtime receiver type hints (`object {isDir, name, size}`) work seamlessly in TS/JS.
	switch x := v.(type) {
	case string, bool, int, int64, float64:
		return env.VM.ToValue(x)
	case []string:
		items := make([]any, len(x))
		for i, s := range x {
			items[i] = s
		}
		return env.VM.NewArray(items...)
	case []any:
		items := make([]any, len(x))
		for i, item := range x {
			items[i] = env.toJSValue(item)
		}
		return env.VM.NewArray(items...)
	case map[string]any:
		obj := env.VM.NewObject()
		if env.hostObjProto != nil {
			_ = obj.SetPrototype(env.hostObjProto)
		}
		for k, item := range x {
			_ = obj.Set(k, env.toJSValue(item))
		}
		return obj
	default:
		if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice && rv.IsNil() {
			return env.VM.NewArray()
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return env.VM.ToValue(v)
		}
		var generic any
		if err := json.Unmarshal(raw, &generic); err != nil {
			return env.VM.ToValue(v)
		}
		return env.toJSValue(generic)
	}
}

func (env *ExecutionEnv) recordTrace(t OpTrace) {
	env.tracesMu.Lock()
	defer env.tracesMu.Unlock()
	env.traces = append(env.traces, t)
}

func (env *ExecutionEnv) getTraces() []OpTrace {
	env.tracesMu.Lock()
	defer env.tracesMu.Unlock()
	cp := make([]OpTrace, len(env.traces))
	copy(cp, env.traces)
	return cp
}

func (env *ExecutionEnv) appendLog(level string, args []goja.Value) {
	env.logsMu.Lock()
	full := len(env.logs) >= MaxLogEntries || env.logBytes >= MaxLogBytes
	env.logsMu.Unlock()
	if full {
		return
	}

	// Guard against recursive console.log calls inside JS property getters / Proxy traps.
	if env.logDepth >= maxLogReentrancy {
		return
	}
	env.logDepth++
	defer func() { env.logDepth-- }()

	// Evaluate & format all arguments OUTSIDE env.logsMu.Lock() so nested console.log calls never deadlock!
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = safeFormatLogArg(env.VM, a)
	}
	line := strings.Join(parts, " ")
	if level != "" && level != "log" {
		line = "[" + level + "] " + line
	}

	env.logsMu.Lock()
	defer env.logsMu.Unlock()
	if len(env.logs) >= MaxLogEntries || env.logBytes >= MaxLogBytes {
		return
	}
	remaining := MaxLogBytes - env.logBytes
	if len(line) > remaining {
		line = output.SliceUTF8Bytes(line, remaining) + "...(truncated)"
	}
	env.logs = append(env.logs, line)
	env.logBytes += len(line) + 1
}

func (env *ExecutionEnv) getLogs() []string {
	env.logsMu.Lock()
	defer env.logsMu.Unlock()
	cp := make([]string, len(env.logs))
	copy(cp, env.logs)
	return cp
}

// Execute compiles TypeScript code, boots a fresh isolated goja VM, binds capabilities, and awaits completion.
func Execute(parentCtx context.Context, req ExecRequest, binders ...Binder) (result *ExecResult, retErr error) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			result = nil
			retErr = &ExecutionError{
				Phase:      "runtime",
				Message:    safeErrString(recoveredToError(nil, r)),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
	}()

	cr, err := compiler.Compile(req.Code, req.Payloads)
	if err != nil {
		return nil, &ExecutionError{
			Phase:      "compile",
			Message:    err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	timeoutExplicit := req.Timeout > 0
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = EffectiveDefaultTimeout()
	}
	maxTimeout := EffectiveMaxTimeout()
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	maxOps := req.MaxOps
	if maxOps <= 0 {
		maxOps = EffectiveMaxOps()
	}

	dlCtx, cancel := newExtendableDeadlineCtx(parentCtx, timeout, maxTimeout, timeoutExplicit)
	var ctx context.Context = dlCtx

	vm := goja.New()
	vm.SetMaxCallStackSize(MaxCallStackDepth)
	vm.SetFieldNameMapper(goja.TagFieldNameMapper("json", true))

	wsSet := req.Workspaces
	if wsSet == nil && strings.TrimSpace(req.Cwd) != "" {
		if w, wErr := workspace.FromPath(req.Cwd, "", workspace.AccessReadWrite, "cwd"); wErr == nil {
			wsSet = workspace.NewSet(w)
		}
	}
	env := &ExecutionEnv{
		ExecID:        fmt.Sprintf("exec:%d", sandboxExecSeq.Add(1)),
		Ctx:           ctx,
		deadlineCtx:   dlCtx,
		Cwd:           req.Cwd,
		Workspaces:    wsSet,
		VM:            vm,
		loopCh:        make(chan loopAction, 256),
		maxOps:        maxOps,
		opCounts:      map[string]int{},
		onOpStart:     req.OnOpStart,
		inFlight:      map[int]inFlightEntry{},
		asyncWaveTurn: -1,
		startedAt:     start,
		compiled:      cr,
	}
	// Crucial teardown order on exit:
	// 0) recover any unexpected panic into a clean runtime ExecutionError BEFORE cancel() mutates env.Ctx
	// 1) cancel() kills all child process trees via cmd.Cancel() & cleanupTimers() stops pending timers
	// 2) waitAsyncDrain(800ms) waits for subprocess handles to release
	// 3) cleanupFns roll back uncommitted tx.* file snapshots safely without Windows file-lock contention!
	defer func() {
		if r := recover(); r != nil {
			result = nil
			retErr = env.wrapRuntimeErr(recoveredToError(env.VM, r), cr, start)
		}
		cancel()
		env.cleanupTimers()
		env.waitAsyncDrain(800 * time.Millisecond)
		for i := len(env.cleanupFns) - 1; i >= 0; i-- {
			func(fn func()) {
				defer func() {
					if r := recover(); r != nil {
						env.AddWarning("cleanup panic: " + safeErrString(recoveredToError(env.VM, r)))
					}
				}()
				fn()
			}(env.cleanupFns[i])
		}
		if ws := env.getWarnings(); len(ws) > 0 {
			if result != nil {
				result.Warnings = ws
			}
			var ee *ExecutionError
			if errors.As(retErr, &ee) {
				ee.Warnings = ws
			}
		}
	}()

	// Watchdog goroutine interrupts infinite synchronous CPU loops in JS (`while(true){}`) immediately on deadline,
	// and re-asserts vm.Interrupt every 10ms until doneWatch closes so queued callbacks never spin after ClearInterrupt().
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			reason := "execution deadline exceeded"
			if parentCtx.Err() != nil && !errors.Is(parentCtx.Err(), context.DeadlineExceeded) {
				reason = "execution canceled"
			}
			vm.Interrupt(reason)
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-doneWatch:
					return
				case <-ticker.C:
					vm.Interrupt(reason)
				}
			}
		case <-doneWatch:
		}
	}()

	deliverVal, err := vm.RunProgram(deliverProg)
	if err != nil {
		return nil, fmt.Errorf("bootstrap deliver failed: %w", err)
	}
	deliverFn, ok := goja.AssertFunction(deliverVal)
	if !ok {
		return nil, errors.New("bootstrap deliver is not callable")
	}
	env.deliverFn = deliverFn

	makeErrVal, err := vm.RunProgram(makeErrProg)
	if err != nil {
		return nil, fmt.Errorf("bootstrap makeHostError failed: %w", err)
	}
	makeErrFn, ok := goja.AssertFunction(makeErrVal)
	if !ok {
		return nil, errors.New("bootstrap makeHostError is not callable")
	}
	env.makeErrFn = makeErrFn

	if err := installConsoleAndTimers(env); err != nil {
		return nil, err
	}
	if err := installStandardGlobals(env); err != nil {
		return nil, err
	}
	if err := installTimers(env); err != nil {
		return nil, err
	}
	if err := installProcessOS(env); err != nil {
		return nil, err
	}
	if err := installWorkspacesGlobal(env); err != nil {
		return nil, err
	}

	for _, b := range binders {
		if err := b.Bind(env); err != nil {
			return nil, fmt.Errorf("bind capability failed: %w", err)
		}
	}

	if err := installBootstrapWrappers(env); err != nil {
		return nil, err
	}

	payloadProxy, err := buildPayloadProxy(vm, req.Payloads)
	if err != nil {
		return nil, err
	}
	_ = vm.Set("π", payloadProxy)

	prog, err := goja.Compile("user_program.ts", cr.JSCode, false)
	if err != nil {
		return nil, &ExecutionError{
			Phase:      "compile",
			Message:    compiler.FormatRuntimeError(err.Error(), cr),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	fnVal, err := vm.RunProgram(prog)
	if err != nil {
		return nil, env.wrapRuntimeErr(err, cr, start)
	}
	entryFn, ok := goja.AssertFunction(fnVal)
	if !ok {
		return nil, &ExecutionError{
			Phase:      "runtime",
			Message:    "internal error: compiled wrapper did not produce an entry function",
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	retVal, err := entryFn(goja.Undefined(), payloadProxy, payloadProxy)
	if err != nil {
		return nil, env.wrapRuntimeErr(err, cr, start)
	}

	promise, ok := retVal.Export().(*goja.Promise)
	if !ok {
		hasVal := retVal != nil && !goja.IsUndefined(retVal)
		var exported any
		if hasVal {
			var expErr error
			exported, expErr = safeExportValue(vm, retVal)
			if expErr != nil {
				return nil, env.wrapRuntimeErr(expErr, cr, start)
			}
		}
		return &ExecResult{
			Value:      exported,
			HasValue:   hasVal,
			Logs:       env.getLogs(),
			Traces:     env.getTraces(),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	handleDeadlineOrCancel := func() error {
		snapInFlight := env.snapshotInFlight()
		cancel()
		env.waitAsyncDrain(800 * time.Millisecond)
		stillStuck := env.snapshotInFlight()
		culprits := stillStuck
		if len(culprits) == 0 {
			traces := env.getTraces()
			recordedErr := false
			for _, tr := range traces {
				if tr.Status == "error" {
					recordedErr = true
					break
				}
			}
			if !recordedErr {
				culprits = snapInFlight
			}
		}
		if parentCtx.Err() != nil && !errors.Is(parentCtx.Err(), context.DeadlineExceeded) {
			return &ExecutionError{
				Phase:       "canceled",
				Message:     "Canceled: execution canceled by client",
				TimedOutOps: culprits,
				Logs:        env.getLogs(),
				Traces:      env.getTraces(),
				DurationMs:  time.Since(start).Milliseconds(),
			}
		}
		effTimeout := dlCtx.effectiveTimeout(timeout)
		clipSuffix := ""
		if note := dlCtx.clippedTimeoutNote(); note != "" {
			clipSuffix = "; outer timeoutMs clipped " + note
		}
		return &ExecutionError{
			Phase:       "timeout",
			Message:     fmt.Sprintf("Timeout: program exceeded %s (timeoutMs=%d, max %d%s)", effTimeout, effTimeout.Milliseconds(), maxTimeout.Milliseconds(), clipSuffix),
			TimedOutOps: culprits,
			Logs:        env.getLogs(),
			Traces:      env.getTraces(),
			DurationMs:  time.Since(start).Milliseconds(),
		}
	}

	for promise.State() == goja.PromiseStatePending {
		if env.asyncErr != nil {
			wrappedErr := env.wrapRuntimeErr(env.asyncErr, cr, start)
			cancel()
			return nil, wrappedErr
		}
		if ctx.Err() != nil {
			return nil, handleDeadlineOrCancel()
		}
		if env.pendingOps.Load() == 0 && len(env.loopCh) == 0 {
			cancel()
			return nil, &ExecutionError{
				Phase:      "runtime",
				Message:    "DeadlockError: top-level Promise remained pending with 0 active host operations (check for unresolved new Promise())",
				Logs:       env.getLogs(),
				Traces:     env.getTraces(),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		select {
		case act := <-env.loopCh:
			env.loopTurn++
			act.run()
			if env.asyncErr != nil {
				wrappedErr := env.wrapRuntimeErr(env.asyncErr, cr, start)
				cancel()
				return nil, wrappedErr
			}
		case <-ctx.Done():
			return nil, handleDeadlineOrCancel()
		}
	}

	if env.asyncErr != nil {
		wrappedErr := env.wrapRuntimeErr(env.asyncErr, cr, start)
		cancel()
		return nil, wrappedErr
	}

	if promise.State() == goja.PromiseStateRejected {
		rej := promise.Result()
		msg := formatRejectedValue(vm, rej)
		cancel()
		env.waitAsyncDrain(800 * time.Millisecond)
		traces := env.getTraces()
		if msg == "" || msg == "[object Object]" || msg == "{}" {
			for i := len(traces) - 1; i >= 0; i-- {
				if traces[i].Status == "error" && traces[i].Error != "" {
					msg = fmt.Sprintf("%s: %s", traces[i].Capability, traces[i].Error)
					break
				}
			}
		}
		formattedMsg := compiler.FormatRuntimeError(msg, cr)
		formattedMsg = enrichUnknownMethodError(vm, formattedMsg, cr)
		formattedMsg = enrichTypeHint(vm, formattedMsg, cr)
		formattedMsg = compiler.CleanStack(formattedMsg, cr)
		return nil, &ExecutionError{
			Phase:      "runtime",
			Message:    formattedMsg,
			Logs:       env.getLogs(),
			Traces:     traces,
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	var exported any
	hasVal := false
	if res := promise.Result(); res != nil && !goja.IsUndefined(res) {
		hasVal = true
		var expErr error
		exported, expErr = safeExportValue(vm, res)
		if expErr != nil {
			return nil, env.wrapRuntimeErr(expErr, cr, start)
		}
	}
	return &ExecResult{
		Value:      exported,
		HasValue:   hasVal,
		Logs:       env.getLogs(),
		Traces:     env.getTraces(),
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

// MaxCallStackDepth bounds JS call depth (roughly Node's default ~10k frames) so runaway recursion fails in
// milliseconds with bounded memory instead of running until the exec timeout. Async functions consume about
// two frames per level, so ~4k levels of async recursion still work.
const MaxCallStackDepth = 8192

// stackOverflowMessage replaces Goja's message-less StackOverflowError with an actionable RangeError text.
// Goja treats stack overflow as uncatchable, so the hint says so explicitly.
func stackOverflowMessage(err error) string {
	loc := strings.TrimSpace(safeErrString(err))
	msg := fmt.Sprintf("RangeError: Maximum call stack size exceeded (more than %d nested calls). This is not catchable by try/catch inside the sandbox; convert deep recursion to an explicit loop/stack", MaxCallStackDepth)
	if loc != "" {
		if !strings.HasPrefix(loc, "at ") {
			loc = "at " + loc
		}
		msg += " " + loc
	}
	return msg
}

func (env *ExecutionEnv) wrapRuntimeErr(err error, cr *compiler.CompileResult, start time.Time) error {
	phase := "runtime"
	var interrupted *goja.InterruptedError
	var stackOverflow *goja.StackOverflowError
	if errors.As(err, &stackOverflow) {
		formattedMsg := compiler.CleanStack(compiler.FormatRuntimeError(stackOverflowMessage(stackOverflow), cr), cr)
		return &ExecutionError{
			Phase:       phase,
			Message:     formattedMsg,
			TimedOutOps: env.snapshotInFlight(),
			Logs:        env.getLogs(),
			Traces:      env.getTraces(),
			DurationMs:  time.Since(start).Milliseconds(),
		}
	}
	if errors.As(err, &interrupted) {
		if strings.Contains(strings.ToLower(interrupted.String()), "canceled") {
			phase = "canceled"
		} else {
			phase = "timeout"
		}
	} else if errors.Is(env.Ctx.Err(), context.Canceled) {
		phase = "canceled"
	} else if errors.Is(env.Ctx.Err(), context.DeadlineExceeded) {
		phase = "timeout"
	}
	formattedMsg := compiler.FormatRuntimeError(safeErrString(err), cr)
	if phase == "runtime" {
		formattedMsg = enrichUnknownMethodError(env.VM, formattedMsg, cr)
		formattedMsg = enrichTypeHint(env.VM, formattedMsg, cr)
	}
	formattedMsg = compiler.CleanStack(formattedMsg, cr)
	return &ExecutionError{
		Phase:       phase,
		Message:     formattedMsg,
		TimedOutOps: env.snapshotInFlight(),
		Logs:        env.getLogs(),
		Traces:      env.getTraces(),
		DurationMs:  time.Since(start).Milliseconds(),
	}
}

func installConsoleAndTimers(env *ExecutionEnv) error {
	consoleObj := env.VM.NewObject()
	for _, lvl := range []string{"log", "info", "warn", "error", "debug"} {
		level := lvl
		_ = consoleObj.Set(level, func(call goja.FunctionCall) goja.Value {
			env.appendLog(level, call.Arguments)
			return goja.Undefined()
		})
	}
	if err := env.VM.Set("console", consoleObj); err != nil {
		return err
	}
	if _, err := env.VM.RunProgram(consoleExtrasProg); err != nil {
		return err
	}
	if err := env.VM.Set("print", func(call goja.FunctionCall) goja.Value {
		env.appendLog("log", call.Arguments)
		return goja.Undefined()
	}); err != nil {
		return err
	}
	return env.VM.Set("sleep", env.wrapAsync("sleep", func(ctx context.Context, args []any) (any, error) {
		ms := 50
		if len(args) > 0 {
			switch v := args[0].(type) {
			case int64:
				ms = int(v)
			case float64:
				ms = int(v)
			case int:
				ms = v
			}
		}
		if ms < 0 {
			ms = 0
		}
		if ms > 30000 {
			ms = 30000
		}
		t := time.NewTimer(time.Duration(ms) * time.Millisecond)
		defer t.Stop()
		select {
		case <-t.C:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}))
}

func buildPayloadProxy(vm *goja.Runtime, payloads map[string]string) (goja.Value, error) {
	raw := map[string]any{}
	for k, v := range payloads {
		raw[k] = v
	}
	_ = vm.Set("__rawPayloads", raw)
	return vm.RunProgram(payloadProxyProg)
}

// newJSHostError creates a genuine JavaScript Error instance with .message, .stack, and .toJSON()
// so both uncaught rejections and `catch (e) { JSON.stringify(e) }` produce clear diagnostic strings instead of `[object Object]` or `{}`.
func (env *ExecutionEnv) newJSHostError(kind, capability, msg string, line int, data map[string]any) goja.Value {
	if env.makeErrFn != nil {
		dataVal := goja.Undefined()
		if len(data) > 0 {
			dataVal = env.toJSValue(data)
		}
		if val, err := env.makeErrFn(goja.Undefined(), env.VM.ToValue(kind), env.VM.ToValue(capability), env.VM.ToValue(msg), env.VM.ToValue(line), dataVal); err == nil {
			return val
		}
	}
	return env.VM.ToValue(kind + ": " + capability + ": " + msg)
}

func opBudgetMessage(capability string, maxOps int, counts map[string]int) string {
	type opCount struct {
		cap   string
		count int
	}
	ranked := make([]opCount, 0, len(counts))
	for c, n := range counts {
		if c == "" || n <= 0 {
			continue
		}
		ranked = append(ranked, opCount{cap: c, count: n})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].count != ranked[j].count {
			return ranked[i].count > ranked[j].count
		}
		return ranked[i].cap < ranked[j].cap
	})

	hintCap := capability
	var topSummary []string
	if len(ranked) > 0 {
		hintCap = ranked[0].cap
		for i := 0; i < len(ranked) && i < 3; i++ {
			topSummary = append(topSummary, fmt.Sprintf("%s×%d", ranked[i].cap, ranked[i].count))
		}
	}

	base := fmt.Sprintf("op budget exceeded (%d host calls", maxOps)
	if len(topSummary) > 0 {
		base += "; top ops: " + strings.Join(topSummary, ", ")
	}
	base += "); batch work (e.g. ast.outlines, sh.checks) or split the program"
	switch hintCap {
	case "fs.rm":
		return base + "; for recursive directory deletion, use built-in run_command instead of looping fs.rm"
	case "fs.stat":
		return base + "; for bulk file sizes/mtimes, use fs.stat(paths[]), search.glob(\"**/*\", { path: dir, detail: true }) or fs.list(dir, { detail: true }) in 1 call instead of looping fs.stat"
	case "fs.read":
		return base + "; for reading many files at once, use fs.cat(paths) or search.rg(...) instead of looping fs.read"
	case "fs.exists", "fs.existsSync":
		return base + "; to check many paths, use fs.stat(paths[]) (null = missing) in 1 call; for directory traversal, use fs.tree(dir, depth) or search.glob(\"**/*\", { path: dir, detail: true })"
	case "fs.list":
		return base + "; for recursive directory traversal, use fs.tree(dir, depth) or search.glob(\"**/*\", { path: dir, detail: true }) in 1 call instead of recursive fs.list loops"
	}
	return base
}

// installBootstrapWrappers adds ergonomic JS facades over raw host namespaces:
// 1. `mcp.<server>.<tool>(args)` dynamic Proxy routing to `mcp.call("server/tool", args)`
// 2. `tx.begin()` returning a first-class handle `{ id, edit, write, verify, commit, rollback }`
// 3. Common LLM method aliases (`fs.readFile` -> `fs.read`, `search.grep` -> `search.rg`, etc.) + clear `UnknownMethodError` listing valid methods!
func installBootstrapWrappers(env *ExecutionEnv) error {
	vm := env.VM
	_, err := vm.RunProgram(bootstrapWrappersProg)
	if err != nil {
		return err
	}
	if protoVal := vm.Get("__ptcHostObjProto"); protoVal != nil && !goja.IsUndefined(protoVal) && !goja.IsNull(protoVal) {
		env.hostObjProto = protoVal.ToObject(vm)
	}
	_ = vm.GlobalObject().Delete("__ptcHostObjProto")
	if stVal := vm.Get("__ptcTapState"); stVal != nil && !goja.IsUndefined(stVal) && !goja.IsNull(stVal) {
		env.tapStateObj = stVal.ToObject(vm)
	}
	_ = vm.GlobalObject().Delete("__ptcTapState")
	return nil
}

var (
	deliverProg = goja.MustCompile("deliver.js", `(function __flushMicrotasks() {})`, false)
	makeErrProg = goja.MustCompile("makeErr.js", `(function __makeHostError(name, op, msg, line, data) {
		const e = new Error(op + ": " + msg);
		Object.defineProperty(e, "name", { value: name, enumerable: true, writable: true, configurable: true });
		Object.defineProperty(e, "message", { value: e.message, enumerable: true, writable: true, configurable: true });
		Object.defineProperty(e, "op", { value: op, writable: true, configurable: true });
		if (data) e.data = data;
		Object.defineProperty(e, "stack", { value: name + ": " + e.message + (line > 0 ? "\n    at code:" + line : ""), writable: true, configurable: true });
		Object.defineProperty(e, "toJSON", { value: function () { return this.name + ": " + this.message; }, configurable: true });
		return e;
	})`, false)
	consoleExtrasProg     = goja.MustCompile("console_extras.js", consoleExtrasJS, false)
	payloadProxyProg      = goja.MustCompile("payload_proxy.js", payloadProxyJS, false)
	bootstrapWrappersProg = goja.MustCompile("wrappers.js", `(function() {
		if (typeof globalThis.mcp === "object" && globalThis.mcp !== null) {
			const baseMcp = globalThis.mcp;
			globalThis.mcp = new Proxy(baseMcp, {
				get(target, serverProp) {
					if (typeof serverProp !== "string" || serverProp in target || serverProp === "then") {
						return target[serverProp];
					}
					return new Proxy({}, {
						get(_, toolProp) {
							if (typeof toolProp !== "string" || toolProp === "then") return undefined;
							return (args) => baseMcp.call(serverProp + "/" + toolProp, args || {});
						}
					});
				}
			});
		}
		if (typeof globalThis.fs === "object" && globalThis.fs !== null && typeof globalThis.fs._bytes === "function") {
			const rawBytes = globalThis.fs._bytes;
			globalThis.fs.bytes = async (path, opts) => Buffer.from(await rawBytes(path, opts || {}), "base64");
			Object.defineProperty(globalThis.fs, "_bytes", { enumerable: false });
		}
		if (typeof globalThis.state === "object" && globalThis.state !== null && typeof globalThis.state._nsCheck === "function") {
			const rawState = globalThis.state;
			const hidden = ["_nsCheck", "_nsGet", "_nsSet", "_nsDelete", "_nsKeys", "_nsClear", "_nsPage"];
			const nsCache = Object.create(null);
			rawState.ns = (name) => {
				const norm = rawState._nsCheck(name);
				if (nsCache[norm]) return nsCache[norm];
				const handle = Object.freeze({
					namespace: norm,
					get: (key) => rawState._nsGet(norm, key),
					set: (key, val) => rawState._nsSet(norm, key, val),
					delete: (key) => rawState._nsDelete(norm, key),
					keys: () => rawState._nsKeys(norm),
					clear: () => rawState._nsClear(norm),
					page: (...args) => rawState._nsPage(norm, ...args),
				});
				nsCache[norm] = handle;
				return handle;
			};
			for (const k of hidden) {
				Object.defineProperty(rawState, k, { enumerable: false });
			}
		}
		if (typeof globalThis.tx === "object" && globalThis.tx !== null && typeof globalThis.tx._begin === "function") {
			const rawTx = globalThis.tx;
			globalThis.tx = {
				begin: async () => {
					const info = await rawTx._begin();
					const id = info.id;
					return {
						id,
						edit: (pathOrSpec, hunks, opts) => opts !== undefined ? rawTx._edit(id, pathOrSpec, hunks, opts) : rawTx._edit(id, pathOrSpec, hunks),
						replace: (path, target, replacement, opts) => rawTx._edit(id, path, Object.assign({}, opts || {}, { target, replacement })),
						replaceSymbol: (path, symbol, replacement, opts) => opts !== undefined ? rawTx._replaceSymbol(id, path, symbol, replacement, opts) : rawTx._replaceSymbol(id, path, symbol, replacement),
						insertSymbol: (path, symbol, position, replacement, opts) => rawTx._edit(id, path, Object.assign({}, opts || {}, { symbol, insert: position, replacement })),
						append: (path, content, opts) => rawTx._edit(id, path, Object.assign({}, opts || {}, { insert: "eof", replacement: content })),
						write: (path, content, opts) => rawTx._write(id, path, content, opts || {}),
						rm: (path, opts) => opts !== undefined ? rawTx._rm(id, path, opts) : rawTx._rm(id, path),
						remove: (path, opts) => opts !== undefined ? rawTx._rm(id, path, opts) : rawTx._rm(id, path),
						rename: (from, to, opts) => opts !== undefined ? rawTx._rename(id, from, to, opts) : rawTx._rename(id, from, to),
						mv: (from, to, opts) => opts !== undefined ? rawTx._rename(id, from, to, opts) : rawTx._rename(id, from, to),
						verify: (commands, opts) => rawTx._verify(id, commands, opts || {}),
						commit: () => rawTx._commit(id),
						rollback: () => rawTx._rollback(id),
						diff: () => rawTx._diff(id),
						status: () => rawTx._status(id),
					};
				}
			};
		}

		if (typeof globalThis.sh === "object" && globalThis.sh !== null && typeof globalThis.sh.exec === "function") {
			// sh.bash(cmd) / sh.pwsh(cmd) = sh.exec with that dialect.
			const rawSh = globalThis.sh;
			for (const shell of ["bash", "pwsh"]) {
				const run = (cmd, opts) => cmd !== null && typeof cmd === "object" && !Array.isArray(cmd)
					? rawSh.exec({ ...cmd, shell })
					: rawSh.exec(cmd, { ...(opts || {}), shell });
				Object.defineProperty(rawSh, shell, { value: run, enumerable: false });
			}
		}

		const aliasMap = {
			fs: { readFile: "read", writeFile: "write", readdir: "list", ls: "list", dir: "list", readMany: "cat", readFiles: "cat",
				mv: "rename", move: "rename", copy: "cp", copyFile: "cp", unlink: "rm", remove: "rm", mkdirp: "mkdir",
				readBytes: "bytes", readBinary: "bytes", readBuffer: "bytes", checksum: "hash", digest: "hash",
				existsSync: "exists", lstat: "stat" },
			search: { grep: "rg", find: "glob", files: "glob" },
			ast: { symbols: "outline", parse: "outline", readSymbol: "read", symbol: "read", getSymbol: "read" },
			edit: { edit: "apply", patch: "apply" },
			sh: { check: "checks", execFile: "run", spawn: "run" },
			state: { load: "get", store: "set", del: "delete", remove: "delete" },
		};

		const __ptcHasOwn = typeof Object.hasOwn === "function"
			? Object.hasOwn
			: (o, k) => Object.prototype.hasOwnProperty.call(o, k);

		function __ptcSampleKeys(obj, limit) {
			const ks = [];
			let more = false;
			for (const k in obj) {
				if (!__ptcHasOwn(obj, k)) continue;
				if (ks.length >= limit) {
					more = true;
					break;
				}
				ks.push(k);
			}
			ks.sort();
			return { keys: ks, more };
		}

		function __ptcDescribeReceiver(v) {
			if (v === null) return { kind: "null", label: "null" };
			if (v === undefined) return { kind: "undefined", label: "undefined" };
			const t = typeof v;
			if (t === "string" || v instanceof String) {
				const s = String(v);
				const prev = s.length > 40 ? s.slice(0, 40) + "..." : s;
				return { kind: "string", label: "string (len=" + s.length + ", " + JSON.stringify(prev) + ")" };
			}
			if (t === "number" || v instanceof Number) {
				return { kind: "number", label: "number (" + String(Number(v)) + ")" };
			}
			if (t === "boolean" || v instanceof Boolean) {
				return { kind: "boolean", label: "boolean (" + String(Boolean(v)) + ")" };
			}
			if (t === "bigint" || t === "symbol") {
				return { kind: t, label: t + " (" + String(v) + ")" };
			}
			if (t === "function") {
				return { kind: "function", label: "function" + (v.name ? " " + v.name : "") };
			}
			if (Array.isArray(v)) {
				if (v.length === 0) return { kind: "array", label: "Array (len=0)" };
				const first = v[0];
				let elem = first === null ? "null" : Array.isArray(first) ? "Array" : typeof first;
				if (elem === "object" && first) {
					const sampled = __ptcSampleKeys(first, 6);
					elem = sampled.keys.length > 0 ? "object {" + sampled.keys.join(", ") + (sampled.more ? ", ..." : "") + "}" : "object {}";
				}
				return { kind: "array", label: "Array (len=" + v.length + ", item: " + elem + ")" };
			}
			if ((typeof Promise !== "undefined" && v instanceof Promise) || (t === "object" && typeof v.then === "function")) {
				return { kind: "promise", label: "Promise" };
			}
			if (typeof Map !== "undefined" && v instanceof Map) {
				return { kind: "map", label: "Map (size=" + v.size + ")" };
			}
			if (typeof Set !== "undefined" && v instanceof Set) {
				return { kind: "set", label: "Set (size=" + v.size + ")" };
			}
			if (v instanceof RegExp) {
				return { kind: "regexp", label: "RegExp (" + String(v) + ")" };
			}
			if (v instanceof Date) {
				return { kind: "date", label: "Date" };
			}
			if (typeof Uint8Array !== "undefined" && v instanceof Uint8Array) {
				return { kind: "bytes", label: "Buffer/Uint8Array (byteLength=" + v.byteLength + ")" };
			}
			if (t === "object") {
				const sampled = __ptcSampleKeys(v, 8);
				if (sampled.keys.length === 0) return { kind: "object", label: "object {}" };
				return { kind: "object", label: "object {" + sampled.keys.join(", ") + (sampled.more ? ", ..." : "") + "}" };
			}
			return { kind: t, label: t };
		}

		let __ptcTapSeq = 0;
		let __ptcInProtoTap = false;
		const __ptcTapState = { suspendThen: false };
		globalThis.__ptcTapState = __ptcTapState;
		const __ptcLastThenSlot = { ref: null, seq: 0 };

		Object.defineProperty(globalThis, "__ptcLastMissingMethod", { value: null, writable: true, enumerable: false, configurable: true });
		Object.defineProperty(globalThis, "__ptcLastReceiverType", { value: null, writable: true, enumerable: false, configurable: true });
		Object.defineProperty(globalThis, "__ptcLastThenReceiver", { value: __ptcLastThenSlot, writable: true, enumerable: false, configurable: true });

		const __ptcProtoTap = new Proxy(Object.prototype, {
			getPrototypeOf() { return Object.prototype; },
			has(target, prop) { return Reflect.has(target, prop); },
			get(target, prop, receiver) {
				if (__ptcInProtoTap || typeof prop !== "string" || prop === "toJSON" || prop in target) {
					return Reflect.get(target, prop, receiver);
				}
				if (prop === "then") {
					if (!__ptcTapState.suspendThen) {
						__ptcLastThenSlot.ref = receiver;
						__ptcLastThenSlot.seq = ++__ptcTapSeq;
					}
					return undefined;
				}
				__ptcInProtoTap = true;
				try {
					const info = __ptcDescribeReceiver(receiver);
					globalThis.__ptcLastReceiverType = { prop, kind: info.kind, label: info.label, seq: ++__ptcTapSeq };
				} catch (_) {} finally {
					__ptcInProtoTap = false;
				}
				return undefined;
			}
		});
		for (const Ctor of [String, Number, Boolean, Array, Function, RegExp, Date, Promise, Map, Set]) {
			if (typeof Ctor === "function" && Ctor.prototype) {
				try { Object.setPrototypeOf(Ctor.prototype, __ptcProtoTap); } catch (_) {}
			}
		}
		if (typeof Uint8Array === "function" && Uint8Array.prototype) {
			const taProto = Object.getPrototypeOf(Uint8Array.prototype);
			if (taProto && taProto !== Object.prototype) {
				try { Object.setPrototypeOf(taProto, __ptcProtoTap); } catch (_) {}
			}
		}
		globalThis.__ptcHostObjProto = Object.create(__ptcProtoTap);

		for (const ns of ["fs", "search", "ast", "edit", "tx", "git", "sh", "state", "tools", "os", "workspaces"]) {
			const base = globalThis[ns];
			if (typeof base !== "object" || base === null) continue;
			const aliases = aliasMap[ns] || {};
			const validKeys = Object.keys(base).filter((k) => !k.startsWith("_")).sort();
			globalThis[ns] = new Proxy(base, {
				get(t, prop) {
					if (typeof prop !== "string" || prop === "then" || prop === "toJSON" || prop in Object.prototype) {
						return t[prop];
					}
					if (prop in t) return t[prop];
					if (prop in aliases) return t[aliases[prop]];
					globalThis.__ptcLastMissingMethod = { ns, prop, validKeys };
					return undefined;
				}
			});
		}
	})()`, false)
)

const consoleExtrasJS = `(function() {
	const c = globalThis.console;
	if (!c) return;
	const timers = new Map();
	const counts = new Map();
	c.dir = (obj) => c.log(obj);
	c.table = (data) => c.log(data);
	c.clear = () => {};
	c.assert = (cond, ...args) => { if (!cond) c.error("Assertion failed:", ...args); };
	c.time = (label = "default") => { timers.set(String(label), typeof performance !== "undefined" ? performance.now() : Date.now()); };
	c.timeLog = (label = "default", ...args) => {
		const k = String(label);
		const start = timers.get(k);
		if (start !== undefined) {
			const elapsed = (typeof performance !== "undefined" ? performance.now() : Date.now()) - start;
			c.log(k + ": " + elapsed.toFixed(2) + "ms", ...args);
		}
	};
	c.timeEnd = (label = "default") => {
		const k = String(label);
		const start = timers.get(k);
		if (start !== undefined) {
			timers.delete(k);
			const elapsed = (typeof performance !== "undefined" ? performance.now() : Date.now()) - start;
			c.log(k + ": " + elapsed.toFixed(2) + "ms");
		}
	};
	c.count = (label = "default") => {
		const k = String(label);
		const n = (counts.get(k) || 0) + 1;
		counts.set(k, n);
		c.log(k + ": " + n);
	};
	c.countReset = (label = "default") => { counts.delete(String(label)); };
	c.trace = (...args) => { c.log("Trace:", ...args); };
})()`

const payloadProxyJS = `(function() {
	const target = Object.freeze(Object.assign({}, __rawPayloads));
	delete globalThis.__rawPayloads;
	const keys = Object.keys(target);
	return new Proxy(target, {
		get(t, prop) {
			if (typeof prop === "symbol" || prop === "then" || prop === "toJSON" || prop in Object.prototype) {
				return t[prop];
			}
			if (!(prop in t)) {
				throw new Error("PayloadError: key '" + String(prop) + "' does not exist in payloads. Provided keys: " + (keys.length ? keys.join(", ") : "(none)"));
			}
			return t[prop];
		},
		has(t, prop) {
			return prop in t;
		},
		ownKeys(t) {
			return Reflect.ownKeys(t);
		},
		getOwnPropertyDescriptor(t, prop) {
			return Object.getOwnPropertyDescriptor(t, prop);
		}
	});
})()`

var (
	gojaNoMemberRegex  = regexp.MustCompile(`TypeError:\s+Object has no member '([^']+)'`)
	gojaNotFuncRegex   = regexp.MustCompile(`TypeError:\s+(?:Value is not an object:\s*undefined|Value is not a function|Property '([^']+)' of object .* is not a function|([^ \n]+) is not a function)`)
	codeStackLineRegex = regexp.MustCompile(`code:(\d+):\d+`)
)

// enrichUnknownMethodError upgrades Goja's generic TypeError on a missing PTC namespace method call
// (e.g. `sh.tree(...)` or `fs.totallyMadeUpMethod(...)`) into an actionable UnknownMethodError,
// while allowing non-throwing feature checks like `fs.search ? ... : ...` to evaluate to undefined.
func enrichUnknownMethodError(vm *goja.Runtime, formattedMsg string, cr *compiler.CompileResult) string {
	if vm == nil || !strings.Contains(formattedMsg, "TypeError:") {
		return formattedMsg
	}
	var exported any
	_ = tryJS(vm, func() {
		val := vm.Get("__ptcLastMissingMethod")
		if val != nil && !goja.IsUndefined(val) && !goja.IsNull(val) {
			exported, _ = safeExportValue(vm, val)
		}
	})
	m, ok := exported.(map[string]any)
	if !ok {
		return formattedMsg
	}
	ns, _ := m["ns"].(string)
	prop, _ := m["prop"].(string)
	if ns == "" || prop == "" {
		return formattedMsg
	}
	var validKeys []string
	switch vk := m["validKeys"].(type) {
	case []any:
		for _, item := range vk {
			if s, ok := item.(string); ok {
				validKeys = append(validKeys, s)
			}
		}
	case []string:
		validKeys = vk
	}

	matched := false
	if sub := gojaNoMemberRegex.FindStringSubmatch(formattedMsg); len(sub) >= 2 {
		matched = sub[1] == prop
	} else if sub := gojaNotFuncRegex.FindStringSubmatch(formattedMsg); len(sub) >= 1 {
		if sub[1] != "" {
			matched = sub[1] == prop
		} else if sub[2] != "" {
			matched = sub[2] == prop || strings.HasSuffix(sub[2], "."+prop)
		} else {
			matched = true
		}
	}
	if !matched {
		return formattedMsg
	}
	// Guard against unrelated TypeErrors sharing the same property name by confirming the failing line references `ns` and `prop`.
	if cr != nil && len(cr.SourceLine) > 0 {
		if loc := codeStackLineRegex.FindStringSubmatch(formattedMsg); len(loc) >= 2 {
			if lineNo, err := strconv.Atoi(loc[1]); err == nil && lineNo >= 1 && lineNo <= len(cr.SourceLine) {
				srcLine := cr.SourceLine[lineNo-1]
				if !strings.Contains(srcLine, ns) || !strings.Contains(srcLine, prop) {
					return formattedMsg
				}
			}
		}
	}
	header := fmt.Sprintf("Error: UnknownMethodError: '%s.%s' does not exist. Available methods on '%s': %s", ns, prop, ns, strings.Join(validKeys, ", "))
	if nl := strings.IndexByte(formattedMsg, '\n'); nl >= 0 {
		return header + formattedMsg[nl:]
	}
	return header
}

func formatRejectedValue(vm *goja.Runtime, rej goja.Value) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "Uncaught rejection (" + safeErrString(recoveredToError(vm, r)) + ")"
		}
	}()
	if rej == nil || goja.IsUndefined(rej) || goja.IsNull(rej) {
		return "Promise rejected with undefined"
	}
	var obj *goja.Object
	_ = tryJS(vm, func() {
		obj = rej.ToObject(vm)
	})
	if obj != nil {
		var msgStr, stackStr string
		var getterErr error
		if err := tryJS(vm, func() {
			if m := obj.Get("message"); m != nil && !goja.IsUndefined(m) && !goja.IsNull(m) {
				msgStr = strings.TrimSpace(m.String())
			}
		}); err != nil {
			getterErr = err
		}
		if err := tryJS(vm, func() {
			if s := obj.Get("stack"); s != nil && !goja.IsUndefined(s) && !goja.IsNull(s) {
				stackStr = strings.TrimSpace(s.String())
			}
		}); err != nil && getterErr == nil {
			getterErr = err
		}
		if stackStr != "" {
			if msgStr != "" && !strings.Contains(stackStr, msgStr) {
				return msgStr + "\n" + stackStr
			}
			return stackStr
		}
		if msgStr != "" {
			return msgStr
		}
		if exp, expErr := safeExportValue(vm, rej); expErr == nil {
			if b, err := json.Marshal(exp); err == nil && string(b) != "{}" && string(b) != "null" {
				return string(b)
			}
		} else if getterErr == nil {
			getterErr = expErr
		}
		if getterErr != nil {
			return "Thrown object property getter failed: " + safeErrString(getterErr)
		}
	}
	var s string
	if err := tryJS(vm, func() { s = rej.String() }); err != nil {
		return "Thrown value toString failed: " + safeErrString(err)
	}
	if s == "[object Object]" {
		if exp, expErr := safeExportValue(vm, rej); expErr == nil {
			if b, err := json.Marshal(exp); err == nil {
				return string(b)
			}
		}
	}
	return s
}

func summarizeTarget(args []any) string {
	if len(args) == 0 || args[0] == nil {
		return ""
	}
	switch v := args[0].(type) {
	case string:
		if len(v) > 80 {
			return output.SliceUTF8Bytes(v, 80) + "..."
		}
		return v
	case map[string]any:
		for _, k := range []string{"path", "pattern", "command", "query", "ref", "name"} {
			if s, ok := v[k].(string); ok && s != "" {
				if len(s) > 80 {
					return output.SliceUTF8Bytes(s, 80) + "..."
				}
				return s
			}
		}
	}
	return ""
}

var (
	noMemberRegex           = regexp.MustCompile(`Object has no member '([A-Za-z_$][\w$]*)'`)
	gojaCannotReadPropRegex = regexp.MustCompile(`TypeError:\s+Cannot read property '([^']+)' of undefined(?:\s+or null)?`)
)

var (
	stringOnlyMethods = map[string]bool{
		"endsWith": true, "startsWith": true, "split": true, "trim": true, "trimStart": true, "trimEnd": true,
		"toLowerCase": true, "toUpperCase": true, "replace": true, "replaceAll": true, "match": true, "matchAll": true,
		"padStart": true, "padEnd": true, "charAt": true, "charCodeAt": true, "codePointAt": true, "substring": true,
		"substr": true, "localeCompare": true, "normalize": true, "repeat": true, "search": true,
	}
	arrayOnlyMethods = map[string]bool{
		"map": true, "filter": true, "forEach": true, "find": true, "findIndex": true, "some": true, "every": true,
		"reduce": true, "flatMap": true, "join": true, "push": true, "sort": true, "reverse": true, "flat": true,
	}
)

func readJSStringMap(vm *goja.Runtime, name string) map[string]any {
	if vm == nil {
		return nil
	}
	var exported any
	_ = tryJS(vm, func() {
		val := vm.Get(name)
		if val != nil && !goja.IsUndefined(val) && !goja.IsNull(val) {
			exported, _ = safeExportValue(vm, val)
		}
	})
	m, _ := exported.(map[string]any)
	return m
}

// enrichTypeHint reports the exact runtime type (and keys/preview) of the receiver when a non-existent
// method is invoked (e.g. calling `.map()` on a `string` from `git.log()`, `.endsWith()` on an `{isDir, name, size}`
// object from `fs.list({ detail: true })`, `.split()` on an `Array`, `.filter()` on an un-awaited `Promise`,
// `.then()` on a sync `boolean` from `fs.exists()`, or `.stdout.trim()` on `sh.exec()`).
func readSeq(m map[string]any) int64 {
	if m == nil {
		return 0
	}
	switch v := m["seq"].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	default:
		return 0
	}
}

func formatGojaObjectKeys(obj *goja.Object, limit int) string {
	ks := obj.Keys()
	if len(ks) == 0 {
		return "object {}"
	}
	more := len(ks) > limit
	if more {
		ks = append([]string(nil), ks[:limit]...)
	} else {
		ks = append([]string(nil), ks...)
	}
	sort.Strings(ks)
	if more {
		return "object {" + strings.Join(ks, ", ") + ", ...}"
	}
	return "object {" + strings.Join(ks, ", ") + "}"
}

// describeGojaReceiver formats a raw goja.Value without executing any JS bytecode, so it remains safe
// and accurate even after cancel() has triggered vm.Interrupt().
func describeGojaReceiver(v goja.Value) string {
	if v == nil || goja.IsUndefined(v) {
		return "undefined"
	}
	if goja.IsNull(v) {
		return "null"
	}
	if obj, ok := v.(*goja.Object); ok {
		if _, isFn := goja.AssertFunction(v); isFn {
			if nameVal := obj.Get("name"); nameVal != nil && !goja.IsUndefined(nameVal) && !goja.IsNull(nameVal) {
				if name, ok := nameVal.Export().(string); ok && name != "" {
					return "function " + name
				}
			}
			return "function"
		}
		switch obj.ClassName() {
		case "String":
			s := v.String()
			prev := s
			if len(prev) > 40 {
				prev = prev[:40] + "..."
			}
			b, _ := json.Marshal(prev)
			return fmt.Sprintf("string (len=%d, %s)", len(s), string(b))
		case "Number":
			return "number (" + v.String() + ")"
		case "Boolean":
			return "boolean (" + v.String() + ")"
		case "Array":
			n := int64(0)
			if lv := obj.Get("length"); lv != nil && !goja.IsUndefined(lv) && !goja.IsNull(lv) {
				n = lv.ToInteger()
			}
			if n <= 0 {
				return "Array (len=0)"
			}
			first := obj.Get("0")
			elem := "undefined"
			if first != nil && !goja.IsUndefined(first) {
				if goja.IsNull(first) {
					elem = "null"
				} else if fObj, ok := first.(*goja.Object); ok {
					if fObj.ClassName() == "Array" {
						elem = "Array"
					} else {
						elem = formatGojaObjectKeys(fObj, 6)
					}
				} else {
					switch first.Export().(type) {
					case string:
						elem = "string"
					case bool:
						elem = "boolean"
					case int64, float64:
						elem = "number"
					default:
						elem = "object"
					}
				}
			}
			return fmt.Sprintf("Array (len=%d, item: %s)", n, elem)
		case "Promise":
			return "Promise"
		case "Map":
			if sv := obj.Get("size"); sv != nil && !goja.IsUndefined(sv) {
				return fmt.Sprintf("Map (size=%d)", sv.ToInteger())
			}
			return "Map"
		case "Set":
			if sv := obj.Get("size"); sv != nil && !goja.IsUndefined(sv) {
				return fmt.Sprintf("Set (size=%d)", sv.ToInteger())
			}
			return "Set"
		case "RegExp":
			return "RegExp (" + v.String() + ")"
		case "Date":
			return "Date"
		case "Uint8Array", "Int8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array", "Int32Array", "Uint32Array", "Float32Array", "Float64Array":
			if bv := obj.Get("byteLength"); bv != nil && !goja.IsUndefined(bv) {
				return fmt.Sprintf("Buffer/Uint8Array (byteLength=%d)", bv.ToInteger())
			}
			return "Buffer/Uint8Array"
		default:
			return formatGojaObjectKeys(obj, 8)
		}
	}
	switch x := v.Export().(type) {
	case string:
		prev := x
		if len(prev) > 40 {
			prev = prev[:40] + "..."
		}
		b, _ := json.Marshal(prev)
		return fmt.Sprintf("string (len=%d, %s)", len(x), string(b))
	case bool:
		return fmt.Sprintf("boolean (%t)", x)
	case int64, float64:
		return "number (" + v.String() + ")"
	default:
		if _, ok := v.(*goja.Symbol); ok {
			return "symbol (" + v.String() + ")"
		}
		return v.String()
	}
}

func readLastThenReceiver(vm *goja.Runtime) (label string, seq int64) {
	if vm == nil {
		return "", 0
	}
	_ = tryJS(vm, func() {
		val := vm.Get("__ptcLastThenReceiver")
		if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
			return
		}
		obj, ok := val.(*goja.Object)
		if !ok {
			return
		}
		sv := obj.Get("seq")
		if sv == nil || goja.IsUndefined(sv) || goja.IsNull(sv) {
			return
		}
		seq = sv.ToInteger()
		if seq <= 0 {
			return
		}
		label = describeGojaReceiver(obj.Get("ref"))
	})
	return label, seq
}

func enrichTypeHint(vm *goja.Runtime, formattedMsg string, cr *compiler.CompileResult) string {
	if !strings.Contains(formattedMsg, "TypeError:") || strings.Contains(formattedMsg, "UnknownMethodError:") {
		return formattedMsg
	}
	if strings.Contains(formattedMsg, "TypeError: object is not iterable") && !strings.Contains(formattedMsg, "Object.values") {
		return strings.Replace(
			formattedMsg,
			"TypeError: object is not iterable",
			"TypeError: object is not iterable (plain objects are not iterable with for..of — use Object.values(obj) or Object.entries(obj), or check Array.isArray(x))",
			1,
		)
	}

	lastRec := readJSStringMap(vm, "__ptcLastReceiverType")
	if m := gojaCannotReadPropRegex.FindStringSubmatchIndex(formattedMsg); m != nil {
		if lastRec != nil {
			childProp := formattedMsg[m[2]:m[3]]
			parentProp, _ := lastRec["prop"].(string)
			label, _ := lastRec["label"].(string)
			if parentProp != "" && label != "" && matchesChainedUndefinedAccess(formattedMsg, parentProp, childProp, cr) {
				hint := fmt.Sprintf(" ('%s' is undefined on %s; check the API's return shape)", parentProp, label)
				return formattedMsg[:m[1]] + hint + formattedMsg[m[1]:]
			}
		}
		return formattedMsg
	}

	thenLabel, thenSeq := readLastThenReceiver(vm)
	recSeq := readSeq(lastRec)

	// A newer non-`then` missing-member access (e.g. `r.bogus().then(...)`) always beats an older `.then` lookup.
	if lastRec != nil && (thenSeq == 0 || recSeq > thenSeq) {
		prop, _ := lastRec["prop"].(string)
		kind, _ := lastRec["kind"].(string)
		label, _ := lastRec["label"].(string)
		if prop != "" && label != "" && matchesReceiverErrorForProp(formattedMsg, prop, cr) {
			detail := formatReceiverTypeDetail(prop, kind, label)
			header := fmt.Sprintf("TypeError: Object has no member '%s' (%s)", prop, detail)
			if nl := strings.IndexByte(formattedMsg, '\n'); nl >= 0 {
				return header + formattedMsg[nl:]
			}
			return header
		}
	}

	const notObjUndefined = "TypeError: Value is not an object: undefined"
	if idx := strings.Index(formattedMsg, notObjUndefined); idx >= 0 && thenLabel != "" && thenSeq > recSeq && sourceLineHasThenCall(formattedMsg, cr) {
		end := idx + len(notObjUndefined)
		hint := fmt.Sprintf(" (if calling .then(): Cannot call .then() on %s — not a Promise; note: fs.exists() and state.* are synchronous)", thenLabel)
		return formattedMsg[:end] + hint + formattedMsg[end:]
	}

	if lastRec != nil {
		prop, _ := lastRec["prop"].(string)
		kind, _ := lastRec["kind"].(string)
		label, _ := lastRec["label"].(string)
		if prop != "" && label != "" && matchesReceiverErrorForProp(formattedMsg, prop, cr) {
			detail := formatReceiverTypeDetail(prop, kind, label)
			header := fmt.Sprintf("TypeError: Object has no member '%s' (%s)", prop, detail)
			if nl := strings.IndexByte(formattedMsg, '\n'); nl >= 0 {
				return header + formattedMsg[nl:]
			}
			return header
		}
	}

	m := noMemberRegex.FindStringSubmatchIndex(formattedMsg)
	if m == nil {
		return formattedMsg
	}
	name := formattedMsg[m[2]:m[3]]
	detail := formatReceiverTypeDetail(name, "plain_object", "plain object")
	hint := " (" + detail + ")"
	return formattedMsg[:m[1]] + hint + formattedMsg[m[1]:]
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

func findPropAccessSpans(line, prop string, allowBareBracket bool) [][2]int {
	if prop == "" {
		return nil
	}
	var spans [][2]int
	patterns := []struct {
		pat        string
		checkBound bool
	}{
		{"." + prop, true},
		{`["` + prop + `"]`, false},
		{`['` + prop + `']`, false},
	}
	if allowBareBracket {
		patterns = append(patterns, struct {
			pat        string
			checkBound bool
		}{"[" + prop + "]", false})
	}
	for _, p := range patterns {
		off := 0
		for {
			idx := strings.Index(line[off:], p.pat)
			if idx < 0 {
				break
			}
			start := off + idx
			end := start + len(p.pat)
			if !p.checkBound || end == len(line) || !isIdentByte(line[end]) {
				spans = append(spans, [2]int{start, end})
			}
			off = start + 1
		}
	}
	return spans
}

func lineHasOrderedPropAccess(line, parentProp, childProp string) bool {
	pSpans := findPropAccessSpans(line, parentProp, false)
	if len(pSpans) == 0 {
		return false
	}
	cSpans := findPropAccessSpans(line, childProp, true)
	for _, ps := range pSpans {
		for _, cs := range cSpans {
			if ps[1] <= cs[0] && isDirectChainGap(line[ps[1]:cs[0]]) {
				return true
			}
		}
	}
	return false
}

func isDirectChainGap(gap string) bool {
	for i := 0; i < len(gap); i++ {
		switch gap[i] {
		case ' ', '\t', '\r', '\n', '?', '!', ')':
			continue
		default:
			return false
		}
	}
	return true
}

func matchesChainedUndefinedAccess(formattedMsg, parentProp, childProp string, cr *compiler.CompileResult) bool {
	if cr == nil || len(cr.SourceLine) == 0 {
		return false
	}
	loc := codeStackLineRegex.FindStringSubmatch(formattedMsg)
	if len(loc) < 2 {
		return false
	}
	lineNo, err := strconv.Atoi(loc[1])
	if err != nil || lineNo < 1 || lineNo > len(cr.SourceLine) {
		return false
	}
	srcLine := cr.SourceLine[lineNo-1]
	if lineHasOrderedPropAccess(srcLine, parentProp, childProp) {
		return true
	}
	trimmed := strings.TrimSpace(srcLine)
	if lineNo >= 2 && (strings.HasPrefix(trimmed, ".") || strings.HasPrefix(trimmed, "?.") || strings.HasPrefix(trimmed, "[")) {
		joined := cr.SourceLine[lineNo-2] + "\n" + srcLine
		return lineHasOrderedPropAccess(joined, parentProp, childProp)
	}
	return false
}

func hasDotThenCall(line string) bool {
	off := 0
	for {
		idx := strings.Index(line[off:], ".then")
		if idx < 0 {
			return false
		}
		j := off + idx + len(".then")
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		if j < len(line) && line[j] == '(' {
			return true
		}
		off += idx + 1
	}
}

func sourceLineHasThenCall(formattedMsg string, cr *compiler.CompileResult) bool {
	if cr == nil || len(cr.SourceLine) == 0 {
		return false
	}
	loc := codeStackLineRegex.FindStringSubmatch(formattedMsg)
	if len(loc) < 2 {
		return false
	}
	lineNo, err := strconv.Atoi(loc[1])
	if err != nil || lineNo < 1 || lineNo > len(cr.SourceLine) {
		return false
	}
	if hasDotThenCall(cr.SourceLine[lineNo-1]) {
		return true
	}
	if lineNo < len(cr.SourceLine) {
		nextTrim := strings.TrimSpace(cr.SourceLine[lineNo])
		if strings.HasPrefix(nextTrim, ".then") && hasDotThenCall(nextTrim) {
			return true
		}
	}
	return false
}

func matchesReceiverErrorForProp(formattedMsg, prop string, cr *compiler.CompileResult) bool {
	matchedErr := false
	if sub := gojaNoMemberRegex.FindStringSubmatch(formattedMsg); len(sub) >= 2 {
		matchedErr = sub[1] == prop
	} else if sub := gojaNotFuncRegex.FindStringSubmatch(formattedMsg); len(sub) >= 1 {
		if sub[1] != "" {
			matchedErr = sub[1] == prop
		} else if sub[2] != "" {
			matchedErr = sub[2] == prop || strings.HasSuffix(sub[2], "."+prop)
		} else {
			matchedErr = true
		}
	}
	if !matchedErr {
		return false
	}
	if cr != nil && len(cr.SourceLine) > 0 {
		if loc := codeStackLineRegex.FindStringSubmatch(formattedMsg); len(loc) >= 2 {
			if lineNo, err := strconv.Atoi(loc[1]); err == nil && lineNo >= 1 && lineNo <= len(cr.SourceLine) {
				for idx := max(0, lineNo-2); idx <= min(len(cr.SourceLine)-1, lineNo); idx++ {
					line := cr.SourceLine[idx]
					if strings.Contains(line, "."+prop) || strings.Contains(line, `"`+prop+`"`) || strings.Contains(line, `'`+prop+`'`) {
						return true
					}
				}
				return false
			}
		}
	}
	return true
}

func formatReceiverTypeDetail(prop, kind, label string) string {
	if kind == "promise" {
		return fmt.Sprintf("actual type: %s — did you forget 'await'?", label)
	}
	switch {
	case stringOnlyMethods[prop]:
		return fmt.Sprintf("actual type: %s, expected string; check the API's return shape", label)
	case arrayOnlyMethods[prop]:
		if kind == "map" || kind == "set" {
			return fmt.Sprintf("actual type: %s, expected Array; convert with Array.from(...) first", label)
		}
		return fmt.Sprintf("actual type: %s, expected Array; check the API's return shape", label)
	default:
		return fmt.Sprintf("actual type: %s", label)
	}
}
