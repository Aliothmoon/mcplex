package capabilities

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aliothmoon/mcplex/pkg/policy"
	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

// TestHelperMockMCPStdioServer acts as a real stdio MCP server subprocess when GO_WANT_MOCK_MCP_SERVER=1.
// It checks capabilities.roots during initialize, sends bidirectional `ping` and `roots/list` requests back
// to the MCPBridge client, and returns both its working directory and the received roots in `tools/call`.
func TestHelperMockMCPStdioServer(t *testing.T) {
	if os.Getenv("GO_WANT_MOCK_MCP_SERVER") != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	writeLine := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = os.Stdout.Write(append(b, '\n'))
	}

	var sawRootsCap bool
	var receivedRoots []map[string]any
	var pingOK bool
	var pendingToolCallID json.RawMessage

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
		}
		if json.Unmarshal([]byte(line), &msg) != nil {
			continue
		}
		if msg.Method == "" && len(msg.ID) > 0 {
			idStr := strings.Trim(string(msg.ID), `"`)
			switch idStr {
			case "srv-ping-1":
				pingOK = true
			case "srv-roots-1":
				var rr struct {
					Roots []map[string]any `json:"roots"`
				}
				_ = json.Unmarshal(msg.Result, &rr)
				receivedRoots = rr.Roots
				if len(pendingToolCallID) > 0 {
					wd, _ := os.Getwd()
					out, _ := json.Marshal(map[string]any{
						"cwd":         filepath.ToSlash(wd),
						"sawRootsCap": sawRootsCap,
						"pingOK":      pingOK,
						"roots":       receivedRoots,
					})
					writeLine(map[string]any{
						"jsonrpc": "2.0",
						"id":      pendingToolCallID,
						"result": map[string]any{
							"content": []map[string]any{{"type": "text", "text": string(out)}},
						},
					})
					pendingToolCallID = nil
				}
			}
			continue
		}

		switch msg.Method {
		case "initialize":
			var p struct {
				Capabilities struct {
					Roots map[string]any `json:"roots"`
				} `json:"capabilities"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			sawRootsCap = p.Capabilities.Roots != nil
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"protocolVersion": "2025-03-26",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "mock-roots-srv", "version": "1.0.0"},
				},
			})
		case "notifications/initialized":
			writeLine(map[string]any{"jsonrpc": "2.0", "id": "srv-ping-1", "method": "ping"})
		case "tools/list":
			writeLine(map[string]any{
				"jsonrpc": "2.0",
				"id":      msg.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "echo_roots", "description": "Return server cwd and client roots"},
					},
				},
			})
		case "tools/call":
			pendingToolCallID = append(json.RawMessage(nil), msg.ID...)
			writeLine(map[string]any{"jsonrpc": "2.0", "id": "srv-roots-1", "method": "roots/list"})
		}
	}
	os.Exit(0)
}

func TestMCPBridgeStdioCwdAndRoots(t *testing.T) {
	root := t.TempDir()
	wsPrimary := filepath.Join(root, "primary-site")
	wsExtra := filepath.Join(root, "shared-lib")
	for _, d := range []string{wsPrimary, wsExtra} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cfgPath := filepath.Join(root, "mcp_config.json")
	cfgJSON, _ := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"mock-roots": map[string]any{
				"command": exe,
				"args":    []string{"-test.run=^TestHelperMockMCPStdioServer$"},
				"env":     map[string]string{"GO_WANT_MOCK_MCP_SERVER": "1"},
			},
		},
	})
	if err := os.WriteFile(cfgPath, cfgJSON, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	pol := policy.NewEngineWithOptions(wsPrimary, policy.Options{
		ExtraRoots: []string{wsExtra},
	})
	bridge := NewMCPBridgeWithOptions(pol, wsPrimary, MCPBridgeOptions{
		ConfigPaths:   []string{cfgPath},
		WorkspaceDirs: []string{wsPrimary, wsExtra},
	})
	defer bridge.Close()

	res, err := sandbox.Execute(context.Background(), sandbox.ExecRequest{
		Cwd:     wsPrimary,
		Timeout: 15 * time.Second,
		Code: `
const desc = await tools.describe("mock-roots:echo_roots");
const call = await tools.call("mock-roots:echo_roots", {});
return { descRef: desc.ref, data: call.data };
`,
	}, bridge)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	m := res.Value.(map[string]any)
	if m["descRef"] != "mcp.mock-roots.echo_roots" {
		t.Fatalf("unexpected descRef: %v", m["descRef"])
	}
	data := m["data"].(map[string]any)
	if data["sawRootsCap"] != true || data["pingOK"] != true {
		t.Fatalf("expected sawRootsCap=true and pingOK=true, got %#v", data)
	}

	// Verify subprocess cwd defaulted to wsPrimary (not the test binary's working directory).
	gotCwd := filepath.Clean(filepath.FromSlash(fmt.Sprint(data["cwd"])))
	wantCwd, _ := filepath.EvalSymlinks(wsPrimary)
	gotReal, _ := filepath.EvalSymlinks(gotCwd)
	if !strings.EqualFold(filepath.Clean(gotReal), filepath.Clean(wantCwd)) {
		t.Fatalf("expected stdio MCP cmd.Dir=%q, got %q", wantCwd, gotReal)
	}

	roots, _ := data["roots"].([]any)
	if len(roots) != 2 {
		t.Fatalf("expected 2 MCP roots (primary + extra), got %#v", roots)
	}
	rawRoots, _ := json.Marshal(roots)
	if !strings.Contains(string(rawRoots), "primary-site") || !strings.Contains(string(rawRoots), "shared-lib") {
		t.Fatalf("expected both primary-site and shared-lib in roots/list response, got %s", string(rawRoots))
	}
}

func TestMCPBridgeColonRefs(t *testing.T) {
	srv, tool, err := splitServerTool("chrome-devtools:list_console_messages")
	if err != nil || srv != "chrome-devtools" || tool != "list_console_messages" {
		t.Fatalf("splitServerTool colon failed: srv=%q tool=%q err=%v", srv, tool, err)
	}
	if normalizeRefLookup("chrome-devtools:list_console_messages") != normalizeRefLookup("mcp.chrome_devtools.list_console_messages")[4:] {
		t.Fatalf("normalizeRefLookup mismatch: %q", normalizeRefLookup("chrome-devtools:list_console_messages"))
	}
}

func TestEffectiveMCPCallTimeoutRespectsOuterDeadline(t *testing.T) {
	// Default without deadline -> 25s
	if d := effectiveMCPCallTimeout(context.Background(), 0, nil); d != 25*time.Second {
		t.Fatalf("default timeout = %v, want 25s", d)
	}
	// Longer explicit outer ctx deadline (e.g. exec timeoutMs=90000) -> honors ~90s instead of chopping at 25s!
	ctx90, cancel90 := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel90()
	if d := effectiveMCPCallTimeout(ctx90, 0, nil); d < 85*time.Second || d > 91*time.Second {
		t.Fatalf("expected outer 90s deadline honored, got %v", d)
	}
	// Explicit per-server timeoutSec in config is respected when no callArgs override is passed.
	if d := effectiveMCPCallTimeout(ctx90, 15, nil); d != 15*time.Second {
		t.Fatalf("explicit cfg timeoutSec=15 should stay 15s, got %v", d)
	}
	// Explicit per-call timeoutMs overrides default even without outer deadline.
	if d := effectiveMCPCallTimeout(context.Background(), 0, map[string]any{"timeoutMs": 60000}); d != 63*time.Second {
		t.Fatalf("explicit callArgs timeoutMs=60000 should give 63s, got %v", d)
	}
}
