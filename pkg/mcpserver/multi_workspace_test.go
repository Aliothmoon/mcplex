package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ptcruntime "github.com/aliothmoon/mcplex/pkg/runtime"
	"github.com/aliothmoon/mcplex/pkg/workspace"
)

func pathToFileURI(p string) string {
	slash := filepath.ToSlash(filepath.Clean(p))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{Scheme: "file", Path: slash}).String()
}

func TestMultiWorkspaceInitializeWorkspaceFoldersAndTools(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "repo-a")
	dirB := filepath.Join(root, "repo-b")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}
	_ = os.WriteFile(filepath.Join(dirA, "a.txt"), []byte("hello-from-a\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dirB, "b.txt"), []byte("hello-from-b\n"), 0o644)

	eng := ptcruntime.NewEngineWithOptions(ptcruntime.EngineOptions{
		DataDir:    filepath.Join(root, "data"),
		DefaultCwd: dirA,
	})
	defer eng.Close()
	srv := NewServerWithOptions(eng, ServerOptions{Tools: ToolSet{Read: true}})

	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"workspaceFolders": []map[string]any{
				{"uri": pathToFileURI(dirA), "name": "alpha"},
				{"uri": pathToFileURI(dirB), "name": "beta"},
			},
		},
	}
	execReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "exec",
			"arguments": map[string]any{
				"workspace": "beta",
				"code":      `return { primary: workspaces.primary, a: (await fs.read("a.txt", { workspace: "alpha" })).trim(), b: (await fs.read("b.txt")).trim() };`,
			},
		},
	}
	readReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "read",
			"arguments": map[string]any{
				"path":      "b.txt",
				"workspace": "beta",
			},
		},
	}

	var inBuf bytes.Buffer
	for _, req := range []any{initReq, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, execReq, readReq} {
		b, _ := json.Marshal(req)
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}

	var outBuf bytes.Buffer
	if err := srv.Serve(context.Background(), &inBuf, &outBuf); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 responses, got %d:\n%s", len(lines), outBuf.String())
	}

	byID := map[int]string{}
	for _, line := range lines {
		var hdr struct {
			ID int `json:"id"`
		}
		if err := json.Unmarshal([]byte(line), &hdr); err != nil {
			t.Fatalf("unmarshal hdr: %v (%s)", err, line)
		}
		byID[hdr.ID] = line
	}
	var initResp struct {
		Result struct {
			Instructions string `json:"instructions"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(byID[1]), &initResp); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}
	if !strings.Contains(initResp.Result.Instructions, "alpha") || !strings.Contains(initResp.Result.Instructions, "beta") {
		t.Fatalf("expected multi-workspace summary in instructions, got:\n%s (raw=%s)", initResp.Result.Instructions, byID[1])
	}
	var execResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(byID[2]), &execResp); err != nil {
		t.Fatalf("unmarshal exec: %v", err)
	}
	execText := ""
	if len(execResp.Result.Content) > 0 {
		execText = execResp.Result.Content[0].Text
	}
	if execResp.Result.IsError || !strings.Contains(execText, `"primary": "beta"`) || !strings.Contains(execText, `"a": "hello-from-a"`) || !strings.Contains(execText, `"b": "hello-from-b"`) {
		t.Fatalf("unexpected exec response (isError=%v):\n%s", execResp.Result.IsError, execText)
	}
	if !strings.Contains(byID[3], "hello-from-b") {
		t.Fatalf("unexpected read response:\n%s", byID[3])
	}
}

func TestMultiWorkspaceStdioBidirectionalRootsAndListChanged(t *testing.T) {
	root := t.TempDir()
	dirA := filepath.Join(root, "ws-a")
	dirB := filepath.Join(root, "ws-b")
	dirC := filepath.Join(root, "ws-c")
	for _, d := range []string{dirA, dirB, dirC} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
	}

	wsA, _ := workspace.FromPath(dirA, "alpha", workspace.AccessReadWrite, "cli")
	eng := ptcruntime.NewEngineWithOptions(ptcruntime.EngineOptions{
		DataDir:    filepath.Join(root, "data"),
		DefaultCwd: dirA,
		Workspaces: []workspace.Workspace{wsA},
	})
	defer eng.Close()
	srv := NewServer(eng)

	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, c2sR, s2cW)
	}()

	send := func(msg any) {
		t.Helper()
		b, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := c2sW.Write(append(b, '\n')); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	scanner := bufio.NewScanner(s2cR)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	readMsg := func() map[string]any {
		t.Helper()
		if !scanner.Scan() {
			t.Fatalf("unexpected EOF reading server message (err=%v)", scanner.Err())
		}
		var m map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			t.Fatalf("unmarshal server msg: %v (%s)", err, scanner.Text())
		}
		return m
	}

	// 1) Initialize advertising client capabilities.roots
	send(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities": map[string]any{
				"roots": map[string]any{"listChanged": true},
			},
		},
	})
	initMsg := readMsg()
	if initMsg["id"] != float64(1) {
		t.Fatalf("expected init response id=1, got %#v", initMsg)
	}

	// 2) Send notifications/initialized -> server MUST send roots/list request
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	rootsReq := readMsg()
	if rootsReq["method"] != "roots/list" {
		t.Fatalf("expected server roots/list request after initialized, got %#v", rootsReq)
	}
	send(map[string]any{
		"jsonrpc": "2.0",
		"id":      rootsReq["id"],
		"result": map[string]any{
			"roots": []map[string]any{
				{"uri": pathToFileURI(dirA), "name": "alpha"},
				{"uri": pathToFileURI(dirB), "name": "beta"},
			},
		},
	})

	// Wait briefly for server goroutine to apply session workspaces, then call exec.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ws := eng.SessionWorkspaces(""); ws != nil && ws.Len() == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	send(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "exec",
			"arguments": map[string]any{"code": `return workspaces.list().map(w => w.name);`},
		},
	})
	exec1 := readMsg()
	raw1, _ := json.Marshal(exec1)
	if !strings.Contains(string(raw1), "alpha") || !strings.Contains(string(raw1), "beta") {
		t.Fatalf("expected alpha & beta from roots/list, got: %s", string(raw1))
	}

	// 3) Send notifications/roots/list_changed -> server re-queries roots/list and adds gamma!
	send(map[string]any{"jsonrpc": "2.0", "method": "notifications/roots/list_changed"})
	rootsReq2 := readMsg()
	if rootsReq2["method"] != "roots/list" {
		t.Fatalf("expected second roots/list request after list_changed, got %#v", rootsReq2)
	}
	send(map[string]any{
		"jsonrpc": "2.0",
		"id":      rootsReq2["id"],
		"result": map[string]any{
			"roots": []map[string]any{
				{"uri": pathToFileURI(dirA), "name": "alpha"},
				{"uri": pathToFileURI(dirB), "name": "beta"},
				{"uri": pathToFileURI(dirC), "name": "gamma"},
			},
		},
	})
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ws := eng.SessionWorkspaces(""); ws != nil && ws.Len() == 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	send(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "exec",
			"arguments": map[string]any{"code": `return workspaces.list().map(w => w.name);`},
		},
	})
	exec2 := readMsg()
	raw2, _ := json.Marshal(exec2)
	if !strings.Contains(string(raw2), "gamma") {
		t.Fatalf("expected gamma after roots/list_changed, got: %s", string(raw2))
	}

	_ = c2sW.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve exited with error: %v", err)
	}
}
