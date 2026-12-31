package capabilities

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFsBatchStatCatStringAndListMtime(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(ws, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := runCaps(t, ws, `
		const st = await fs.stat(["a.txt", "missing", "d"]);
		const one = await fs.stat("a.txt");
		const [ls] = await fs.list(".", { detail: true });
		const errs = [];
		for (const f of [() => fs.cat("missing"), () => fs.cat({ x: 1 }), () => fs.cat(), () => fs.stat(Array(1001).fill("a.txt"))]) {
			try { await f(); errs.push("none"); } catch (e) { errs.push(e.name); }
		}
		return {
			keys: Object.keys(st), size: st["a.txt"].size, missing: st.missing, dir: st.d.isDir,
			same: one.mtimeMs === ls.mtimeMs && ls.mtimeMs > 0,
			text: await fs.cat("a.txt"), map: await fs.cat(["a.txt"]), errs,
		};
	`)
	m := res.Value.(map[string]any)
	if got := fmt.Sprint(m["keys"], m["size"], m["missing"], m["dir"], m["same"]); got != "[a.txt missing d] 5 <nil> true true" {
		t.Fatalf("stat: %s", got)
	}
	if m["text"] != "alpha" || fmt.Sprint(m["map"]) != "map[a.txt:alpha]" {
		t.Fatalf("cat: text=%v map=%v", m["text"], m["map"])
	}
	if got := fmt.Sprint(m["errs"]); got != "[NotFound BadArgs BadArgs BadArgs]" {
		t.Fatalf("errs = %s", got)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("a missing path is not a warning: %v", res.Warnings)
	}
}

// The second script never reaches its child_process call, so nothing runs even if the guard regresses.
func TestShRunInlineScriptLiteralsAreNotCommands(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	res := runCaps(t, t.TempDir(), `
		const ok = await sh.run("node", ["--no-warnings", "-e", "console.log('git push'.length)"]);
		let blocked = "";
		try { await sh.run("node", ["-e", "if (false) require('child_process').execSync('git push')"]); } catch (e) { blocked = e.name; }
		return [ok.stdout.trim(), blocked];
	`)
	if got := fmt.Sprint(res.Value); got != "[8 NeedsApproval]" {
		t.Fatalf("got %s", got)
	}
}

func TestInlineScriptIndex(t *testing.T) {
	for _, tc := range []struct {
		file string
		argv string
		want int
	}{
		{"python", "-I|-c|x", 2},
		{"C:/py/python.exe", "-X|utf8|-W|ignore|-c|x|arg", 5},
		{"python3.12", "-c|x", 1},
		{"python", "s.py|-c|x", -1},
		{"python", "-m|mod|-c|x", -1},
		{"python", "-c", -1},
		{"node", "--input-type=module|-e|x", 2},
		{"node", "-p|x", 1},
		{"node", "-r|./pre.js|-e|x", -1},
		{"node", "app.js|-e|x", -1},
		{"pwsh", "-c|x", -1},
		{"bash", "-c|x", -1},
	} {
		if got := inlineScriptIndex(tc.file, strings.Split(tc.argv, "|")); got != tc.want {
			t.Errorf("%s %s: got %d want %d", tc.file, tc.argv, got, tc.want)
		}
	}
}
