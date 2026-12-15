package capabilities

import (
	"errors"
	"testing"

	"github.com/aliothmoon/mcplex/pkg/sandbox"
)

// A nested class and its constructor share a leaf name; the qualified names suggested by the Ambiguous
// error must each resolve to exactly one symbol.
func TestResolveSymbolNestedClassVsConstructor(t *testing.T) {
	src := `package demo;

public class NekoWidgets {
    static final class SegmentedCapsuleView {
        private int n;

        SegmentedCapsuleView(int n) {
            this.n = n;
        }

        int size() { return n; }
    }
}
`
	syms, _ := outlineFromSource("NekoWidgets.java", []byte(src))

	_, err := resolveSymbol(syms, "SegmentedCapsuleView", "NekoWidgets.java")
	var he *sandbox.HostError
	if !errors.As(err, &he) || he.Kind != sandbox.KindAmbiguous {
		t.Fatalf("bare leaf should stay Ambiguous, got %v", err)
	}

	cls, err := resolveSymbol(syms, "NekoWidgets.SegmentedCapsuleView", "NekoWidgets.java")
	if err != nil || cls.StartLine != 4 {
		t.Fatalf("expected the nested class at L4, got %+v err=%v", cls, err)
	}
	ctor, err := resolveSymbol(syms, "SegmentedCapsuleView.SegmentedCapsuleView", "NekoWidgets.java")
	if err != nil || ctor.StartLine != 7 {
		t.Fatalf("expected the constructor at L7, got %+v err=%v", ctor, err)
	}
}
