package audit

import (
	"strings"
	"testing"
)

func TestCanceledRunsAreNotFailures(t *testing.T) {
	s := ComputeStats([]Entry{{Status: "ok"}, {Status: "canceled", ErrorCategory: "canceled"}, {Status: "timeout", ErrorCategory: "timeout"}})
	if s.Canceled != 1 || s.HardErrors != 1 || s.SuccessRatePct != 50 {
		t.Fatalf("canceled=%d hard=%d rate=%v", s.Canceled, s.HardErrors, s.SuccessRatePct)
	}
	for _, c := range s.ErrorCategories {
		if c.Key == "canceled" {
			t.Fatal("canceled must not be listed as an uncaught failure")
		}
	}
	if out := FormatStatsSummary(s); !strings.Contains(out, "Canceled by client       : 1") {
		t.Fatalf("report misses canceled runs:\n%s", out)
	}
	if s := ComputeStats([]Entry{{Status: "canceled"}}); s.SuccessRatePct != 0 || s.HardErrors != 0 {
		t.Fatalf("only canceled runs: %+v", s)
	}
}
