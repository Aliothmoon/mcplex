package audit

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aliothmoon/mcplex/pkg/output"
)

const (
	// Conservative local estimate: each collapsed tool round-trip avoids ~2.5s of LLM round-trip overhead.
	estMsPerSavedTurn = 2500
	// Standard rough byte-to-token conversion for trimmed sandbox context (~4 UTF-8 bytes/token).
	estBytesPerToken = 4
)

// KVCount is a deterministic sorted key/count pair for stats JSON and tables.
type KVCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// CapFailureStat summarizes failure rates for a single host capability.
type CapFailureStat struct {
	Capability string `json:"capability"`
	Failed     int    `json:"failed"`
	Total      int    `json:"total"`
	Sample     string `json:"sample,omitempty"`
}

// StatsSummary captures both reliability metrics and local efficiency/savings estimates.
type StatsSummary struct {
	TotalRuns           int              `json:"totalRuns"`
	CleanSuccesses      int              `json:"cleanSuccesses"`
	PartialCaught       int              `json:"partialCaught"`
	HardErrors          int              `json:"hardErrors"`
	Canceled            int              `json:"canceled"` // stopped by the client; neither success nor failure
	SuccessRatePct      float64          `json:"successRatePct"`
	TotalHostOps        int              `json:"totalHostOps"`
	AvgOpsPerRun        float64          `json:"avgOpsPerRun"`
	AvgDurationMs       int64            `json:"avgDurationMs"`
	AutoSpills          int              `json:"autoSpills"`
	TurnsSaved          int              `json:"turnsSaved"`
	RawOpBytes          int64            `json:"rawOpBytes"`
	ResponseBytes       int64            `json:"responseBytes"`
	ContextBytesTrimmed int64            `json:"contextBytesTrimmed"`
	ContextReductionPct float64          `json:"contextReductionPct"`
	EstTokensSaved      int64            `json:"estTokensSaved"`
	EstTimeSavedMs      int64            `json:"estTimeSavedMs"`
	TopWorkspaces       []KVCount        `json:"topWorkspaces,omitempty"`
	ErrorCategories     []KVCount        `json:"errorCategories,omitempty"`
	CaughtCategories    []KVCount        `json:"caughtCategories,omitempty"`
	FailingCapabilities []CapFailureStat `json:"failingCapabilities,omitempty"`
	CaughtCapabilities  []CapFailureStat `json:"caughtCapabilities,omitempty"`
}

// ParseSinceDuration parses human time windows for `mcplex stats --since` (e.g. "24h", "7d", "30d", "all").
func ParseSinceDuration(spec string) (time.Duration, error) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" || s == "all" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		nStr := strings.TrimSuffix(s, "d")
		days, err := strconv.Atoi(nStr)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid --since value %q (try 24h, 7d, 30d, or all)", spec)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid --since value %q (try 24h, 7d, 30d, or all)", spec)
	}
	return d, nil
}

// FilterEntriesSince keeps entries whose parsed timestamp is >= cutoff.
func FilterEntriesSince(entries []Entry, cutoff time.Time) []Entry {
	if cutoff.IsZero() {
		return entries
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
		if err != nil {
			ts, err = time.Parse(time.RFC3339, e.Timestamp)
			if err != nil {
				continue
			}
		}
		if !ts.Before(cutoff) {
			out = append(out, e)
		}
	}
	return out
}

// ComputeStats aggregates audit entries into structured reliability and local savings metrics.
func ComputeStats(entries []Entry) StatsSummary {
	var s StatsSummary
	s.TotalRuns = len(entries)
	if s.TotalRuns == 0 {
		return s
	}

	var totalDur int64
	catCounts := map[string]int{}
	caughtCatCounts := map[string]int{}
	capFailCounts := map[string]int{}
	capCaughtCounts := map[string]int{}
	capTotalCounts := map[string]int{}
	wsCounts := map[string]int{}

	type sampleFreq struct {
		count   int
		lastSeq int
	}
	capFailSamples := map[string]map[string]*sampleFreq{}
	capCaughtSamples := map[string]map[string]*sampleFreq{}
	sampleSeq := 0
	recordSample := func(bucket map[string]map[string]*sampleFreq, capName, rawErr string) {
		rawErr = strings.TrimSpace(rawErr)
		if rawErr == "" {
			return
		}
		sample := rawErr
		if len(sample) > 90 {
			sample = output.SliceUTF8Bytes(sample, 90) + "..."
		}
		m := bucket[capName]
		if m == nil {
			m = map[string]*sampleFreq{}
			bucket[capName] = m
		}
		sampleSeq++
		if sf, ok := m[sample]; ok {
			sf.count++
			sf.lastSeq = sampleSeq
		} else {
			m[sample] = &sampleFreq{count: 1, lastSeq: sampleSeq}
		}
	}
	pickTopSample := func(bucket map[string]map[string]*sampleFreq, capName string) string {
		m := bucket[capName]
		bestMsg := ""
		bestCount := 0
		bestSeq := -1
		for msg, sf := range m {
			if sf.count > bestCount || (sf.count == bestCount && sf.lastSeq > bestSeq) {
				bestMsg = msg
				bestCount = sf.count
				bestSeq = sf.lastSeq
			}
		}
		return bestMsg
	}

	for _, e := range entries {
		s.TotalHostOps += e.HostOps
		if e.HostOps > 1 {
			s.TurnsSaved += e.HostOps - 1
		}
		totalDur += e.DurationMs
		if e.ResponseBytes > 0 {
			s.ResponseBytes += int64(e.ResponseBytes)
		}
		if e.AutoSpilled {
			s.AutoSpills++
		}
		isCaught := false
		isHardFailure := false
		switch e.Status {
		case "ok":
			s.CleanSuccesses++
		case "partial_op_error":
			s.PartialCaught++
			isCaught = true
		case "canceled":
			s.Canceled++
		default:
			s.HardErrors++
			isHardFailure = true
		}
		if e.ErrorCategory != "" {
			if isHardFailure {
				catCounts[e.ErrorCategory]++
			} else if isCaught {
				caughtCatCounts[e.ErrorCategory]++
			}
		}
		wsName := strings.TrimSpace(e.Workspace)
		if wsName == "" && strings.TrimSpace(e.Cwd) != "" {
			wsName = filepath.Base(filepath.Clean(e.Cwd))
		}
		if wsName != "" && wsName != "." {
			wsCounts[wsName]++
		}
		for _, tr := range e.Traces {
			if tr.Bytes > 0 {
				s.RawOpBytes += int64(tr.Bytes)
			}
			capTotalCounts[tr.Capability]++
			if tr.Status != "error" || isSecondaryCancelTrace(tr) {
				continue
			}
			if isHardFailure {
				capFailCounts[tr.Capability]++
				recordSample(capFailSamples, tr.Capability, tr.Error)
			} else if isCaught {
				capCaughtCounts[tr.Capability]++
				recordSample(capCaughtSamples, tr.Capability, tr.Error)
			}
		}
	}

	if finished := s.TotalRuns - s.Canceled; finished > 0 {
		s.SuccessRatePct = float64(s.CleanSuccesses+s.PartialCaught) * 100 / float64(finished)
	}
	s.AvgOpsPerRun = float64(s.TotalHostOps) / float64(s.TotalRuns)
	s.AvgDurationMs = totalDur / int64(s.TotalRuns)
	if s.RawOpBytes > s.ResponseBytes {
		s.ContextBytesTrimmed = s.RawOpBytes - s.ResponseBytes
		s.ContextReductionPct = float64(s.ContextBytesTrimmed) * 100 / float64(s.RawOpBytes)
		s.EstTokensSaved = s.ContextBytesTrimmed / estBytesPerToken
	}
	s.EstTimeSavedMs = int64(s.TurnsSaved) * estMsPerSavedTurn

	wsSorted := sortMapCounts(wsCounts)
	if len(wsSorted) > 5 {
		wsSorted = wsSorted[:5]
	}
	s.TopWorkspaces = wsSorted
	s.ErrorCategories = sortMapCounts(catCounts)
	s.CaughtCategories = sortMapCounts(caughtCatCounts)

	if len(capFailCounts) > 0 {
		failSorted := sortMapCounts(capFailCounts)
		s.FailingCapabilities = make([]CapFailureStat, 0, len(failSorted))
		for _, kv := range failSorted {
			s.FailingCapabilities = append(s.FailingCapabilities, CapFailureStat{
				Capability: kv.Key,
				Failed:     kv.Count,
				Total:      capTotalCounts[kv.Key],
				Sample:     pickTopSample(capFailSamples, kv.Key),
			})
		}
	}
	if len(capCaughtCounts) > 0 {
		caughtSorted := sortMapCounts(capCaughtCounts)
		s.CaughtCapabilities = make([]CapFailureStat, 0, len(caughtSorted))
		for _, kv := range caughtSorted {
			s.CaughtCapabilities = append(s.CaughtCapabilities, CapFailureStat{
				Capability: kv.Key,
				Failed:     kv.Count,
				Total:      capTotalCounts[kv.Key],
				Sample:     pickTopSample(capCaughtSamples, kv.Key),
			})
		}
	}
	return s
}

// FormatStatsSummary renders a human-readable report from ComputeStats.
func FormatStatsSummary(s StatsSummary) string {
	if s.TotalRuns == 0 {
		return "No PTC execution logs recorded yet.\n"
	}
	total := float64(s.TotalRuns)
	var b strings.Builder
	fmt.Fprintf(&b, "Telemetry & Error Optimization Summary (%d total runs)\n", s.TotalRuns)
	fmt.Fprintf(&b, "  - Clean successes          : %d (%.1f%%)\n", s.CleanSuccesses, float64(s.CleanSuccesses)*100/total)
	fmt.Fprintf(&b, "  - Succeeded w/ caught err  : %d (%.1f%%)\n", s.PartialCaught, float64(s.PartialCaught)*100/total)
	fmt.Fprintf(&b, "  - Uncaught failures        : %d (%.1f%%)\n", s.HardErrors, float64(s.HardErrors)*100/total)
	if s.Canceled > 0 {
		fmt.Fprintf(&b, "  - Canceled by client       : %d (%.1f%%)\n", s.Canceled, float64(s.Canceled)*100/total)
	}
	fmt.Fprintf(&b, "  - Host ops compressed      : %d ops across %d turns (%.1f ops/run)\n", s.TotalHostOps, s.TotalRuns, s.AvgOpsPerRun)
	fmt.Fprintf(&b, "  - Avg execution latency    : %dms\n", s.AvgDurationMs)
	fmt.Fprintf(&b, "  - State auto-spills (>9.6K): %d (0 disk output.txt spills)\n", s.AutoSpills)

	fmt.Fprintln(&b, "\nEfficiency & Local Savings Estimates:")
	fmt.Fprintf(&b, "  - Tool round-trips saved   : %d turns collapsed\n", s.TurnsSaved)
	if s.RawOpBytes > 0 {
		fmt.Fprintf(&b, "  - Context trimmed          : %s -> %s (%s trimmed, %.1f%% reduction)\n",
			formatByteCount64(s.RawOpBytes), formatByteCount64(s.ResponseBytes),
			formatByteCount64(s.ContextBytesTrimmed), s.ContextReductionPct)
		fmt.Fprintf(&b, "  - Est. context tokens saved: ~%s tokens (@ ~4B/tok)\n", formatIntWithCommas(s.EstTokensSaved))
	}
	if s.EstTimeSavedMs > 0 {
		fmt.Fprintf(&b, "  - Est. round-trip time saved: ~%s (@ 2.5s/turn)\n", formatDurationHuman(s.EstTimeSavedMs))
	}

	if len(s.TopWorkspaces) > 0 {
		fmt.Fprintln(&b, "\nTop Workspaces:")
		for _, kv := range s.TopWorkspaces {
			fmt.Fprintf(&b, "  - %-28s : %d runs\n", kv.Key, kv.Count)
		}
	}

	if len(s.ErrorCategories) > 0 {
		fmt.Fprintln(&b, "\nError Categories (Uncaught Failures):")
		for _, kv := range s.ErrorCategories {
			fmt.Fprintf(&b, "  - %-28s : %d\n", kv.Key, kv.Count)
		}
	}

	if len(s.CaughtCategories) > 0 {
		fmt.Fprintln(&b, "\nCaught / Recovered Probes (Non-Fatal):")
		for _, kv := range s.CaughtCategories {
			fmt.Fprintf(&b, "  - %-28s : %d\n", kv.Key, kv.Count)
		}
	}

	if len(s.FailingCapabilities) > 0 {
		fmt.Fprintln(&b, "\nFailing Host Capabilities (Uncaught):")
		for _, cf := range s.FailingCapabilities {
			fmt.Fprintf(&b, "  - %-22s : %d / %d failed (sample: %s)\n", cf.Capability, cf.Failed, cf.Total, cf.Sample)
		}
	}
	return b.String()
}

func sortMapCounts(m map[string]int) []KVCount {
	out := make([]KVCount, 0, len(m))
	for k, v := range m {
		out = append(out, KVCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func formatByteCount64(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024.0)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024.0*1024.0))
	default:
		return fmt.Sprintf("%.2fGB", float64(n)/(1024.0*1024.0*1024.0))
	}
}

func formatIntWithCommas(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var out strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		out.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if out.Len() > 0 {
			out.WriteByte(',')
		}
		out.WriteString(s[i : i+3])
	}
	if neg {
		return "-" + out.String()
	}
	return out.String()
}

func formatDurationHuman(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		mins := int(d / time.Minute)
		secs := int((d % time.Minute) / time.Second)
		return fmt.Sprintf("%dm%ds", mins, secs)
	}
	hrs := int(d / time.Hour)
	mins := int((d % time.Hour) / time.Minute)
	return fmt.Sprintf("%dh%dm", hrs, mins)
}
