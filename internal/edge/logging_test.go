package edge

import (
	"context"
	"crypto/tls"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
)

type capturedLog struct {
	Level slog.Level
	Msg   string
	Attrs map[string]any
}

type captureHandler struct {
	mu      sync.Mutex
	records []capturedLog
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedLog{
		Level: r.Level,
		Msg:   r.Message,
		Attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureHandler) snapshot() []capturedLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedLog, len(h.records))
	copy(out, h.records)
	return out
}

func TestDropSummaryReporter_AggregatesRapidDropsAndSilentOnZero(t *testing.T) {
	h := &captureHandler{}
	logger := slog.New(h)
	gq := NewGraceQueue(16, 4*time.Second)

	reporter := NewDropSummaryReporter(gq, logger, 40*time.Millisecond)

	// 1. 0 drops -> emits nothing.
	if reporter.ReportOnce() {
		t.Fatalf("expected ReportOnce() to return false when 0 drops occurred")
	}
	if got := len(h.snapshot()); got != 0 {
		t.Fatalf("expected 0 log records on zero drops, got %d", got)
	}

	// 2. Simulate 100 rapid drops (70 timed out + 30 queue full).
	gq.TimedOutTotal.Add(70)
	gq.DroppedTotal.Add(30)

	if !reporter.ReportOnce() {
		t.Fatalf("expected ReportOnce() to return true after 100 drops")
	}
	recs := h.snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected exactly 1 aggregated WARN log for 100 drops, got %d", len(recs))
	}
	if recs[0].Level != slog.LevelWarn || recs[0].Msg != "dropped inbound connections while waiting for Exit" {
		t.Fatalf("unexpected log record: %+v", recs[0])
	}
	if recs[0].Attrs["dropped_total"] != uint64(100) ||
		recs[0].Attrs["timed_out"] != uint64(70) ||
		recs[0].Attrs["queue_full"] != uint64(30) {
		t.Fatalf("unexpected drop summary attrs: %+v", recs[0].Attrs)
	}

	// 3. Subsequent interval with 0 new drops -> emits nothing.
	if reporter.ReportOnce() {
		t.Fatalf("expected ReportOnce() to return false on quiet interval")
	}
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("expected still 1 log record after quiet interval, got %d", got)
	}
}

func TestEdgeLifecycleStateTransitionsLogging(t *testing.T) {
	h := &captureHandler{}
	logger := slog.New(h)

	// DOWN -> UP (0 -> 1)
	logEdgeSessionJoined(logger, "sess-1", 0, 1, "10.0.0.2:41234", "control")
	// Additional session joined (1 -> 2)
	logEdgeSessionJoined(logger, "sess-2", 1, 2, "10.0.0.2:41235", "data")
	// Degraded (2 -> 1)
	logEdgeSessionLeft(logger, "sess-2", 2, 1)
	// DOWN (1 -> 0)
	logEdgeSessionLeft(logger, "sess-1", 1, 0)

	recs := h.snapshot()
	if len(recs) != 4 {
		t.Fatalf("expected 4 lifecycle log records, got %d", len(recs))
	}

	want := []struct {
		level slog.Level
		msg   string
	}{
		{slog.LevelInfo, "tunnel UP: Exit connected"},
		{slog.LevelInfo, "exit session joined"},
		{slog.LevelWarn, "exit session disconnected"},
		{slog.LevelWarn, "tunnel DOWN: all Exit sessions disconnected, waiting for reconnect"},
	}
	for i, w := range want {
		if recs[i].Level != w.level || recs[i].Msg != w.msg {
			t.Fatalf("record[%d] = (%v, %q), want (%v, %q)", i, recs[i].Level, recs[i].Msg, w.level, w.msg)
		}
	}
}

func TestFormatRuleSummary(t *testing.T) {
	single := config.ResolvedForwardRule{
		Name:        "p2086",
		ListenIP:    "0.0.0.0",
		ListenStart: 2086,
		ListenEnd:   2086,
		TargetHost:  "127.0.0.1",
		TargetStart: 2086,
		TargetEnd:   2086,
		ActivePorts: []uint16{2086},
	}
	if got := formatRuleSummary(single); got != "listening forward rule: p2086 (0.0.0.0:2086 -> 127.0.0.1:2086)" {
		t.Fatalf("unexpected single rule summary: %q", got)
	}

	ports := make([]uint16, 100)
	for i := range ports {
		ports[i] = uint16(20000 + i)
	}
	rangeRule := config.ResolvedForwardRule{
		Name:        "apps",
		ListenIP:    "0.0.0.0",
		ListenStart: 20000,
		ListenEnd:   20099,
		TargetHost:  "127.0.0.1",
		TargetStart: 20000,
		TargetEnd:   20099,
		ActivePorts: ports,
	}
	if got := formatRuleSummary(rangeRule); got != "listening forward rule: apps (0.0.0.0:20000-20099 -> 127.0.0.1:20000-20099, 100 ports)" {
		t.Fatalf("unexpected range rule summary: %q", got)
	}
}

func TestEdgeStartupAndShutdownSeparators(t *testing.T) {
	h := &captureHandler{}
	logger := slog.New(h)

	cfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr: "127.0.0.1:0",
			PublicHost: "127.0.0.1",
		},
		TLS: config.EdgeTLSConfig{
			CertFile: "in-memory",
			KeyFile:  "in-memory",
			InnerSNI: "tunnel.internal",
			OuterSNI: "www.cloudflare.com",
		},
		Auth: config.EdgeAuthConfig{Secret: "test-secret-0123456789abcdef"},
		Pool: config.EdgePoolConfig{Mux: config.MuxSmux},
	}
	cfg.ApplyDefaults()

	srv, err := NewServer(cfg, &tls.Config{MinVersion: tls.VersionTLS13}, logger)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.logStartupSummary("127.0.0.1:2087")
	srv.Shutdown()

	recs := h.snapshot()
	if len(recs) < 4 {
		t.Fatalf("expected at least 4 log records, got %d", len(recs))
	}
	if recs[0].Msg != "=========================================" {
		t.Errorf("first startup log = %q, want separator", recs[0].Msg)
	}
	if recs[1].Msg != "GoTunnel Edge started" {
		t.Errorf("second startup log = %q, want 'GoTunnel Edge started'", recs[1].Msg)
	}
	if recs[len(recs)-2].Msg != "GoTunnel Edge stopped" {
		t.Errorf("penultimate shutdown log = %q, want 'GoTunnel Edge stopped'", recs[len(recs)-2].Msg)
	}
	if recs[len(recs)-1].Msg != "=========================================" {
		t.Errorf("last shutdown log = %q, want separator", recs[len(recs)-1].Msg)
	}
}
