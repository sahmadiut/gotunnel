package exit

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

type capturedExitLog struct {
	Level slog.Level
	Msg   string
	Attrs map[string]any
}

type exitCaptureHandler struct {
	mu      sync.Mutex
	records []capturedExitLog
}

func (h *exitCaptureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *exitCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedExitLog{
		Level: r.Level,
		Msg:   r.Message,
		Attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *exitCaptureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *exitCaptureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *exitCaptureHandler) snapshot() []capturedExitLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedExitLog, len(h.records))
	copy(out, h.records)
	return out
}

func TestExitPoolLifecycleTransitionsLogging(t *testing.T) {
	h := &exitCaptureHandler{}
	logger := slog.New(h)

	pm := NewPoolManager(4, true, BackoffConfig{}, nil, nil, logger)
	pm.SetLogMeta(PoolLogMeta{
		ServerAddr: "edge.example.com:443",
		Mux:        "smux",
		TLSEngine:  "utls",
	})

	// 0 -> 1: tunnel UP
	pm.logSlotConnected(0, 1)
	// 3 -> 4: tunnel pool ready
	pm.logSlotConnected(3, 4)
	// 4 -> 3: tunnel degraded
	pm.logSlotDisconnected(2, 4, 3)
	// 1 -> 0: tunnel DOWN
	pm.logSlotDisconnected(0, 1, 0)

	recs := h.snapshot()
	if len(recs) != 4 {
		t.Fatalf("expected 4 Exit lifecycle log records, got %d", len(recs))
	}

	want := []struct {
		level slog.Level
		msg   string
	}{
		{slog.LevelInfo, "tunnel UP: connected to Edge"},
		{slog.LevelInfo, "tunnel pool ready"},
		{slog.LevelWarn, "tunnel degraded"},
		{slog.LevelWarn, "tunnel DOWN: all sessions disconnected, reconnecting"},
	}
	for i, w := range want {
		if recs[i].Level != w.level || recs[i].Msg != w.msg {
			t.Fatalf("record[%d] = (%v, %q), want (%v, %q)", i, recs[i].Level, recs[i].Msg, w.level, w.msg)
		}
	}
}

func TestExitPoolDialFailureSpamSuppression(t *testing.T) {
	h := &exitCaptureHandler{}
	logger := slog.New(h)

	dialErr := errors.New("connection refused")
	dialFn := func(_ context.Context, _ int, _ byte) (mux.MuxSession, error) {
		return nil, dialErr
	}

	pm := NewPoolManager(4, true, BackoffConfig{
		BaseDelay:  15 * time.Millisecond,
		MaxDelay:   30 * time.Millisecond,
		Multiplier: 1.2,
	}, dialFn, nil, logger)
	pm.SetLogMeta(PoolLogMeta{
		ServerAddr:          "127.0.0.1:1",
		Mux:                 "smux",
		TLSEngine:           "utls",
		DialSummaryInterval: 120 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	pm.Start(ctx)
	time.Sleep(180 * time.Millisecond)
	cancel()
	pm.Close()

	var warnCount, debugCount int
	var sawInitial, sawSummary bool
	for _, r := range h.snapshot() {
		switch r.Level {
		case slog.LevelWarn:
			warnCount++
			if r.Msg == "failed to connect to Edge; retrying with backoff" {
				sawInitial = true
			}
			if r.Msg == "still unable to reach Edge; reconnecting" {
				sawSummary = true
			}
		case slog.LevelDebug:
			debugCount++
		}
	}

	if !sawInitial {
		t.Fatalf("expected initial WARN on first dial failure")
	}
	if !sawSummary {
		t.Fatalf("expected periodic WARN summary while 0/4 sessions connected")
	}
	if warnCount > 3 {
		t.Fatalf("expected rate-limited WARN count <= 3 (initial + 1-2 summaries), got %d (debug retries=%d)", warnCount, debugCount)
	}
	if debugCount < 4 {
		t.Fatalf("expected repeated backoff retries to be logged at DEBUG, got %d", debugCount)
	}
}

func TestExitStartupAndShutdownSeparators(t *testing.T) {
	h := &exitCaptureHandler{}
	logger := slog.New(h)

	cfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Server: config.ExitServerConfig{
			Addr: "127.0.0.1:2087",
		},
		TLS: config.ExitTLSConfig{
			Engine:      config.TLSEngineUTLS,
			Fingerprint: "chrome",
			InnerSNI:    "tunnel.internal",
			OuterSNI:    "www.cloudflare.com",
		},
		Auth: config.ExitAuthConfig{Secret: "test-secret-0123456789abcdef"},
		Pool: config.ExitPoolConfig{Size: 2, Mux: config.MuxSmux},
	}
	cfg.ApplyDefaults()

	cli, err := NewClient(cfg, logger)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	cli.logStartupSummary()
	cli.Shutdown()

	recs := h.snapshot()
	if len(recs) < 4 {
		t.Fatalf("expected at least 4 log records, got %d", len(recs))
	}
	if recs[0].Msg != "=========================================" {
		t.Errorf("first startup log = %q, want separator", recs[0].Msg)
	}
	if recs[1].Msg != "GoTunnel Exit started" {
		t.Errorf("second startup log = %q, want 'GoTunnel Exit started'", recs[1].Msg)
	}
	if recs[len(recs)-2].Msg != "GoTunnel Exit stopped" {
		t.Errorf("penultimate shutdown log = %q, want 'GoTunnel Exit stopped'", recs[len(recs)-2].Msg)
	}
	if recs[len(recs)-1].Msg != "=========================================" {
		t.Errorf("last shutdown log = %q, want separator", recs[len(recs)-1].Msg)
	}
}
