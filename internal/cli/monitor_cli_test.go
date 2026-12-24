package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

func TestCLI_StatusWatch_CancelNDJSONAndUnreachable(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "watch-edge.sock")
	srv := admin.NewServer(sockPath, func(verbose bool) admin.StatusResponse {
		return admin.StatusResponse{
			InstanceName:  "watch-edge",
			Mode:          "edge",
			State:         admin.HealthStateUP,
			UptimeSeconds: 10,
			Version:       "v0.5.0",
			Pool:          admin.PoolStatus{Healthy: 4, Total: 4, Mux: "smux", ControlActive: true},
		}
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	// 1. --watch --json emits compact NDJSON lines and exits cleanly on context cancel.
	ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
	defer cancel()

	var jsonOut bytes.Buffer
	cmd := NewRootCmd()
	cmd.SetOut(&jsonOut)
	cmd.SetErr(&jsonOut)
	cmd.SetArgs([]string{"status", "-s", sockPath, "--watch", "--json", "--interval", "200ms"})
	if err := cmd.ExecuteContext(ctx); err != nil {
		t.Fatalf("status --watch --json failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(jsonOut.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least 2 NDJSON lines, got %d:\n%s", len(lines), jsonOut.String())
	}
	for i, line := range lines {
		var parsed admin.StatusResponse
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			t.Fatalf("line %d is not valid compact JSON: %v (%q)", i, err, line)
		}
		if parsed.State != admin.HealthStateUP {
			t.Fatalf("line %d state = %q, want UP", i, parsed.State)
		}
	}

	// 2. Non-TTY / NO_COLOR text watch emits zero ANSI escape codes and handles unreachable gracefully.
	_ = srv.Close()
	t.Setenv("NO_COLOR", "1")

	ctx2, cancel2 := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel2()

	var unreachOut bytes.Buffer
	cmd2 := NewRootCmd()
	cmd2.SetOut(&unreachOut)
	cmd2.SetErr(&unreachOut)
	cmd2.SetArgs([]string{"status", "-s", sockPath, "--watch", "--interval", "200ms"})
	if err := cmd2.ExecuteContext(ctx2); err != nil {
		t.Fatalf("status --watch on unreachable socket returned error: %v", err)
	}
	text := unreachOut.String()
	if strings.Contains(text, "\033[") {
		t.Fatalf("non-TTY / NO_COLOR output must not contain ANSI escapes:\n%s", text)
	}
	if !strings.Contains(text, "unreachable") {
		t.Fatalf("expected unreachable status output, got:\n%s", text)
	}
}

func TestCLI_Ping_SummaryAllSessionsTargetsAndExitCode(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "ping-edge.sock")
	var failAll atomic.Bool

	srv := admin.NewServer(sockPath, func(verbose bool) admin.StatusResponse {
		return admin.StatusResponse{Mode: "edge", State: admin.HealthStateUP}
	})
	srv.SetPingHandlers(
		func(ctx context.Context, timeout time.Duration, allSessions bool) admin.PingResponse {
			if failAll.Load() {
				return admin.PingResponse{
					OK:              false,
					HealthySessions: 0,
					TotalSessions:   2,
					Error:           "no healthy sessions",
				}
			}
			if allSessions {
				return admin.PingResponse{
					OK:              true,
					RTTMs:           11.5,
					HealthySessions: 2,
					TotalSessions:   2,
					Sessions: []admin.SessionPingResult{
						{SessionID: "edge-1", OK: true, RTTMs: 10.0},
						{SessionID: "edge-2", OK: true, RTTMs: 13.0},
					},
				}
			}
			return admin.PingResponse{
				OK:              true,
				SessionID:       "edge-1",
				RTTMs:           12.3,
				HealthySessions: 2,
				TotalSessions:   2,
			}
		},
		func(ctx context.Context, timeout time.Duration) admin.TargetCheckResponse {
			return admin.TargetCheckResponse{
				Targets: []protocol.TargetCheckResult{
					{Rule: "web", Target: "127.0.0.1:8080", Status: "ok", OK: true, RTTMs: 1.4},
					{Rule: "apps", Target: "127.0.0.1:20000", Status: "ok", OK: true, RTTMs: 2.1, RangeFirstPortOnly: true},
					{Rule: "dns", Target: "127.0.0.1:53", Status: "unsupported", OK: false, Error: "udp target check unsupported"},
				},
			}
		},
	)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Standard ping + --targets
	out, err := runCLI(t, "ping", "-s", sockPath, "-n", "2", "-i", "10ms", "--targets")
	if err != nil {
		t.Fatalf("ping failed: %v\n%s", err, out)
	}
	for _, want := range []string{"session=edge-1", "2 sent, 2 received, 0 missed", "web", "(first port only)", "UNSUPPORTED"} {
		if !strings.Contains(out, want) {
			t.Fatalf("ping output missing %q:\n%s", want, out)
		}
	}

	// 2. --all-sessions + --json
	jOut, err := runCLI(t, "ping", "-s", sockPath, "-n", "1", "--all-sessions", "--json")
	if err != nil {
		t.Fatalf("ping --all-sessions --json failed: %v\n%s", err, jOut)
	}
	var parsed PingJSONOutput
	if err := json.Unmarshal([]byte(jOut), &parsed); err != nil {
		t.Fatalf("invalid ping JSON: %v\n%s", err, jOut)
	}
	if parsed.Summary.Sent != 1 || parsed.Summary.Received != 1 || len(parsed.Probes) != 1 || len(parsed.Probes[0].Sessions) != 2 {
		t.Fatalf("unexpected ping JSON summary: %+v", parsed)
	}

	// 3. 100% failure returns non-nil error (exit code 1) and still prints summary
	failAll.Store(true)
	failOut, err := runCLI(t, "ping", "-s", sockPath, "-n", "2", "-i", "10ms")
	if err == nil {
		t.Fatalf("expected non-nil error on 100%% failed probes, got nil\n%s", failOut)
	}
	if !strings.Contains(failOut, "2 sent, 0 received, 2 missed (100.0% missed)") {
		t.Fatalf("expected summary on 100%% failure:\n%s", failOut)
	}
}
