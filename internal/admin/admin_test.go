package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminServer_StatusCompactVerboseJSONAndCleanup(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "edge.sock")

	provider := func(verbose bool) StatusResponse {
		rule := RuleStatus{
			Name:          "app-range-100",
			ListenSpec:    "20000-20099",
			TargetSpec:    "127.0.0.1:20000-20099",
			PortCount:     100,
			ActiveStreams: 12,
			RXBytes:       4 * 1024 * 1024,
			TXBytes:       2 * 1024 * 1024,
		}
		if verbose {
			rule.ActivePorts = []PortStatus{
				{Port: 20001, ActiveStreams: 5, RXBytes: 2 * 1024 * 1024, TXBytes: 1024 * 1024},
				{Port: 20042, ActiveStreams: 7, RXBytes: 2 * 1024 * 1024, TXBytes: 1024 * 1024},
			}
		}
		return StatusResponse{
			Mode:          "edge",
			UptimeSeconds: 125.4,
			Version:       "v0.4.0",
			Pool: PoolStatus{
				Healthy:      8,
				Total:        8,
				Mux:          "smux",
				TLSEngine:    "stdlib",
				ControlRTTMs: 14.2,
				Reconnects:   1,
			},
			Decoy: &DecoyStatus{
				Stage1Hits:   3,
				Stage2Hits:   2,
				AuthFailures: 1,
			},
			GraceQueue: &GraceQueueStatus{
				CurrentQueued: 0,
				FlushedTotal:  5,
				TimedOutTotal: 0,
				DroppedTotal:  0,
			},
			Rules: []RuleStatus{rule},
		}
	}

	srv := NewServer(sockPath, provider)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	// Verify 0600 permissions on the Unix socket file.
	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected socket mode 0600, got %04o", perm)
	}

	cli := NewClient(sockPath)

	// 1. Compact query
	compact, err := cli.FetchStatus(context.Background(), false)
	if err != nil {
		t.Fatalf("FetchStatus(compact): %v", err)
	}
	if compact.Pool.Healthy != 8 || compact.Pool.Total != 8 {
		t.Fatalf("unexpected pool stats: %+v", compact.Pool)
	}
	if len(compact.Rules) != 1 || len(compact.Rules[0].ActivePorts) != 0 {
		t.Fatalf("expected compact response without active_ports, got %+v", compact.Rules)
	}

	var compactBuf bytes.Buffer
	FormatTable(&compactBuf, compact, false)
	compactOut := compactBuf.String()
	for _, want := range []string{
		"8/8 healthy",
		"14.2 ms",
		"stage1_hits=3",
		"flushed=5",
		"app-range-100 [20000-20099]: 100 ports | 12 active | RX 4.0 MiB / TX 2.0 MiB",
	} {
		if !strings.Contains(compactOut, want) {
			t.Fatalf("compact output missing %q:\n%s", want, compactOut)
		}
	}
	if strings.Contains(compactOut, ":20001") {
		t.Fatalf("compact output should not include per-port breakdown:\n%s", compactOut)
	}

	// 2. Verbose query
	verboseResp, err := cli.FetchStatus(context.Background(), true)
	if err != nil {
		t.Fatalf("FetchStatus(verbose): %v", err)
	}
	if len(verboseResp.Rules[0].ActivePorts) != 2 {
		t.Fatalf("expected 2 active ports in verbose response, got %d", len(verboseResp.Rules[0].ActivePorts))
	}
	var verboseBuf bytes.Buffer
	FormatTable(&verboseBuf, verboseResp, true)
	verboseOut := verboseBuf.String()
	if !strings.Contains(verboseOut, ":20001") || !strings.Contains(verboseOut, ":20042") {
		t.Fatalf("verbose output missing per-port entries:\n%s", verboseOut)
	}

	// 3. JSON formatting
	var jsonBuf bytes.Buffer
	if err := FormatJSON(&jsonBuf, verboseResp); err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var roundTrip StatusResponse
	if err := json.Unmarshal(jsonBuf.Bytes(), &roundTrip); err != nil {
		t.Fatalf("unmarshal formatted JSON: %v", err)
	}
	if roundTrip.Mode != "edge" || roundTrip.Pool.Healthy != 8 || len(roundTrip.Rules[0].ActivePorts) != 2 {
		t.Fatalf("JSON roundtrip mismatch: %+v", roundTrip)
	}

	// 4. Clean socket file removal on shutdown
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := os.Stat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected socket file to be removed on Close, stat err=%v", err)
	}
}
