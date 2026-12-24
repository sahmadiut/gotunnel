package admin

import (
	"bytes"
	"math"
	"strings"
	"testing"
	"time"
)

func TestRTTTracker_EmptySingleWrapAndMissed(t *testing.T) {
	tr := NewRTTTracker(5)

	// Empty snapshot
	empty := tr.Snapshot()
	if empty.HasSamples || empty.Samples != 0 || empty.TimeoutPct != 0 {
		t.Fatalf("unexpected empty snapshot: %+v", empty)
	}

	// Single sample
	tr.RecordSample(12.5)
	one := tr.Snapshot()
	if !one.HasSamples || one.Samples != 1 || one.RTTLastMs != 12.5 || one.RTTMinMs != 12.5 || one.RTTAvgMs != 12.5 || one.RTTMaxMs != 12.5 || one.JitterMs != 0 {
		t.Fatalf("unexpected single-sample snapshot: %+v", one)
	}

	// Multiple samples + missed heartbeat + wrap-around (>5)
	// Push: 12.5, 14.5, timeout, 20.0, 26.0, 30.0
	// Window of 5 retains: 14.5, timeout, 20.0, 26.0, 30.0
	tr.RecordSample(14.5)
	tr.RecordTimeout()
	tr.RecordSample(20.0)
	tr.RecordSample(26.0)
	tr.RecordSample(30.0)

	snap := tr.Snapshot()
	if !snap.HasSamples {
		t.Fatalf("expected HasSamples=true")
	}
	if snap.Samples != 5 {
		t.Fatalf("expected Samples=5, got %d", snap.Samples)
	}
	if snap.RTTLastMs != 30.0 || snap.RTTMinMs != 14.5 || snap.RTTMaxMs != 30.0 {
		t.Fatalf("unexpected min/max/last: %+v", snap)
	}
	wantAvg := (14.5 + 20.0 + 26.0 + 30.0) / 4.0
	if math.Abs(snap.RTTAvgMs-wantAvg) > 0.001 {
		t.Fatalf("avg = %.3f, want %.3f", snap.RTTAvgMs, wantAvg)
	}
	// Consecutive successful pairs after timeout gap: (20->26 = 6.0), (26->30 = 4.0) => jitter = 5.0
	if math.Abs(snap.JitterMs-5.0) > 0.001 {
		t.Fatalf("jitter = %.3f, want 5.0", snap.JitterMs)
	}
	// 1 timeout out of 5 entries = 20%
	if math.Abs(snap.TimeoutPct-20.0) > 0.001 {
		t.Fatalf("timeout_pct = %.3f, want 20.0", snap.TimeoutPct)
	}
}

func TestRateSampler_LiveDeltasAndFormatters(t *testing.T) {
	rxA, txA := int64(1000), int64(500)
	sampler := NewRateSampler(func() []RuleByteTotals {
		return []RuleByteTotals{
			{Name: "web", RXBytes: rxA, TXBytes: txA},
		}
	}, time.Second)

	t0 := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	sampler.SampleAt(t0)

	// Advance 2 seconds with +2000 RX and +1000 TX => 1000 B/s RX, 500 B/s TX
	rxA += 2000
	txA += 1000
	sampler.SampleAt(t0.Add(2 * time.Second))

	snap := sampler.Snapshot()
	if math.Abs(snap.TotalRXBytesPerSec-1000.0) > 0.01 || math.Abs(snap.TotalTXBytesPerSec-500.0) > 0.01 {
		t.Fatalf("unexpected total rates: %+v", snap)
	}
	ruleRates := snap.PerRule["web"]
	if math.Abs(ruleRates[0]-1000.0) > 0.01 || math.Abs(ruleRates[1]-500.0) > 0.01 {
		t.Fatalf("unexpected per-rule rates: %+v", ruleRates)
	}

	// FormatBitrate (bytes/sec -> bits/sec)
	if got := FormatBitrate(0); got != "0 bps" {
		t.Fatalf("FormatBitrate(0) = %q", got)
	}
	if got := FormatBitrate(125); got != "1.0 Kbps" { // 125 B/s = 1000 bps
		t.Fatalf("FormatBitrate(125) = %q, want 1.0 Kbps", got)
	}
	if got := FormatBitrate(125_000); got != "1.00 Mbps" { // 125 KB/s = 1 Mbps
		t.Fatalf("FormatBitrate(125000) = %q, want 1.00 Mbps", got)
	}
	if got := FormatBitrate(125_000_000); got != "1.00 Gbps" {
		t.Fatalf("FormatBitrate(125000000) = %q, want 1.00 Gbps", got)
	}

	// ClampProbeTimeout bounds [200ms, 10s]
	if got := ClampProbeTimeout(50*time.Millisecond, 3*time.Second); got != 200*time.Millisecond {
		t.Fatalf("clamp low = %v, want 200ms", got)
	}
	if got := ClampProbeTimeout(30*time.Second, 3*time.Second); got != 10*time.Second {
		t.Fatalf("clamp high = %v, want 10s", got)
	}
	if got := ClampProbeTimeout(0, 2*time.Second); got != 2*time.Second {
		t.Fatalf("clamp default = %v, want 2s", got)
	}
}

func TestHealthTracker_HysteresisAndImmediateDown(t *testing.T) {
	ht := NewHealthTracker(5 * time.Second)
	t0 := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

	// Initial state is UP when healthy >= minRequired and control active
	if got := ht.Evaluate(t0, 4, 4, true); got != HealthStateUP {
		t.Fatalf("initial state = %q, want UP", got)
	}

	// Transient degradation for 3s stays UP due to 5s hysteresis
	if got := ht.Evaluate(t0.Add(1*time.Second), 3, 4, true); got != HealthStateUP {
		t.Fatalf("at +1s degraded = %q, want UP (hysteresis)", got)
	}
	if got := ht.Evaluate(t0.Add(4*time.Second), 3, 4, true); got != HealthStateUP {
		t.Fatalf("at +4s degraded = %q, want UP (hysteresis)", got)
	}

	// Sustained degradation for >= 5s transitions to DEGRADED
	if got := ht.Evaluate(t0.Add(6*time.Second), 3, 4, true); got != HealthStateDEGRADED {
		t.Fatalf("at +6s degraded = %q, want DEGRADED", got)
	}

	// Zero healthy sessions transitions to DOWN immediately (no hysteresis delay)
	if got := ht.Evaluate(t0.Add(6*time.Second+10*time.Millisecond), 0, 4, true); got != HealthStateDOWN {
		t.Fatalf("zero healthy = %q, want immediate DOWN", got)
	}

	// Recovery from DOWN to UP requires 5s sustained healthy
	if got := ht.Evaluate(t0.Add(7*time.Second), 4, 4, true); got != HealthStateDOWN {
		t.Fatalf("recovery +0s = %q, want DOWN (hysteresis)", got)
	}
	if got := ht.Evaluate(t0.Add(12*time.Second), 4, 4, true); got != HealthStateUP {
		t.Fatalf("recovery +5s = %q, want UP", got)
	}
}

func TestFormatDashboard_CompactVerboseNoColorAndUnknowns(t *testing.T) {
	st := &StatusResponse{
		InstanceName:  "edge-2087",
		Mode:          "edge",
		State:         HealthStateDEGRADED,
		UptimeSeconds: 3665,
		Version:       "v0.5.0",
		Pool: PoolStatus{
			Healthy:       3,
			Suspect:       1,
			Draining:      1,
			Total:         4,
			MinRequired:   4,
			Mux:           "smux",
			TLSEngine:     "utls",
			Fingerprint:   "chrome",
			ControlActive: true,
			Reconnects:    2,
			Rotations:     1,
		},
		Latency: LatencyStatus{
			HasSamples: false, // should render "-"
		},
		Traffic: TrafficStatus{
			RXBytes:       1024 * 1024,
			TXBytes:       512 * 1024,
			RXBytesPerSec: 125_000, // 1.0 Mbps
			TXBytesPerSec: 62_500,  // 500.0 Kbps
		},
		Sessions: []SessionStatus{
			{ID: "edge-1", State: "healthy", ActiveStreams: 4, AgeSec: 120, LastSeenMs: 250},
			{ID: "edge-2", State: "suspect", ActiveStreams: 1, AgeSec: 300, LastSeenMs: 12000},
		},
		Rules: []RuleStatus{
			{
				Name:          "https",
				ListenSpec:    "443",
				TargetSpec:    "127.0.0.1:8443",
				PortCount:     1,
				ActiveStreams: 5,
				RXBytes:       1024 * 1024,
				TXBytes:       512 * 1024,
				RXBytesPerSec: 125_000,
				TXBytesPerSec: 62_500,
			},
		},
	}

	// Non-color / NO_COLOR mode must have zero ANSI escapes and render "-" for unknown RTT
	var plainBuf bytes.Buffer
	FormatDashboard(&plainBuf, st, RenderOptions{Verbose: false, Color: false})
	plain := plainBuf.String()
	if strings.Contains(plain, "\033[") {
		t.Fatalf("plain dashboard must not contain ANSI escape codes:\n%s", plain)
	}
	for _, want := range []string{"DEGRADED", "3/4 healthy", "1 suspect", "1.00 Mbps", "500.0 Kbps", "-/-/-/-"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("plain dashboard missing %q:\n%s", want, plain)
		}
	}
	if strings.Contains(plain, "edge-1") {
		t.Fatalf("compact dashboard should not include per-session table:\n%s", plain)
	}

	// Verbose + color mode includes ANSI escapes and per-session table
	var colorBuf bytes.Buffer
	FormatDashboard(&colorBuf, st, RenderOptions{Verbose: true, Color: true})
	colored := colorBuf.String()
	if !strings.Contains(colored, "\033[") {
		t.Fatalf("color dashboard should contain ANSI escape codes")
	}
	if !strings.Contains(colored, "edge-1") || !strings.Contains(colored, "edge-2") {
		t.Fatalf("verbose dashboard missing session rows:\n%s", colored)
	}
}
