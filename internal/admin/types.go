package admin

import "github.com/sahmadiut/gotunnel/internal/protocol"

const (
	// HealthStateUP indicates all required sessions and the control channel are healthy.
	HealthStateUP = "UP"
	// HealthStateDEGRADED indicates missing control channel or healthy sessions below minimum.
	HealthStateDEGRADED = "DEGRADED"
	// HealthStateDOWN indicates zero healthy sessions.
	HealthStateDOWN = "DOWN"
)

// StatusResponse is the structured JSON payload served by GET /status on the local admin Unix socket.
type StatusResponse struct {
	InstanceName  string            `json:"instance_name,omitempty"`
	Mode          string            `json:"mode"`
	State         string            `json:"state"`
	UptimeSeconds float64           `json:"uptime_seconds"`
	Version       string            `json:"version"`
	Pool          PoolStatus        `json:"pool"`
	Latency       LatencyStatus     `json:"latency"`
	Traffic       TrafficStatus     `json:"traffic"`
	Decoy         *DecoyStatus      `json:"decoy,omitempty"`
	GraceQueue    *GraceQueueStatus `json:"grace_queue,omitempty"`
	Sessions      []SessionStatus   `json:"sessions,omitempty"`
	Rules         []RuleStatus      `json:"rules"`
}

// PoolStatus summarizes multiplexed tunnel session pool health and transport telemetry.
type PoolStatus struct {
	Healthy       int     `json:"healthy"`
	Suspect       int     `json:"suspect"`
	Draining      int     `json:"draining,omitempty"`
	Total         int     `json:"total"`
	MinRequired   int     `json:"min_required,omitempty"`
	Mux           string  `json:"mux"`
	TLSEngine     string  `json:"tls_engine,omitempty"`
	Fingerprint   string  `json:"fingerprint,omitempty"`
	ControlActive bool    `json:"control_active"`
	ControlRTTMs  float64 `json:"control_rtt_ms"`
	Reconnects    uint64  `json:"reconnects"`
	Rotations     uint64  `json:"rotations"`
}

// LatencyStatus reports rolling control-channel RTT, jitter, and missed-heartbeat percentage.
type LatencyStatus struct {
	HasSamples bool    `json:"has_samples"`
	Samples    int     `json:"samples"`
	RTTLastMs  float64 `json:"rtt_last_ms"`
	RTTMinMs   float64 `json:"rtt_min_ms"`
	RTTAvgMs   float64 `json:"rtt_avg_ms"`
	RTTMaxMs   float64 `json:"rtt_max_ms"`
	JitterMs   float64 `json:"jitter_ms"`
	TimeoutPct float64 `json:"timeout_pct"`
}

// TrafficStatus reports aggregate live throughput (bytes/sec) and cumulative byte totals.
// On both Edge and Exit, RX (↓) is toward the end user and TX (↑) is from the end user.
type TrafficStatus struct {
	RXBytes       int64   `json:"rx_bytes"`
	TXBytes       int64   `json:"tx_bytes"`
	RXBytesPerSec float64 `json:"rx_bytes_per_sec"`
	TXBytesPerSec float64 `json:"tx_bytes_per_sec"`
}

// SessionStatus reports per-session health details when verbose=1.
type SessionStatus struct {
	ID            string  `json:"id"`
	State         string  `json:"state"` // "healthy", "suspect", "draining"
	ActiveStreams int64   `json:"active_streams"`
	AgeSec        float64 `json:"age_sec"`
	LastSeenMs    int64   `json:"last_seen_ms"`
}

// DecoyStatus reports Edge two-stage decoy routing and authentication failure counters.
type DecoyStatus struct {
	Stage1Hits   uint64 `json:"stage1_hits"`
	Stage2Hits   uint64 `json:"stage2_hits"`
	AuthFailures uint64 `json:"auth_failures"`
}

// GraceQueueStatus reports Edge GraceQueue park/flush/timeout/drop counters.
type GraceQueueStatus struct {
	CurrentQueued int64  `json:"current_queued"`
	FlushedTotal  uint64 `json:"flushed_total"`
	TimedOutTotal uint64 `json:"timed_out_total"`
	DroppedTotal  uint64 `json:"dropped_total"`
}

// RuleStatus summarizes one single-port or port-range forwarding rule.
type RuleStatus struct {
	Name          string       `json:"name"`
	ListenSpec    string       `json:"listen_spec"`
	TargetSpec    string       `json:"target_spec"`
	PortCount     int          `json:"port_count"`
	ActiveStreams int64        `json:"active_streams"`
	RXBytes       int64        `json:"rx_bytes"`
	TXBytes       int64        `json:"tx_bytes"`
	RXBytesPerSec float64      `json:"rx_bytes_per_sec"`
	TXBytesPerSec float64      `json:"tx_bytes_per_sec"`
	ActivePorts   []PortStatus `json:"active_ports,omitempty"`
}

// PortStatus reports per-port telemetry for active ports within a range rule (verbose mode).
type PortStatus struct {
	Port          uint16 `json:"port"`
	ActiveStreams int64  `json:"active_streams"`
	RXBytes       int64  `json:"rx_bytes"`
	TXBytes       int64  `json:"tx_bytes"`
}

// SessionPingResult reports the outcome of probing one specific pooled session on the data path.
type SessionPingResult struct {
	SessionID string  `json:"session_id"`
	OK        bool    `json:"ok"`
	RTTMs     float64 `json:"rtt_ms,omitempty"`
	Error     string  `json:"err,omitempty"`
}

// PingResponse is returned by GET /ping on the local admin Unix socket.
type PingResponse struct {
	OK              bool                `json:"ok"`
	Unsupported     bool                `json:"unsupported,omitempty"`
	SessionID       string              `json:"session_id,omitempty"`
	RTTMs           float64             `json:"rtt_ms"`
	HealthySessions int                 `json:"healthy_sessions"`
	TotalSessions   int                 `json:"total_sessions"`
	Error           string              `json:"err,omitempty"`
	Sessions        []SessionPingResult `json:"sessions,omitempty"`
}

// TargetCheckResponse is returned by GET /ping/targets on the local admin Unix socket.
type TargetCheckResponse struct {
	Unsupported bool                         `json:"unsupported,omitempty"`
	Error       string                       `json:"err,omitempty"`
	Targets     []protocol.TargetCheckResult `json:"targets"`
}
