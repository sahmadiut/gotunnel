package admin

// StatusResponse is the structured JSON payload served by GET /status on the local admin Unix socket.
type StatusResponse struct {
	Mode          string            `json:"mode"`
	UptimeSeconds float64           `json:"uptime_seconds"`
	Version       string            `json:"version"`
	Pool          PoolStatus        `json:"pool"`
	Decoy         *DecoyStatus      `json:"decoy,omitempty"`
	GraceQueue    *GraceQueueStatus `json:"grace_queue,omitempty"`
	Rules         []RuleStatus      `json:"rules"`
}

// PoolStatus summarizes multiplexed tunnel session pool health and transport telemetry.
type PoolStatus struct {
	Healthy      int     `json:"healthy"`
	Total        int     `json:"total"`
	Mux          string  `json:"mux"`
	TLSEngine    string  `json:"tls_engine,omitempty"`
	ControlRTTMs float64 `json:"control_rtt_ms"`
	Reconnects   uint64  `json:"reconnects"`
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
	ActivePorts   []PortStatus `json:"active_ports,omitempty"`
}

// PortStatus reports per-port telemetry for active ports within a range rule (verbose mode).
type PortStatus struct {
	Port          uint16 `json:"port"`
	ActiveStreams int64  `json:"active_streams"`
	RXBytes       int64  `json:"rx_bytes"`
	TXBytes       int64  `json:"tx_bytes"`
}
