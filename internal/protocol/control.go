package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const (
	// MaxControlPayloadSize caps control frame payloads at 1 MiB to prevent memory DoS.
	MaxControlPayloadSize = 1 << 20

	MsgPortSync       byte = 0x01
	MsgPortSyncAck    byte = 0x02
	MsgHeartbeat      byte = 0x03
	MsgHeartbeatAck   byte = 0x04
	MsgPoolStats      byte = 0x05
	MsgDrain          byte = 0x06
	MsgTargetCheck    byte = 0x07
	MsgTargetCheckAck byte = 0x08

	// CapDataEcho advertises support for data-path echo probe streams (FlagEchoProbe).
	CapDataEcho = "data_echo"
	// CapTargetCheck advertises support for MsgTargetCheck / MsgTargetCheckAck.
	CapTargetCheck = "target_check"
)

// DefaultCapabilities returns the capability list advertised by this binary.
func DefaultCapabilities() []string {
	return []string{CapDataEcho, CapTargetCheck}
}

// HasCapability reports whether caps contains target.
func HasCapability(caps []string, target string) bool {
	for _, c := range caps {
		if c == target {
			return true
		}
	}
	return false
}

// RuleDescriptor is the compact wire representation of a single-port or port-range rule.
// A 100-port range is transmitted as a single RuleDescriptor.
type RuleDescriptor struct {
	RuleID          uint16 `json:"rule_id"`
	Name            string `json:"name"`
	Protocol        string `json:"protocol,omitempty"` // "tcp" (default/empty) or "udp"
	ListenStart     uint16 `json:"listen_start"`
	ListenEnd       uint16 `json:"listen_end"`
	TargetHost      string `json:"target_host"`
	TargetStart     uint16 `json:"target_start"`
	TargetEnd       uint16 `json:"target_end"`
	ProxyProtocolV2 bool   `json:"proxy_protocol_v2,omitempty"`
}

// PortSyncPayload is sent by Edge -> Exit to synchronize forwarding rules and advertise capabilities.
type PortSyncPayload struct {
	Version      uint64           `json:"version"`
	Rules        []RuleDescriptor `json:"rules"`
	Capabilities []string         `json:"capabilities,omitempty"`
}

// PortSyncAckPayload is sent by Exit -> Edge to acknowledge rule synchronization and advertise capabilities.
type PortSyncAckPayload struct {
	Version      uint64   `json:"version"`
	RuleCount    int      `json:"rule_count"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// HeartbeatPayload is sent periodically for liveness and RTT measurement.
type HeartbeatPayload struct {
	Seq     uint64 `json:"seq"`
	ProbeID uint64 `json:"probe_id,omitempty"`
	SentAt  int64  `json:"sent_at_ns"`
	RoleTag string `json:"role_tag,omitempty"`
	Padding string `json:"pad,omitempty"`
}

// HeartbeatAckPayload echoes HeartbeatPayload identifiers for RTT correlation.
type HeartbeatAckPayload struct {
	Seq       uint64 `json:"seq"`
	ProbeID   uint64 `json:"probe_id,omitempty"`
	SentAt    int64  `json:"sent_at_ns"`
	RepliedAt int64  `json:"replied_at_ns"`
}

// PoolStatsPayload reports Exit pool health and rolling RTT telemetry to Edge.
type PoolStatsPayload struct {
	TargetSize      int     `json:"target_size"`
	HealthySessions int     `json:"healthy_sessions"`
	ActiveStreams   int64   `json:"active_streams"`
	SmoothedRTTMs   float64 `json:"smoothed_rtt_ms"`
	RTTLastMs       float64 `json:"rtt_last_ms,omitempty"`
	RTTMinMs        float64 `json:"rtt_min_ms,omitempty"`
	RTTAvgMs        float64 `json:"rtt_avg_ms,omitempty"`
	RTTMaxMs        float64 `json:"rtt_max_ms,omitempty"`
	JitterMs        float64 `json:"jitter_ms,omitempty"`
	TimeoutPct      float64 `json:"timeout_pct,omitempty"`
	RTTSamples      int     `json:"rtt_samples,omitempty"`
	Reconnects      uint64  `json:"reconnects,omitempty"`
	Rotations       uint64  `json:"rotations,omitempty"`
}

// DrainPayload signals graceful shutdown to the peer.
type DrainPayload struct {
	GraceMs int64  `json:"grace_ms"`
	Reason  string `json:"reason,omitempty"`
}

// TargetCheckPayload asks Exit to test TCP dial reachability for its configured rules.
// Rules carries rule names only (empty means all configured rules); Exit dials only its own configured targets.
type TargetCheckPayload struct {
	ProbeID   uint64   `json:"probe_id"`
	Rules     []string `json:"rules,omitempty"`
	TimeoutMs int      `json:"timeout_ms,omitempty"`
}

// TargetCheckResult reports reachability for one configured rule on Exit.
type TargetCheckResult struct {
	Rule               string  `json:"rule"`
	Target             string  `json:"target"`
	Status             string  `json:"status"` // "ok", "error", "unsupported"
	OK                 bool    `json:"ok"`
	RTTMs              float64 `json:"rtt_ms,omitempty"`
	Error              string  `json:"error,omitempty"`
	RangeFirstPortOnly bool    `json:"range_first_port_only,omitempty"`
}

// TargetCheckAckPayload returns per-rule target reachability results correlated by ProbeID.
type TargetCheckAckPayload struct {
	ProbeID uint64              `json:"probe_id"`
	Results []TargetCheckResult `json:"results"`
}

// WriteControlFrame writes a length-prefixed JSON control frame:
//
//	[1B msg_type][4B payload_len BE][payload]
func WriteControlFrame(w io.Writer, msgType byte, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal control payload (type 0x%02x): %w", msgType, err)
	}
	if len(data) > MaxControlPayloadSize {
		return fmt.Errorf("control payload size %d exceeds max %d", len(data), MaxControlPayloadSize)
	}

	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(data)))

	frame := make([]byte, 5+len(data))
	copy(frame[:5], hdr[:])
	copy(frame[5:], data)

	total := 0
	for total < len(frame) {
		n, err := w.Write(frame[total:])
		total += n
		if err != nil {
			return fmt.Errorf("write control frame: %w", err)
		}
	}
	return nil
}

// ReadControlFrame reads a length-prefixed control frame and validates MaxControlPayloadSize.
func ReadControlFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	payloadLen := binary.BigEndian.Uint32(hdr[1:5])
	if payloadLen > MaxControlPayloadSize {
		return 0, nil, fmt.Errorf("control payload size %d exceeds max %d", payloadLen, MaxControlPayloadSize)
	}

	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, fmt.Errorf("read control payload: %w", err)
		}
	}
	return msgType, payload, nil
}
