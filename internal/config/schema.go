package config

import (
	"fmt"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	ModeEdge = "edge"
	ModeExit = "exit"

	MuxSmux = "smux"

	TLSEngineUTLS   = "utls"
	TLSEngineStdlib = "stdlib"

	TopologyReverse = "reverse"
	TopologyDirect  = "direct"

	TransportTLS   = "tls"
	TransportICMP  = "icmp"
	TransportHTTPS = "https"

	DefaultMaxTotalListeners = 2048
	DefaultICMPMTU           = 1200
	DefaultICMPPoolSize      = 4
	DefaultHTTPPath          = "/api/v1/session"
	DefaultHTTPChunkSize     = 32 * 1024
)

// Duration wraps time.Duration for clean YAML and text marshaling/unmarshaling (e.g. "10s", "200ms").
type Duration time.Duration

// Std returns the underlying time.Duration value.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// String returns the standard Go duration string representation.
func (d Duration) String() string {
	return time.Duration(d).String()
}

// MarshalYAML encodes the Duration as a YAML string.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// UnmarshalYAML decodes a YAML scalar duration string (e.g. "10s", "200ms").
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var raw string
	if err := value.Decode(&raw); err != nil {
		return fmt.Errorf("duration must be a string (e.g. \"10s\", \"200ms\"): %w", err)
	}
	if raw == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", string(text), err)
	}
	*d = Duration(parsed)
	return nil
}

// LinkConfig selects tunnel topology, underlay transport, and ICMP fallback parameters.
type LinkConfig struct {
	Topology         string   `yaml:"topology,omitempty"`
	Transport        string   `yaml:"transport,omitempty"`
	PeerAddr         string   `yaml:"peer_addr,omitempty"`
	ICMPPollInterval Duration `yaml:"icmp_poll_interval,omitempty"`
	ICMPMTU          int      `yaml:"icmp_mtu,omitempty"`
	HTTPPath         string   `yaml:"http_path,omitempty"`
	HTTPHost         string   `yaml:"http_host,omitempty"`
	HTTPChunkSize    int      `yaml:"http_chunk_size,omitempty"`
}

// EdgeConfig represents the full YAML configuration for a GoTunnel Edge node.
type EdgeConfig struct {
	Mode        string                `yaml:"mode"`
	Link        LinkConfig            `yaml:"link,omitempty"`
	Listen      EdgeListenConfig      `yaml:"listen"`
	TLS         EdgeTLSConfig         `yaml:"tls"`
	Auth        EdgeAuthConfig        `yaml:"auth"`
	Decoy       DecoyConfig           `yaml:"decoy"`
	Ports       []string              `yaml:"ports,omitempty"`
	Forwards    []ForwardRuleConfig   `yaml:"forwards"`
	Pool        EdgePoolConfig        `yaml:"pool"`
	Resilience  ResilienceConfig      `yaml:"resilience"`
	Limits      EdgeLimitsConfig      `yaml:"limits,omitempty"`
	Performance EdgePerformanceConfig `yaml:"performance"`
	Logging     LoggingConfig         `yaml:"logging"`
}

// EdgeListenConfig configures Edge listening addresses and admin socket.
type EdgeListenConfig struct {
	TunnelAddr  string `yaml:"tunnel_addr"`
	PublicHost  string `yaml:"public_host"`
	AdminSocket string `yaml:"admin_socket"`
}

// EdgeTLSConfig configures Edge TLS certificates and static ECH parameters.
// Engine, Fingerprint, and InsecureSkipVerify are used when Edge dials Exit (direct topology).
type EdgeTLSConfig struct {
	CertFile           string `yaml:"cert_file"`
	KeyFile            string `yaml:"key_file"`
	OuterCertFile      string `yaml:"outer_cert_file,omitempty"`
	OuterKeyFile       string `yaml:"outer_key_file,omitempty"`
	InnerSNI           string `yaml:"inner_sni"`
	OuterSNI           string `yaml:"outer_sni"`
	ECHConfigList      string `yaml:"ech_config_list"`
	ECHPrivateKey      string `yaml:"ech_private_key"`
	Engine             string `yaml:"engine,omitempty"`
	Fingerprint        string `yaml:"fingerprint,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
}

// EdgeAuthConfig configures Edge EKM-HMAC authentication and replay protection.
type EdgeAuthConfig struct {
	Secret         string   `yaml:"secret"`
	MaxClockSkew   Duration `yaml:"max_clock_skew"`
	AuthTimeout    Duration `yaml:"auth_timeout"`
	NonceCacheSize int      `yaml:"nonce_cache_size"`
}

// DecoyConfig configures Stage 1 (L4 TCP splice) and Stage 2 (HTTP reverse proxy) decoys.
type DecoyConfig struct {
	TLSAddr      string   `yaml:"tls_addr"`
	HTTPUpstream string   `yaml:"http_upstream"`
	PeekTimeout  Duration `yaml:"peek_timeout"`
	DialTimeout  Duration `yaml:"dial_timeout"`
	IdleTimeout  Duration `yaml:"idle_timeout,omitempty"`
}

// ForwardRuleConfig defines a single-port or port-range forwarding rule in YAML.
type ForwardRuleConfig struct {
	Name          string   `yaml:"name"`
	Listen        string   `yaml:"listen,omitempty"`
	Target        string   `yaml:"target,omitempty"`
	ListenIP      string   `yaml:"listen_ip,omitempty"`
	ListenRange   string   `yaml:"listen_range,omitempty"`
	TargetHost    string   `yaml:"target_host,omitempty"`
	TargetRange   string   `yaml:"target_range,omitempty"`
	ExcludePorts  []uint16 `yaml:"exclude_ports,omitempty"`
	ProxyProtocol bool     `yaml:"proxy_protocol,omitempty"`
}

// EdgePoolConfig configures multiplexer and connection pool limits on Edge.
type EdgePoolConfig struct {
	Mux            string   `yaml:"mux"`
	MinConnections int      `yaml:"min_connections"`
	MaxConnections int      `yaml:"max_connections"`
	Size           int      `yaml:"size,omitempty"`
	DialTimeout    Duration `yaml:"dial_timeout,omitempty"`
}

// EdgePerformanceConfig configures buffer sizes and listener caps on Edge.
// EdgeLimitsConfig configures anti-abuse connection caps on Edge.
type EdgeLimitsConfig struct {
	MaxUnauthConns  int `yaml:"max_unauth_conns,omitempty"`
	MaxDecoyConns   int `yaml:"max_decoy_conns,omitempty"`
	MaxConnsPerPort int `yaml:"max_conns_per_port,omitempty"`
	MaxConnsPerIP   int `yaml:"max_conns_per_ip,omitempty"`
}

type EdgePerformanceConfig struct {
	CopyBufferSize      int `yaml:"copy_buffer_size"`
	SmuxMaxRecvBuffer   int `yaml:"smux_max_recv_buffer"`
	SmuxMaxStreamBuffer int `yaml:"smux_max_stream_buffer"`
	SmuxMaxFrameSize    int `yaml:"smux_max_frame_size,omitempty"`
	MaxTotalListeners   int `yaml:"max_total_listeners"`
}

// ExitListenConfig configures the Exit tunnel listener used in direct topology.
type ExitListenConfig struct {
	TunnelAddr string `yaml:"tunnel_addr,omitempty"`
}

// ExitConfig represents the full YAML configuration for a GoTunnel Exit node.
type ExitConfig struct {
	Mode            string                    `yaml:"mode"`
	Link            LinkConfig                `yaml:"link,omitempty"`
	Listen          ExitListenConfig          `yaml:"listen,omitempty"`
	Server          ExitServerConfig          `yaml:"server"`
	TLS             ExitTLSConfig             `yaml:"tls"`
	Auth            ExitAuthConfig            `yaml:"auth"`
	Pool            ExitPoolConfig            `yaml:"pool"`
	Resilience      ResilienceConfig          `yaml:"resilience"`
	TargetOverrides map[string]TargetOverride `yaml:"target_overrides,omitempty"`
	Performance     ExitPerformanceConfig     `yaml:"performance"`
	Logging         LoggingConfig             `yaml:"logging"`
}

// ExitServerConfig configures the Edge server address and local Exit admin socket.
type ExitServerConfig struct {
	Addr        string `yaml:"addr"`
	AdminSocket string `yaml:"admin_socket"`
}

// ExitTLSConfig configures Exit TLS dialer engine, uTLS fingerprint, and static ECH config.
// CertFile, KeyFile, and ECHPrivateKey are required when Exit is the TLS server (direct topology).
type ExitTLSConfig struct {
	Engine             string `yaml:"engine"`
	Fingerprint        string `yaml:"fingerprint"`
	InnerSNI           string `yaml:"inner_sni"`
	OuterSNI           string `yaml:"outer_sni"`
	ECHConfigList      string `yaml:"ech_config_list"`
	ECHPrivateKey      string `yaml:"ech_private_key,omitempty"`
	CertFile           string `yaml:"cert_file,omitempty"`
	KeyFile            string `yaml:"key_file,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
}

// ExitAuthConfig configures Exit authentication secret.
type ExitAuthConfig struct {
	Secret string `yaml:"secret"`
}

// ExitPoolConfig configures Exit tunnel pool sizing, multiplexer, and reconnect backoff.
type ExitPoolConfig struct {
	Size                int      `yaml:"size"`
	Mux                 string   `yaml:"mux"`
	Prewarm             bool     `yaml:"prewarm"`
	DialTimeout         Duration `yaml:"dial_timeout"`
	ReconnectMinBackoff Duration `yaml:"reconnect_min_backoff"`
	ReconnectMaxBackoff Duration `yaml:"reconnect_max_backoff"`
	ReconnectMultiplier float64  `yaml:"reconnect_multiplier"`
	RotationMinAge      Duration `yaml:"rotation_min_age,omitempty"`
	RotationMaxAge      Duration `yaml:"rotation_max_age,omitempty"`
}

// TargetOverride allows an Exit node to override the dial target for a named forwarding rule.
type TargetOverride struct {
	Target      string   `yaml:"target,omitempty"`
	TargetHost  string   `yaml:"target_host,omitempty"`
	TargetRange string   `yaml:"target_range,omitempty"`
	DialTimeout Duration `yaml:"dial_timeout,omitempty"`
}

// ExitPerformanceConfig configures buffer sizes on Exit.
type ExitPerformanceConfig struct {
	CopyBufferSize      int `yaml:"copy_buffer_size"`
	SmuxMaxRecvBuffer   int `yaml:"smux_max_recv_buffer"`
	SmuxMaxStreamBuffer int `yaml:"smux_max_stream_buffer"`
	SmuxMaxFrameSize    int `yaml:"smux_max_frame_size,omitempty"`
}

// ResilienceConfig configures TCP keepalive/timeout, smux keepalive, heartbeats, and grace queue.
type ResilienceConfig struct {
	TCPUserTimeout        Duration `yaml:"tcp_user_timeout"`
	TCPKeepaliveIdle      Duration `yaml:"tcp_keepalive_idle"`
	TCPKeepaliveInterval  Duration `yaml:"tcp_keepalive_interval"`
	TCPKeepaliveCount     int      `yaml:"tcp_keepalive_count"`
	SmuxKeepaliveInterval Duration `yaml:"smux_keepalive_interval"`
	SmuxKeepaliveTimeout  Duration `yaml:"smux_keepalive_timeout"`
	HeartbeatInterval     Duration `yaml:"heartbeat_interval"`
	HeartbeatMinInterval  Duration `yaml:"heartbeat_min_interval,omitempty"`
	HeartbeatMaxInterval  Duration `yaml:"heartbeat_max_interval,omitempty"`
	HeartbeatTimeout      Duration `yaml:"heartbeat_timeout"`
	SuspectAfter          Duration `yaml:"suspect_after,omitempty"`
	DeadAfter             Duration `yaml:"dead_after,omitempty"`
	GracePeriod           Duration `yaml:"grace_period,omitempty"`
	GraceQueueSize        int      `yaml:"grace_queue_size,omitempty"`
}

// LoggingConfig configures structured logging and optional log file rotation.
type LoggingConfig struct {
	Level      string `yaml:"level"`
	Format     string `yaml:"format"`
	File       string `yaml:"file,omitempty"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`
	MaxAgeDays int    `yaml:"max_age_days"`
	Compress   bool   `yaml:"compress"`
}
