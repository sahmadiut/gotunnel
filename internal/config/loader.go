package config

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type modeHeader struct {
	Mode string `yaml:"mode"`
}

// LoadFile reads a YAML config file, detects its mode ("edge" or "exit"), applies defaults, and validates it.
// Returns either *EdgeConfig or *ExitConfig.
func LoadFile(path string) (any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return ParseConfig(data)
}

// ParseConfig detects the mode from raw YAML bytes, parses the matching config struct, applies defaults, and validates it.
func ParseConfig(data []byte) (any, error) {
	var hdr modeHeader
	if err := yaml.Unmarshal(data, &hdr); err != nil {
		return nil, fmt.Errorf("parse config mode: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(hdr.Mode)) {
	case ModeEdge:
		return ParseEdgeConfig(data)
	case ModeExit:
		return ParseExitConfig(data)
	default:
		return nil, fmt.Errorf("unsupported or missing config mode %q (must be %q or %q)", hdr.Mode, ModeEdge, ModeExit)
	}
}

// LoadEdgeConfig loads, defaults, and validates an EdgeConfig from a YAML file.
func LoadEdgeConfig(path string) (*EdgeConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read edge config %q: %w", path, err)
	}
	return ParseEdgeConfig(data)
}

// ParseEdgeConfig parses, defaults, and validates an EdgeConfig from raw YAML bytes.
func ParseEdgeConfig(data []byte) (*EdgeConfig, error) {
	var cfg EdgeConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse edge config YAML: %w", err)
	}
	var raw struct {
		Limits struct {
			MaxConnsPerIP *int `yaml:"max_conns_per_ip"`
		} `yaml:"limits"`
	}
	_ = yaml.Unmarshal(data, &raw)
	unlimitedPerIP := raw.Limits.MaxConnsPerIP != nil && *raw.Limits.MaxConnsPerIP == 0
	cfg.ApplyDefaults()
	if unlimitedPerIP {
		cfg.Limits.MaxConnsPerIP = 0
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadExitConfig loads, defaults, and validates an ExitConfig from a YAML file.
func LoadExitConfig(path string) (*ExitConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read exit config %q: %w", path, err)
	}
	return ParseExitConfig(data)
}

// ParseExitConfig parses, defaults, and validates an ExitConfig from raw YAML bytes.
func ParseExitConfig(data []byte) (*ExitConfig, error) {
	var cfg ExitConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse exit config YAML: %w", err)
	}
	var raw struct {
		Pool struct {
			RotationMaxAge *string `yaml:"rotation_max_age"`
		} `yaml:"pool"`
	}
	_ = yaml.Unmarshal(data, &raw)
	disableRotation := raw.Pool.RotationMaxAge != nil && cfg.Pool.RotationMaxAge == 0
	cfg.ApplyDefaults()
	if disableRotation {
		// Explicit rotation_max_age: "0s" disables rotation.
		cfg.Pool.RotationMinAge = 0
		cfg.Pool.RotationMaxAge = 0
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults populates sensible default values on EdgeConfig where fields are omitted.
func (c *EdgeConfig) ApplyDefaults() {
	if strings.TrimSpace(c.Mode) == "" {
		c.Mode = ModeEdge
	}
	applyLinkDefaults(&c.Link)
	if strings.TrimSpace(c.Listen.TunnelAddr) == "" {
		c.Listen.TunnelAddr = "0.0.0.0:443"
	}
	if strings.TrimSpace(c.Listen.AdminSocket) == "" {
		c.Listen.AdminSocket = "/run/gotunnel/edge.sock"
	}
	if c.Auth.MaxClockSkew == 0 {
		c.Auth.MaxClockSkew = Duration(120 * time.Second)
	}
	if c.Auth.AuthTimeout == 0 {
		c.Auth.AuthTimeout = Duration(5 * time.Second)
	}
	if c.Auth.NonceCacheSize == 0 {
		c.Auth.NonceCacheSize = 65536
	}
	if c.Decoy.PeekTimeout == 0 {
		c.Decoy.PeekTimeout = Duration(3 * time.Second)
	}
	if c.Decoy.DialTimeout == 0 {
		c.Decoy.DialTimeout = Duration(5 * time.Second)
	}
	if c.Decoy.IdleTimeout == 0 {
		c.Decoy.IdleTimeout = Duration(30 * time.Second)
	}
	if strings.TrimSpace(c.Pool.Mux) == "" {
		c.Pool.Mux = MuxSmux
	}
	if c.Pool.MinConnections == 0 {
		c.Pool.MinConnections = 1
	}
	if c.Pool.MaxConnections == 0 {
		c.Pool.MaxConnections = 24
	}
	if c.Pool.Size == 0 {
		if IsICMP(c.Link.Transport) {
			c.Pool.Size = DefaultICMPPoolSize
		} else {
			c.Pool.Size = 12
		}
	}
	if c.Pool.DialTimeout == 0 {
		c.Pool.DialTimeout = Duration(10 * time.Second)
	}
	if strings.TrimSpace(c.TLS.Engine) == "" {
		c.TLS.Engine = TLSEngineUTLS
	}
	if strings.TrimSpace(c.TLS.Fingerprint) == "" {
		c.TLS.Fingerprint = "chrome"
	}
	if IsDirect(c.Link.Topology) && !c.TLS.InsecureSkipVerify {
		// Direct Edge dials Exit's init-generated self-signed inner cert.
		c.TLS.InsecureSkipVerify = true
	}
	applyResilienceDefaults(&c.Resilience, true)
	if c.Performance.CopyBufferSize == 0 {
		c.Performance.CopyBufferSize = 32 * 1024
	}
	if c.Limits.MaxUnauthConns == 0 {
		c.Limits.MaxUnauthConns = 64
	}
	if c.Limits.MaxDecoyConns == 0 {
		c.Limits.MaxDecoyConns = 256
	}
	if c.Limits.MaxConnsPerPort == 0 {
		c.Limits.MaxConnsPerPort = 2048
	}
	if c.Limits.MaxConnsPerIP == 0 {
		c.Limits.MaxConnsPerIP = 128
	}
	if c.Performance.SmuxMaxRecvBuffer == 0 {
		c.Performance.SmuxMaxRecvBuffer = 16 * 1024 * 1024
	}
	if c.Performance.SmuxMaxStreamBuffer == 0 {
		c.Performance.SmuxMaxStreamBuffer = 4 * 1024 * 1024
	}
	if c.Performance.SmuxMaxFrameSize == 0 {
		c.Performance.SmuxMaxFrameSize = 32768
	}
	if c.Performance.MaxTotalListeners == 0 {
		c.Performance.MaxTotalListeners = DefaultMaxTotalListeners
	}
	applyLoggingDefaults(&c.Logging)
}

// ApplyDefaults populates sensible default values on ExitConfig where fields are omitted.
func (c *ExitConfig) ApplyDefaults() {
	if strings.TrimSpace(c.Mode) == "" {
		c.Mode = ModeExit
	}
	applyLinkDefaults(&c.Link)
	if strings.TrimSpace(c.Listen.TunnelAddr) == "" {
		c.Listen.TunnelAddr = "0.0.0.0:443"
	}
	if strings.TrimSpace(c.Server.AdminSocket) == "" {
		c.Server.AdminSocket = "/run/gotunnel/exit.sock"
	}
	if strings.TrimSpace(c.TLS.Engine) == "" {
		c.TLS.Engine = TLSEngineUTLS
	}
	if strings.TrimSpace(c.TLS.Fingerprint) == "" {
		c.TLS.Fingerprint = "chrome"
	}
	if c.Pool.Size == 0 {
		if IsICMP(c.Link.Transport) {
			c.Pool.Size = DefaultICMPPoolSize
		} else {
			c.Pool.Size = 12
		}
	}
	if strings.TrimSpace(c.Pool.Mux) == "" {
		c.Pool.Mux = MuxSmux
	}
	if c.Pool.DialTimeout == 0 {
		c.Pool.DialTimeout = Duration(10 * time.Second)
	}
	if c.Pool.ReconnectMinBackoff == 0 {
		c.Pool.ReconnectMinBackoff = Duration(500 * time.Millisecond)
	}
	if c.Pool.ReconnectMaxBackoff == 0 {
		c.Pool.ReconnectMaxBackoff = Duration(30 * time.Second)
	}
	if c.Pool.ReconnectMultiplier == 0 {
		c.Pool.ReconnectMultiplier = 2.0
	}
	if c.Pool.RotationMinAge == 0 && c.Pool.RotationMaxAge == 0 {
		c.Pool.RotationMinAge = Duration(20 * time.Minute)
		c.Pool.RotationMaxAge = Duration(60 * time.Minute)
	} else if c.Pool.RotationMaxAge > 0 && c.Pool.RotationMinAge == 0 {
		c.Pool.RotationMinAge = c.Pool.RotationMaxAge / 2
	}
	applyResilienceDefaults(&c.Resilience, false)
	if c.Performance.CopyBufferSize == 0 {
		c.Performance.CopyBufferSize = 32 * 1024
	}
	if c.Performance.SmuxMaxRecvBuffer == 0 {
		c.Performance.SmuxMaxRecvBuffer = 16 * 1024 * 1024
	}
	if c.Performance.SmuxMaxStreamBuffer == 0 {
		c.Performance.SmuxMaxStreamBuffer = 4 * 1024 * 1024
	}
	if c.Performance.SmuxMaxFrameSize == 0 {
		c.Performance.SmuxMaxFrameSize = 32768
	}
	applyLoggingDefaults(&c.Logging)
}

func applyResilienceDefaults(r *ResilienceConfig, isEdge bool) {
	if r.TCPUserTimeout == 0 {
		r.TCPUserTimeout = Duration(30 * time.Second)
	}
	if r.TCPKeepaliveIdle == 0 {
		r.TCPKeepaliveIdle = Duration(15 * time.Second)
	}
	if r.TCPKeepaliveInterval == 0 {
		r.TCPKeepaliveInterval = Duration(5 * time.Second)
	}
	if r.TCPKeepaliveCount == 0 {
		r.TCPKeepaliveCount = 3
	}
	if r.SuspectAfter == 0 {
		r.SuspectAfter = Duration(8 * time.Second)
	}
	if r.DeadAfter == 0 {
		r.DeadAfter = Duration(25 * time.Second)
	}
	if r.SmuxKeepaliveInterval == 0 {
		r.SmuxKeepaliveInterval = Duration(10 * time.Second)
	}
	if r.SmuxKeepaliveTimeout == 0 {
		r.SmuxKeepaliveTimeout = Duration(30 * time.Second)
	}
	// Single authoritative liveness policy: ensure smux never closes a session before dead_after.
	if r.SmuxKeepaliveTimeout < r.DeadAfter {
		r.SmuxKeepaliveTimeout = r.DeadAfter + Duration(5*time.Second)
	}
	if r.HeartbeatMinInterval == 0 && r.HeartbeatMaxInterval == 0 {
		if r.HeartbeatInterval > 0 {
			r.HeartbeatMinInterval = r.HeartbeatInterval
			r.HeartbeatMaxInterval = r.HeartbeatInterval
		} else {
			r.HeartbeatMinInterval = Duration(2 * time.Second)
			r.HeartbeatMaxInterval = Duration(5 * time.Second)
		}
	} else {
		if r.HeartbeatMinInterval == 0 {
			r.HeartbeatMinInterval = Duration(2 * time.Second)
		}
		if r.HeartbeatMaxInterval == 0 {
			r.HeartbeatMaxInterval = Duration(5 * time.Second)
		}
	}
	if r.HeartbeatMaxInterval < r.HeartbeatMinInterval {
		r.HeartbeatMaxInterval = r.HeartbeatMinInterval
	}
	if r.HeartbeatInterval == 0 {
		r.HeartbeatInterval = r.HeartbeatMaxInterval
	}
	if r.HeartbeatTimeout == 0 {
		r.HeartbeatTimeout = r.DeadAfter
	}
	if isEdge {
		if r.GracePeriod == 0 {
			r.GracePeriod = Duration(10 * time.Second)
		}
		if r.GraceQueueSize == 0 {
			r.GraceQueueSize = 256
		}
	}
}

func applyLoggingDefaults(l *LoggingConfig) {
	if strings.TrimSpace(l.Level) == "" {
		l.Level = "info"
	}
	if strings.TrimSpace(l.Format) == "" {
		l.Format = "json"
	}
	if l.MaxSizeMB == 0 {
		l.MaxSizeMB = 50
	}
	if l.MaxBackups == 0 {
		l.MaxBackups = 5
	}
	if l.MaxAgeDays == 0 {
		l.MaxAgeDays = 14
	}
}

// ExpandPorts parses any shorthand entries in c.Ports, appends them to c.Forwards with
// deterministic unique names, and clears c.Ports so repeated calls are idempotent.
func (c *EdgeConfig) ExpandPorts() error {
	if len(c.Ports) == 0 {
		return nil
	}
	existing := make(map[string]struct{}, len(c.Forwards))
	for _, f := range c.Forwards {
		if name := strings.TrimSpace(f.Name); name != "" {
			existing[name] = struct{}{}
		}
	}
	parsed, err := ParsePortShorthands(c.Ports, existing)
	if err != nil {
		return err
	}
	c.Forwards = append(c.Forwards, parsed...)
	c.Ports = nil
	return nil
}

// Validate checks all EdgeConfig fields, enums, bounds, and forwarding rules.
func (c *EdgeConfig) Validate() error {
	if strings.ToLower(strings.TrimSpace(c.Mode)) != ModeEdge {
		return fmt.Errorf("edge config mode must be %q, got %q", ModeEdge, c.Mode)
	}
	if err := validateLink(c.Link, true); err != nil {
		return err
	}
	if IsDirect(c.Link.Topology) {
		if strings.TrimSpace(c.Link.PeerAddr) == "" {
			return errors.New("link.peer_addr must not be empty in direct topology")
		}
		if err := validateTLSEngine(c.TLS.Engine); err != nil {
			return fmt.Errorf("tls.engine: %w", err)
		}
		if err := validateFingerprint(c.TLS.Fingerprint); err != nil {
			return fmt.Errorf("tls.fingerprint: %w", err)
		}
		if c.Pool.Size < 1 {
			return errors.New("pool.size must be >= 1")
		}
		if c.Pool.DialTimeout <= 0 {
			return errors.New("pool.dial_timeout must be positive")
		}
	} else if strings.TrimSpace(c.Listen.TunnelAddr) == "" {
		return errors.New("listen.tunnel_addr must not be empty")
	}
	if strings.TrimSpace(c.Auth.Secret) == "" {
		return errors.New("auth.secret must not be empty")
	}
	if c.Auth.MaxClockSkew <= 0 {
		return errors.New("auth.max_clock_skew must be positive")
	}
	if c.Auth.AuthTimeout <= 0 {
		return errors.New("auth.auth_timeout must be positive")
	}
	if c.Auth.NonceCacheSize <= 0 {
		return errors.New("auth.nonce_cache_size must be positive")
	}
	if err := validateMux(c.Pool.Mux); err != nil {
		return fmt.Errorf("pool.mux: %w", err)
	}
	if c.Pool.MinConnections < 1 {
		return errors.New("pool.min_connections must be >= 1")
	}
	if c.Pool.MaxConnections < c.Pool.MinConnections {
		return errors.New("pool.max_connections must be >= pool.min_connections")
	}
	if err := validateResilience(c.Resilience, true); err != nil {
		return err
	}
	if c.Performance.CopyBufferSize <= 0 || c.Performance.SmuxMaxRecvBuffer <= 0 || c.Performance.SmuxMaxStreamBuffer <= 0 {
		return errors.New("performance buffer sizes must be positive")
	}
	if c.Performance.MaxTotalListeners <= 0 {
		return errors.New("performance.max_total_listeners must be positive")
	}
	if err := validateLogging(c.Logging); err != nil {
		return err
	}
	if err := c.ExpandPorts(); err != nil {
		return err
	}
	if _, err := ParseAndValidateForwards(c.Forwards, c.Performance.MaxTotalListeners); err != nil {
		return err
	}
	return nil
}

// Validate checks all ExitConfig fields, enums, and bounds.
func (c *ExitConfig) Validate() error {
	if strings.ToLower(strings.TrimSpace(c.Mode)) != ModeExit {
		return fmt.Errorf("exit config mode must be %q, got %q", ModeExit, c.Mode)
	}
	if err := validateLink(c.Link, false); err != nil {
		return err
	}
	if IsDirect(c.Link.Topology) {
		if strings.TrimSpace(c.Listen.TunnelAddr) == "" {
			return errors.New("listen.tunnel_addr must not be empty in direct topology")
		}
		if strings.TrimSpace(c.TLS.CertFile) == "" || strings.TrimSpace(c.TLS.KeyFile) == "" {
			return errors.New("tls.cert_file and tls.key_file are required in direct topology")
		}
		if strings.TrimSpace(c.TLS.ECHPrivateKey) == "" {
			return errors.New("tls.ech_private_key is required in direct topology")
		}
	} else if strings.TrimSpace(c.Server.Addr) == "" {
		return errors.New("server.addr must not be empty")
	}
	if err := validateTLSEngine(c.TLS.Engine); err != nil {
		return fmt.Errorf("tls.engine: %w", err)
	}
	if err := validateFingerprint(c.TLS.Fingerprint); err != nil {
		return fmt.Errorf("tls.fingerprint: %w", err)
	}
	if strings.TrimSpace(c.Auth.Secret) == "" {
		return errors.New("auth.secret must not be empty")
	}
	if c.Pool.Size < 1 {
		return errors.New("pool.size must be >= 1")
	}
	if err := validateMux(c.Pool.Mux); err != nil {
		return fmt.Errorf("pool.mux: %w", err)
	}
	if c.Pool.DialTimeout <= 0 {
		return errors.New("pool.dial_timeout must be positive")
	}
	if c.Pool.ReconnectMinBackoff <= 0 || c.Pool.ReconnectMaxBackoff < c.Pool.ReconnectMinBackoff {
		return errors.New("pool reconnect backoff bounds are invalid")
	}
	if c.Pool.ReconnectMultiplier < 1.0 {
		return errors.New("pool.reconnect_multiplier must be >= 1.0")
	}
	if err := validateResilience(c.Resilience, false); err != nil {
		return err
	}
	if c.Performance.CopyBufferSize <= 0 || c.Performance.SmuxMaxRecvBuffer <= 0 || c.Performance.SmuxMaxStreamBuffer <= 0 {
		return errors.New("performance buffer sizes must be positive")
	}
	if err := validateLogging(c.Logging); err != nil {
		return err
	}
	return nil
}

func applyLinkDefaults(l *LinkConfig) {
	if strings.TrimSpace(l.Topology) == "" {
		l.Topology = TopologyReverse
	}
	if strings.TrimSpace(l.Transport) == "" {
		l.Transport = TransportTLS
	}
	if l.ICMPPollInterval == 0 {
		l.ICMPPollInterval = Duration(20 * time.Millisecond)
	}
	if l.ICMPMTU == 0 {
		l.ICMPMTU = DefaultICMPMTU
	}
	if strings.TrimSpace(l.HTTPPath) == "" {
		l.HTTPPath = DefaultHTTPPath
	}
	if l.HTTPChunkSize == 0 {
		l.HTTPChunkSize = DefaultHTTPChunkSize
	}
}

func validateLink(l LinkConfig, isEdge bool) error {
	topology := strings.ToLower(strings.TrimSpace(l.Topology))
	if topology == "" {
		topology = TopologyReverse
	}
	switch topology {
	case TopologyReverse, TopologyDirect:
	default:
		return fmt.Errorf("link.topology: invalid value %q (must be %q or %q)", l.Topology, TopologyReverse, TopologyDirect)
	}
	transport := strings.ToLower(strings.TrimSpace(l.Transport))
	if transport == "" {
		transport = TransportTLS
	}
	switch transport {
	case TransportTLS, TransportICMP, TransportHTTPS:
	default:
		return fmt.Errorf("link.transport: invalid value %q (must be %q, %q, or %q)", l.Transport, TransportTLS, TransportICMP, TransportHTTPS)
	}
	if l.HTTPChunkSize != 0 && (l.HTTPChunkSize < 1024 || l.HTTPChunkSize > 256*1024) {
		return errors.New("link.http_chunk_size must be between 1024 and 262144")
	}
	if l.ICMPPollInterval < 0 {
		return errors.New("link.icmp_poll_interval must be positive")
	}
	if l.ICMPMTU != 0 && (l.ICMPMTU < 576 || l.ICMPMTU > 1400) {
		return errors.New("link.icmp_mtu must be between 576 and 1400")
	}
	if isEdge && IsDirect(l.Topology) && strings.TrimSpace(l.PeerAddr) == "" {
		return errors.New("link.peer_addr must not be empty in direct topology")
	}
	return nil
}

// IsDirect reports whether topology is the direct (Edge dials Exit) mode.
func IsDirect(topology string) bool {
	return strings.EqualFold(strings.TrimSpace(topology), TopologyDirect)
}

// IsICMP reports whether the underlay transport is encrypted ICMP.
func IsICMP(transport string) bool {
	return strings.EqualFold(strings.TrimSpace(transport), TransportICMP)
}

// IsHTTPS reports whether the underlay transport is HTTPS/HTTP for direct or CDN paths.
func IsHTTPS(transport string) bool {
	return strings.EqualFold(strings.TrimSpace(transport), TransportHTTPS)
}

func validateMux(mux string) error {
	switch strings.ToLower(strings.TrimSpace(mux)) {
	case MuxSmux:
		return nil
	default:
		return fmt.Errorf("invalid mux %q (must be %q)", mux, MuxSmux)
	}
}

func validateTLSEngine(engine string) error {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case TLSEngineUTLS, TLSEngineStdlib:
		return nil
	default:
		return fmt.Errorf("invalid tls engine %q (must be %q or %q)", engine, TLSEngineUTLS, TLSEngineStdlib)
	}
}

func validateFingerprint(fp string) error {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "chrome", "firefox", "safari", "randomized":
		return nil
	default:
		return fmt.Errorf("invalid tls fingerprint %q (must be chrome, firefox, safari, or randomized)", fp)
	}
}

func validateResilience(r ResilienceConfig, isEdge bool) error {
	if r.TCPUserTimeout <= 0 || r.TCPKeepaliveIdle <= 0 || r.TCPKeepaliveInterval <= 0 || r.TCPKeepaliveCount <= 0 {
		return errors.New("resilience TCP timeout/keepalive parameters must be positive")
	}
	if r.SmuxKeepaliveInterval <= 0 || r.SmuxKeepaliveTimeout <= 0 {
		return errors.New("resilience smux keepalive parameters must be positive")
	}
	if r.HeartbeatInterval <= 0 || r.HeartbeatTimeout <= 0 {
		return errors.New("resilience heartbeat parameters must be positive")
	}
	if isEdge {
		if r.GracePeriod < 0 {
			return errors.New("resilience.grace_period must be >= 0")
		}
		if r.GraceQueueSize <= 0 {
			return errors.New("resilience.grace_queue_size must be positive")
		}
	}
	return nil
}

func validateLogging(l LoggingConfig) error {
	switch strings.ToLower(strings.TrimSpace(l.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level: invalid level %q (must be debug, info, warn, or error)", l.Level)
	}
	switch strings.ToLower(strings.TrimSpace(l.Format)) {
	case "json", "text":
	default:
		return fmt.Errorf("logging.format: invalid format %q (must be json or text)", l.Format)
	}
	return nil
}
