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
	cfg.ApplyDefaults()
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
	cfg.ApplyDefaults()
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
	if strings.TrimSpace(c.Listen.TunnelAddr) == "" {
		c.Listen.TunnelAddr = "0.0.0.0:443"
	}
	if strings.TrimSpace(c.Listen.AdminSocket) == "" {
		c.Listen.AdminSocket = "/run/gotunnel/edge.sock"
	}
	if c.Auth.MaxClockSkew == 0 {
		c.Auth.MaxClockSkew = Duration(30 * time.Second)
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
	if strings.TrimSpace(c.Pool.Mux) == "" {
		c.Pool.Mux = MuxSmux
	}
	if c.Pool.MinConnections == 0 {
		c.Pool.MinConnections = 1
	}
	if c.Pool.MaxConnections == 0 {
		c.Pool.MaxConnections = 32
	}
	applyResilienceDefaults(&c.Resilience, true)
	if c.Performance.CopyBufferSize == 0 {
		c.Performance.CopyBufferSize = 32 * 1024
	}
	if c.Performance.SmuxMaxRecvBuffer == 0 {
		c.Performance.SmuxMaxRecvBuffer = 4 * 1024 * 1024
	}
	if c.Performance.SmuxMaxStreamBuffer == 0 {
		c.Performance.SmuxMaxStreamBuffer = 1 * 1024 * 1024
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
		c.Pool.Size = 4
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
	applyResilienceDefaults(&c.Resilience, false)
	if c.Performance.CopyBufferSize == 0 {
		c.Performance.CopyBufferSize = 32 * 1024
	}
	if c.Performance.SmuxMaxRecvBuffer == 0 {
		c.Performance.SmuxMaxRecvBuffer = 4 * 1024 * 1024
	}
	if c.Performance.SmuxMaxStreamBuffer == 0 {
		c.Performance.SmuxMaxStreamBuffer = 1 * 1024 * 1024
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
	if r.SmuxKeepaliveInterval == 0 {
		r.SmuxKeepaliveInterval = Duration(10 * time.Second)
	}
	if r.SmuxKeepaliveTimeout == 0 {
		r.SmuxKeepaliveTimeout = Duration(30 * time.Second)
	}
	if r.HeartbeatInterval == 0 {
		r.HeartbeatInterval = Duration(5 * time.Second)
	}
	if r.HeartbeatTimeout == 0 {
		r.HeartbeatTimeout = Duration(15 * time.Second)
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

// Validate checks all EdgeConfig fields, enums, bounds, and forwarding rules.
func (c *EdgeConfig) Validate() error {
	if strings.ToLower(strings.TrimSpace(c.Mode)) != ModeEdge {
		return fmt.Errorf("edge config mode must be %q, got %q", ModeEdge, c.Mode)
	}
	if strings.TrimSpace(c.Listen.TunnelAddr) == "" {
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
	if strings.TrimSpace(c.Server.Addr) == "" {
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

func validateMux(mux string) error {
	switch strings.ToLower(strings.TrimSpace(mux)) {
	case MuxSmux, MuxH2:
		return nil
	default:
		return fmt.Errorf("invalid mux %q (must be %q or %q)", mux, MuxSmux, MuxH2)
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
