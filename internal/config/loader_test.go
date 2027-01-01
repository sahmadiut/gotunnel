package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadEdgeConfig_DefaultsAndDurations(t *testing.T) {
	yamlData := `
mode: edge
listen:
  tunnel_addr: "0.0.0.0:443"
  public_host: "edge.example.com"
auth:
  secret: "c2VjcmV0LWtleQ=="
  max_clock_skew: "45s"
  auth_timeout: "200ms"
forwards:
  - name: "ssh"
    listen: "0.0.0.0:2222"
    target: "127.0.0.1:22"
`
	tmp := filepath.Join(t.TempDir(), "edge.yaml")
	if err := os.WriteFile(tmp, []byte(yamlData), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	rawCfg, err := LoadFile(tmp)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	cfg, ok := rawCfg.(*EdgeConfig)
	if !ok {
		t.Fatalf("expected *EdgeConfig, got %T", rawCfg)
	}

	if cfg.Auth.MaxClockSkew.Std() != 45*time.Second {
		t.Errorf("MaxClockSkew = %v, want 45s", cfg.Auth.MaxClockSkew)
	}
	if cfg.Auth.AuthTimeout.Std() != 200*time.Millisecond {
		t.Errorf("AuthTimeout = %v, want 200ms", cfg.Auth.AuthTimeout)
	}
	// Check defaults
	if cfg.Pool.Mux != MuxSmux {
		t.Errorf("default pool.mux = %q, want %q", cfg.Pool.Mux, MuxSmux)
	}
	if cfg.Performance.MaxTotalListeners != DefaultMaxTotalListeners {
		t.Errorf("default max_total_listeners = %d, want %d", cfg.Performance.MaxTotalListeners, DefaultMaxTotalListeners)
	}
	if cfg.Logging.Level != "info" || cfg.Logging.Format != "json" {
		t.Errorf("unexpected default logging: %+v", cfg.Logging)
	}
	if cfg.Resilience.GracePeriod.Std() != 10*time.Second {
		t.Errorf("default grace_period = %v, want 10s", cfg.Resilience.GracePeriod)
	}
}

func TestLoadExitConfig_DefaultsAndValidation(t *testing.T) {
	yamlData := `
mode: exit
server:
  addr: "edge.example.com:443"
tls:
  engine: "utls"
  fingerprint: "firefox"
  inner_sni: "tunnel.internal"
  outer_sni: "edge.example.com"
  ech_config_list: "AAAA"
auth:
  secret: "c2VjcmV0LWtleQ=="
pool:
  size: 6
  mux: "smux"
  dial_timeout: "10s"
`
	tmp := filepath.Join(t.TempDir(), "exit.yaml")
	if err := os.WriteFile(tmp, []byte(yamlData), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	rawCfg, err := LoadFile(tmp)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	cfg, ok := rawCfg.(*ExitConfig)
	if !ok {
		t.Fatalf("expected *ExitConfig, got %T", rawCfg)
	}
	if cfg.Pool.Size != 6 || cfg.Pool.Mux != MuxSmux {
		t.Errorf("unexpected pool config: %+v", cfg.Pool)
	}
	if cfg.Pool.DialTimeout.Std() != 10*time.Second {
		t.Errorf("DialTimeout = %v, want 10s", cfg.Pool.DialTimeout)
	}
	if cfg.Pool.ReconnectMinBackoff.Std() != 500*time.Millisecond {
		t.Errorf("default reconnect_min_backoff = %v, want 500ms", cfg.Pool.ReconnectMinBackoff)
	}
}

func TestConfigValidation_InvalidEnumsAndDurations(t *testing.T) {
	cases := []struct {
		name            string
		yaml            string
		wantErrContains string
	}{
		{
			name: "invalid mux on edge",
			yaml: `
mode: edge
auth:
  secret: "abc"
pool:
  mux: "invalid"
`,
			wantErrContains: "invalid mux",
		},
		{
			name: "invalid tls engine on exit",
			yaml: `
mode: exit
server:
  addr: "1.2.3.4:443"
tls:
  engine: "bad"
auth:
  secret: "abc"
`,
			wantErrContains: "invalid tls engine",
		},
		{
			name: "invalid fingerprint on exit",
			yaml: `
mode: exit
server:
  addr: "1.2.3.4:443"
tls:
  fingerprint: "ie6"
auth:
  secret: "abc"
`,
			wantErrContains: "invalid tls fingerprint",
		},
		{
			name: "invalid logging level",
			yaml: `
mode: edge
auth:
  secret: "abc"
logging:
  level: "trace"
`,
			wantErrContains: "logging.level",
		},
		{
			name: "invalid duration string",
			yaml: `
mode: edge
auth:
  secret: "abc"
  auth_timeout: "not-a-duration"
`,
			wantErrContains: "invalid duration",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrContains)
			}
			if !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErrContains, err.Error())
			}
		})
	}
}

func TestLoadEdgeConfig_LegacyYAMLDefaultsToReverseTLS(t *testing.T) {
	yamlData := `
mode: edge
listen:
  tunnel_addr: "0.0.0.0:443"
auth:
  secret: "c2VjcmV0LWtleQ=="
forwards:
  - name: "ssh"
    listen: "0.0.0.0:2222"
    target: "127.0.0.1:22"
`
	cfg, err := ParseEdgeConfig([]byte(yamlData))
	if err != nil {
		t.Fatalf("ParseEdgeConfig: %v", err)
	}
	if cfg.Link.Topology != TopologyReverse || cfg.Link.Transport != TransportTLS {
		t.Fatalf("legacy defaults = topology %q transport %q", cfg.Link.Topology, cfg.Link.Transport)
	}
}

func TestPoolDefaults(t *testing.T) {
	var edgeCfg EdgeConfig
	edgeCfg.ApplyDefaults()
	if edgeCfg.Pool.MaxConnections != 24 {
		t.Fatalf("EdgeConfig default Pool.MaxConnections = %d, want 24", edgeCfg.Pool.MaxConnections)
	}

	var exitCfg ExitConfig
	exitCfg.ApplyDefaults()
	if exitCfg.Pool.Size != 12 {
		t.Fatalf("ExitConfig default Pool.Size = %d, want 12", exitCfg.Pool.Size)
	}
}
