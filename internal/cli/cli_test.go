package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
)

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), err
}

func TestCLI_InitEdge_TokenDecode_InitExit_Flow(t *testing.T) {
	dir := t.TempDir()
	edgePath := filepath.Join(dir, "edge.yaml")
	exitPath := filepath.Join(dir, "exit.yaml")

	out, err := runCLI(t,
		"init", "edge",
		"--public-host", "edge.example.com",
		"--tunnel-port", "443",
		"--decoy-tls", "127.0.0.1:8443",
		"--decoy-http", "http://127.0.0.1:8080",
		"--outer-sni", "cdn.example.com",
		"--inner-sni", "tunnel.internal",
		"--forward", "ssh=0.0.0.0:2222->127.0.0.1:22",
		"--forward-range", "apps=0.0.0.0:20000-20009->127.0.0.1:10000-10009",
		"--out", edgePath,
	)
	if err != nil {
		t.Fatalf("init edge failed: %v", err)
	}

	// Verify edge.yaml permissions are 0600 and config loads validly.
	info, err := os.Stat(edgePath)
	if err != nil {
		t.Fatalf("stat edge.yaml: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("edge.yaml permissions = %o, want 0600", perm)
	}

	edgeCfg, err := config.LoadEdgeConfig(edgePath)
	if err != nil {
		t.Fatalf("LoadEdgeConfig failed: %v", err)
	}
	if len(edgeCfg.Forwards) != 2 {
		t.Fatalf("expected 2 forward rules, got %d", len(edgeCfg.Forwards))
	}

	// Extract Join Token from stdout.
	var token string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Join Token: ") {
			token = strings.TrimSpace(strings.TrimPrefix(line, "Join Token: "))
			break
		}
	}
	if !strings.HasPrefix(token, config.TokenPrefix) {
		t.Fatalf("expected GTK1. token in init edge output, got:\n%s", out)
	}

	// Decode token and confirm secret is masked.
	decodeOut, err := runCLI(t, "token", "decode", token)
	if err != nil {
		t.Fatalf("token decode failed: %v", err)
	}
	if !strings.Contains(decodeOut, "edge.example.com:443") {
		t.Errorf("token decode missing edge address:\n%s", decodeOut)
	}
	if strings.Contains(decodeOut, edgeCfg.Auth.Secret) {
		t.Errorf("token decode leaked unmasked secret:\n%s", decodeOut)
	}

	// Init Exit using the generated Join Token.
	_, err = runCLI(t,
		"init", "exit",
		"--token", token,
		"--pool-size", "6",
		"--fingerprint", "firefox",
		"--tls-engine", "utls",
		"--mux", "smux",
		"--out", exitPath,
	)
	if err != nil {
		t.Fatalf("init exit failed: %v", err)
	}

	exitCfg, err := config.LoadExitConfig(exitPath)
	if err != nil {
		t.Fatalf("LoadExitConfig failed: %v", err)
	}
	if exitCfg.Server.Addr != "edge.example.com:443" {
		t.Errorf("exit server.addr = %q, want edge.example.com:443", exitCfg.Server.Addr)
	}
	if exitCfg.Auth.Secret != edgeCfg.Auth.Secret {
		t.Errorf("exit secret does not match edge secret")
	}
	if exitCfg.TLS.ECHConfigList != edgeCfg.TLS.ECHConfigList {
		t.Errorf("exit ech_config_list does not match edge ech_config_list")
	}
	if exitCfg.Pool.Size != 6 || exitCfg.TLS.Fingerprint != "firefox" {
		t.Errorf("exit CLI flags not applied: pool.size=%d fingerprint=%q", exitCfg.Pool.Size, exitCfg.TLS.Fingerprint)
	}
	if !exitCfg.TLS.InsecureSkipVerify {
		t.Errorf("expected init exit to default tls.insecure_skip_verify to true")
	}
	rawExitYAML, err := os.ReadFile(exitPath)
	if err != nil {
		t.Fatalf("read exit.yaml: %v", err)
	}
	if !strings.Contains(string(rawExitYAML), "insecure_skip_verify: true") {
		t.Errorf("expected exit.yaml to explicitly contain 'insecure_skip_verify: true', got:\n%s", string(rawExitYAML))
	}

	// Verify that an explicit manual override to false is preserved by the config loader.
	overridden := strings.Replace(string(rawExitYAML), "insecure_skip_verify: true", "insecure_skip_verify: false", 1)
	if err := os.WriteFile(exitPath, []byte(overridden), 0o600); err != nil {
		t.Fatalf("write overridden exit.yaml: %v", err)
	}
	manualCfg, err := config.LoadExitConfig(exitPath)
	if err != nil {
		t.Fatalf("LoadExitConfig (explicit false) failed: %v", err)
	}
	if manualCfg.TLS.InsecureSkipVerify {
		t.Errorf("expected explicit insecure_skip_verify: false to be preserved by loader")
	}
}

func TestCLI_Version(t *testing.T) {
	out, err := runCLI(t, "version")
	if err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	if !strings.Contains(out, "GoTunnel") {
		t.Errorf("expected GoTunnel in version output, got:\n%s", out)
	}
	if !strings.Contains(out, runtime.Version()) {
		t.Errorf("expected Go version %s in version output, got:\n%s", runtime.Version(), out)
	}
}

func TestCLI_RunRequiresConfig(t *testing.T) {
	for _, sub := range []string{"run", "edge", "exit"} {
		_, err := runCLI(t, sub)
		if err == nil || !strings.Contains(err.Error(), "--config") {
			t.Errorf("subcommand %q expected '--config' required error, got: %v", sub, err)
		}
	}
}

func TestCLI_StatusCommand_CompactVerboseAndJSON(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "edge.sock")
	srv := admin.NewServer(sockPath, func(verbose bool) admin.StatusResponse {
		r := admin.RuleStatus{
			Name:          "web-range",
			ListenSpec:    "20000-20099",
			TargetSpec:    "127.0.0.1:20000-20099",
			PortCount:     100,
			ActiveStreams: 2,
			RXBytes:       2048,
			TXBytes:       1024,
		}
		if verbose {
			r.ActivePorts = []admin.PortStatus{
				{Port: 20005, ActiveStreams: 2, RXBytes: 2048, TXBytes: 1024},
			}
		}
		return admin.StatusResponse{
			Mode:          "edge",
			UptimeSeconds: 42,
			Version:       "v0.4.0",
			Pool: admin.PoolStatus{
				Healthy:      4,
				Total:        4,
				Mux:          "smux",
				ControlRTTMs: 8.5,
			},
			Rules: []admin.RuleStatus{r},
		}
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("admin.Server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Compact table
	out, err := runCLI(t, "status", "-s", sockPath)
	if err != nil {
		t.Fatalf("status compact failed: %v", err)
	}
	if !strings.Contains(out, "4/4 healthy") || !strings.Contains(out, "web-range") || !strings.Contains(out, "20000-20099") {
		t.Fatalf("unexpected compact status output:\n%s", out)
	}
	if strings.Contains(out, ":20005") {
		t.Fatalf("compact status should not contain per-port breakdown:\n%s", out)
	}

	// Verbose table
	vOut, err := runCLI(t, "status", "-s", sockPath, "--verbose")
	if err != nil {
		t.Fatalf("status verbose failed: %v", err)
	}
	if !strings.Contains(vOut, ":20005") {
		t.Fatalf("verbose status missing :20005:\n%s", vOut)
	}

	// JSON output
	jOut, err := runCLI(t, "status", "-s", sockPath, "--verbose", "--json")
	if err != nil {
		t.Fatalf("status json failed: %v", err)
	}
	var parsed admin.StatusResponse
	if err := json.Unmarshal([]byte(jOut), &parsed); err != nil {
		t.Fatalf("status --json produced invalid JSON: %v\n%s", err, jOut)
	}
	if parsed.Mode != "edge" || parsed.Pool.Healthy != 4 || len(parsed.Rules[0].ActivePorts) != 1 {
		t.Fatalf("unexpected parsed JSON status: %+v", parsed)
	}
}

func TestCLI_InitEdge_MinimalFlagsAndDefaults(t *testing.T) {
	origDetector := detectPublicIP
	detectPublicIP = func(_ context.Context) (string, error) {
		return "203.0.113.42", nil
	}
	t.Cleanup(func() { detectPublicIP = origDetector })

	// Confirm default --out is dynamic (empty flag default -> /etc/gotunnel/<instance>.yaml).
	if got := newInitEdgeCmd().Flags().Lookup("out").DefValue; got != "" {
		t.Errorf("init edge default --out = %q, want empty (dynamic instance path)", got)
	}
	if got := newInitExitCmd().Flags().Lookup("out").DefValue; got != "" {
		t.Errorf("init exit default --out = %q, want empty (dynamic instance path)", got)
	}

	// Nested directory that does not exist yet verifies automatic os.MkdirAll.
	edgePath := filepath.Join(t.TempDir(), "nested", "gotunnel", "edge.yaml")
	out, err := runCLI(t, "init", "edge", "--out", edgePath)
	if err != nil {
		t.Fatalf("init edge with minimal flags failed: %v", err)
	}

	if !strings.Contains(out, "Public Host: 203.0.113.42") {
		t.Errorf("expected resolved Public Host in output, got:\n%s", out)
	}
	if !strings.Contains(out, "Warning: --tunnel-port is 443") {
		t.Errorf("expected port 443 conflict warning when --tunnel-port and --forward are both defaulted, got:\n%s", out)
	}

	edgeCfg, err := config.LoadEdgeConfig(edgePath)
	if err != nil {
		t.Fatalf("LoadEdgeConfig failed: %v", err)
	}
	if edgeCfg.Listen.PublicHost != "203.0.113.42" {
		t.Errorf("public_host = %q, want 203.0.113.42", edgeCfg.Listen.PublicHost)
	}
	if edgeCfg.TLS.OuterSNI != config.DefaultOuterSNI {
		t.Errorf("outer_sni = %q, want %q", edgeCfg.TLS.OuterSNI, config.DefaultOuterSNI)
	}
	if edgeCfg.Decoy.TLSAddr != config.DefaultDecoyTLS {
		t.Errorf("decoy.tls_addr = %q, want %q", edgeCfg.Decoy.TLSAddr, config.DefaultDecoyTLS)
	}
	if len(edgeCfg.Forwards) != 1 {
		t.Fatalf("expected 1 default forward rule, got %d", len(edgeCfg.Forwards))
	}
	fwd := edgeCfg.Forwards[0]
	if fwd.Name != "default-443" || fwd.Listen != "0.0.0.0:443" || fwd.Target != "127.0.0.1:443" {
		t.Errorf("unexpected default forward rule: %+v", fwd)
	}
}

func TestCLI_InitEdge_ExplicitPublicHostOverridesAutoDetect(t *testing.T) {
	origDetector := detectPublicIP
	detectorCalled := false
	detectPublicIP = func(_ context.Context) (string, error) {
		detectorCalled = true
		return "198.51.100.1", nil
	}
	t.Cleanup(func() { detectPublicIP = origDetector })

	edgePath := filepath.Join(t.TempDir(), "edge.yaml")
	out, err := runCLI(t,
		"init", "edge",
		"--public-host", "edge.custom.example",
		"--tunnel-port", "2087",
		"--outer-sni", "cdn.custom.example",
		"--out", edgePath,
	)
	if err != nil {
		t.Fatalf("init edge with explicit --public-host failed: %v", err)
	}
	if detectorCalled {
		t.Errorf("expected auto-detector not to be called when --public-host is provided")
	}
	if !strings.Contains(out, "Public Host: edge.custom.example") {
		t.Errorf("expected explicit Public Host in output, got:\n%s", out)
	}
	if strings.Contains(out, "Warning: --tunnel-port is 443") {
		t.Errorf("did not expect port 443 warning when --tunnel-port=2087, got:\n%s", out)
	}

	edgeCfg, err := config.LoadEdgeConfig(edgePath)
	if err != nil {
		t.Fatalf("LoadEdgeConfig failed: %v", err)
	}
	if edgeCfg.Listen.PublicHost != "edge.custom.example" {
		t.Errorf("public_host = %q, want edge.custom.example", edgeCfg.Listen.PublicHost)
	}
	if edgeCfg.TLS.OuterSNI != "cdn.custom.example" {
		t.Errorf("outer_sni = %q, want cdn.custom.example", edgeCfg.TLS.OuterSNI)
	}
	if edgeCfg.Decoy.TLSAddr != "cdn.custom.example:443" {
		t.Errorf("decoy.tls_addr = %q, want cdn.custom.example:443", edgeCfg.Decoy.TLSAddr)
	}
	if len(edgeCfg.Forwards) != 1 || edgeCfg.Forwards[0].Listen != "0.0.0.0:443" {
		t.Errorf("expected default-443 forward rule, got %+v", edgeCfg.Forwards)
	}
}

func TestCLI_ProbeKeepsOneShotAndAddsEdgeExit(t *testing.T) {
	out, err := runCLI(t, "probe", "--help")
	if err != nil {
		t.Fatalf("probe --help failed: %v", err)
	}
	for _, want := range []string{"--host", "--url", "edge", "exit"} {
		if !strings.Contains(out, want) {
			t.Fatalf("probe help missing %q:\n%s", want, out)
		}
	}

	edgeHelp, err := runCLI(t, "probe", "edge", "--help")
	if err != nil {
		t.Fatalf("probe edge --help failed: %v", err)
	}
	for _, want := range []string{"--peer", "--https-url"} {
		if !strings.Contains(edgeHelp, want) {
			t.Fatalf("probe edge help missing %q:\n%s", want, edgeHelp)
		}
	}

	if _, err := runCLI(t, "probe", "exit"); err == nil {
		t.Fatal("probe exit without --peer should fail")
	}
}
