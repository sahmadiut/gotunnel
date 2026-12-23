package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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

func TestCLI_RunRequiresConfigAndStatusStub(t *testing.T) {
	for _, sub := range []string{"run", "edge", "exit"} {
		_, err := runCLI(t, sub)
		if err == nil || !strings.Contains(err.Error(), "--config") {
			t.Errorf("subcommand %q expected '--config' required error, got: %v", sub, err)
		}
	}

	_, err := runCLI(t, "status")
	if err == nil || !strings.Contains(err.Error(), "not yet implemented") {
		t.Errorf("status expected 'not yet implemented' error, got: %v", err)
	}
}
