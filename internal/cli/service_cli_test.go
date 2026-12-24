package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/service"
)

type cliFakeRunner struct {
	states map[string][3]string
}

func (f *cliFakeRunner) Run(_ context.Context, name string, args ...string) (string, string, error) {
	if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
		st, ok := f.states[args[1]]
		if !ok {
			st = [3]string{"active", "running", "enabled"}
		}
		return "ActiveState=" + st[0] + "\nSubState=" + st[1] + "\nUnitFileState=" + st[2] + "\n", "", nil
	}
	if name == "systemctl" && len(args) >= 3 && args[0] == "enable" && args[1] == "--now" {
		f.states[args[2]] = [3]string{"active", "running", "enabled"}
	}
	return "", "", nil
}

func (f *cliFakeRunner) RunInteractive(_ context.Context, _ io.Writer, _ io.Writer, _ string, _ ...string) error {
	return nil
}

func (f *cliFakeRunner) LookPath(_ string) (string, error) {
	return "/usr/bin/systemctl", nil
}

func TestCLI_InitOverwriteProtection_And_InstallFlag(t *testing.T) {
	dir := t.TempDir()
	edgePath := filepath.Join(dir, "edge-2087.yaml")

	// Inject fake service manager for --install test.
	runner := &cliFakeRunner{states: make(map[string][3]string)}
	unitDir := filepath.Join(dir, "systemd")
	origFactory := newServiceManager
	newServiceManager = func() *service.Manager {
		return &service.Manager{
			UnitDir:      unitDir,
			ConfigDir:    dir,
			RunDir:       filepath.Join(dir, "run"),
			LogDir:       filepath.Join(dir, "log"),
			Runner:       runner,
			GetEuid:      func() int { return 0 },
			Executable:   func() (string, error) { return "/usr/local/bin/gotunnel", nil },
			CheckSystemd: func() error { return nil },
			IsTmpPath:    func(string) bool { return false },
		}
	}
	t.Cleanup(func() { newServiceManager = origFactory })

	// Reject invalid --name and reserved "all".
	for _, bad := range []string{"all", "bad/name", "has space"} {
		if _, err := runCLI(t, "init", "edge", "--public-host", "37.32.22.45", "--tunnel-port", "2087", "--name", bad, "--out", edgePath); err == nil {
			t.Errorf("expected init edge --name %q to fail", bad)
		}
	}

	// First init with --install succeeds and writes collision-free cert/key/socket/log paths.
	out, err := runCLI(t, "init", "edge", "--public-host", "37.32.22.45", "--tunnel-port", "2087", "--out", edgePath, "--install")
	if err != nil {
		t.Fatalf("init edge --install failed: %v", err)
	}
	if !strings.Contains(out, "Service installed and started: edge-2087") {
		t.Errorf("expected service install confirmation in output:\n%s", out)
	}

	cfg, err := config.LoadEdgeConfig(edgePath)
	if err != nil {
		t.Fatalf("LoadEdgeConfig: %v", err)
	}
	if cfg.Listen.AdminSocket != "/run/gotunnel/edge-2087.sock" {
		t.Errorf("admin_socket = %q, want /run/gotunnel/edge-2087.sock", cfg.Listen.AdminSocket)
	}
	if cfg.Logging.File != "/var/log/gotunnel/edge-2087.log" {
		t.Errorf("logging.file = %q, want /var/log/gotunnel/edge-2087.log", cfg.Logging.File)
	}
	if !strings.HasSuffix(cfg.TLS.CertFile, "edge-2087-inner.crt") || !strings.HasSuffix(cfg.TLS.KeyFile, "edge-2087-inner.key") {
		t.Errorf("unexpected cert/key paths: %q, %q", cfg.TLS.CertFile, cfg.TLS.KeyFile)
	}

	// Re-running init without --force must refuse to overwrite.
	if _, err := runCLI(t, "init", "edge", "--public-host", "37.32.22.45", "--tunnel-port", "2087", "--out", edgePath); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected overwrite refusal without --force, got: %v", err)
	}

	// Re-running with --force succeeds.
	if _, err := runCLI(t, "init", "edge", "--public-host", "37.32.22.45", "--tunnel-port", "2087", "--out", edgePath, "--force"); err != nil {
		t.Fatalf("init edge --force failed: %v", err)
	}
}

func TestCLI_StatusByNameViaConfig_And_StaleSocketIgnored(t *testing.T) {
	base := t.TempDir()
	unitDir := filepath.Join(base, "systemd")
	runDir := filepath.Join(base, "run")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatalf("mkdir unitDir: %v", err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir runDir: %v", err)
	}

	// Custom admin socket path that does NOT match <runDir>/<name>.sock to prove
	// status <name> resolves via unit -> config -> admin_socket.
	customSock := filepath.Join(base, "custom-admin.sock")
	srv := admin.NewServer(customSock, func(_ bool) admin.StatusResponse {
		return admin.StatusResponse{
			Mode:    "edge",
			Version: "v1.0.0",
			Pool:    admin.PoolStatus{Healthy: 2, Total: 2, Mux: "smux"},
		}
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("start custom admin server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cfgPath := filepath.Join(base, "edge-2087.yaml")
	cfg, _, err := config.BuildEdgeConfig(config.EdgeInitOptions{
		PublicHost: "37.32.22.45",
		TunnelPort: 2087,
	})
	if err != nil {
		t.Fatalf("BuildEdgeConfig: %v", err)
	}
	cfg.Listen.AdminSocket = customSock
	if err := config.WriteYAMLFile(cfgPath, cfg); err != nil {
		t.Fatalf("WriteYAMLFile: %v", err)
	}

	unitContent := service.RenderUnitFile("edge-2087", "/usr/local/bin/gotunnel", "edge", cfgPath)
	if err := os.WriteFile(filepath.Join(unitDir, "gotunnel-edge-2087.service"), []byte(unitContent), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}

	// Also place one live socket and one stale (unresponsive) socket in runDir.
	staleSock := filepath.Join(runDir, "stale-old.sock")
	ln, err := net.Listen("unix", staleSock)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	_ = ln.Close()
	// Re-create a dangling socket file on disk (some OSes unlink on Close).
	if _, err := os.Stat(staleSock); os.IsNotExist(err) {
		_ = os.WriteFile(staleSock, nil, 0o600)
	}

	liveSock := filepath.Join(runDir, "edge-9000.sock")
	liveSrv := admin.NewServer(liveSock, func(_ bool) admin.StatusResponse {
		return admin.StatusResponse{
			Mode:    "edge",
			Version: "v9.0.0",
			Pool:    admin.PoolStatus{Healthy: 1, Total: 1, Mux: "smux"},
		}
	})
	if err := liveSrv.Start(); err != nil {
		t.Fatalf("start live admin server: %v", err)
	}
	t.Cleanup(func() { _ = liveSrv.Close() })

	origFactory := newServiceManager
	newServiceManager = func() *service.Manager {
		return &service.Manager{
			UnitDir:      unitDir,
			ConfigDir:    base,
			RunDir:       runDir,
			LogDir:       filepath.Join(base, "log"),
			Runner:       &cliFakeRunner{states: make(map[string][3]string)},
			GetEuid:      func() int { return 0 },
			CheckSystemd: func() error { return nil },
		}
	}
	t.Cleanup(func() { newServiceManager = origFactory })

	// 1. `gotunnel status edge-2087` resolves via unit -> config -> customSock.
	out, err := runCLI(t, "status", "edge-2087")
	if err != nil {
		t.Fatalf("status edge-2087 failed: %v", err)
	}
	if !strings.Contains(out, "v1.0.0") || !strings.Contains(out, "2/2 healthy") {
		t.Fatalf("unexpected status edge-2087 output:\n%s", out)
	}

	// 2. `gotunnel status` with no args ignores stale-old.sock and auto-selects the single live socket edge-9000.sock.
	autoOut, err := runCLI(t, "status")
	if err != nil {
		t.Fatalf("status auto-discover failed: %v", err)
	}
	if !strings.Contains(autoOut, "v9.0.0") || !strings.Contains(autoOut, "1/1 healthy") {
		t.Fatalf("unexpected auto-discover status output:\n%s", autoOut)
	}
}

func TestCLI_ConfigErrorReturnsExitCode78(t *testing.T) {
	badYAML := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badYAML, []byte("mode: invalid_mode\n"), 0o600); err != nil {
		t.Fatalf("write bad yaml: %v", err)
	}

	cmd := NewRootCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"edge", "-c", badYAML})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for invalid config")
	}
	var exitErr *ExitCodeError
	if !errors.As(err, &exitErr) || exitErr.Code != ExitCodeConfigError {
		t.Fatalf("expected ExitCodeError with code %d, got: %T (%v)", ExitCodeConfigError, err, err)
	}
}
