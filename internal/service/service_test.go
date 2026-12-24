package service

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
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
)

type recordedCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls       []recordedCall
	states      map[string][3]string // unitName -> {ActiveState, SubState, UnitFileState}
	failOn      map[string]error     // "systemctl enable --now ..." -> err
	journalOut  string
	lookPathErr error
	interactive []recordedCall
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{
		states: make(map[string][3]string),
		failOn: make(map[string]error),
	}
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, string, error) {
	f.calls = append(f.calls, recordedCall{name: name, args: append([]string(nil), args...)})
	key := name + " " + strings.Join(args, " ")
	if err, ok := f.failOn[key]; ok {
		return "", err.Error(), err
	}
	if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
		unit := args[1]
		st, ok := f.states[unit]
		if !ok {
			st = [3]string{"inactive", "dead", "disabled"}
		}
		out := "ActiveState=" + st[0] + "\nSubState=" + st[1] + "\nUnitFileState=" + st[2] + "\n"
		return out, "", nil
	}
	if name == "systemctl" && len(args) >= 3 && args[0] == "enable" && args[1] == "--now" {
		unit := args[2]
		if _, exists := f.states[unit]; !exists {
			f.states[unit] = [3]string{"active", "running", "enabled"}
		}
		return "", "", nil
	}
	if name == "journalctl" {
		return f.journalOut, "", nil
	}
	return "", "", nil
}

func (f *fakeRunner) RunInteractive(_ context.Context, stdout, _ io.Writer, name string, args ...string) error {
	f.interactive = append(f.interactive, recordedCall{name: name, args: append([]string(nil), args...)})
	if stdout != nil && f.journalOut != "" {
		_, _ = io.WriteString(stdout, f.journalOut)
	}
	return nil
}

func (f *fakeRunner) LookPath(_ string) (string, error) {
	if f.lookPathErr != nil {
		return "", f.lookPathErr
	}
	return "/usr/bin/systemctl", nil
}

func newTestManager(t *testing.T, runner *fakeRunner) (*Manager, string, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	base := t.TempDir()
	var stdout, stderr bytes.Buffer
	m := &Manager{
		UnitDir:      filepath.Join(base, "systemd"),
		ConfigDir:    filepath.Join(base, "etc"),
		RunDir:       filepath.Join(base, "run"),
		LogDir:       filepath.Join(base, "log"),
		Runner:       runner,
		GetEuid:      func() int { return 0 },
		Executable:   func() (string, error) { return "/usr/local/bin/gotunnel", nil },
		CheckSystemd: func() error { return nil },
		IsTmpPath:    func(string) bool { return false },
		Stdout:       &stdout,
		Stderr:       &stderr,
	}
	return m, base, &stdout, &stderr
}

func writeEdgeConfigForTest(t *testing.T, cfgPath string, tunnelPort uint16, forwardSpec string, certPath, keyPath, sockPath, logPath string) {
	t.Helper()
	cfg, _, err := config.BuildEdgeConfig(config.EdgeInitOptions{
		PublicHost: "37.32.22.45",
		TunnelPort: tunnelPort,
		Forwards:   []string{forwardSpec},
	})
	if err != nil {
		t.Fatalf("BuildEdgeConfig: %v", err)
	}
	cfg.TLS.CertFile = certPath
	cfg.TLS.KeyFile = keyPath
	cfg.Listen.AdminSocket = sockPath
	cfg.Logging.File = logPath
	if err := config.WriteYAMLFile(cfgPath, cfg); err != nil {
		t.Fatalf("WriteYAMLFile: %v", err)
	}
}

func TestDefaultNamingAndValidation(t *testing.T) {
	if got := config.DefaultEdgeInstanceName(2087); got != "edge-2087" {
		t.Errorf("DefaultEdgeInstanceName(2087) = %q, want edge-2087", got)
	}
	if got := config.DefaultExitInstanceName("37.32.22.45:2087"); got != "exit-37-32-22-45-2087" {
		t.Errorf("DefaultExitInstanceName IPv4 = %q, want exit-37-32-22-45-2087", got)
	}
	if got := config.DefaultExitInstanceName("iruk.k4m.me:2087"); got != "exit-iruk-k4m-me-2087" {
		t.Errorf("DefaultExitInstanceName domain = %q, want exit-iruk-k4m-me-2087", got)
	}
	if got := config.DefaultExitInstanceName("[2001:db8::1]:2087"); got != "exit-2001-db8--1-2087" {
		t.Errorf("DefaultExitInstanceName IPv6 = %q, want exit-2001-db8--1-2087", got)
	}

	// Reserved "all" and invalid names must be rejected without silent rewriting.
	for _, bad := range []string{"", "all", "ALL", "bad/name", "bad name", "../etc", "a.b", "edge@1"} {
		if err := config.ValidateInstanceName(bad); err == nil {
			t.Errorf("expected ValidateInstanceName(%q) to fail", bad)
		}
		if _, err := NormalizeName(bad); err == nil {
			t.Errorf("expected NormalizeName(%q) to fail", bad)
		}
	}

	// Short and full names normalize cleanly.
	for _, in := range []string{"edge-2087", "gotunnel-edge-2087.service", "gotunnel-edge-2087"} {
		got, err := NormalizeName(in)
		if err != nil || got != "edge-2087" {
			t.Errorf("NormalizeName(%q) = (%q, %v), want (edge-2087, nil)", in, got, err)
		}
	}
}

func TestInstall_UnitFileContent_Overwrite_And_TmpRefusal(t *testing.T) {
	runner := newFakeRunner()
	m, _, _, _ := newTestManager(t, runner)

	cfgPath := filepath.Join(m.ConfigDir, "edge-2087.yaml")
	writeEdgeConfigForTest(t, cfgPath, 2087, "p8443=0.0.0.0:8443->127.0.0.1:8443",
		filepath.Join(m.ConfigDir, "edge-2087-inner.crt"),
		filepath.Join(m.ConfigDir, "edge-2087-inner.key"),
		filepath.Join(m.RunDir, "edge-2087.sock"),
		filepath.Join(m.LogDir, "edge-2087.log"),
	)

	// Refusal for /tmp config/binary using real isInTmp check.
	m.IsTmpPath = isInTmp
	if _, err := m.Install(context.Background(), InstallOptions{ConfigPath: "/tmp/edge.yaml"}); err == nil || !strings.Contains(err.Error(), "/tmp") {
		t.Fatalf("expected /tmp config refusal, got: %v", err)
	}
	m.IsTmpPath = func(string) bool { return false }

	info, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfgPath})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if info.Name != "edge-2087" || info.UnitName != "gotunnel-edge-2087.service" {
		t.Fatalf("unexpected UnitInfo: %+v", info)
	}

	unitBytes, err := os.ReadFile(info.UnitPath)
	if err != nil {
		t.Fatalf("read unit file: %v", err)
	}
	unitText := string(unitBytes)
	for _, want := range []string{
		ManagedHeader,
		"After=network-online.target",
		"Wants=network-online.target",
		"Type=notify",
		"ExecStart=/usr/local/bin/gotunnel edge -c " + cfgPath,
		"Restart=always",
		"RestartSec=2s",
		"RestartPreventExitStatus=78",
		"LimitNOFILE=1048576",
		"RuntimeDirectory=gotunnel",
		"RuntimeDirectoryPreserve=yes",
		"LogsDirectory=gotunnel",
	} {
		if !strings.Contains(unitText, want) {
			t.Errorf("unit file missing %q:\n%s", want, unitText)
		}
	}

	// Second install without --force must fail.
	if _, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfgPath}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected overwrite refusal without --force, got: %v", err)
	}
	// With --force it must succeed.
	if _, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfgPath, Force: true}); err != nil {
		t.Fatalf("Install with --force failed: %v", err)
	}
}

func TestInstall_PortConflictDetection(t *testing.T) {
	runner := newFakeRunner()
	m, _, _, _ := newTestManager(t, runner)

	cfg1 := filepath.Join(m.ConfigDir, "edge-2087.yaml")
	writeEdgeConfigForTest(t, cfg1, 2087, "p8443=0.0.0.0:8443->127.0.0.1:8443",
		filepath.Join(m.ConfigDir, "edge-2087-inner.crt"),
		filepath.Join(m.ConfigDir, "edge-2087-inner.key"),
		filepath.Join(m.RunDir, "edge-2087.sock"),
		filepath.Join(m.LogDir, "edge-2087.log"),
	)
	if _, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfg1}); err != nil {
		t.Fatalf("first install failed: %v", err)
	}

	// Second config uses a different tunnel port (2088) but collides on forward port 8443.
	cfg2 := filepath.Join(m.ConfigDir, "edge-2088.yaml")
	writeEdgeConfigForTest(t, cfg2, 2088, "p8443=0.0.0.0:8443->127.0.0.1:8443",
		filepath.Join(m.ConfigDir, "edge-2088-inner.crt"),
		filepath.Join(m.ConfigDir, "edge-2088-inner.key"),
		filepath.Join(m.RunDir, "edge-2088.sock"),
		filepath.Join(m.LogDir, "edge-2088.log"),
	)
	_, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfg2})
	if err == nil || !strings.Contains(err.Error(), "port conflict") || !strings.Contains(err.Error(), "8443") {
		t.Fatalf("expected port conflict error for port 8443, got: %v", err)
	}
}

func TestInstall_FailedStartPrintsJournal(t *testing.T) {
	runner := newFakeRunner()
	runner.states["gotunnel-edge-2087.service"] = [3]string{"failed", "failed", "enabled"}
	runner.journalOut = "Dec 23 19:00:00 host gotunnel: bind: address already in use\n"
	runner.failOn["systemctl enable --now gotunnel-edge-2087.service"] = errors.New("exit status 1")

	m, _, _, stderr := newTestManager(t, runner)
	cfgPath := filepath.Join(m.ConfigDir, "edge-2087.yaml")
	writeEdgeConfigForTest(t, cfgPath, 2087, "p8443=0.0.0.0:8443->127.0.0.1:8443",
		filepath.Join(m.ConfigDir, "edge-2087-inner.crt"),
		filepath.Join(m.ConfigDir, "edge-2087-inner.key"),
		filepath.Join(m.RunDir, "edge-2087.sock"),
		filepath.Join(m.LogDir, "edge-2087.log"),
	)

	_, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfgPath})
	if err == nil {
		t.Fatal("expected Install to fail when service fails to start")
	}
	if !strings.Contains(stderr.String(), "bind: address already in use") {
		t.Fatalf("expected failure journal output in stderr, got:\n%s", stderr.String())
	}
}

func TestRemove_ExplicitName_ManagedCheck_And_PurgeSharedProtection(t *testing.T) {
	runner := newFakeRunner()
	m, _, _, _ := newTestManager(t, runner)

	// Shared cert file referenced by both edge-2087 and edge-2088.
	sharedCert := filepath.Join(m.ConfigDir, "shared-inner.crt")
	uniqueKey1 := filepath.Join(m.ConfigDir, "edge-2087-inner.key")
	uniqueKey2 := filepath.Join(m.ConfigDir, "edge-2088-inner.key")
	log1 := filepath.Join(m.LogDir, "edge-2087.log")
	sock1 := filepath.Join(m.RunDir, "edge-2087.sock")

	for _, f := range []string{sharedCert, uniqueKey1, uniqueKey2, log1, sock1} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(f, []byte("dummy"), 0o600); err != nil {
			t.Fatalf("write %s: %v", f, err)
		}
	}

	cfg1 := filepath.Join(m.ConfigDir, "edge-2087.yaml")
	cfg2 := filepath.Join(m.ConfigDir, "edge-2088.yaml")
	writeEdgeConfigForTest(t, cfg1, 2087, "p8443=0.0.0.0:8443->127.0.0.1:8443", sharedCert, uniqueKey1, sock1, log1)
	writeEdgeConfigForTest(t, cfg2, 2088, "p8444=0.0.0.0:8444->127.0.0.1:8444", sharedCert, uniqueKey2,
		filepath.Join(m.RunDir, "edge-2088.sock"), filepath.Join(m.LogDir, "edge-2088.log"))

	if _, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfg1}); err != nil {
		t.Fatalf("install 1: %v", err)
	}
	if _, err := m.Install(context.Background(), InstallOptions{ConfigPath: cfg2}); err != nil {
		t.Fatalf("install 2: %v", err)
	}

	// rm without explicit name must always fail.
	if err := m.Remove(context.Background(), RemoveOptions{}); err == nil {
		t.Fatal("expected rm with empty name to fail")
	}

	// Unmanaged unit must be refused without --force.
	unmanagedPath := m.UnitPath("manual")
	if err := os.WriteFile(unmanagedPath, []byte("[Unit]\nDescription=Manual\n"), 0o644); err != nil {
		t.Fatalf("write unmanaged unit: %v", err)
	}
	if err := m.Remove(context.Background(), RemoveOptions{Name: "manual"}); err == nil || !strings.Contains(err.Error(), ManagedHeader) {
		t.Fatalf("expected unmanaged unit refusal, got: %v", err)
	}
	if err := m.Remove(context.Background(), RemoveOptions{Name: "manual", Force: true}); err != nil {
		t.Fatalf("rm --force on unmanaged unit failed: %v", err)
	}

	// Purge edge-2087 with --yes: unshared files must be removed, sharedCert must remain!
	if err := m.Remove(context.Background(), RemoveOptions{Name: "edge-2087", Purge: true, Yes: true}); err != nil {
		t.Fatalf("Remove --purge failed: %v", err)
	}
	for _, removed := range []string{cfg1, uniqueKey1, log1, sock1, m.UnitPath("edge-2087")} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed by --purge", removed)
		}
	}
	if _, err := os.Stat(sharedCert); err != nil {
		t.Errorf("expected shared file %s to be preserved because edge-2088 still references it: %v", sharedCert, err)
	}
}

func TestNotifyReady_PureGoUnixgram(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatalf("ListenUnixgram: %v", err)
	}
	defer func() { _ = conn.Close() }()

	t.Setenv("NOTIFY_SOCKET", sockPath)
	if err := NotifyReady(); err != nil {
		t.Fatalf("NotifyReady failed: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read from NOTIFY_SOCKET: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("received %q, want READY=1", got)
	}
}
