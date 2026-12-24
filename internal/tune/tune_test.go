package tune

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedProcSys(t *testing.T, root string, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		p := filepath.Join(root, strings.ReplaceAll(k, ".", string(filepath.Separator)))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
}

func TestApply_WritesAll8KeysAndModulesLoadWhenModprobeNeeded(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc", "sys")
	sysctlPath := filepath.Join(tmp, "etc", "sysctl.d", "99-gotunnel.conf")
	modulesPath := filepath.Join(tmp, "etc", "modules-load.d", "gotunnel-bbr.conf")

	// Start without bbr in available congestion controls and with default non-optimal values.
	seedProcSys(t, procRoot, map[string]string{
		"net.ipv4.tcp_available_congestion_control": "reno cubic",
		"net.core.default_qdisc":                    "pfifo_fast",
		"net.ipv4.tcp_congestion_control":           "cubic",
		"net.core.rmem_max":                         "212992",
		"net.core.wmem_max":                         "212992",
		"net.ipv4.tcp_rmem":                         "4096 131072 6291456",
		"net.ipv4.tcp_wmem":                         "4096 16384 4194304",
		"net.ipv4.tcp_mtu_probing":                  "0",
		"net.ipv4.tcp_slow_start_after_idle":        "1",
	})

	var calls []string
	tuner := &Tuner{
		GOOS:            "linux",
		EUID:            func() int { return 0 },
		ProcSysRoot:     procRoot,
		SysctlConfPath:  sysctlPath,
		ModulesLoadPath: modulesPath,
		SysctlScanPaths: []string{filepath.Join(tmp, "etc", "sysctl.conf"), filepath.Join(tmp, "etc", "sysctl.d")},
		Runner: func(_ context.Context, name string, args ...string) (string, error) {
			cmdLine := name + " " + strings.Join(args, " ")
			calls = append(calls, cmdLine)
			switch {
			case name == "modprobe" && len(args) == 1 && args[0] == "tcp_bbr":
				seedProcSys(t, procRoot, map[string]string{
					"net.ipv4.tcp_available_congestion_control": "reno cubic bbr",
				})
				return "", nil
			case name == "sysctl":
				// Simulate kernel applying all 8 desired values.
				applied := make(map[string]string)
				for _, p := range DesiredParams() {
					applied[p.Key] = p.Value
				}
				seedProcSys(t, procRoot, applied)
				return "", nil
			default:
				return "", errors.New("unexpected command: " + cmdLine)
			}
		},
	}

	res, err := tuner.Apply(context.Background())
	if err != nil {
		t.Fatalf("Apply() failed: %v", err)
	}
	if !res.ModuleLoaded || !res.ModulePersisted {
		t.Fatalf("expected ModuleLoaded=true and ModulePersisted=true, got %+v", res)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("expected no warnings, got %v", res.Warnings)
	}

	// Verify 99-gotunnel.conf has all 8 keys including tcp_slow_start_after_idle = 0.
	confBytes, err := os.ReadFile(sysctlPath)
	if err != nil {
		t.Fatalf("read sysctl conf: %v", err)
	}
	confStr := string(confBytes)
	expectedLines := []string{
		"net.core.default_qdisc = fq",
		"net.ipv4.tcp_congestion_control = bbr",
		"net.core.rmem_max = 16777216",
		"net.core.wmem_max = 16777216",
		"net.ipv4.tcp_rmem = 4096 87380 16777216",
		"net.ipv4.tcp_wmem = 4096 65536 16777216",
		"net.ipv4.tcp_mtu_probing = 1",
		"net.ipv4.tcp_slow_start_after_idle = 0",
	}
	for _, want := range expectedLines {
		if !strings.Contains(confStr, want) {
			t.Errorf("99-gotunnel.conf missing %q\ncontent:\n%s", want, confStr)
		}
	}

	// Verify /etc/modules-load.d/gotunnel-bbr.conf was written with tcp_bbr\n.
	modBytes, err := os.ReadFile(modulesPath)
	if err != nil {
		t.Fatalf("read modules-load conf: %v", err)
	}
	if string(modBytes) != "tcp_bbr\n" {
		t.Fatalf("gotunnel-bbr.conf = %q, want %q", string(modBytes), "tcp_bbr\n")
	}

	// Verify command order: modprobe tcp_bbr -> sysctl -p <path> -> sysctl --system.
	wantCalls := []string{
		"modprobe tcp_bbr",
		"sysctl -p " + sysctlPath,
		"sysctl --system",
	}
	if strings.Join(calls, "|") != strings.Join(wantCalls, "|") {
		t.Fatalf("runner calls = %v, want %v", calls, wantCalls)
	}

	var buf bytes.Buffer
	FormatApply(&buf, res)
	out := buf.String()
	if !strings.Contains(out, "net.ipv4.tcp_slow_start_after_idle") || !strings.Contains(out, "OK") {
		t.Fatalf("unexpected FormatApply output:\n%s", out)
	}
}

func TestApply_WarnsWhenEffectiveValueOverridden(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc", "sys")
	sysctlConf := filepath.Join(tmp, "etc", "sysctl.conf")
	sysctlDir := filepath.Join(tmp, "etc", "sysctl.d")
	sysctlPath := filepath.Join(sysctlDir, "99-gotunnel.conf")
	modulesPath := filepath.Join(tmp, "etc", "modules-load.d", "gotunnel-bbr.conf")

	// Create an overriding /etc/sysctl.conf setting default_qdisc = cake.
	if err := os.MkdirAll(filepath.Dir(sysctlConf), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(sysctlConf, []byte("# local override\nnet.core.default_qdisc = cake\n"), 0o644); err != nil {
		t.Fatalf("write sysctl.conf: %v", err)
	}

	// BBR is already built-in/available -> modprobe must not be called and modules-load file must not be created.
	seedProcSys(t, procRoot, map[string]string{
		"net.ipv4.tcp_available_congestion_control": "reno cubic bbr",
		"net.core.default_qdisc":                    "cake",
		"net.ipv4.tcp_congestion_control":           "cubic",
		"net.core.rmem_max":                         "212992",
		"net.core.wmem_max":                         "212992",
		"net.ipv4.tcp_rmem":                         "4096 131072 6291456",
		"net.ipv4.tcp_wmem":                         "4096 16384 4194304",
		"net.ipv4.tcp_mtu_probing":                  "0",
		"net.ipv4.tcp_slow_start_after_idle":        "1",
	})

	tuner := &Tuner{
		GOOS:            "linux",
		EUID:            func() int { return 0 },
		ProcSysRoot:     procRoot,
		SysctlConfPath:  sysctlPath,
		ModulesLoadPath: modulesPath,
		SysctlScanPaths: []string{sysctlConf, sysctlDir},
		Runner: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "modprobe" {
				t.Fatalf("unexpected modprobe when bbr already available")
			}
			// Simulate sysctl --system leaving default_qdisc as cake due to /etc/sysctl.conf.
			applied := make(map[string]string)
			for _, p := range DesiredParams() {
				applied[p.Key] = p.Value
			}
			applied["net.core.default_qdisc"] = "cake"
			seedProcSys(t, procRoot, applied)
			return "", nil
		},
	}

	res, err := tuner.Apply(context.Background())
	if err != nil {
		t.Fatalf("Apply() failed: %v", err)
	}
	if res.ModuleLoaded || res.ModulePersisted {
		t.Fatalf("expected no module load/persist when bbr already available, got %+v", res)
	}
	if _, err := os.Stat(modulesPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s not to exist, stat err=%v", modulesPath, err)
	}
	if len(res.Warnings) != 1 {
		t.Fatalf("expected 1 override warning, got %v", res.Warnings)
	}
	warn := res.Warnings[0]
	if !strings.Contains(warn, "net.core.default_qdisc") || !strings.Contains(warn, "cake") || !strings.Contains(warn, sysctlConf) {
		t.Fatalf("warning missing expected details: %q", warn)
	}

	var buf bytes.Buffer
	FormatApply(&buf, res)
	out := buf.String()
	if !strings.Contains(out, "OVERRIDDEN") || !strings.Contains(out, sysctlConf) {
		t.Fatalf("FormatApply output missing override warning:\n%s", out)
	}
}

func TestCheck_FormattingAndOptimality(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc", "sys")

	// Suboptimal case
	seedProcSys(t, procRoot, map[string]string{
		"net.ipv4.tcp_congestion_control":    "cubic",
		"net.core.default_qdisc":             "pfifo_fast",
		"net.ipv4.tcp_mtu_probing":           "0",
		"net.ipv4.tcp_slow_start_after_idle": "1",
		"net.ipv4.tcp_rmem":                  "4096 131072 6291456",
		"net.ipv4.tcp_wmem":                  "4096 16384 4194304",
	})

	tuner := &Tuner{
		GOOS:         "linux",
		ProcSysRoot:  procRoot,
		UlimitNoFile: func() (uint64, error) { return 1024, nil },
	}

	res, err := tuner.Check()
	if err != nil {
		t.Fatalf("Check() failed: %v", err)
	}
	if res.Optimal {
		t.Fatalf("expected Optimal=false for default kernel settings")
	}

	var buf bytes.Buffer
	FormatCheck(&buf, res)
	out := buf.String()
	for _, want := range []string{
		"net.ipv4.tcp_congestion_control",
		"net.core.default_qdisc",
		"net.ipv4.tcp_mtu_probing",
		"net.ipv4.tcp_slow_start_after_idle",
		"net.ipv4.tcp_rmem",
		"net.ipv4.tcp_wmem",
		"ulimit -n",
		"Overall: SUBOPTIMAL",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("FormatCheck output missing %q:\n%s", want, out)
		}
	}

	// Optimal case
	seedProcSys(t, procRoot, map[string]string{
		"net.ipv4.tcp_congestion_control":    "bbr",
		"net.core.default_qdisc":             "fq",
		"net.ipv4.tcp_mtu_probing":           "1",
		"net.ipv4.tcp_slow_start_after_idle": "0",
		"net.ipv4.tcp_rmem":                  "4096 87380 16777216",
		"net.ipv4.tcp_wmem":                  "4096 65536 16777216",
	})
	tuner.UlimitNoFile = func() (uint64, error) { return 1048576, nil }

	resOpt, err := tuner.Check()
	if err != nil {
		t.Fatalf("Check() optimal failed: %v", err)
	}
	if !resOpt.Optimal {
		t.Fatalf("expected Optimal=true, got %+v", resOpt)
	}
	buf.Reset()
	FormatCheck(&buf, resOpt)
	if !strings.Contains(buf.String(), "Overall: OPTIMAL") {
		t.Fatalf("expected Overall: OPTIMAL in output:\n%s", buf.String())
	}
}

func TestRevert_RemovesFilesReloadsAndPrintsRebootNote(t *testing.T) {
	tmp := t.TempDir()
	sysctlPath := filepath.Join(tmp, "etc", "sysctl.d", "99-gotunnel.conf")
	modulesPath := filepath.Join(tmp, "etc", "modules-load.d", "gotunnel-bbr.conf")

	if err := writeFileWithDir(sysctlPath, RenderSysctlConf(), 0o644); err != nil {
		t.Fatalf("write sysctl conf: %v", err)
	}
	if err := writeFileWithDir(modulesPath, "tcp_bbr\n", 0o644); err != nil {
		t.Fatalf("write modules conf: %v", err)
	}

	var calls []string
	tuner := &Tuner{
		GOOS:            "linux",
		EUID:            func() int { return 0 },
		SysctlConfPath:  sysctlPath,
		ModulesLoadPath: modulesPath,
		Runner: func(_ context.Context, name string, args ...string) (string, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return "", nil
		},
	}

	res, err := tuner.Revert(context.Background())
	if err != nil {
		t.Fatalf("Revert() failed: %v", err)
	}
	if len(res.RemovedFiles) != 2 {
		t.Fatalf("expected 2 removed files, got %v", res.RemovedFiles)
	}
	for _, p := range []string{sysctlPath, modulesPath} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be removed, stat err=%v", p, err)
		}
	}
	if len(calls) != 1 || calls[0] != "sysctl --system" {
		t.Fatalf("expected single 'sysctl --system' call, got %v", calls)
	}

	var buf bytes.Buffer
	FormatRevert(&buf, res)
	out := buf.String()
	if !strings.Contains(out, "reboot") || !strings.Contains(out, "99-gotunnel.conf") || !strings.Contains(out, "gotunnel-bbr.conf") {
		t.Fatalf("unexpected FormatRevert output:\n%s", out)
	}
}

func TestGuardrails_NonLinuxNonRootAndUnsupportedBBR(t *testing.T) {
	t.Run("non-linux", func(t *testing.T) {
		tuner := &Tuner{GOOS: "darwin", EUID: func() int { return 0 }}
		if _, err := tuner.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "only supported on Linux") {
			t.Fatalf("expected non-Linux error, got %v", err)
		}
		if _, err := tuner.Check(); err == nil || !strings.Contains(err.Error(), "only supported on Linux") {
			t.Fatalf("expected non-Linux check error, got %v", err)
		}
	})

	t.Run("non-root", func(t *testing.T) {
		tuner := &Tuner{GOOS: "linux", EUID: func() int { return 1000 }}
		if _, err := tuner.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatalf("expected non-root apply error, got %v", err)
		}
		if _, err := tuner.Revert(context.Background()); err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatalf("expected non-root revert error, got %v", err)
		}
	})

	t.Run("bbr-unsupported", func(t *testing.T) {
		tmp := t.TempDir()
		procRoot := filepath.Join(tmp, "proc", "sys")
		seedProcSys(t, procRoot, map[string]string{
			"net.ipv4.tcp_available_congestion_control": "reno cubic",
		})
		tuner := &Tuner{
			GOOS:        "linux",
			EUID:        func() int { return 0 },
			ProcSysRoot: procRoot,
			Runner: func(_ context.Context, name string, args ...string) (string, error) {
				return "modprobe: FATAL: Module tcp_bbr not found", errors.New("exit status 1")
			},
		}
		if _, err := tuner.Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "BBR") {
			t.Fatalf("expected clear BBR unsupported error, got %v", err)
		}
	})
}
