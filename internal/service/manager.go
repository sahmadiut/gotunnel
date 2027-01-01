package service

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
)

const (
	// ManagedHeader is placed on the first line of every systemd unit created by `gotunnel svc`.
	ManagedHeader = "# Managed by gotunnel svc"
	// UnitPrefix is the filename prefix for GoTunnel systemd service units.
	UnitPrefix = "gotunnel-"
	// UnitSuffix is the filename suffix for systemd service units.
	UnitSuffix = ".service"
	// DefaultUnitDir is the default Linux systemd unit directory.
	DefaultUnitDir = "/etc/systemd/system"
)

// CommandRunner abstracts external command execution (`systemctl`, `journalctl`) for unit testing.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, stderr string, err error)
	RunInteractive(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error
	LookPath(file string) (string, error)
}

// ExecRunner executes real OS commands via os/exec.
type ExecRunner struct{}

// Run executes a command and captures its stdout and stderr.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// RunInteractive executes a command streaming directly to stdout and stderr.
func (ExecRunner) RunInteractive(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

// LookPath searches for an executable in PATH.
func (ExecRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

// UnitInfo describes an installed GoTunnel systemd service unit.
type UnitInfo struct {
	Name          string
	UnitName      string
	UnitPath      string
	Managed       bool
	Mode          string
	ConfigPath    string
	ActiveState   string
	SubState      string
	UnitFileState string
}

// InstallOptions configures `gotunnel svc install`.
type InstallOptions struct {
	ConfigPath string
	Name       string
	Force      bool
}

// RemoveOptions configures `gotunnel svc rm`.
type RemoveOptions struct {
	Name  string
	Purge bool
	Yes   bool
	Force bool
}

// Manager manages multi-instance GoTunnel systemd services with injectable dependencies for testing.
type Manager struct {
	UnitDir      string
	ConfigDir    string
	RunDir       string
	LogDir       string
	Runner       CommandRunner
	GetEuid      func() int
	Executable   func() (string, error)
	CheckSystemd func() error
	IsTmpPath    func(string) bool
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
}

// NewManager creates a Manager configured with standard Linux paths and OS command runner.
func NewManager() *Manager {
	m := &Manager{
		UnitDir:    DefaultUnitDir,
		ConfigDir:  config.DefaultConfigDir,
		RunDir:     config.DefaultRunDir,
		LogDir:     config.DefaultLogDir,
		Runner:     ExecRunner{},
		GetEuid:    os.Geteuid,
		Executable: os.Executable,
		IsTmpPath:  isInTmp,
		Stdin:      os.Stdin,
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
	}
	m.CheckSystemd = m.defaultCheckSystemd
	return m
}

func (m *Manager) defaultCheckSystemd() error {
	if m.Runner == nil {
		return errors.New("command runner is not configured")
	}
	if _, err := m.Runner.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl is not available on this host: %w", err)
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return fmt.Errorf("systemd does not appear to be running as PID 1 (/run/systemd/system unavailable)")
	}
	return nil
}

func (m *Manager) requireRoot() error {
	euidFn := m.GetEuid
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	if euidFn() != 0 {
		return errors.New("root privileges are required for this command (run with sudo)")
	}
	return nil
}

func (m *Manager) requireSystemd() error {
	if m.CheckSystemd != nil {
		return m.CheckSystemd()
	}
	return m.defaultCheckSystemd()
}

// NormalizeName strips optional "gotunnel-" prefix and ".service" suffix and validates the instance name.
func NormalizeName(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, UnitPrefix)
	s = strings.TrimSuffix(s, UnitSuffix)
	if err := config.ValidateInstanceName(s); err != nil {
		return "", err
	}
	return s, nil
}

// UnitName returns the full systemd unit name (e.g., "gotunnel-edge-2087.service").
func UnitName(name string) string {
	return UnitPrefix + name + UnitSuffix
}

// UnitPath returns the full path to the unit file inside UnitDir.
func (m *Manager) UnitPath(name string) string {
	return filepath.Join(m.UnitDir, UnitName(name))
}

// List enumerates all installed gotunnel-*.service units (running and stopped) and queries their live systemd state.
func (m *Manager) List(ctx context.Context) ([]UnitInfo, error) {
	pattern := filepath.Join(m.UnitDir, UnitPrefix+"*"+UnitSuffix)
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("list systemd units: %w", err)
	}
	sort.Strings(matches)

	units := make([]UnitInfo, 0, len(matches))
	for _, path := range matches {
		info, err := ParseUnitFile(path)
		if err != nil {
			continue
		}
		if m.Runner != nil {
			active, sub, fileState := m.querySystemdState(ctx, info.UnitName)
			info.ActiveState = active
			info.SubState = sub
			info.UnitFileState = fileState
		}
		units = append(units, info)
	}
	return units, nil
}

// FormatListTable renders a clean aligned table of installed units.
func FormatListTable(w io.Writer, units []UnitInfo) {
	if len(units) == 0 {
		fmt.Fprintln(w, "No GoTunnel services installed.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tACTIVE\tSUBSTATE\tCONFIG")
	for _, u := range units {
		active := u.ActiveState
		if active == "" {
			active = "unknown"
		}
		sub := u.SubState
		if sub == "" {
			sub = "unknown"
		}
		cfg := u.ConfigPath
		if cfg == "" {
			cfg = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Name, active, sub, cfg)
	}
	_ = tw.Flush()
}

// ResolveName resolves an optional service name.
// When rawName is empty and allowAutoSelect is true, auto-selects if exactly 1 service is installed.
func (m *Manager) ResolveName(ctx context.Context, rawName string, allowAutoSelect bool) (string, error) {
	if strings.TrimSpace(rawName) != "" {
		name, err := NormalizeName(rawName)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(m.UnitPath(name)); err != nil {
			return "", fmt.Errorf("service %q is not installed (%s not found)", name, m.UnitPath(name))
		}
		return name, nil
	}

	if !allowAutoSelect {
		return "", errors.New("service name is required")
	}

	units, err := m.List(ctx)
	if err != nil {
		return "", err
	}
	switch len(units) {
	case 0:
		return "", errors.New("no GoTunnel services are installed")
	case 1:
		return units[0].Name, nil
	default:
		var buf strings.Builder
		FormatListTable(&buf, units)
		names := make([]string, 0, len(units))
		for _, u := range units {
			names = append(names, u.Name)
		}
		return "", fmt.Errorf("multiple GoTunnel services are installed; specify one of [%s]:\n%s",
			strings.Join(names, ", "), strings.TrimRight(buf.String(), "\n"))
	}
}

// Install validates the binary/config, checks for port conflicts, writes the systemd unit file,
// reloads systemd, enables and starts the service, and verifies it reaches active/running.
func (m *Manager) Install(ctx context.Context, opts InstallOptions) (*UnitInfo, error) {
	if err := m.requireRoot(); err != nil {
		return nil, err
	}
	if err := m.requireSystemd(); err != nil {
		return nil, err
	}

	if strings.TrimSpace(opts.ConfigPath) == "" {
		return nil, errors.New("--config (-c) is required")
	}
	absCfg, err := filepath.Abs(opts.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("resolve config path: %w", err)
	}
	tmpCheck := m.IsTmpPath
	if tmpCheck == nil {
		tmpCheck = isInTmp
	}
	if tmpCheck(absCfg) {
		return nil, fmt.Errorf("refusing to install service with config inside /tmp (%s); place config in %s", absCfg, m.ConfigDir)
	}

	execFn := m.Executable
	if execFn == nil {
		execFn = os.Executable
	}
	binPath, err := execFn()
	if err != nil {
		return nil, fmt.Errorf("resolve gotunnel binary path: %w", err)
	}
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return nil, fmt.Errorf("resolve absolute binary path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(absBin); err == nil {
		absBin = resolved
	}
	if tmpCheck(absBin) {
		return nil, fmt.Errorf("refusing to install service using binary inside /tmp (%s); install gotunnel to /usr/local/bin/gotunnel first", absBin)
	}

	rawCfg, err := config.LoadFile(absCfg)
	if err != nil {
		return nil, fmt.Errorf("invalid configuration %s: %w", absCfg, err)
	}

	var (
		mode        string
		defaultName string
		edgeCfg     *config.EdgeConfig
	)
	switch cfg := rawCfg.(type) {
	case *config.EdgeConfig:
		mode = config.ModeEdge
		defaultName = config.DefaultEdgeInstanceNameFromAddr(cfg.Listen.TunnelAddr)
		edgeCfg = cfg
	case *config.ExitConfig:
		mode = config.ModeExit
		defaultName = config.DefaultExitInstanceName(cfg.Server.Addr)
	default:
		return nil, fmt.Errorf("unsupported configuration type %T", rawCfg)
	}

	name := defaultName
	if strings.TrimSpace(opts.Name) != "" {
		name, err = NormalizeName(opts.Name)
		if err != nil {
			return nil, err
		}
	} else if err := config.ValidateInstanceName(name); err != nil {
		return nil, err
	}

	unitPath := m.UnitPath(name)
	if _, err := os.Stat(unitPath); err == nil && !opts.Force {
		return nil, fmt.Errorf("service %q already exists at %s; pass --force to overwrite", name, unitPath)
	}

	if edgeCfg != nil {
		if err := m.checkPortConflicts(name, edgeCfg); err != nil {
			return nil, err
		}
	}

	unitContent := RenderUnitFile(name, absBin, mode, absCfg)
	if err := os.MkdirAll(m.UnitDir, 0o755); err != nil {
		return nil, fmt.Errorf("create unit directory %s: %w", m.UnitDir, err)
	}
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		return nil, fmt.Errorf("write unit file %s: %w", unitPath, err)
	}

	unitName := UnitName(name)
	if _, stderr, err := m.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return nil, fmt.Errorf("systemctl daemon-reload failed: %w (%s)", err, strings.TrimSpace(stderr))
	}

	_, startStderr, startErr := m.Runner.Run(ctx, "systemctl", "enable", "--now", unitName)
	active, sub, fileState := m.querySystemdState(ctx, unitName)
	if startErr != nil || active != "active" || sub != "running" {
		m.printFailureJournal(ctx, unitName)
		if startErr != nil {
			return nil, fmt.Errorf("failed to start %s: %w (%s)", unitName, startErr, strings.TrimSpace(startStderr))
		}
		return nil, fmt.Errorf("service %s did not reach active/running state (got %s/%s)", unitName, active, sub)
	}

	return &UnitInfo{
		Name:          name,
		UnitName:      unitName,
		UnitPath:      unitPath,
		Managed:       true,
		Mode:          mode,
		ConfigPath:    absCfg,
		ActiveState:   active,
		SubState:      sub,
		UnitFileState: fileState,
	}, nil
}

// Start starts a single installed GoTunnel service.
func (m *Manager) Start(ctx context.Context, rawName string) (string, error) {
	if err := m.requireRoot(); err != nil {
		return "", err
	}
	if err := m.requireSystemd(); err != nil {
		return "", err
	}
	name, err := m.ResolveName(ctx, rawName, true)
	if err != nil {
		return "", err
	}
	unitName := UnitName(name)
	if _, stderr, err := m.Runner.Run(ctx, "systemctl", "start", unitName); err != nil {
		m.printFailureJournal(ctx, unitName)
		return name, fmt.Errorf("systemctl start %s failed: %w (%s)", unitName, err, strings.TrimSpace(stderr))
	}
	return name, nil
}

// Stop stops a single service or all installed GoTunnel services when rawName is "all".
func (m *Manager) Stop(ctx context.Context, rawName string) ([]string, error) {
	return m.runLifecycleAction(ctx, "stop", rawName)
}

// Restart restarts a single service or all installed GoTunnel services when rawName is "all".
func (m *Manager) Restart(ctx context.Context, rawName string) ([]string, error) {
	return m.runLifecycleAction(ctx, "restart", rawName)
}

func (m *Manager) runLifecycleAction(ctx context.Context, action, rawName string) ([]string, error) {
	if err := m.requireRoot(); err != nil {
		return nil, err
	}
	if err := m.requireSystemd(); err != nil {
		return nil, err
	}

	if strings.EqualFold(strings.TrimSpace(rawName), "all") {
		units, err := m.List(ctx)
		if err != nil {
			return nil, err
		}
		if len(units) == 0 {
			return nil, errors.New("no GoTunnel services are installed")
		}
		var acted []string
		for _, u := range units {
			if _, stderr, err := m.Runner.Run(ctx, "systemctl", action, u.UnitName); err != nil {
				if action == "restart" {
					m.printFailureJournal(ctx, u.UnitName)
				}
				return acted, fmt.Errorf("systemctl %s %s failed: %w (%s)", action, u.UnitName, err, strings.TrimSpace(stderr))
			}
			acted = append(acted, u.Name)
		}
		return acted, nil
	}

	name, err := m.ResolveName(ctx, rawName, true)
	if err != nil {
		return nil, err
	}
	unitName := UnitName(name)
	if _, stderr, err := m.Runner.Run(ctx, "systemctl", action, unitName); err != nil {
		if action == "restart" {
			m.printFailureJournal(ctx, unitName)
		}
		return nil, fmt.Errorf("systemctl %s %s failed: %w (%s)", action, unitName, err, strings.TrimSpace(stderr))
	}
	return []string{name}, nil
}

// Logs streams or prints systemd journal logs for the resolved service.
func (m *Manager) Logs(ctx context.Context, rawName string, follow bool, lines int) error {
	if err := m.requireSystemd(); err != nil {
		return err
	}
	name, err := m.ResolveName(ctx, rawName, true)
	if err != nil {
		return err
	}
	if lines <= 0 {
		lines = 100
	}
	args := []string{"-u", UnitName(name), "-n", strconv.Itoa(lines), "--no-pager"}
	if follow {
		args = append(args, "-f")
	}
	return m.Runner.RunInteractive(ctx, m.stdout(), m.stderr(), "journalctl", args...)
}

// Status prints concise systemd unit status plus live admin socket summary when running.
func (m *Manager) Status(ctx context.Context, rawName string) error {
	if err := m.requireSystemd(); err != nil {
		return err
	}
	name, err := m.ResolveName(ctx, rawName, true)
	if err != nil {
		return err
	}
	info, err := ParseUnitFile(m.UnitPath(name))
	if err != nil {
		return err
	}
	active, sub, fileState := m.querySystemdState(ctx, info.UnitName)
	info.ActiveState = active
	info.SubState = sub
	info.UnitFileState = fileState

	out := m.stdout()
	fmt.Fprintf(out, "Service:  %s (%s)\n", info.Name, info.UnitName)
	fmt.Fprintf(out, "State:    %s (%s) | enabled=%s\n", info.ActiveState, info.SubState, info.UnitFileState)
	if info.ConfigPath != "" {
		fmt.Fprintf(out, "Config:   %s\n", info.ConfigPath)
	}

	if info.ActiveState == "active" {
		if sock, err := m.ResolveAdminSocket(name); err == nil && sock != "" && admin.IsSocketLive(sock) {
			st, err := admin.NewClient(sock).FetchStatus(ctx, false)
			if err == nil {
				fmt.Fprintln(out)
				admin.FormatTable(out, st, false)
			}
		}
	}
	return nil
}

// Remove stops, disables, and removes a GoTunnel systemd unit, optionally purging unshared files.
func (m *Manager) Remove(ctx context.Context, opts RemoveOptions) error {
	if err := m.requireRoot(); err != nil {
		return err
	}
	if err := m.requireSystemd(); err != nil {
		return err
	}
	if strings.TrimSpace(opts.Name) == "" {
		return errors.New("service name is required for rm (auto-select is disabled for safety)")
	}
	name, err := NormalizeName(opts.Name)
	if err != nil {
		return err
	}

	unitPath := m.UnitPath(name)
	if _, err := os.Stat(unitPath); err != nil {
		return fmt.Errorf("service %q is not installed (%s not found)", name, unitPath)
	}

	info, err := ParseUnitFile(unitPath)
	if err != nil {
		return fmt.Errorf("parse unit file %s: %w", unitPath, err)
	}
	if !info.Managed && !opts.Force {
		return fmt.Errorf("refusing to remove %s: unit is missing %q header (pass --force to override)", info.UnitName, ManagedHeader)
	}

	var purgeCandidates []string
	if opts.Purge && info.ConfigPath != "" {
		purgeCandidates = m.collectReferencedFiles(info.ConfigPath)
	}

	if opts.Purge && !opts.Yes {
		fmt.Fprintf(m.stdout(), "Remove service %s and purge its config/cert/log/socket files? [y/N]: ", info.UnitName)
		reader := bufio.NewReader(m.stdin())
		line, _ := reader.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			return errors.New("aborted by user")
		}
	}

	// Stop and disable (best-effort in case already stopped/disabled).
	_, _, _ = m.Runner.Run(ctx, "systemctl", "stop", info.UnitName)
	_, _, _ = m.Runner.Run(ctx, "systemctl", "disable", info.UnitName)

	if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove unit file %s: %w", unitPath, err)
	}
	if _, stderr, err := m.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w (%s)", err, strings.TrimSpace(stderr))
	}

	if opts.Purge && len(purgeCandidates) > 0 {
		sharedFiles := m.collectOtherUnitsFiles(name)
		for _, f := range purgeCandidates {
			clean := filepath.Clean(f)
			if !isWithinAnyDir(clean, m.ConfigDir, m.LogDir, m.RunDir) {
				continue
			}
			if sharedFiles[clean] {
				continue
			}
			_ = os.Remove(clean)
		}
	}

	return nil
}

// ResolveAdminSocket resolves name -> unit file -> config -> admin_socket.
// Falls back to <RunDir>/<name>.sock if no unit exists or the config does not specify an admin_socket.
func (m *Manager) ResolveAdminSocket(rawName string) (string, error) {
	name, err := NormalizeName(rawName)
	if err != nil {
		return "", err
	}
	unitPath := m.UnitPath(name)
	if info, err := ParseUnitFile(unitPath); err == nil && info.ConfigPath != "" {
		if rawCfg, err := config.LoadFile(info.ConfigPath); err == nil {
			switch cfg := rawCfg.(type) {
			case *config.EdgeConfig:
				if strings.TrimSpace(cfg.Listen.AdminSocket) != "" {
					return cfg.Listen.AdminSocket, nil
				}
			case *config.ExitConfig:
				if strings.TrimSpace(cfg.Server.AdminSocket) != "" {
					return cfg.Server.AdminSocket, nil
				}
			}
		}
	}
	return config.InstanceAdminSocketPath(m.RunDir, name), nil
}

// RenderUnitFile generates the systemd unit file content for a GoTunnel instance.
func RenderUnitFile(name, absBin, mode, absCfg string) string {
	execStart := fmt.Sprintf("%s %s -c %s", quoteSystemdArg(absBin), mode, quoteSystemdArg(absCfg))
	return fmt.Sprintf(`%s
[Unit]
Description=GoTunnel (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=%s
Restart=always
RestartSec=2s
RestartPreventExitStatus=78
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
RuntimeDirectory=gotunnel
RuntimeDirectoryPreserve=yes
LogsDirectory=gotunnel

[Install]
WantedBy=multi-user.target
`, ManagedHeader, name, execStart)
}

// ParseUnitFile parses a systemd unit file to extract ownership marker, mode, and config path.
func ParseUnitFile(path string) (UnitInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return UnitInfo{}, err
	}
	base := filepath.Base(path)
	name := strings.TrimPrefix(base, UnitPrefix)
	name = strings.TrimSuffix(name, UnitSuffix)

	info := UnitInfo{
		Name:     name,
		UnitName: base,
		UnitPath: path,
	}

	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == ManagedHeader {
		info.Managed = true
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ExecStart=") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "ExecStart="))
			mode, cfgPath := parseExecStart(val)
			info.Mode = mode
			info.ConfigPath = cfgPath
			break
		}
	}
	return info, nil
}

func parseExecStart(val string) (mode string, cfgPath string) {
	tokens := splitSystemdArgs(val)
	for i := 1; i < len(tokens); i++ {
		tok := tokens[i]
		switch {
		case tok == config.ModeEdge || tok == config.ModeExit || tok == "run":
			if mode == "" {
				mode = tok
			}
		case tok == "-c" || tok == "--config":
			if i+1 < len(tokens) {
				cfgPath = tokens[i+1]
				i++
			}
		case strings.HasPrefix(tok, "--config="):
			cfgPath = strings.TrimPrefix(tok, "--config=")
		case strings.HasPrefix(tok, "-c="):
			cfgPath = strings.TrimPrefix(tok, "-c=")
		}
	}
	return mode, cfgPath
}

func splitSystemdArgs(s string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	inToken := false

	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			inToken = true
		case r == ' ' || r == '\t':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args
}

func quoteSystemdArg(s string) string {
	if strings.ContainsAny(s, " \t\"") {
		return strconv.Quote(s)
	}
	return s
}

func (m *Manager) querySystemdState(ctx context.Context, unitName string) (active, sub, fileState string) {
	stdout, _, err := m.Runner.Run(ctx, "systemctl", "show", unitName,
		"--property=ActiveState,SubState,UnitFileState", "--no-pager")
	if err != nil {
		return "unknown", "unknown", "unknown"
	}
	active, sub, fileState = "unknown", "unknown", "unknown"
	for _, line := range strings.Split(stdout, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			active = v
		case "SubState":
			sub = v
		case "UnitFileState":
			fileState = v
		}
	}
	return active, sub, fileState
}

func (m *Manager) printFailureJournal(ctx context.Context, unitName string) {
	if m.Runner == nil {
		return
	}
	stdout, stderr, _ := m.Runner.Run(ctx, "journalctl", "-u", unitName, "-n", "30", "--no-pager")
	errOut := m.stderr()
	fmt.Fprintf(errOut, "--- Last 30 journal lines for %s ---\n", unitName)
	if strings.TrimSpace(stdout) != "" {
		fmt.Fprintln(errOut, strings.TrimRight(stdout, "\n"))
	} else if strings.TrimSpace(stderr) != "" {
		fmt.Fprintln(errOut, strings.TrimRight(stderr, "\n"))
	} else {
		fmt.Fprintln(errOut, "(no journal output)")
	}
}

func (m *Manager) checkPortConflicts(newName string, newEdge *config.EdgeConfig) error {
	newPorts, err := extractEdgeListenPorts(newEdge)
	if err != nil {
		return err
	}
	if len(newPorts) == 0 {
		return nil
	}

	pattern := filepath.Join(m.UnitDir, UnitPrefix+"*"+UnitSuffix)
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil
	}
	sort.Strings(matches)

	for _, unitPath := range matches {
		info, err := ParseUnitFile(unitPath)
		if err != nil || info.Name == newName || info.ConfigPath == "" {
			continue
		}
		rawCfg, err := config.LoadFile(info.ConfigPath)
		if err != nil {
			continue
		}
		otherEdge, ok := rawCfg.(*config.EdgeConfig)
		if !ok {
			continue
		}
		otherPorts, err := extractEdgeListenPorts(otherEdge)
		if err != nil {
			continue
		}
		for port := range newPorts {
			if otherPorts[port] {
				return fmt.Errorf("port conflict: TCP port %d is already in use by installed service %q (%s)", port, info.Name, info.ConfigPath)
			}
		}
	}
	return nil
}

func extractEdgeListenPorts(cfg *config.EdgeConfig) (map[uint16]bool, error) {
	ports := make(map[uint16]bool)
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.Listen.TunnelAddr)); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
			ports[uint16(p)] = true
		}
	}
	rules, err := config.ParseAndValidateForwards(cfg.Forwards, cfg.Performance.MaxTotalListeners)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		for _, p := range r.ActivePorts {
			ports[p] = true
		}
	}
	return ports, nil
}

func (m *Manager) collectReferencedFiles(cfgPath string) []string {
	var files []string
	seen := make(map[string]bool)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			files = append(files, clean)
		}
	}

	add(cfgPath)
	rawCfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return files
	}
	switch cfg := rawCfg.(type) {
	case *config.EdgeConfig:
		add(cfg.TLS.CertFile)
		add(cfg.TLS.KeyFile)
		add(cfg.Listen.AdminSocket)
		add(cfg.Logging.File)
	case *config.ExitConfig:
		add(cfg.Server.AdminSocket)
		add(cfg.Logging.File)
	}
	return files
}

func (m *Manager) collectOtherUnitsFiles(excludeName string) map[string]bool {
	used := make(map[string]bool)
	pattern := filepath.Join(m.UnitDir, UnitPrefix+"*"+UnitSuffix)
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return used
	}
	for _, path := range matches {
		info, err := ParseUnitFile(path)
		if err != nil || info.Name == excludeName || info.ConfigPath == "" {
			continue
		}
		for _, f := range m.collectReferencedFiles(info.ConfigPath) {
			used[filepath.Clean(f)] = true
		}
	}
	return used
}

func isInTmp(p string) bool {
	clean := filepath.Clean(p)
	return clean == "/tmp" || strings.HasPrefix(clean, "/tmp"+string(filepath.Separator))
}

func isWithinAnyDir(p string, dirs ...string) bool {
	cleanP := filepath.Clean(p)
	for _, d := range dirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		cleanD := filepath.Clean(d)
		rel, err := filepath.Rel(cleanD, cleanP)
		if err != nil {
			continue
		}
		if rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (m *Manager) stdin() io.Reader {
	if m.Stdin != nil {
		return m.Stdin
	}
	return os.Stdin
}

func (m *Manager) stdout() io.Writer {
	if m.Stdout != nil {
		return m.Stdout
	}
	return os.Stdout
}

func (m *Manager) stderr() io.Writer {
	if m.Stderr != nil {
		return m.Stderr
	}
	return os.Stderr
}
