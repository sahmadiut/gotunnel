package tune

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

const (
	// DefaultSysctlConfPath is the drop-in sysctl config written by `gotunnel tune`.
	DefaultSysctlConfPath = "/etc/sysctl.d/99-gotunnel.conf"
	// DefaultModulesLoadPath persists tcp_bbr across reboots when modprobe was required.
	DefaultModulesLoadPath = "/etc/modules-load.d/gotunnel-bbr.conf"
	// DefaultProcSysRoot is the standard Linux /proc/sys mount point.
	DefaultProcSysRoot = "/proc/sys"
	// MinOptimalNoFile is the recommended minimum open file descriptor limit for high-concurrency tunnels.
	MinOptimalNoFile uint64 = 65535
)

// Param defines one desired Linux sysctl key/value pair.
type Param struct {
	Key   string
	Value string
}

// DesiredParams returns the ordered list of Linux sysctl parameters applied by `gotunnel tune`.
func DesiredParams() []Param {
	return []Param{
		{Key: "net.core.default_qdisc", Value: "fq"},
		{Key: "net.ipv4.tcp_congestion_control", Value: "bbr"},
		{Key: "net.core.rmem_max", Value: "16777216"},
		{Key: "net.core.wmem_max", Value: "16777216"},
		{Key: "net.ipv4.tcp_rmem", Value: "4096 87380 16777216"},
		{Key: "net.ipv4.tcp_wmem", Value: "4096 65536 16777216"},
		{Key: "net.ipv4.tcp_mtu_probing", Value: "1"},
		{Key: "net.ipv4.tcp_slow_start_after_idle", Value: "0"},
	}
}

// CommandRunner executes an external command and returns combined output.
type CommandRunner func(ctx context.Context, name string, args ...string) (string, error)

func defaultRunner(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Tuner manages reversible Linux BBR + FQ + high-BDP sysctl tuning with injectable system dependencies.
type Tuner struct {
	GOOS            string
	EUID            func() int
	ProcSysRoot     string
	SysctlConfPath  string
	ModulesLoadPath string
	SysctlScanPaths []string
	Runner          CommandRunner
	UlimitNoFile    func() (uint64, error)
}

// NewTuner creates a Tuner configured with standard Linux system paths.
func NewTuner() *Tuner {
	return &Tuner{
		GOOS:            runtime.GOOS,
		EUID:            os.Geteuid,
		ProcSysRoot:     DefaultProcSysRoot,
		SysctlConfPath:  DefaultSysctlConfPath,
		ModulesLoadPath: DefaultModulesLoadPath,
		SysctlScanPaths: []string{"/etc/sysctl.conf", "/etc/sysctl.d"},
		Runner:          defaultRunner,
		UlimitNoFile:    defaultUlimitNoFile,
	}
}

func (t *Tuner) initDefaults() {
	if t.GOOS == "" {
		t.GOOS = runtime.GOOS
	}
	if t.EUID == nil {
		t.EUID = os.Geteuid
	}
	if t.ProcSysRoot == "" {
		t.ProcSysRoot = DefaultProcSysRoot
	}
	if t.SysctlConfPath == "" {
		t.SysctlConfPath = DefaultSysctlConfPath
	}
	if t.ModulesLoadPath == "" {
		t.ModulesLoadPath = DefaultModulesLoadPath
	}
	if len(t.SysctlScanPaths) == 0 {
		t.SysctlScanPaths = []string{"/etc/sysctl.conf", "/etc/sysctl.d"}
	}
	if t.Runner == nil {
		t.Runner = defaultRunner
	}
	if t.UlimitNoFile == nil {
		t.UlimitNoFile = defaultUlimitNoFile
	}
}

// ParamDiff records before, desired, and live effective values for one sysctl key.
type ParamDiff struct {
	Key     string
	Before  string
	Desired string
	After   string
	Matched bool
}

// ApplyResult summarizes a `gotunnel tune` execution.
type ApplyResult struct {
	SysctlConfPath  string
	ModulesLoadPath string
	ModuleLoaded    bool
	ModulePersisted bool
	Diffs           []ParamDiff
	Warnings        []string
}

// CheckEntry records one live kernel parameter inspected by `gotunnel tune --check`.
type CheckEntry struct {
	Key     string
	Current string
	Desired string
	Optimal bool
}

// CheckResult summarizes a read-only `gotunnel tune --check` inspection.
type CheckResult struct {
	Entries       []CheckEntry
	UlimitNoFile  uint64
	UlimitOptimal bool
	UlimitErr     string
	Optimal       bool
}

// RevertResult summarizes a `gotunnel tune --revert` execution.
type RevertResult struct {
	RemovedFiles []string
	RebootNote   string
}

func (t *Tuner) requireLinuxRoot(action string) error {
	t.initDefaults()
	if t.GOOS != "linux" {
		return fmt.Errorf("gotunnel tune (%s) is only supported on Linux (current OS: %s)", action, t.GOOS)
	}
	if t.EUID() != 0 {
		return fmt.Errorf("gotunnel tune (%s) requires root privileges; re-run with sudo", action)
	}
	return nil
}

func normalizeSysctlValue(raw string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
}

func (t *Tuner) sysctlPath(key string) string {
	rel := strings.ReplaceAll(key, ".", string(filepath.Separator))
	return filepath.Join(t.ProcSysRoot, rel)
}

func (t *Tuner) readSysctl(key string) (string, error) {
	data, err := os.ReadFile(t.sysctlPath(key))
	if err != nil {
		return "", err
	}
	return normalizeSysctlValue(string(data)), nil
}

func (t *Tuner) bbrAvailable() bool {
	avail, err := t.readSysctl("net.ipv4.tcp_available_congestion_control")
	if err != nil {
		return false
	}
	for _, alg := range strings.Fields(avail) {
		if alg == "bbr" {
			return true
		}
	}
	return false
}

// RenderSysctlConf builds the drop-in sysctl configuration file content.
func RenderSysctlConf() string {
	var b strings.Builder
	b.WriteString("# Managed by GoTunnel (`gotunnel tune` / `gotunnel tune --revert`)\n")
	for _, p := range DesiredParams() {
		fmt.Fprintf(&b, "%s = %s\n", p.Key, p.Value)
	}
	return b.String()
}

// Apply loads tcp_bbr if needed, writes /etc/sysctl.d/99-gotunnel.conf (and modules-load.d if needed),
// reloads sysctl, reads back effective values, and reports any overriding sysctl files.
func (t *Tuner) Apply(ctx context.Context) (*ApplyResult, error) {
	if err := t.requireLinuxRoot("apply"); err != nil {
		return nil, err
	}

	params := DesiredParams()
	beforeVals := make([]string, len(params))
	for i, p := range params {
		if v, err := t.readSysctl(p.Key); err == nil {
			beforeVals[i] = v
		} else {
			beforeVals[i] = "-"
		}
	}

	res := &ApplyResult{
		SysctlConfPath:  t.SysctlConfPath,
		ModulesLoadPath: t.ModulesLoadPath,
	}

	// Load tcp_bbr if not already available in kernel.
	if !t.bbrAvailable() {
		out, err := t.Runner(ctx, "modprobe", "tcp_bbr")
		if err != nil {
			detail := err.Error()
			if out != "" {
				detail = out
			}
			return nil, fmt.Errorf("BBR congestion control is not available on this host/container (modprobe tcp_bbr failed: %s)", detail)
		}
		res.ModuleLoaded = true
		if !t.bbrAvailable() {
			return nil, errors.New("BBR congestion control is still unavailable after modprobe tcp_bbr; this host kernel or container may not support BBR")
		}
		if err := writeFileWithDir(t.ModulesLoadPath, "tcp_bbr\n", 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", t.ModulesLoadPath, err)
		}
		res.ModulePersisted = true
	}

	if err := writeFileWithDir(t.SysctlConfPath, RenderSysctlConf(), 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", t.SysctlConfPath, err)
	}

	// Apply our drop-in and reload full system sysctl tree to reflect true effective precedence.
	if out, err := t.Runner(ctx, "sysctl", "-p", t.SysctlConfPath); err != nil {
		return nil, fmt.Errorf("sysctl -p %s failed: %w (%s)", t.SysctlConfPath, err, out)
	}
	if out, err := t.Runner(ctx, "sysctl", "--system"); err != nil {
		return nil, fmt.Errorf("sysctl --system failed: %w (%s)", err, out)
	}

	res.Diffs = make([]ParamDiff, 0, len(params))
	for i, p := range params {
		after, err := t.readSysctl(p.Key)
		if err != nil {
			after = "-"
		}
		matched := after == p.Value
		res.Diffs = append(res.Diffs, ParamDiff{
			Key:     p.Key,
			Before:  beforeVals[i],
			Desired: p.Value,
			After:   after,
			Matched: matched,
		})
		if !matched {
			overrideFiles := t.findOverridingFiles(p.Key)
			if len(overrideFiles) > 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"%s is effectively %q instead of %q (may be overridden by %s)",
					p.Key, after, p.Value, strings.Join(overrideFiles, ", "),
				))
			} else {
				res.Warnings = append(res.Warnings, fmt.Sprintf(
					"%s is effectively %q instead of %q (check /etc/sysctl.conf or other /etc/sysctl.d/*.conf files)",
					p.Key, after, p.Value,
				))
			}
		}
	}
	return res, nil
}

// Check performs a read-only inspection of current Linux TCP tuning parameters and ulimit -n.
func (t *Tuner) Check() (*CheckResult, error) {
	t.initDefaults()
	if t.GOOS != "linux" {
		return nil, fmt.Errorf("gotunnel tune --check is only supported on Linux (current OS: %s)", t.GOOS)
	}

	checkKeys := []Param{
		{Key: "net.ipv4.tcp_congestion_control", Value: "bbr"},
		{Key: "net.core.default_qdisc", Value: "fq"},
		{Key: "net.ipv4.tcp_mtu_probing", Value: "1"},
		{Key: "net.ipv4.tcp_slow_start_after_idle", Value: "0"},
		{Key: "net.ipv4.tcp_rmem", Value: "4096 87380 16777216"},
		{Key: "net.ipv4.tcp_wmem", Value: "4096 65536 16777216"},
	}

	res := &CheckResult{Optimal: true}
	for _, p := range checkKeys {
		cur, err := t.readSysctl(p.Key)
		if err != nil {
			cur = "-"
		}
		ok := isParamOptimal(p.Key, cur, p.Value)
		if !ok {
			res.Optimal = false
		}
		res.Entries = append(res.Entries, CheckEntry{
			Key:     p.Key,
			Current: cur,
			Desired: p.Value,
			Optimal: ok,
		})
	}

	if nofile, err := t.UlimitNoFile(); err != nil {
		res.UlimitErr = err.Error()
	} else {
		res.UlimitNoFile = nofile
		res.UlimitOptimal = nofile >= MinOptimalNoFile
		if !res.UlimitOptimal {
			res.Optimal = false
		}
	}
	return res, nil
}

func isParamOptimal(key, current, desired string) bool {
	if current == desired {
		return true
	}
	// For tcp_rmem / tcp_wmem, accept any configuration whose max (3rd field) >= 16777216.
	if key == "net.ipv4.tcp_rmem" || key == "net.ipv4.tcp_wmem" {
		curFields := strings.Fields(current)
		desFields := strings.Fields(desired)
		if len(curFields) == 3 && len(desFields) == 3 {
			curMax, err1 := strconv.ParseInt(curFields[2], 10, 64)
			desMax, err2 := strconv.ParseInt(desFields[2], 10, 64)
			if err1 == nil && err2 == nil && curMax >= desMax {
				return true
			}
		}
	}
	return false
}

// Revert removes GoTunnel's sysctl and modules-load drop-ins and reloads sysctl --system.
func (t *Tuner) Revert(ctx context.Context) (*RevertResult, error) {
	if err := t.requireLinuxRoot("revert"); err != nil {
		return nil, err
	}

	res := &RevertResult{
		RebootNote: "Note: live kernel values for keys not set by another sysctl file will return to kernel defaults after reboot.",
	}
	for _, path := range []string{t.SysctlConfPath, t.ModulesLoadPath} {
		if err := os.Remove(path); err == nil {
			res.RemovedFiles = append(res.RemovedFiles, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("remove %s: %w", path, err)
		}
	}
	if out, err := t.Runner(ctx, "sysctl", "--system"); err != nil {
		return nil, fmt.Errorf("sysctl --system failed: %w (%s)", err, out)
	}
	return res, nil
}

func writeFileWithDir(path, content string, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), perm)
}

// findOverridingFiles scans SysctlScanPaths (excluding t.SysctlConfPath) for uncommented
// assignments to key so operators can quickly spot conflicting overrides (e.g. /etc/sysctl.conf).
func (t *Tuner) findOverridingFiles(key string) []string {
	cleanSelf := filepath.Clean(t.SysctlConfPath)
	var files []string

	checkFile := func(path string) {
		if filepath.Clean(path) == cleanSelf {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			k, _, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			if strings.TrimSpace(k) == key {
				files = append(files, path)
				return
			}
		}
	}

	for _, p := range t.SysctlScanPaths {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			checkFile(p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			checkFile(filepath.Join(p, name))
		}
	}
	return files
}

// FormatApply prints a concise before/after table and any override warnings.
func FormatApply(w io.Writer, res *ApplyResult) {
	_, _ = fmt.Fprintf(w, "Applied GoTunnel Linux TCP tuning (%s)\n", res.SysctlConfPath)
	if res.ModulePersisted {
		_, _ = fmt.Fprintf(w, "Loaded tcp_bbr module and persisted to %s\n", res.ModulesLoadPath)
	}
	_, _ = fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PARAMETER\tBEFORE\tEFFECTIVE\tSTATUS")
	for _, d := range res.Diffs {
		status := "OK"
		if !d.Matched {
			status = fmt.Sprintf("OVERRIDDEN (want %s)", d.Desired)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.Key, d.Before, d.After, status)
	}
	_ = tw.Flush()

	if len(res.Warnings) > 0 {
		_, _ = fmt.Fprintln(w)
		for _, warn := range res.Warnings {
			_, _ = fmt.Fprintf(w, "Warning: %s\n", warn)
		}
	}
}

// FormatCheck prints the read-only kernel tuning check table and overall optimality verdict.
func FormatCheck(w io.Writer, res *CheckResult) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "PARAMETER\tCURRENT\tRECOMMENDED\tSTATUS")
	for _, e := range res.Entries {
		status := "OK"
		if !e.Optimal {
			status = "SUBOPTIMAL"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Key, e.Current, e.Desired, status)
	}
	if res.UlimitErr != "" {
		_, _ = fmt.Fprintf(tw, "ulimit -n\t-\t>= %d\tUNKNOWN (%s)\n", MinOptimalNoFile, res.UlimitErr)
	} else {
		status := "OK"
		if !res.UlimitOptimal {
			status = "SUBOPTIMAL"
		}
		_, _ = fmt.Fprintf(tw, "ulimit -n\t%d\t>= %d\t%s\n", res.UlimitNoFile, MinOptimalNoFile, status)
	}
	_ = tw.Flush()

	_, _ = fmt.Fprintln(w)
	if res.Optimal {
		_, _ = fmt.Fprintln(w, "Overall: OPTIMAL")
	} else {
		_, _ = fmt.Fprintln(w, "Overall: SUBOPTIMAL (run 'sudo gotunnel tune' to apply BBR + FQ + high-BDP sysctls)")
	}
}

// FormatRevert prints the outcome of `gotunnel tune --revert`.
func FormatRevert(w io.Writer, res *RevertResult) {
	if len(res.RemovedFiles) == 0 {
		_, _ = fmt.Fprintln(w, "No GoTunnel tuning files were present to remove; reloaded sysctl --system.")
	} else {
		_, _ = fmt.Fprintf(w, "Removed: %s\n", strings.Join(res.RemovedFiles, ", "))
		_, _ = fmt.Fprintln(w, "Reloaded sysctl --system.")
	}
	if res.RebootNote != "" {
		_, _ = fmt.Fprintln(w, res.RebootNote)
	}
}
