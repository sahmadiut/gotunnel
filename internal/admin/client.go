package admin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiCyan   = "\033[36m"
)

// IsSocketLive reports whether a Unix domain socket at socketPath is actively accepting connections.
// Stale or unresponsive socket files return false.
func IsSocketLive(socketPath string) bool {
	conn, err := net.DialTimeout("unix", socketPath, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// DiscoverLiveSockets scans runDir for *.sock files and returns sorted paths of sockets
// that are currently live and accepting connections, ignoring stale/unresponsive sockets.
func DiscoverLiveSockets(runDir string) []string {
	matches, err := filepath.Glob(filepath.Join(runDir, "*.sock"))
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)
	live := make([]string, 0, len(matches))
	for _, p := range matches {
		if IsSocketLive(p) {
			live = append(live, p)
		}
	}
	return live
}

// Client queries a local GoTunnel AdminServer over its Unix domain socket.
type Client struct {
	socketPath string
	httpClient *http.Client
}

// NewClient constructs an admin Client targeting socketPath.
func NewClient(socketPath string) *Client {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
		},
	}
}

// FetchStatus queries GET /status (or GET /status?verbose=1) from the Unix socket.
func (c *Client) FetchStatus(ctx context.Context, verbose bool) (*StatusResponse, error) {
	url := "http://unix/status"
	if verbose {
		url += "?verbose=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect admin socket %s: %w", c.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("admin status returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var out StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode status response: %w", err)
	}
	return &out, nil
}

// FetchPing runs a single on-demand data-path echo probe via GET /ping.
func (c *Client) FetchPing(ctx context.Context, timeout time.Duration, allSessions bool) (*PingResponse, error) {
	url := fmt.Sprintf("http://unix/ping?timeout_ms=%d", timeout.Milliseconds())
	if allSessions {
		url += "&all_sessions=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect admin socket %s: %w", c.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("admin ping returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var out PingResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode ping response: %w", err)
	}
	return &out, nil
}

// FetchTargetChecks queries GET /ping/targets on the admin Unix socket.
func (c *Client) FetchTargetChecks(ctx context.Context, timeout time.Duration) (*TargetCheckResponse, error) {
	url := fmt.Sprintf("http://unix/ping/targets?timeout_ms=%d", timeout.Milliseconds())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect admin socket %s: %w", c.socketPath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("admin target check returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var out TargetCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode target check response: %w", err)
	}
	return &out, nil
}

// FormatJSON renders StatusResponse as indented JSON suitable for scripting.
func FormatJSON(w io.Writer, st *StatusResponse) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(st)
}

// FormatCompactJSON renders StatusResponse as a single compact JSON line (for --watch --json).
func FormatCompactJSON(w io.Writer, st *StatusResponse) error {
	return json.NewEncoder(w).Encode(st)
}

// RenderOptions controls formatting of the status dashboard.
type RenderOptions struct {
	Verbose      bool
	Color        bool
	Watch        bool
	InstanceName string
	Now          time.Time
}

// FormatTable renders a plain (no-color) summary of GoTunnel runtime health and forwarding rules.
func FormatTable(w io.Writer, st *StatusResponse, verbose bool) {
	FormatDashboard(w, st, RenderOptions{Verbose: verbose, Color: false})
}

// FormatDashboard renders the structured live status dashboard with optional ANSI colors.
func FormatDashboard(w io.Writer, st *StatusResponse, opts RenderOptions) {
	paint := func(code, text string) string {
		if !opts.Color {
			return text
		}
		return code + text + ansiReset
	}

	state := st.State
	if state == "" {
		if st.Pool.Healthy > 0 {
			state = HealthStateUP
		} else {
			state = HealthStateDOWN
		}
	}

	var badge string
	switch state {
	case HealthStateUP:
		badge = paint(ansiGreen+ansiBold, "● UP")
	case HealthStateDEGRADED:
		badge = paint(ansiYellow+ansiBold, "▲ DEGRADED")
	default:
		badge = paint(ansiRed+ansiBold, "✖ DOWN")
	}

	inst := st.InstanceName
	if inst == "" {
		inst = opts.InstanceName
	}
	modeUpper := strings.ToUpper(st.Mode)
	if modeUpper == "" {
		modeUpper = "-"
	}
	ver := st.Version
	if ver == "" {
		ver = "-"
	}

	// 1. Header
	header := fmt.Sprintf("GoTunnel %s (%s)", ver, modeUpper)
	if inst != "" {
		header = fmt.Sprintf("%s  %s", paint(ansiBold, inst), header)
	}
	header += fmt.Sprintf("  |  %s  |  uptime %s", badge, formatUptime(st.UptimeSeconds))
	if opts.Watch {
		now := opts.Now
		if now.IsZero() {
			now = time.Now()
		}
		header += fmt.Sprintf("  |  %s", paint(ansiDim, now.Format("15:04:05")))
	}
	fmt.Fprintln(w, header)

	// 2. Tunnel & Pool
	poolLine := fmt.Sprintf("Pool:        %d/%d healthy", st.Pool.Healthy, st.Pool.Total)
	if st.Pool.Suspect > 0 {
		poolLine += fmt.Sprintf(" (%d suspect)", st.Pool.Suspect)
	}
	if st.Pool.Mux != "" {
		poolLine += fmt.Sprintf(" | mux=%s", st.Pool.Mux)
	}
	if st.Pool.TLSEngine != "" {
		tlsLabel := st.Pool.TLSEngine
		if st.Pool.Fingerprint != "" {
			tlsLabel += "/" + st.Pool.Fingerprint
		}
		poolLine += fmt.Sprintf(" | tls=%s", tlsLabel)
	}
	poolLine += fmt.Sprintf(" | reconnects=%d | rotations=%d", st.Pool.Reconnects, st.Pool.Rotations)
	fmt.Fprintln(w, poolLine)

	// 3. Latency & Throughput
	if st.Latency.HasSamples {
		fmt.Fprintf(w, "RTT:         %.1f ms  (min/avg/max/jitter: %.1f/%.1f/%.1f/%.1f ms | missed: %.1f%%)\n",
			st.Latency.RTTLastMs,
			st.Latency.RTTMinMs,
			st.Latency.RTTAvgMs,
			st.Latency.RTTMaxMs,
			st.Latency.JitterMs,
			st.Latency.TimeoutPct,
		)
	} else if st.Pool.ControlRTTMs > 0 {
		fmt.Fprintf(w, "RTT:         %.1f ms  (min/avg/max/jitter: -/-/-/- ms | missed: -)\n", st.Pool.ControlRTTMs)
	} else {
		fmt.Fprintln(w, "RTT:         -  (min/avg/max/jitter: -/-/-/- ms | missed: -)")
	}

	fmt.Fprintf(w, "Live Speed:  ↓ %s  ↑ %s   (Total: ↓ %s  ↑ %s)\n",
		paint(ansiCyan, FormatBitrate(st.Traffic.RXBytesPerSec)),
		paint(ansiCyan, FormatBitrate(st.Traffic.TXBytesPerSec)),
		FormatBytes(st.Traffic.RXBytes),
		FormatBytes(st.Traffic.TXBytes),
	)

	// 4. Edge Protection (Edge only)
	if st.Decoy != nil {
		fmt.Fprintf(w, "Decoy/Auth:  stage1_hits=%d | stage2_hits=%d | auth_failures=%d\n",
			st.Decoy.Stage1Hits, st.Decoy.Stage2Hits, st.Decoy.AuthFailures)
	}
	if st.GraceQueue != nil {
		fmt.Fprintf(w, "GraceQueue:  queued=%d | flushed=%d | timed_out=%d | dropped=%d\n",
			st.GraceQueue.CurrentQueued, st.GraceQueue.FlushedTotal, st.GraceQueue.TimedOutTotal, st.GraceQueue.DroppedTotal)
	}

	// 5. Forward Rules Table
	fmt.Fprintln(w, "Forwards:")
	if len(st.Rules) == 0 {
		fmt.Fprintln(w, "  (none)")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  RULE\tLISTEN\tTARGET\tACTIVE\tLIVE ↓/↑\tTOTAL ↓/↑")
		for _, r := range st.Rules {
			listen := r.ListenSpec
			if listen == "" {
				listen = "-"
			}
			target := r.TargetSpec
			if target == "" {
				target = "-"
			}
			liveCol := fmt.Sprintf("%s / %s", FormatBitrate(r.RXBytesPerSec), FormatBitrate(r.TXBytesPerSec))
			totalCol := fmt.Sprintf("%s / %s", FormatBytes(r.RXBytes), FormatBytes(r.TXBytes))
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%d\t%s\t%s\n",
				r.Name, listen, target, r.ActiveStreams, liveCol, totalCol)
		}
		_ = tw.Flush()

		if opts.Verbose {
			for _, r := range st.Rules {
				if len(r.ActivePorts) == 0 {
					continue
				}
				fmt.Fprintf(w, "  Active ports (%s):\n", r.Name)
				for _, p := range r.ActivePorts {
					fmt.Fprintf(w, "    :%d -> %d active | ↓ %s / ↑ %s\n",
						p.Port, p.ActiveStreams, FormatBytes(p.RXBytes), FormatBytes(p.TXBytes))
				}
			}
		}
	}

	// 6. --verbose Per-Session Health Table
	if opts.Verbose && len(st.Sessions) > 0 {
		fmt.Fprintln(w, "Sessions:")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tSTATE\tSTREAMS\tAGE\tLAST SEEN")
		for _, sess := range st.Sessions {
			streamsStr := fmt.Sprintf("%d", sess.ActiveStreams)
			if sess.ActiveStreams < 0 {
				streamsStr = "-"
			}
			lastSeen := fmt.Sprintf("%dms ago", sess.LastSeenMs)
			if sess.LastSeenMs < 0 {
				lastSeen = "-"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n",
				sess.ID, sess.State, streamsStr, formatUptime(sess.AgeSec), lastSeen)
		}
		_ = tw.Flush()
	}
}

// FormatBitrate converts a bytes-per-second rate into a human-readable bits-per-second string
// (bps, Kbps, Mbps, Gbps).
func FormatBitrate(bytesPerSec float64) string {
	if bytesPerSec <= 0 {
		return "0 bps"
	}
	bitsPerSec := bytesPerSec * 8.0
	const (
		kbps = 1_000.0
		mbps = 1_000_000.0
		gbps = 1_000_000_000.0
	)
	switch {
	case bitsPerSec >= gbps:
		return fmt.Sprintf("%.2f Gbps", bitsPerSec/gbps)
	case bitsPerSec >= mbps:
		return fmt.Sprintf("%.2f Mbps", bitsPerSec/mbps)
	case bitsPerSec >= kbps:
		return fmt.Sprintf("%.1f Kbps", bitsPerSec/kbps)
	default:
		return fmt.Sprintf("%.0f bps", bitsPerSec)
	}
}

// FormatBytes formats a byte count into a human-readable binary unit string (B, KiB, MiB, GiB).
func FormatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case n >= gib:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func formatUptime(sec float64) string {
	d := time.Duration(sec * float64(time.Second)).Round(time.Second)
	return d.String()
}
