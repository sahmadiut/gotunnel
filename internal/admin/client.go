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
	"time"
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
			Timeout:   5 * time.Second,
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

// FormatJSON renders StatusResponse as indented JSON suitable for scripting.
func FormatJSON(w io.Writer, st *StatusResponse) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(st)
}

// FormatTable renders a human-readable summary of GoTunnel runtime health and forwarding rules.
func FormatTable(w io.Writer, st *StatusResponse, verbose bool) {
	fmt.Fprintf(w, "GoTunnel %s (%s) | uptime %s\n", st.Version, st.Mode, formatUptime(st.UptimeSeconds))

	poolLine := fmt.Sprintf("Pool:        %d/%d healthy | mux=%s", st.Pool.Healthy, st.Pool.Total, st.Pool.Mux)
	if st.Pool.TLSEngine != "" {
		poolLine += fmt.Sprintf(" | tls=%s", st.Pool.TLSEngine)
	}
	poolLine += fmt.Sprintf(" | control_rtt=%.1f ms | reconnects=%d", st.Pool.ControlRTTMs, st.Pool.Reconnects)
	fmt.Fprintln(w, poolLine)

	if st.Decoy != nil {
		fmt.Fprintf(w, "Decoy/Auth:  stage1_hits=%d | stage2_hits=%d | auth_failures=%d\n",
			st.Decoy.Stage1Hits, st.Decoy.Stage2Hits, st.Decoy.AuthFailures)
	}
	if st.GraceQueue != nil {
		fmt.Fprintf(w, "GraceQueue:  queued=%d | flushed=%d | timed_out=%d | dropped=%d\n",
			st.GraceQueue.CurrentQueued, st.GraceQueue.FlushedTotal, st.GraceQueue.TimedOutTotal, st.GraceQueue.DroppedTotal)
	}

	fmt.Fprintln(w, "Forwards:")
	if len(st.Rules) == 0 {
		fmt.Fprintln(w, "  (none)")
		return
	}
	for _, r := range st.Rules {
		portWord := "ports"
		if r.PortCount == 1 {
			portWord = "port"
		}
		fmt.Fprintf(w, "  %s [%s]: %d %s | %d active | RX %s / TX %s\n",
			r.Name,
			r.ListenSpec,
			r.PortCount,
			portWord,
			r.ActiveStreams,
			FormatBytes(r.RXBytes),
			FormatBytes(r.TXBytes),
		)
		if verbose && len(r.ActivePorts) > 0 {
			for _, p := range r.ActivePorts {
				fmt.Fprintf(w, "    :%d -> %d active | RX %s / TX %s\n",
					p.Port,
					p.ActiveStreams,
					FormatBytes(p.RXBytes),
					FormatBytes(p.TXBytes),
				)
			}
		}
	}
}

// FormatBytes formats a byte count into a human-readable binary unit string.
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
