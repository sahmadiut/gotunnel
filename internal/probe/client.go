package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/sahmadiut/gotunnel/internal/link"
)

// Result is one probe check outcome.
type Result struct {
	Name   string
	OK     bool
	Detail string
}

// Report is the outbound probe report from this node toward the peer.
type Report struct {
	Role  string
	Peer  string
	Light []Result
	Heavy []Result
	Best  string
}

// RunClient waits for the peer probe listener, then runs light and heavy tests.
func RunClient(ctx context.Context, role, peer, port, peerPort string, wait, heavy time.Duration) (Report, error) {
	return RunClientHTTPS(ctx, role, peer, port, peerPort, "", wait, heavy)
}

// RunClientHTTPS is the two-sided probe. httpsURL may be a normal HTTPS or CDN URL.
func RunClientHTTPS(ctx context.Context, role, peer, port, peerPort, httpsURL string, wait, heavy time.Duration) (Report, error) {
	if peerPort == "" {
		peerPort = port
	}
	if wait <= 0 {
		wait = DefaultWait
	}
	if heavy <= 0 {
		heavy = DefaultHeavyDuration
	}
	if parsed, err := ParseTarget(peer, peerPort); err == nil {
		peer = parsed.Host
		if parsed.IsURL && peerPort == port {
			peerPort = parsed.Port
		}
		if httpsURL == "" && parsed.IsURL {
			httpsURL = parsed.Raw
		}
	}
	httpsBase := probeHTTPSBase(httpsURL, peer, peerPort)
	httpsName := peer
	if parsed, err := ParseTarget(httpsBase, peerPort); err == nil && parsed.Host != "" {
		httpsName = parsed.Host
	}
	rep := Report{Role: role, Peer: net.JoinHostPort(peer, peerPort)}
	if httpsURL != "" {
		rep.Peer = httpsBase
	}
	deadline := time.Now().Add(wait)

	tcpOK := false
	for time.Now().Before(deadline) {
		res := probeTCPLight(peer, peerPort)
		if res.OK {
			tcpOK = true
			rep.Light = append(rep.Light, res)
			break
		}
		select {
		case <-ctx.Done():
			return rep, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if !tcpOK {
		rep.Light = append(rep.Light, Result{Name: "TCP", Detail: "peer probe listener did not become ready"})
	}

	rep.Light = append(rep.Light, probeTLSLight(peer, peerPort))
	rep.Light = append(rep.Light, probeHTTPSLightURL(httpsBase, httpsName))
	if httpsURL != "" {
		rep.Light = append(rep.Light, ProbeHTTPSURL(httpsURL, 8*time.Second))
		rep.Light[len(rep.Light)-1].Name = "HTTPS-URL"
	}
	rep.Light = append(rep.Light, probeICMPLight(peer))

	if tcpOK {
		rep.Heavy = append(rep.Heavy, probeTCPHeavy(peer, peerPort, heavy))
	}
	if resultOK(rep.Light, "TLS") {
		rep.Heavy = append(rep.Heavy, probeTLSHeavy(peer, peerPort, heavy))
	}
	if resultOK(rep.Light, "HTTPS") {
		rep.Heavy = append(rep.Heavy, probeHTTPSHeavyURL(httpsBase, httpsName, heavy))
	}
	if resultOK(rep.Light, "ICMP") {
		rep.Heavy = append(rep.Heavy, probeICMPHeavy(ctx, peer, heavy))
	}
	rep.Best = recommend(rep)
	return rep, nil
}

func resultOK(list []Result, name string) bool {
	for _, r := range list {
		if r.Name == name {
			return r.OK
		}
	}
	return false
}

func recommend(rep Report) string {
	switch {
	case resultOK(rep.Light, "TLS"):
		return "tls"
	case resultOK(rep.Light, "HTTPS") || resultOK(rep.Light, "HTTPS-URL"):
		return "https"
	case resultOK(rep.Light, "ICMP"):
		return "icmp"
	case resultOK(rep.Light, "TCP"):
		return "tcp-open-but-tls-failed"
	default:
		return "none"
	}
}

func probeTCPLight(host, port string) Result {
	start := time.Now()
	conn, err := dialBinary(host, port, false)
	if err != nil {
		return Result{Name: "TCP", Detail: err.Error()}
	}
	defer conn.Close()
	if err := pingBinary(conn); err != nil {
		return Result{Name: "TCP", Detail: err.Error()}
	}
	return Result{Name: "TCP", OK: true, Detail: fmt.Sprintf("echo ok (%s)", time.Since(start).Truncate(time.Millisecond))}
}

func probeTLSLight(host, port string) Result {
	start := time.Now()
	conn, err := dialBinary(host, port, true)
	if err != nil {
		return Result{Name: "TLS", Detail: err.Error()}
	}
	defer conn.Close()
	if err := pingBinary(conn); err != nil {
		return Result{Name: "TLS", Detail: err.Error()}
	}
	return Result{Name: "TLS", OK: true, Detail: fmt.Sprintf("handshake+echo ok (%s)", time.Since(start).Truncate(time.Millisecond))}
}

func probeHTTPSLight(host, port string) Result {
	return probeHTTPSLightURL("https://"+net.JoinHostPort(host, port), host)
}

func probeHTTPSLightURL(base, serverName string) Result {
	start := time.Now()
	client := httpsClient(lightTimeout, serverName)
	url := strings.TrimRight(base, "/") + "/probe/health"
	resp, err := client.Get(url)
	if err != nil {
		return Result{Name: "HTTPS", Detail: err.Error()}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "ok" {
		return Result{Name: "HTTPS", Detail: fmt.Sprintf("status %d body %q", resp.StatusCode, body)}
	}
	return Result{Name: "HTTPS", OK: true, Detail: fmt.Sprintf("health ok (%s)", time.Since(start).Truncate(time.Millisecond))}
}

func probeICMPLight(host string) Result {
	ip, err := link.ResolveIPv4(host)
	if err != nil {
		return Result{Name: "ICMP", Detail: err.Error()}
	}
	start := time.Now()
	cmd := exec.Command("ping", "-c", "5", "-W", "2", ip)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return Result{Name: "ICMP", Detail: "no echo reply: " + text}
	}
	return Result{Name: "ICMP", OK: true, Detail: fmt.Sprintf("5 echo replies (%s)", time.Since(start).Truncate(time.Millisecond))}
}

func probeTCPHeavy(host, port string, dur time.Duration) Result {
	n, elapsed, err := bulkBinary(host, port, false, dur)
	if err != nil {
		return Result{Name: "TCP-heavy", Detail: err.Error()}
	}
	return Result{Name: "TCP-heavy", OK: true, Detail: fmt.Sprintf("%d bytes in %s (%s)", n, elapsed.Truncate(time.Millisecond), pipeRate(n, elapsed))}
}

func probeTLSHeavy(host, port string, dur time.Duration) Result {
	n, elapsed, err := bulkBinary(host, port, true, dur)
	if err != nil {
		return Result{Name: "TLS-heavy", Detail: err.Error()}
	}
	return Result{Name: "TLS-heavy", OK: true, Detail: fmt.Sprintf("%d bytes in %s (%s)", n, elapsed.Truncate(time.Millisecond), pipeRate(n, elapsed))}
}

func probeHTTPSHeavy(host, port string, dur time.Duration) Result {
	return probeHTTPSHeavyURL("https://"+net.JoinHostPort(host, port), host, dur)
}

func probeHTTPSHeavyURL(base, serverName string, dur time.Duration) Result {
	client := httpsClient(dur+15*time.Second, serverName)
	payload := bytes.Repeat([]byte("g"), 64*1024)
	start := time.Now()
	base = strings.TrimRight(base, "/") + "/probe/bulk"
	resp, err := client.Post(base, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		return Result{Name: "HTTPS-heavy", Detail: err.Error()}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{Name: "HTTPS-heavy", Detail: fmt.Sprintf("upload status %d", resp.StatusCode)}
	}
	downURL := fmt.Sprintf("%s?ms=%d", base, dur.Milliseconds())
	down, err := client.Get(downURL)
	if err != nil {
		return Result{Name: "HTTPS-heavy", Detail: err.Error()}
	}
	n, _ := io.Copy(io.Discard, down.Body)
	_ = down.Body.Close()
	elapsed := time.Since(start)
	return Result{Name: "HTTPS-heavy", OK: down.StatusCode == http.StatusOK, Detail: fmt.Sprintf("up %d down %d in %s (%s)", len(payload), n, elapsed.Truncate(time.Millisecond), pipeRate(int64(len(payload))+n, elapsed))}
}

func probeICMPHeavy(ctx context.Context, host string, dur time.Duration) Result {
	if err := link.ICMPAvailable(); err != nil {
		return Result{Name: "ICMP-heavy", Detail: "skipped: " + err.Error()}
	}
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := link.DialICMP(dialCtx, host, link.Options{
		Secret:  []byte(ProbeSecret),
		Timeout: 8 * time.Second,
	})
	if err != nil {
		return Result{Name: "ICMP-heavy", Detail: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dur + 8*time.Second))
	if err := writeMagic(conn); err != nil {
		return Result{Name: "ICMP-heavy", Detail: err.Error()}
	}
	if err := pingBinary(conn); err != nil {
		return Result{Name: "ICMP-heavy", Detail: err.Error()}
	}
	if err := writeMsg(conn, msgBulkDn, durationPayload(dur)); err != nil {
		return Result{Name: "ICMP-heavy", Detail: err.Error()}
	}
	start := time.Now()
	n, err := io.Copy(io.Discard, conn)
	elapsed := time.Since(start)
	if err != nil && n == 0 {
		return Result{Name: "ICMP-heavy", Detail: err.Error()}
	}
	_ = dur
	return Result{Name: "ICMP-heavy", OK: n > 0, Detail: fmt.Sprintf("%d bytes in %s (%s)", n, elapsed.Truncate(time.Millisecond), pipeRate(n, elapsed))}
}

func dialBinary(host, port string, useTLS bool) (net.Conn, error) {
	addr := net.JoinHostPort(host, port)
	raw, err := net.DialTimeout("tcp", addr, lightTimeout)
	if err != nil {
		return nil, err
	}
	setDeadline(raw, lightTimeout)
	var conn net.Conn = raw
	if useTLS {
		tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, ServerName: host})
		if err := tlsConn.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		conn = tlsConn
	}
	if err := writeMagic(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func pingBinary(conn net.Conn) error {
	nonce := []byte(strconv.FormatInt(time.Now().UnixNano(), 10))
	if err := writeMsg(conn, msgPing, nonce); err != nil {
		return err
	}
	typ, payload, err := readMsg(conn)
	if err != nil {
		return err
	}
	if typ != msgPong || string(payload) != string(nonce) {
		return fmt.Errorf("bad pong")
	}
	return nil
}

func bulkBinary(host, port string, useTLS bool, dur time.Duration) (int64, time.Duration, error) {
	conn, err := dialBinary(host, port, useTLS)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dur + 5*time.Second))
	if err := writeMsg(conn, msgBulkDn, durationPayload(dur)); err != nil {
		return 0, 0, err
	}
	start := time.Now()
	n, err := io.Copy(io.Discard, conn)
	elapsed := time.Since(start)
	if err != nil && n == 0 {
		return 0, elapsed, err
	}
	return n, elapsed, nil
}

func httpsClient(timeout time.Duration, serverName string) *http.Client {
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
				ServerName:         serverName,
			},
			ForceAttemptHTTP2: false,
			DisableKeepAlives: true,
		},
	}
}

// FormatReport renders a human-readable probe report.
func FormatReport(rep Report, inbound uint64, icmpReady bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GoTunnel probe %s -> %s\n", rep.Role, rep.Peer)
	fmt.Fprintf(&b, "Inbound probe sessions served: %d\n", inbound)
	if icmpReady {
		fmt.Fprintln(&b, "Encrypted ICMP probe listener: ready")
	} else {
		fmt.Fprintln(&b, "Encrypted ICMP probe listener: unavailable (need root or CAP_NET_RAW)")
	}
	fmt.Fprintln(&b, "Light:")
	for _, r := range rep.Light {
		fmt.Fprintf(&b, "  %-10s %s\n", r.Name+":", formatResult(r))
	}
	fmt.Fprintln(&b, "Heavy:")
	if len(rep.Heavy) == 0 {
		fmt.Fprintln(&b, "  (skipped; no light path succeeded)")
	}
	for _, r := range rep.Heavy {
		fmt.Fprintf(&b, "  %-11s %s\n", r.Name+":", formatResult(r))
	}
	fmt.Fprintf(&b, "Best path from this side: %s\n", rep.Best)
	return b.String()
}

func formatResult(r Result) string {
	if r.OK {
		return "ok  " + r.Detail
	}
	if strings.HasPrefix(r.Detail, "skipped:") {
		return "skipped  " + strings.TrimPrefix(r.Detail, "skipped: ")
	}
	if r.Detail == "" {
		return "failed"
	}
	return "failed  " + r.Detail
}
