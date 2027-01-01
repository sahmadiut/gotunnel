package cli

import (
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/sahmadiut/gotunnel/internal/link"
	"github.com/spf13/cobra"
)

func newProbeCmd() *cobra.Command {
	var (
		host    string
		port    string
		timeout time.Duration
	)
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Test which tunnel underlays can reach a server (TCP, TLS, HTTPS, ICMP)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			host = strings.TrimSpace(host)
			if host == "" {
				return fmt.Errorf("--host is required")
			}
			if timeout <= 0 {
				timeout = 3 * time.Second
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Probing %s (timeout %s)\n", host, timeout)

			tcpAddr := net.JoinHostPort(host, port)
			tcpOK, tcpDetail := probeTCP(tcpAddr, timeout)
			fmt.Fprintf(out, "TCP  %s: %s\n", tcpAddr, tcpDetail)

			tlsOK, tlsDetail := probeTLS(tcpAddr, timeout)
			fmt.Fprintf(out, "TLS  %s: %s\n", tcpAddr, tlsDetail)

			httpsOK, httpsDetail := probeHTTPS(host, port, timeout)
			fmt.Fprintf(out, "HTTPS %s: %s\n", tcpAddr, httpsDetail)

			icmpOK, icmpDetail := probeICMP(host, timeout)
			fmt.Fprintf(out, "ICMP %s: %s\n", host, icmpDetail)

			fmt.Fprintln(out, "UDP is omitted because this path is commonly blocked.")
			switch {
			case tlsOK:
				fmt.Fprintln(out, "Recommendation: keep transport=tls (current reverse TLS+ECH).")
			case httpsOK:
				fmt.Fprintln(out, "Recommendation: HTTPS works; try transport=https for direct or CDN paths.")
			case tcpOK:
				fmt.Fprintln(out, "Recommendation: TCP is open but TLS handshake failed; try another port or fingerprint.")
			case icmpOK:
				fmt.Fprintln(out, "Recommendation: TCP is blocked; try transport=icmp (encrypted ICMP fallback).")
			default:
				fmt.Fprintln(out, "Recommendation: neither TCP, HTTPS, nor ICMP reached the host; check routing, firewall, CDN, and topology (direct vs reverse).")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "", "target hostname or IP")
	cmd.Flags().StringVar(&port, "port", "443", "TCP/TLS port to probe")
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "per-check timeout")
	_ = cmd.MarkFlagRequired("host")
	return cmd
}

func probeTCP(addr string, timeout time.Duration) (bool, string) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false, "blocked or unreachable: " + err.Error()
	}
	_ = conn.Close()
	return true, fmt.Sprintf("open (%s)", time.Since(start).Truncate(time.Millisecond))
}

func probeTLS(addr string, timeout time.Duration) (bool, string) {
	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		return false, "handshake failed: " + err.Error()
	}
	_ = conn.Close()
	return true, fmt.Sprintf("handshake ok (%s)", time.Since(start).Truncate(time.Millisecond))
}

func probeHTTPS(host, port string, timeout time.Duration) (bool, string) {
	start := time.Now()
	if err := link.ProbeHTTPS(host, port, timeout); err != nil {
		return false, "request failed: " + err.Error()
	}
	return true, fmt.Sprintf("response ok (%s)", time.Since(start).Truncate(time.Millisecond))
}

func probeICMP(host string, timeout time.Duration) (bool, string) {
	ip, err := link.ResolveIPv4(host)
	if err != nil {
		return false, err.Error()
	}
	seconds := int(timeout.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	cmd := exec.Command("ping", "-c", "1", "-W", fmt.Sprintf("%d", seconds), ip)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, "no echo reply: " + strings.TrimSpace(string(out))
	}
	return true, "echo reply received"
}
