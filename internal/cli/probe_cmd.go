package cli

import (
	"crypto/tls"
	"fmt"
	"net"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sahmadiut/gotunnel/internal/link"
	"github.com/sahmadiut/gotunnel/internal/probe"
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
		Short: "Test tunnel paths: one-shot check, or two-sided edge/exit probe",
		RunE: func(cmd *cobra.Command, _ []string) error {
			host = strings.TrimSpace(host)
			if host == "" {
				return cmd.Help()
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
	cmd.Flags().StringVar(&host, "host", "", "target hostname or IP for the one-shot check")
	cmd.Flags().StringVar(&port, "port", "443", "TCP/TLS port to probe")
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "per-check timeout")
	cmd.AddCommand(newProbeRoleCmd("edge"))
	cmd.AddCommand(newProbeRoleCmd("exit"))
	return cmd
}

func newProbeRoleCmd(role string) *cobra.Command {
	var (
		peer     string
		port     string
		peerPort string
		listen   string
		wait     time.Duration
		heavy    time.Duration
		once     bool
	)
	cmd := &cobra.Command{
		Use:   role,
		Short: fmt.Sprintf("Run a two-sided probe as %s: listen and test the peer", role),
		RunE: func(cmd *cobra.Command, _ []string) error {
			peer = strings.TrimSpace(peer)
			if peer == "" {
				return fmt.Errorf("--peer is required")
			}
			if port == "" {
				port = probe.DefaultPort
			}
			if peerPort == "" {
				peerPort = port
			}
			if listen == "" {
				listen = "0.0.0.0"
			}
			addr := net.JoinHostPort(listen, port)
			srv, err := probe.Listen(addr)
			if err != nil {
				return err
			}
			defer srv.Close()

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "GoTunnel probe %s listening on %s\n", role, srv.Addr())
			fmt.Fprintf(out, "Testing peer %s as the other side comes up\n", net.JoinHostPort(peer, peerPort))

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			rep, err := probe.RunClient(ctx, role, peer, port, peerPort, wait, heavy)
			if err != nil {
				return err
			}
			fmt.Fprint(out, probe.FormatReport(rep, srv.Inbound(), srv.ICMPReady()))
			if once {
				return nil
			}
			fmt.Fprintln(out, "Local tests finished. Keep this process running until the peer also finishes, then stop with Ctrl+C.")
			<-ctx.Done()
			return nil
		},
	}
	cmd.Flags().StringVar(&peer, "peer", "", "peer hostname or IP")
	cmd.Flags().StringVar(&port, "port", probe.DefaultPort, "local probe listen port")
	cmd.Flags().StringVar(&peerPort, "peer-port", "", "peer probe port (defaults to --port)")
	cmd.Flags().StringVar(&listen, "listen", "0.0.0.0", "local listen address")
	cmd.Flags().DurationVar(&wait, "wait", probe.DefaultWait, "how long to wait for the peer listener")
	cmd.Flags().DurationVar(&heavy, "heavy-duration", probe.DefaultHeavyDuration, "duration of each heavy throughput test")
	cmd.Flags().BoolVar(&once, "once", false, "exit after local tests instead of waiting for Ctrl+C")
	_ = cmd.MarkFlagRequired("peer")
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
