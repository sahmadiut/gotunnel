package e2e_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

func buildTestTLSBundle(t *testing.T, outerSNI, innerSNI string) (*gtcrypto.ECHKeyPair, *tls.Config) {
	t.Helper()
	kp, err := gtcrypto.GenerateECHKeyPair(outerSNI)
	if err != nil {
		t.Fatalf("GenerateECHKeyPair: %v", err)
	}
	echKeys, err := gtcrypto.BuildServerECHKeys(kp.ConfigListBase64(), kp.PrivateKeyBase64())
	if err != nil {
		t.Fatalf("BuildServerECHKeys: %v", err)
	}
	innerCert, _, _, err := gtcrypto.GenerateSelfSignedCertInMemory(innerSNI)
	if err != nil {
		t.Fatalf("inner cert: %v", err)
	}
	outerCert, _, _, err := gtcrypto.GenerateSelfSignedCertInMemory(outerSNI)
	if err != nil {
		t.Fatalf("outer cert: %v", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{innerCert, outerCert},
		EncryptedClientHelloKeys: echKeys,
	}
	return kp, tlsCfg
}

func findFreeContiguousPorts(t *testing.T, ip string, startBase uint16, count int) uint16 {
	t.Helper()
	for base := int(startBase); base+count < 65000; base += count + 11 {
		lns := make([]net.Listener, 0, count)
		ok := true
		for i := 0; i < count; i++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ip, base+i))
			if err != nil {
				ok = false
				break
			}
			lns = append(lns, ln)
		}
		for _, ln := range lns {
			_ = ln.Close()
		}
		if ok {
			return uint16(base)
		}
	}
	t.Fatalf("could not find %d free contiguous ports on %s starting at %d", count, ip, startBase)
	return 0
}

// startEchoBackend listens on addr and echoes all bytes back until client closes write side.
func startEchoBackend(t *testing.T, addr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen echo backend %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func verifyEchoSHA256(t *testing.T, addr string, payloadSize int) {
	t.Helper()
	payload := make([]byte, payloadSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	errCh := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errCh <- wErr
	}()

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read echo from %s: %v", addr, err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("write payload to %s: %v", addr, wErr)
	}
	gotSum := sha256.Sum256(got)
	if gotSum != wantSum {
		t.Fatalf("SHA256 mismatch on %s: got %s (%dB), want %s (%dB)",
			addr, hex.EncodeToString(gotSum[:]), len(got), hex.EncodeToString(wantSum[:]), len(payload))
	}
}

func TestE2E_SinglePortAnd100PortRange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-range-secret-0123456789abcdef0123456789"

	// Backends: single port, sampled ports of 100-port 1:1 range (on 127.0.0.2 to avoid loopback collision),
	// and sampled ports of shifted 10-port range.
	singleBackend := startEchoBackend(t, "127.0.0.1:0")
	singleListenPort := findFreeContiguousPorts(t, "127.0.0.1", 41000, 1)
	range100Base := findFreeContiguousPorts(t, "127.0.0.1", singleListenPort+20, 100)
	shiftedListenBase := findFreeContiguousPorts(t, "127.0.0.1", range100Base+120, 10)
	shiftedTargetBase := findFreeContiguousPorts(t, "127.0.0.1", shiftedListenBase+30, 10)

	rangeSamples := []uint16{0, 1, 25, 49, 50, 75, 99}
	for _, off := range rangeSamples {
		startEchoBackend(t, fmt.Sprintf("127.0.0.2:%d", range100Base+off))
	}
	shiftedSamples := []uint16{0, 4, 9}
	for _, off := range shiftedSamples {
		startEchoBackend(t, fmt.Sprintf("127.0.0.1:%d", shiftedTargetBase+off))
	}

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr:  "127.0.0.1:0",
			PublicHost:  "127.0.0.1",
			AdminSocket: filepath.Join(t.TempDir(), "edge.sock"),
		},
		TLS: config.EdgeTLSConfig{
			CertFile:      "in-memory",
			KeyFile:       "in-memory",
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
		},
		Auth: config.EdgeAuthConfig{Secret: secret},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "single-svc",
				Listen: fmt.Sprintf("127.0.0.1:%d", singleListenPort),
				Target: singleBackend,
			},
			{
				Name:        "range-100",
				ListenIP:    "127.0.0.1",
				ListenRange: fmt.Sprintf("%d-%d", range100Base, range100Base+99),
				TargetHost:  "127.0.0.2",
				TargetRange: fmt.Sprintf("%d-%d", range100Base, range100Base+99),
			},
			{
				Name:        "shifted-10",
				ListenIP:    "127.0.0.1",
				ListenRange: fmt.Sprintf("%d-%d", shiftedListenBase, shiftedListenBase+9),
				TargetHost:  "127.0.0.1",
				TargetRange: fmt.Sprintf("%d-%d", shiftedTargetBase, shiftedTargetBase+9),
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	tunnelAddr, err := srv.StartListeners(ctx)
	if err != nil {
		t.Fatalf("edge.StartListeners: %v", err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		srv.Shutdown()
		<-srvDone
	})

	exitCfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Server: config.ExitServerConfig{
			Addr:        tunnelAddr.String(),
			AdminSocket: filepath.Join(t.TempDir(), "exit.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:             config.TLSEngineUTLS,
			Fingerprint:        "chrome",
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			InsecureSkipVerify: true,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{
			Size:    4,
			Mux:     mux.EngineSmux,
			Prewarm: true,
		},
	}
	exitCfg.ApplyDefaults()

	cli, err := exit.NewClient(exitCfg, nil)
	if err != nil {
		t.Fatalf("exit.NewClient: %v", err)
	}
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("exit.Start: %v", err)
	}
	t.Cleanup(cli.Close)

	syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("WaitSynced: %v", err)
	}

	// Wait for all 4 pool slots to be healthy.
	deadline := time.Now().Add(5 * time.Second)
	for cli.Pool().Stats().HealthyCount < 4 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := cli.Pool().Stats().HealthyCount; got != 4 {
		t.Fatalf("expected 4 healthy pool slots, got %d", got)
	}

	// Run concurrent SHA256-verified transfers across single, 100-port range (start/mid/end), and shifted range.
	var addrs []string
	addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", singleListenPort))
	for _, off := range rangeSamples {
		addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", range100Base+off))
	}
	for _, off := range shiftedSamples {
		addrs = append(addrs, fmt.Sprintf("127.0.0.1:%d", shiftedListenBase+off))
	}

	var wg sync.WaitGroup
	for _, addr := range addrs {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			verifyEchoSHA256(t, target, 64*1024)
		}(addr)
	}
	wg.Wait()
}

func TestE2E_ActiveProberAndDecoyIndistinguishability(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-decoy-secret-0123456789abcdef0123456789"

	// Stage 1 TLS Decoy server (distinct cert CN=real-decoy.example.com) that handles both TLS and plain HTTP probes.
	decoyCert, _, _, err := gtcrypto.GenerateSelfSignedCertInMemory("real-decoy.example.com")
	if err != nil {
		t.Fatalf("generate decoy cert: %v", err)
	}
	stage1Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stage1 decoy: %v", err)
	}
	t.Cleanup(func() { _ = stage1Ln.Close() })

	go func() {
		for {
			conn, err := stage1Ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				if first[0] == 0x16 {
					// TLS ClientHello -> serve Stage 1 TLS decoy certificate & HTTP response.
					tc := tls.Server(&bufferedConn{Conn: c, r: br}, &tls.Config{
						MinVersion:   tls.VersionTLS13,
						Certificates: []tls.Certificate{decoyCert},
					})
					if err := tc.Handshake(); err != nil {
						return
					}
					_, _ = bufio.NewReader(tc).ReadString('\n')
					_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\nSTAGE1_TLS_DECOY_OK"))
					return
				}
				// Plain HTTP probe -> return authentic decoy HTTP response.
				_, _ = br.ReadString('\n')
				_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 20\r\nConnection: close\r\n\r\nSTAGE1_PLAIN_HTTP_OK"))
			}(conn)
		}
	}()

	// Stage 2 HTTP Decoy server.
	stage2HTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("STAGE2_HTTP_DECOY_OK"))
	}))
	t.Cleanup(stage2HTTP.Close)

	edgeSock := filepath.Join(t.TempDir(), "edge.sock")
	dummyPort := findFreeContiguousPorts(t, "127.0.0.1", 41500, 1)

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr:  "127.0.0.1:0",
			PublicHost:  "127.0.0.1",
			AdminSocket: edgeSock,
		},
		TLS: config.EdgeTLSConfig{
			CertFile:      "in-memory",
			KeyFile:       "in-memory",
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
		},
		Auth: config.EdgeAuthConfig{Secret: secret},
		Decoy: config.DecoyConfig{
			TLSAddr:      stage1Ln.Addr().String(),
			HTTPUpstream: stage2HTTP.URL,
			PeekTimeout:  config.Duration(2 * time.Second),
			DialTimeout:  config.Duration(2 * time.Second),
		},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "dummy",
				Listen: fmt.Sprintf("127.0.0.1:%d", dummyPort),
				Target: "127.0.0.1:9",
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	tunnelAddr, err := srv.StartListeners(ctx)
	if err != nil {
		t.Fatalf("edge.StartListeners: %v", err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		srv.Shutdown()
		<-srvDone
	})

	// Probe 1: Plain HTTP on :443 -> Stage 1 decoy.
	{
		c, err := net.DialTimeout("tcp", tunnelAddr.String(), 2*time.Second)
		if err != nil {
			t.Fatalf("probe 1 dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: decoy.example.com\r\nConnection: close\r\n\r\n"))
		resp, _ := io.ReadAll(c)
		_ = c.Close()
		if !strings.Contains(string(resp), "STAGE1_PLAIN_HTTP_OK") {
			t.Fatalf("probe 1 expected STAGE1_PLAIN_HTTP_OK, got %q", string(resp))
		}
		if strings.Contains(strings.ToLower(string(resp)), "gotunnel") {
			t.Fatalf("probe 1 leaked GoTunnel fingerprint: %q", string(resp))
		}
	}

	// Probe 2: Standard TLS 1.3 without ECH -> raw L4 TCP splice to Stage 1 TLS decoy.
	{
		tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", tunnelAddr.String(), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         "real-decoy.example.com",
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("probe 2 TLS dial: %v", err)
		}
		_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
		certs := tc.ConnectionState().PeerCertificates
		if len(certs) == 0 || certs[0].Subject.CommonName != "real-decoy.example.com" {
			t.Fatalf("probe 2 expected Stage 1 decoy cert CN=real-decoy.example.com, got %+v", certs)
		}
		_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: real-decoy.example.com\r\n\r\n"))
		resp, _ := io.ReadAll(tc)
		_ = tc.Close()
		if !strings.Contains(string(resp), "STAGE1_TLS_DECOY_OK") {
			t.Fatalf("probe 2 expected STAGE1_TLS_DECOY_OK, got %q", string(resp))
		}
	}

	// Probe 3: TLS 1.3 with GREASE ECH (real Chrome ClientHello with GREASE ECH) -> Stage 2 HTTP fallback.
	{
		rawConn, err := net.DialTimeout("tcp", tunnelAddr.String(), 2*time.Second)
		if err != nil {
			t.Fatalf("probe 3 dial: %v", err)
		}
		tc := utls.UClient(rawConn, &utls.Config{
			ServerName:         "decoy.example.com",
			InsecureSkipVerify: true,
		}, utls.HelloChrome_Auto)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			t.Fatalf("probe 3 GREASE-ECH handshake: %v", err)
		}
		_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = tc.Write([]byte("GET / HTTP/1.1\r\nHost: decoy.example.com\r\nConnection: close\r\n\r\n"))
		resp, _ := io.ReadAll(tc)
		_ = tc.Close()
		if !strings.Contains(string(resp), "STAGE2_HTTP_DECOY_OK") {
			t.Fatalf("probe 3 expected STAGE2_HTTP_DECOY_OK, got %q", string(resp))
		}
	}

	// Probe 4: Valid ECH + invalid auth (HTTP GET instead of valid EKM-HMAC) -> Stage 2 silent HTTP fallback
	// and increments AuthFailures + Stage2Hits in admin status.
	{
		tc, err := gtcrypto.DialTLS(ctx, tunnelAddr.String(), gtcrypto.DialConfig{
			Engine:             config.TLSEngineStdlib,
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ECHConfigList,
			InsecureSkipVerify: true,
			DialTimeout:        2 * time.Second,
		})
		if err != nil {
			t.Fatalf("probe 4 valid-ECH dial: %v", err)
		}
		_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = tc.Write([]byte("GET /secret-probe HTTP/1.1\r\nHost: tunnel.internal\r\nConnection: close\r\n\r\n"))
		resp, _ := io.ReadAll(tc)
		_ = tc.Close()
		if !strings.Contains(string(resp), "STAGE2_HTTP_DECOY_OK") {
			t.Fatalf("probe 4 expected STAGE2_HTTP_DECOY_OK, got %q", string(resp))
		}
	}

	// Verify counters via admin Unix socket (gotunnel status backend).
	st, err := admin.NewClient(edgeSock).FetchStatus(ctx, false)
	if err != nil {
		t.Fatalf("fetch Edge status: %v", err)
	}
	if st.Decoy == nil {
		t.Fatalf("expected non-nil Decoy status on Edge")
	}
	if st.Decoy.Stage1Hits < 2 {
		t.Fatalf("expected Stage1Hits >= 2, got %d", st.Decoy.Stage1Hits)
	}
	if st.Decoy.Stage2Hits < 2 {
		t.Fatalf("expected Stage2Hits >= 2, got %d", st.Decoy.Stage2Hits)
	}
	if st.Decoy.AuthFailures < 1 {
		t.Fatalf("expected AuthFailures >= 1, got %d", st.Decoy.AuthFailures)
	}
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func TestE2E_ZeroRestartRecoveryAndGraceQueueSurvival(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-recovery-secret-0123456789abcdef0123456"

	backendAddr := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 41600, 1)
	edgeSock := filepath.Join(t.TempDir(), "edge.sock")

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr:  "127.0.0.1:0",
			PublicHost:  "127.0.0.1",
			AdminSocket: edgeSock,
		},
		TLS: config.EdgeTLSConfig{
			CertFile:      "in-memory",
			KeyFile:       "in-memory",
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
		},
		Auth: config.EdgeAuthConfig{Secret: secret},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux},
		Resilience: config.ResilienceConfig{
			GracePeriod:    config.Duration(3 * time.Second),
			GraceQueueSize: 64,
		},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "recover-svc",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backendAddr,
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	tunnelAddr, err := srv.StartListeners(ctx)
	if err != nil {
		t.Fatalf("edge.StartListeners: %v", err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		srv.Shutdown()
		<-srvDone
	})

	newExit := func(sockName string) *exit.Client {
		exitCfg := &config.ExitConfig{
			Mode: config.ModeExit,
			Server: config.ExitServerConfig{
				Addr:        tunnelAddr.String(),
				AdminSocket: filepath.Join(t.TempDir(), sockName),
			},
			TLS: config.ExitTLSConfig{
				Engine:             config.TLSEngineUTLS,
				Fingerprint:        "chrome",
				InnerSNI:           "tunnel.internal",
				OuterSNI:           "decoy.example.com",
				ECHConfigList:      kp.ConfigListBase64(),
				InsecureSkipVerify: true,
			},
			Auth: config.ExitAuthConfig{Secret: secret},
			Pool: config.ExitPoolConfig{
				Size:    4,
				Mux:     mux.EngineSmux,
				Prewarm: true,
			},
		}
		exitCfg.ApplyDefaults()
		c, err := exit.NewClient(exitCfg, nil)
		if err != nil {
			t.Fatalf("exit.NewClient: %v", err)
		}
		return c
	}

	// 1. Start Exit #1 and wait for 4/4 healthy on Edge.
	exit1 := newExit("exit1.sock")
	if err := exit1.Start(ctx); err != nil {
		t.Fatalf("exit1.Start: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for srv.Pool().Count() < 4 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if srv.Pool().Count() != 4 {
		t.Fatalf("expected 4/4 healthy on Edge, got %d", srv.Pool().Count())
	}

	// 2. Abruptly kill Exit #1 (simulating SIGKILL / full outage) and confirm Edge drops to 0/4.
	exit1.Close()
	deadline = time.Now().Add(3 * time.Second)
	for srv.Pool().Count() > 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if srv.Pool().Count() != 0 {
		t.Fatalf("expected 0 healthy sessions after Exit kill, got %d", srv.Pool().Count())
	}

	// 3. Immediately open a user TCP connection while Edge has 0/4 sessions.
	userDone := make(chan error, 1)
	go func() {
		verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 16*1024)
		userDone <- nil
	}()

	// Wait until the user connection is parked in GraceQueue.
	gq := srv.ForwardManager().GraceQueue()
	deadline = time.Now().Add(2 * time.Second)
	for gq.CurrentQueued() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if gq.CurrentQueued() < 1 {
		t.Fatalf("expected user connection parked in GraceQueue")
	}

	// 4. Restart Exit within grace_period (200ms later).
	time.Sleep(200 * time.Millisecond)
	exit2 := newExit("exit2.sock")
	if err := exit2.Start(ctx); err != nil {
		t.Fatalf("exit2.Start: %v", err)
	}
	t.Cleanup(exit2.Close)

	// 5. Verify parked user connection succeeded end-to-end without resetting.
	select {
	case err := <-userDone:
		if err != nil {
			t.Fatalf("parked user connection failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for GraceQueue parked connection to complete")
	}

	// Wait for all 4 sessions to be healthy again and check gotunnel status.
	deadline = time.Now().Add(5 * time.Second)
	for srv.Pool().Count() < 4 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	st, err := admin.NewClient(edgeSock).FetchStatus(ctx, false)
	if err != nil {
		t.Fatalf("fetch Edge status: %v", err)
	}
	if st.Pool.Healthy != 4 {
		t.Fatalf("expected 4/4 healthy after recovery, got %+v", st.Pool)
	}
	if st.GraceQueue == nil || st.GraceQueue.FlushedTotal < 1 {
		t.Fatalf("expected GraceQueue FlushedTotal >= 1, got %+v", st.GraceQueue)
	}
}

func TestE2E_CLISmokeTest(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "gotunnel")

	// Build the actual binary from repo root.
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/gotunnel")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	edgeYAML := filepath.Join(dir, "edge.yaml")
	exitYAML := filepath.Join(dir, "exit.yaml")

	// 1. gotunnel init edge
	initEdgeOut, err := exec.Command(binPath,
		"init", "edge",
		"--public-host", "edge.example.com",
		"--tunnel-port", "443",
		"--decoy-tls", "127.0.0.1:8443",
		"--decoy-http", "http://127.0.0.1:8080",
		"--outer-sni", "cdn.example.com",
		"--inner-sni", "tunnel.internal",
		"--forward", "ssh=0.0.0.0:2222->127.0.0.1:22",
		"--forward-range", "apps=0.0.0.0:20000-20099->127.0.0.1:20000-20099",
		"--out", edgeYAML,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("init edge failed: %v\n%s", err, string(initEdgeOut))
	}

	var token string
	for _, line := range strings.Split(string(initEdgeOut), "\n") {
		if strings.HasPrefix(line, "Join Token: ") {
			token = strings.TrimSpace(strings.TrimPrefix(line, "Join Token: "))
			break
		}
	}
	if !strings.HasPrefix(token, config.TokenPrefix) {
		t.Fatalf("missing GTK1. join token in output:\n%s", string(initEdgeOut))
	}

	// 2. gotunnel token decode
	decodeOut, err := exec.Command(binPath, "token", "decode", token).CombinedOutput()
	if err != nil {
		t.Fatalf("token decode failed: %v\n%s", err, string(decodeOut))
	}
	if !strings.Contains(string(decodeOut), "edge.example.com:443") {
		t.Fatalf("token decode missing edge address:\n%s", string(decodeOut))
	}

	// 3. gotunnel init exit
	initExitOut, err := exec.Command(binPath,
		"init", "exit",
		"--token", token,
		"--pool-size", "8",
		"--fingerprint", "chrome",
		"--tls-engine", "utls",
		"--mux", "smux",
		"--out", exitYAML,
	).CombinedOutput()
	if err != nil {
		t.Fatalf("init exit failed: %v\n%s", err, string(initExitOut))
	}
	if _, err := config.LoadExitConfig(exitYAML); err != nil {
		t.Fatalf("generated exit.yaml invalid: %v", err)
	}

	// 4. gotunnel version
	verOut, err := exec.Command(binPath, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("version failed: %v\n%s", err, string(verOut))
	}
	if !strings.Contains(string(verOut), "GoTunnel") {
		t.Fatalf("unexpected version output:\n%s", string(verOut))
	}
}

func TestE2E_InitEdgeAndInitExit_ConnectWithoutManualEdit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	dir := t.TempDir()
	edgeYAML := filepath.Join(dir, "edge.yaml")
	exitYAML := filepath.Join(dir, "exit.yaml")

	backendAddr := startEchoBackend(t, "127.0.0.1:0")
	tunnelPort := findFreeContiguousPorts(t, "127.0.0.1", 44100, 1)
	forwardPort := findFreeContiguousPorts(t, "127.0.0.1", tunnelPort+20, 1)

	// Simulate 'gotunnel init edge'
	edgeInitCfg, token, err := config.BuildEdgeConfig(config.EdgeInitOptions{
		PublicHost:   "127.0.0.1",
		TunnelPort:   tunnelPort,
		OuterSNI:     "decoy.example.com",
		InnerSNI:     "tunnel.internal",
		Forwards:     []string{fmt.Sprintf("echo=127.0.0.1:%d->%s", forwardPort, backendAddr)},
		ECHGenerator: gtcrypto.RealECHGenerator{},
	})
	if err != nil {
		t.Fatalf("BuildEdgeConfig: %v", err)
	}
	certPath := filepath.Join(dir, "inner.crt")
	keyPath := filepath.Join(dir, "inner.key")
	if err := gtcrypto.GenerateSelfSignedCert(edgeInitCfg.TLS.InnerSNI, certPath, keyPath); err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	edgeInitCfg.TLS.CertFile = certPath
	edgeInitCfg.TLS.KeyFile = keyPath
	edgeInitCfg.Listen.AdminSocket = filepath.Join(dir, "edge.sock")
	if err := config.WriteYAMLFile(edgeYAML, edgeInitCfg); err != nil {
		t.Fatalf("WriteYAMLFile(edge): %v", err)
	}

	// Simulate 'gotunnel init exit' with zero manual edits to TLS settings.
	exitInitCfg, err := config.BuildExitConfig(config.ExitInitOptions{
		Token:       token,
		PoolSize:    2,
		Fingerprint: "chrome",
		TLSEngine:   config.TLSEngineUTLS,
		Mux:         config.MuxSmux,
	})
	if err != nil {
		t.Fatalf("BuildExitConfig: %v", err)
	}
	exitInitCfg.Server.AdminSocket = filepath.Join(dir, "exit.sock")
	if err := config.WriteYAMLFile(exitYAML, exitInitCfg); err != nil {
		t.Fatalf("WriteYAMLFile(exit): %v", err)
	}

	// Reload both configs from disk exactly as 'gotunnel edge' and 'gotunnel exit' do.
	edgeCfg, err := config.LoadEdgeConfig(edgeYAML)
	if err != nil {
		t.Fatalf("LoadEdgeConfig: %v", err)
	}
	exitCfg, err := config.LoadExitConfig(exitYAML)
	if err != nil {
		t.Fatalf("LoadExitConfig: %v", err)
	}
	if !exitCfg.TLS.InsecureSkipVerify {
		t.Fatalf("expected generated exit.yaml to have tls.insecure_skip_verify=true")
	}

	edgeSrv, err := edge.NewServer(edgeCfg, nil, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	if _, err := edgeSrv.StartListeners(ctx); err != nil {
		t.Fatalf("edgeSrv.StartListeners: %v", err)
	}
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		_ = edgeSrv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		edgeSrv.Shutdown()
		<-srvDone
	})

	exitCli, err := exit.NewClient(exitCfg, nil)
	if err != nil {
		t.Fatalf("exit.NewClient: %v", err)
	}
	if err := exitCli.Start(ctx); err != nil {
		t.Fatalf("exitCli.Start: %v", err)
	}
	t.Cleanup(exitCli.Shutdown)

	syncCtx, syncCancel := context.WithTimeout(ctx, 10*time.Second)
	defer syncCancel()
	if err := exitCli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("init-generated Exit failed to connect and sync with init-generated Edge: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for exitCli.Pool().Stats().HealthyCount < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := exitCli.Pool().Stats().HealthyCount; got != 2 {
		t.Fatalf("healthy pool count = %d, want 2", got)
	}

	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", forwardPort), 16*1024)
}
