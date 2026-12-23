package edge_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/transport"
)

// startTagEchoServer listens on addr (or 127.0.0.1:0) and echoes "<tag>:<input>" for each connection.
func startTagEchoServer(t *testing.T, addr string, tag string) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen echo %s (%s): %v", tag, addr, err)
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
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if len(line) > 0 {
						_, _ = fmt.Fprintf(c, "%s:%s", tag, line)
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return ln.Addr().String(), uint16(tcpAddr.Port)
}

// findFreeContiguousPorts finds n consecutive free TCP ports on 127.0.0.1.
func findFreeContiguousPorts(t *testing.T, startBase uint16, count int) uint16 {
	t.Helper()
	for base := int(startBase); base+count < 65000; base += count + 7 {
		lns := make([]net.Listener, 0, count)
		ok := true
		for i := 0; i < count; i++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+i))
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
	t.Fatalf("could not find %d free contiguous ports starting at %d", count, startBase)
	return 0
}

func sendAndExpectLine(t *testing.T, addr string, msg string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := fmt.Fprintf(conn, "%s\n", msg); err != nil {
		t.Fatalf("write %s: %v", addr, err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read %s: %v", addr, err)
	}
	return strings.TrimSpace(line)
}

func TestDataPlane_EndToEnd_SmuxAndH2(t *testing.T) {
	for _, muxEngine := range []string{mux.EngineSmux, mux.EngineH2} {
		t.Run(muxEngine, func(t *testing.T) {
			runDataPlaneScenario(t, muxEngine)
		})
	}
}

func runDataPlaneScenario(t *testing.T, muxEngine string) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// 1. ECH + inner/outer certs
	kp, err := gtcrypto.GenerateECHKeyPair("decoy.example.com")
	if err != nil {
		t.Fatalf("GenerateECHKeyPair: %v", err)
	}
	echKeys, err := gtcrypto.BuildServerECHKeys(kp.ConfigListBase64(), kp.PrivateKeyBase64())
	if err != nil {
		t.Fatalf("BuildServerECHKeys: %v", err)
	}
	innerCert, _, _, err := gtcrypto.GenerateSelfSignedCertInMemory("tunnel.internal")
	if err != nil {
		t.Fatalf("inner cert: %v", err)
	}
	outerCert, _, _, err := gtcrypto.GenerateSelfSignedCertInMemory("decoy.example.com")
	if err != nil {
		t.Fatalf("outer cert: %v", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{innerCert, outerCert},
		EncryptedClientHelloKeys: echKeys,
	}

	// 2. Backend servers on Exit side
	singleBackendAddr, _ := startTagEchoServer(t, "127.0.0.1:0", "single")
	fanInBackendAddr, _ := startTagEchoServer(t, "127.0.0.1:0", "fanin")
	overrideBackendAddr, _ := startTagEchoServer(t, "127.0.0.1:0", "overridden")

	// PROXY protocol v2 backend
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy backend: %v", err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })
	go func() {
		for {
			conn, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				hdr, err := transport.ReadProxyProtocol(r)
				if err != nil {
					_, _ = fmt.Fprintf(c, "ERR:%v\n", err)
					return
				}
				line, _ := r.ReadString('\n')
				_, _ = fmt.Fprintf(c, "PPv%d:%s:%s", hdr.Version, hdr.SourceAddr.String(), line)
			}(conn)
		}
	}()

	// Contiguous 1:1 range (20 ports) & Shifted range (10 ports)
	// Reserve disjoint blocks so listeners and backends don't collide on loopback.
	baseOffset := uint16(32000)
	if muxEngine == mux.EngineH2 {
		baseOffset = 35000
	}
	singleListenPort := findFreeContiguousPorts(t, baseOffset, 1)
	proxyListenPort := findFreeContiguousPorts(t, singleListenPort+5, 1)
	overrideListenPort := findFreeContiguousPorts(t, proxyListenPort+5, 1)
	range1to1ListenBase := findFreeContiguousPorts(t, overrideListenPort+10, 20)
	shiftedListenBase := findFreeContiguousPorts(t, range1to1ListenBase+30, 10)
	shiftedTargetBase := findFreeContiguousPorts(t, shiftedListenBase+20, 10)
	fanInListenBase := findFreeContiguousPorts(t, shiftedTargetBase+20, 5)

	// Start backends for shifted range (all 10 target ports).
	for i := 0; i < 10; i++ {
		p := shiftedTargetBase + uint16(i)
		startTagEchoServer(t, fmt.Sprintf("127.0.0.1:%d", p), fmt.Sprintf("shifted-%d", i))
	}
	// Start backends on 1:1 range ports on 127.0.0.2 (so 127.0.0.1 Edge listeners don't collide with Exit backends on loopback!).
	for _, idx := range []int{0, 7, 19} {
		p := range1to1ListenBase + uint16(idx)
		startTagEchoServer(t, fmt.Sprintf("127.0.0.2:%d", p), fmt.Sprintf("r1to1-%d", idx))
	}

	secret := "dataplane-e2e-shared-secret-32b!"

	// 3. Configure & start Edge Server
	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr: "127.0.0.1:0",
			PublicHost: "127.0.0.1",
		},
		TLS: config.EdgeTLSConfig{
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
		},
		Auth: config.EdgeAuthConfig{
			Secret: secret,
		},
		Pool: config.EdgePoolConfig{
			Mux:            muxEngine,
			MinConnections: 1,
			MaxConnections: 8,
		},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "single-echo",
				Listen: fmt.Sprintf("127.0.0.1:%d", singleListenPort),
				Target: singleBackendAddr,
			},
			{
				Name:        "range-1to1",
				ListenIP:    "127.0.0.1",
				ListenRange: fmt.Sprintf("%d-%d", range1to1ListenBase, range1to1ListenBase+19),
				TargetHost:  "127.0.0.2",
			},
			{
				Name:        "range-shifted",
				ListenIP:    "127.0.0.1",
				ListenRange: fmt.Sprintf("%d-%d", shiftedListenBase, shiftedListenBase+9),
				TargetHost:  "127.0.0.1",
				TargetRange: fmt.Sprintf("%d-%d", shiftedTargetBase, shiftedTargetBase+9),
			},
			{
				Name:        "fan-in",
				ListenIP:    "127.0.0.1",
				ListenRange: fmt.Sprintf("%d-%d", fanInListenBase, fanInListenBase+4),
				Target:      fanInBackendAddr,
			},
			{
				Name:          "proxy-v2",
				Listen:        fmt.Sprintf("127.0.0.1:%d", proxyListenPort),
				Target:        proxyLn.Addr().String(),
				ProxyProtocol: true,
			},
			{
				Name:   "override-rule",
				Listen: fmt.Sprintf("127.0.0.1:%d", overrideListenPort),
				Target: "127.0.0.1:1", // intentionally unreachable; Exit overrides to overrideBackendAddr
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

	// 4. Configure & start Exit Client with pool.size=2 (so Control Channel can fail over to slot 2!)
	exitCfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Server: config.ExitServerConfig{
			Addr: tunnelAddr.String(),
		},
		TLS: config.ExitTLSConfig{
			Engine:             config.TLSEngineUTLS,
			Fingerprint:        "chrome",
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			InsecureSkipVerify: true,
		},
		Auth: config.ExitAuthConfig{
			Secret: secret,
		},
		Pool: config.ExitPoolConfig{
			Size: 2,
			Mux:  muxEngine,
		},
		Resilience: config.ResilienceConfig{
			HeartbeatInterval: config.Duration(100 * time.Millisecond),
			HeartbeatTimeout:  config.Duration(1 * time.Second),
		},
		TargetOverrides: map[string]config.TargetOverride{
			"override-rule": {
				Target: overrideBackendAddr,
			},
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
		t.Fatalf("WaitSynced failed: %v", err)
	}

	// 5a. Single port forwarding
	if got := sendAndExpectLine(t, fmt.Sprintf("127.0.0.1:%d", singleListenPort), "hello-single"); got != "single:hello-single" {
		t.Fatalf("single port got %q, want single:hello-single", got)
	}

	// 5b. Contiguous 1:1 range (20 ports, verify start/mid/end)
	for _, idx := range []int{0, 7, 19} {
		addr := fmt.Sprintf("127.0.0.1:%d", range1to1ListenBase+uint16(idx))
		want := fmt.Sprintf("r1to1-%d:ping-%d", idx, idx)
		if got := sendAndExpectLine(t, addr, fmt.Sprintf("ping-%d", idx)); got != want {
			t.Fatalf("1:1 range idx %d got %q, want %q", idx, got, want)
		}
	}

	// 5c. Shifted range (offset verification)
	for _, idx := range []int{0, 4, 9} {
		addr := fmt.Sprintf("127.0.0.1:%d", shiftedListenBase+uint16(idx))
		want := fmt.Sprintf("shifted-%d:offset-%d", idx, idx)
		if got := sendAndExpectLine(t, addr, fmt.Sprintf("offset-%d", idx)); got != want {
			t.Fatalf("shifted range idx %d got %q, want %q", idx, got, want)
		}
	}

	// 5d. Many-to-one fan-in (multiple Edge ports -> 1 Exit backend)
	for _, idx := range []int{0, 2, 4} {
		addr := fmt.Sprintf("127.0.0.1:%d", fanInListenBase+uint16(idx))
		want := fmt.Sprintf("fanin:port-%d", idx)
		if got := sendAndExpectLine(t, addr, fmt.Sprintf("port-%d", idx)); got != want {
			t.Fatalf("fan-in idx %d got %q, want %q", idx, got, want)
		}
	}

	// 5e. PROXY protocol v2 delivers genuine client IP:port
	ppConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyListenPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy-v2: %v", err)
	}
	clientLocal := ppConn.LocalAddr().String()
	_ = ppConn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(ppConn, "hi-proxy\n")
	ppLine, err := bufio.NewReader(ppConn).ReadString('\n')
	_ = ppConn.Close()
	if err != nil {
		t.Fatalf("read proxy-v2: %v", err)
	}
	wantPP := fmt.Sprintf("PPv2:%s:hi-proxy", clientLocal)
	if strings.TrimSpace(ppLine) != wantPP {
		t.Fatalf("PROXY v2 got %q, want %q", strings.TrimSpace(ppLine), wantPP)
	}

	// 5f. Local target_overrides on Exit
	if got := sendAndExpectLine(t, fmt.Sprintf("127.0.0.1:%d", overrideListenPort), "check-override"); got != "overridden:check-override" {
		t.Fatalf("target_override got %q, want overridden:check-override", got)
	}

	// 5g. Control Channel failover while a data stream stays alive on the other session
	// Wait for at least 1 heartbeat on the initial control session.
	deadline := time.Now().Add(3 * time.Second)
	for cli.Control().HeartbeatCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if cli.Control().HeartbeatCount() < 1 {
		t.Fatal("expected at least 1 heartbeat before failover")
	}

	ctrlSess := cli.Control().ActiveSession()
	if ctrlSess == nil {
		t.Fatal("expected non-nil active control session")
	}

	// Close the physical session carrying the control stream!
	hbBefore := cli.Control().HeartbeatCount()
	_ = ctrlSess.Close()

	// Verify ControlClient promotes the remaining healthy session and heartbeats resume.
	deadline = time.Now().Add(5 * time.Second)
	for (cli.Control().FailoverCount() < 1 || cli.Control().HeartbeatCount() <= hbBefore) && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if cli.Control().FailoverCount() < 1 {
		t.Fatalf("expected control failover count >= 1, got %d", cli.Control().FailoverCount())
	}
	if cli.Control().HeartbeatCount() <= hbBefore {
		t.Fatalf("expected heartbeats to resume after failover (before=%d, after=%d)", hbBefore, cli.Control().HeartbeatCount())
	}

	// Verify data plane continues forwarding seamlessly on the surviving session!
	if got := sendAndExpectLine(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(singleListenPort))), "after-failover"); got != "single:after-failover" {
		t.Fatalf("post-failover forwarding got %q, want single:after-failover", got)
	}
}
