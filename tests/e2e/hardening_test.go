package e2e_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

// TestE2E_DecoyKeepAliveIsolationPreventsUnauthSemStarvation opens max_unauth_conns + 10
// concurrent HTTP Connection: keep-alive probes to Edge's tunnel port (entering Stage 1 Decoy
// and staying open) and verifies that a legitimate Exit node can still connect, authenticate,
// reach state UP, and forward traffic cleanly with zero starvation.
func TestE2E_DecoyKeepAliveIsolationPreventsUnauthSemStarvation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// Local Stage 1 HTTP keep-alive decoy server that responds 200 OK and keeps connections open.
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen decoy: %v", err)
	}
	t.Cleanup(func() { _ = decoyLn.Close() })

	go func() {
		for {
			c, err := decoyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_ = req.Body.Close()
					_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK"))
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-dos-isolation-secret-0123456789abcdef"

	backendAddr := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 26500, 1)
	edgeSock := filepath.Join(t.TempDir(), "edge.sock")

	const maxUnauth = 64
	const decoyProbes = maxUnauth + 10 // 74 concurrent keep-alive decoy connections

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
			TLSAddr:     decoyLn.Addr().String(),
			PeekTimeout: config.Duration(2 * time.Second),
			DialTimeout: config.Duration(2 * time.Second),
			IdleTimeout: config.Duration(15 * time.Second),
		},
		Limits: config.EdgeLimitsConfig{
			MaxUnauthConns: maxUnauth,
			MaxDecoyConns:  256,
		},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "echo-svc",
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

	// Open 74 (> max_unauth_conns=64) concurrent HTTP keep-alive probes to Edge's tunnel port
	// and hold them open so they occupy Stage 1 Decoy slots.
	probeConns := make([]net.Conn, decoyProbes)
	dialSlots := make(chan struct{}, 16)
	var wg sync.WaitGroup
	errCh := make(chan error, decoyProbes)
	for i := 0; i < decoyProbes; i++ {
		dialSlots <- struct{}{}
		wg.Add(1)
		go func(idx int) {
			defer func() {
				<-dialSlots
				wg.Done()
			}()
			c, err := net.DialTimeout("tcp", tunnelAddr.String(), 3*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("probe %d dial: %w", idx, err)
				return
			}
			probeConns[idx] = c
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: decoy.example.com\r\nConnection: keep-alive\r\n\r\n")); err != nil {
				errCh <- fmt.Errorf("probe %d write: %w", idx, err)
				return
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				errCh <- fmt.Errorf("probe %d read resp: %w", idx, err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("probe %d status = %d, want 200", idx, resp.StatusCode)
				return
			}
			// Clear deadline so the keep-alive probe stays open while Exit connects.
			_ = c.SetDeadline(time.Time{})
		}(i)
	}
	wg.Wait()
	close(errCh)
	for pErr := range errCh {
		t.Fatalf("decoy probe failed: %v", pErr)
	}
	t.Cleanup(func() {
		for _, c := range probeConns {
			if c != nil {
				_ = c.Close()
			}
		}
	})

	// Now start a legitimate Exit node while all 74 keep-alive decoy connections are still open.
	exitCfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Server: config.ExitServerConfig{
			Addr:        tunnelAddr.String(),
			AdminSocket: filepath.Join(t.TempDir(), "exit.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:             config.TLSEngineStdlib,
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			InsecureSkipVerify: true,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{
			Size:    2,
			Mux:     mux.EngineSmux,
			Prewarm: true,
		},
	}
	exitCfg.ApplyDefaults()

	exitCli, err := exit.NewClient(exitCfg, nil)
	if err != nil {
		t.Fatalf("exit.NewClient: %v", err)
	}
	exitCtx, exitCancel := context.WithCancel(ctx)
	exitDone := make(chan struct{})
	go func() {
		defer close(exitDone)
		_ = exitCli.Run(exitCtx)
	}()
	t.Cleanup(func() {
		exitCancel()
		<-exitDone
	})

	// Wait for Exit to establish both sessions, then verify Edge admin status reports state == UP.
	deadline := time.Now().Add(5 * time.Second)
	for srv.Pool().Count() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	adminCli := admin.NewClient(edgeSock)
	var st *admin.StatusResponse
	statusDeadline := time.Now().Add(7 * time.Second)
	for time.Now().Before(statusDeadline) {
		var qErr error
		st, qErr = adminCli.FetchStatus(ctx, false)
		if qErr == nil && st.State == "UP" && st.Pool.Healthy >= 2 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if st == nil || st.State != "UP" || st.Pool.Healthy < 2 {
		t.Fatalf("Exit failed to connect while %d decoy keep-alive probes were open: status=%+v", decoyProbes, st)
	}

	// Verify real forwarded TCP traffic completes with zero errors.
	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 128*1024)
}
