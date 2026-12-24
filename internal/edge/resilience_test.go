package edge_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

func TestGracefulDrain_And_GraceQueue_And_AdminSocket_EndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// 1. ECH + TLS certs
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

	// 2. Slow-reply backend so we can hold an in-flight stream open while triggering Shutdown().
	releaseBackend := make(chan struct{})
	backendStarted := make(chan struct{}, 2)
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	t.Cleanup(func() { _ = backendLn.Close() })

	go func() {
		for {
			conn, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "HOLD") {
					select {
					case backendStarted <- struct{}{}:
					default:
					}
					<-releaseBackend
				}
				_, _ = fmt.Fprintf(c, "OK:%s", line)
			}(conn)
		}
	}()

	listenPort := findFreeContiguousPorts(t, 20900, 1)
	edgeSock := filepath.Join(t.TempDir(), "edge.sock")
	exitSock := filepath.Join(t.TempDir(), "exit.sock")
	const secret = "phase4-resilience-secret-0123456789abcdef"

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
		Auth: config.EdgeAuthConfig{
			Secret: secret,
		},
		Pool: config.EdgePoolConfig{
			Mux: mux.EngineSmux,
		},
		Resilience: config.ResilienceConfig{
			GracePeriod:    config.Duration(2 * time.Second),
			GraceQueueSize: 32,
		},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "drain-svc",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backendLn.Addr().String(),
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

	// 3. GraceQueue end-to-end test: connect a user BEFORE Exit connects!
	// The connection must park in Edge's GraceQueue and flush immediately once Exit connects.
	graceRespCh := make(chan string, 1)
	graceErrCh := make(chan error, 1)
	go func() {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 2*time.Second)
		if err != nil {
			graceErrCh <- err
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := fmt.Fprintln(c, "GRACE_HELLO"); err != nil {
			graceErrCh <- err
			return
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			graceErrCh <- err
			return
		}
		graceRespCh <- strings.TrimSpace(line)
	}()

	// Wait until the user connection is parked in Edge's GraceQueue.
	gq := srv.ForwardManager().GraceQueue()
	deadline := time.Now().Add(2 * time.Second)
	for gq.CurrentQueued() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if gq.CurrentQueued() < 1 {
		t.Fatalf("expected user connection to park in Edge GraceQueue before Exit connects")
	}

	// 4. Now start Exit; Edge's SessionPool.Add() triggers GraceQueue.NotifyPoolReady()!
	exitCfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Server: config.ExitServerConfig{
			Addr:        tunnelAddr.String(),
			AdminSocket: exitSock,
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
			Size:                2,
			Mux:                 mux.EngineSmux,
			Prewarm:             true,
			ReconnectMinBackoff: config.Duration(50 * time.Millisecond),
			ReconnectMaxBackoff: config.Duration(500 * time.Millisecond),
		},
		Resilience: config.ResilienceConfig{
			HeartbeatInterval: config.Duration(100 * time.Millisecond),
			HeartbeatTimeout:  config.Duration(1 * time.Second),
			GracePeriod:       config.Duration(2 * time.Second),
		},
	}
	exitCfg.ApplyDefaults()

	cli, err := exit.NewClient(exitCfg, nil)
	if err != nil {
		t.Fatalf("exit.NewClient: %v", err)
	}
	var exitSawDrain atomic.Bool
	cli.Control().SetOnDrain(func(_ protocol.DrainPayload) {
		exitSawDrain.Store(true)
	})

	if err := cli.Start(ctx); err != nil {
		t.Fatalf("exit.Start: %v", err)
	}
	t.Cleanup(cli.Close)

	syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("WaitSynced: %v", err)
	}

	// Verify parked GraceQueue connection flushed and succeeded!
	select {
	case err := <-graceErrCh:
		t.Fatalf("GraceQueue parked connection failed: %v", err)
	case got := <-graceRespCh:
		if got != "OK:GRACE_HELLO" {
			t.Fatalf("GraceQueue response = %q, want OK:GRACE_HELLO", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for GraceQueue parked connection to flush")
	}
	if gq.FlushedTotal.Load() < 1 {
		t.Fatalf("expected GraceQueue FlushedTotal >= 1, got %d", gq.FlushedTotal.Load())
	}

	// 5. Query Edge & Exit AdminServer over Unix sockets while running.
	edgeStatus, err := admin.NewClient(edgeSock).FetchStatus(ctx, true)
	if err != nil {
		t.Fatalf("fetch Edge admin status: %v", err)
	}
	if edgeStatus.Mode != "edge" || edgeStatus.Pool.Healthy < 1 || edgeStatus.GraceQueue == nil || edgeStatus.GraceQueue.FlushedTotal < 1 {
		t.Fatalf("unexpected Edge admin status: %+v", edgeStatus)
	}

	exitStatus, err := admin.NewClient(exitSock).FetchStatus(ctx, false)
	if err != nil {
		t.Fatalf("fetch Exit admin status: %v", err)
	}
	if exitStatus.Mode != "exit" || exitStatus.Pool.Healthy < 1 {
		t.Fatalf("unexpected Exit admin status: %+v", exitStatus)
	}

	// 6. Graceful Drain test: open an in-flight stream, trigger Edge Shutdown(),
	// verify MsgDrain reaches Exit, release backend after 100ms, and confirm the
	// in-flight stream completes cleanly before Shutdown() returns!
	inflightResp := make(chan string, 1)
	inflightErr := make(chan error, 1)
	go func() {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 2*time.Second)
		if err != nil {
			inflightErr <- err
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintln(c, "HOLD_STREAM"); err != nil {
			inflightErr <- err
			return
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			inflightErr <- err
			return
		}
		inflightResp <- strings.TrimSpace(line)
	}()

	select {
	case <-backendStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for in-flight stream to reach backend")
	}

	// Trigger Edge Shutdown() while the stream is active!
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		srv.Shutdown()
	}()

	// Wait briefly for MsgDrain to arrive at Exit, then release the backend response.
	drainDeadline := time.Now().Add(1 * time.Second)
	for !exitSawDrain.Load() && time.Now().Before(drainDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !exitSawDrain.Load() {
		t.Fatalf("expected Exit to receive MsgDrain during Edge Shutdown()")
	}

	close(releaseBackend)

	select {
	case err := <-inflightErr:
		t.Fatalf("in-flight stream aborted during graceful drain: %v", err)
	case got := <-inflightResp:
		if got != "OK:HOLD_STREAM" {
			t.Fatalf("in-flight stream got %q, want OK:HOLD_STREAM", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for in-flight stream to complete during drain")
	}

	select {
	case <-shutdownDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Edge Shutdown() to finish")
	}

	cancel()
	<-srvDone
	cli.Shutdown()

	// Verify both Unix socket files were removed cleanly on shutdown.
	if _, err := os.Stat(edgeSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected Edge admin socket removed on shutdown, stat err=%v", err)
	}
	if _, err := os.Stat(exitSock); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected Exit admin socket removed on shutdown, stat err=%v", err)
	}
}
