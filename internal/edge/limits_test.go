package edge

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
)

func TestTunnelListener_MaxUnauthConnsLimit(t *testing.T) {
	cfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr: "127.0.0.1:0",
			PublicHost: "127.0.0.1",
		},
		TLS: config.EdgeTLSConfig{
			CertFile: "in-memory",
			KeyFile:  "in-memory",
			InnerSNI: "tunnel.internal",
			OuterSNI: "www.cloudflare.com",
		},
		Auth: config.EdgeAuthConfig{Secret: "limit-test-secret-0123456789"},
		Decoy: config.DecoyConfig{
			PeekTimeout: config.Duration(2 * time.Second),
		},
		Limits: config.EdgeLimitsConfig{
			MaxUnauthConns: 2,
		},
	}
	cfg.ApplyDefaults()

	pool := NewSessionPool()
	ctrl := NewControlServer(nil, nil)
	tl, err := NewTunnelListener(cfg, &tls.Config{MinVersion: tls.VersionTLS13}, pool, ctrl, nil)
	if err != nil {
		t.Fatalf("NewTunnelListener: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	addr, err := tl.Listen(ctx)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = tl.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = tl.Close()
		<-serveDone
		tl.CancelConnections()
	})

	// Open 2 silent connections that hold the 2 unauthenticated handshake slots during PeekTimeout.
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr.String())
		if err != nil {
			t.Fatalf("dial held %d: %v", i, err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// Allow Accept loop to register both held connections in unauthSem.
	time.Sleep(60 * time.Millisecond)

	// Dial 3 more connections; they must be immediately rejected by max_unauth_conns.
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", addr.String())
		if err == nil {
			_ = c.Close()
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for tl.RejectedUnauth.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if got := tl.RejectedUnauth.Load(); got < 1 {
		t.Fatalf("expected RejectedUnauth >= 1, got %d", got)
	}
}

func TestForwardManager_MaxConnsPerPortAndPerIPLimits(t *testing.T) {
	cfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Limits: config.EdgeLimitsConfig{
			MaxUnauthConns:  64,
			MaxConnsPerPort: 2,
			MaxConnsPerIP:   1,
		},
	}
	cfg.ApplyDefaults()
	// Override after ApplyDefaults to keep tight test limits.
	cfg.Limits.MaxConnsPerPort = 2
	cfg.Limits.MaxConnsPerIP = 1

	fm := NewForwardManager(cfg, nil, NewSessionPool(), nil)

	// 1st connection from IP A on port 8080 succeeds.
	if !fm.tryAcquireClientSlot(8080, "198.51.100.1") {
		t.Fatal("expected 1st conn from IP A to succeed")
	}
	// 2nd connection from same IP A is rejected by max_conns_per_ip=1.
	if fm.tryAcquireClientSlot(8080, "198.51.100.1") {
		t.Fatal("expected 2nd conn from IP A to be rejected by max_conns_per_ip")
	}
	if got := fm.RejectedIPLimit.Load(); got != 1 {
		t.Fatalf("RejectedIPLimit = %d, want 1", got)
	}

	// 1st connection from IP B on port 8080 succeeds (total on port 8080 is now 2).
	if !fm.tryAcquireClientSlot(8080, "198.51.100.2") {
		t.Fatal("expected 1st conn from IP B to succeed")
	}
	// 1st connection from IP C on port 8080 is rejected by max_conns_per_port=2.
	if fm.tryAcquireClientSlot(8080, "198.51.100.3") {
		t.Fatal("expected 3rd conn on port 8080 to be rejected by max_conns_per_port")
	}
	if got := fm.RejectedPortLimit.Load(); got != 1 {
		t.Fatalf("RejectedPortLimit = %d, want 1", got)
	}

	// Releasing IP A frees both IP and port capacity.
	fm.releaseClientSlot(8080, "198.51.100.1")
	if !fm.tryAcquireClientSlot(8080, "198.51.100.3") {
		t.Fatal("expected IP C to succeed after IP A released its slot")
	}
}
