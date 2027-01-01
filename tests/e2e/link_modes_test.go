package e2e_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/link"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

func TestE2E_DirectTLS_Echo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-direct-secret-0123456789abcdef012345"

	backend := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 23000, 1)
	exitTunnelPort := findFreeContiguousPorts(t, "127.0.0.1", listenPort+3, 1)

	certPath := filepath.Join(t.TempDir(), "inner.crt")
	keyPath := filepath.Join(t.TempDir(), "inner.key")
	if err := gtcrypto.GenerateSelfSignedCert("tunnel.internal", certPath, keyPath); err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Link: config.LinkConfig{
			Topology:  config.TopologyDirect,
			Transport: config.TransportTLS,
			PeerAddr:  fmt.Sprintf("127.0.0.1:%d", exitTunnelPort),
		},
		Listen: config.EdgeListenConfig{
			PublicHost:  "127.0.0.1",
			AdminSocket: filepath.Join(t.TempDir(), "edge.sock"),
		},
		TLS: config.EdgeTLSConfig{
			CertFile:           "in-memory",
			KeyFile:            "in-memory",
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			ECHPrivateKey:      kp.PrivateKeyBase64(),
			Engine:             config.TLSEngineUTLS,
			Fingerprint:        "chrome",
			InsecureSkipVerify: true,
		},
		Auth: config.EdgeAuthConfig{Secret: secret},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux, Size: 2},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "direct-echo",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backend,
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	if _, err := srv.StartListeners(ctx); err != nil {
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
		Link: config.LinkConfig{
			Topology:  config.TopologyDirect,
			Transport: config.TransportTLS,
		},
		Listen: config.ExitListenConfig{
			TunnelAddr: fmt.Sprintf("127.0.0.1:%d", exitTunnelPort),
		},
		Server: config.ExitServerConfig{
			Addr:        fmt.Sprintf("127.0.0.1:%d", exitTunnelPort),
			AdminSocket: filepath.Join(t.TempDir(), "exit.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:        config.TLSEngineUTLS,
			Fingerprint:   "chrome",
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
			CertFile:      certPath,
			KeyFile:       keyPath,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{Size: 2, Mux: mux.EngineSmux},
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

	syncCtx, syncCancel := context.WithTimeout(ctx, 8*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("direct WaitSynced: %v", err)
	}

	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 64*1024)
}

func TestE2E_DirectICMP_Echo(t *testing.T) {
	if err := link.ICMPAvailable(); err != nil {
		t.Skipf("ICMP unavailable: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-direct-icmp-secret-0123456789abcdef"

	backend := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 25000, 1)

	certPath := filepath.Join(t.TempDir(), "inner.crt")
	keyPath := filepath.Join(t.TempDir(), "inner.key")
	if err := gtcrypto.GenerateSelfSignedCert("tunnel.internal", certPath, keyPath); err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Link: config.LinkConfig{
			Topology:  config.TopologyDirect,
			Transport: config.TransportICMP,
			PeerAddr:  "127.0.0.1",
		},
		Listen: config.EdgeListenConfig{
			PublicHost:  "127.0.0.1",
			AdminSocket: filepath.Join(t.TempDir(), "edge.sock"),
		},
		TLS: config.EdgeTLSConfig{
			CertFile:           "in-memory",
			KeyFile:            "in-memory",
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			ECHPrivateKey:      kp.PrivateKeyBase64(),
			Engine:             config.TLSEngineStdlib,
			Fingerprint:        "chrome",
			InsecureSkipVerify: true,
		},
		Auth: config.EdgeAuthConfig{Secret: secret},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux, Size: 2},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "direct-icmp-echo",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backend,
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	if _, err := srv.StartListeners(ctx); err != nil {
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
		Link: config.LinkConfig{
			Topology:  config.TopologyDirect,
			Transport: config.TransportICMP,
		},
		Listen: config.ExitListenConfig{TunnelAddr: "127.0.0.1:1"},
		Server: config.ExitServerConfig{
			Addr:        "127.0.0.1",
			AdminSocket: filepath.Join(t.TempDir(), "exit.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:        config.TLSEngineStdlib,
			Fingerprint:   "chrome",
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
			CertFile:      certPath,
			KeyFile:       keyPath,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{Size: 2, Mux: mux.EngineSmux},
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

	syncCtx, syncCancel := context.WithTimeout(ctx, 12*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("direct icmp WaitSynced: %v", err)
	}
	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 8*1024)
}

func TestE2E_ReverseICMP_Echo(t *testing.T) {
	if err := link.ICMPAvailable(); err != nil {
		t.Skipf("ICMP unavailable: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-icmp-secret-0123456789abcdef01234567"

	backend := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 24000, 1)

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Link: config.LinkConfig{
			Topology:  config.TopologyReverse,
			Transport: config.TransportICMP,
		},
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
				Name:   "icmp-echo",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backend,
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	if _, err := srv.StartListeners(ctx); err != nil {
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
		Link: config.LinkConfig{
			Topology:  config.TopologyReverse,
			Transport: config.TransportICMP,
		},
		Server: config.ExitServerConfig{
			Addr:        "127.0.0.1:1",
			AdminSocket: filepath.Join(t.TempDir(), "exit.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:             config.TLSEngineStdlib,
			Fingerprint:        "chrome",
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			InsecureSkipVerify: true,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{Size: 2, Mux: mux.EngineSmux, Prewarm: true},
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

	syncCtx, syncCancel := context.WithTimeout(ctx, 12*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("icmp WaitSynced: %v", err)
	}

	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 16*1024)
}

func TestE2E_ReverseHTTPS_Echo(t *testing.T) {
	runReverseHTTPSEcho(t, false)
}

func TestE2E_ReverseHTTPS_CDNProxy_Echo(t *testing.T) {
	runReverseHTTPSEcho(t, true)
}

func runReverseHTTPSEcho(t *testing.T, viaCDN bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	secret := "e2e-https-secret-0123456789abcdef01234567"
	if viaCDN {
		secret = "e2e-https-cdn-secret-0123456789abcdef0123"
	}

	backend := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 26000, 1)

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Link: config.LinkConfig{
			Topology:  config.TopologyReverse,
			Transport: config.TransportHTTPS,
		},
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
				Name:   "https-echo",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backend,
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

	exitAddr := tunnelAddr.String()
	if viaCDN {
		exitAddr = startBufferingHTTPSProxy(t, tunnelAddr.String(), tlsCfg)
	}

	exitCfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Link: config.LinkConfig{
			Topology:  config.TopologyReverse,
			Transport: config.TransportHTTPS,
		},
		Server: config.ExitServerConfig{
			Addr:        exitAddr,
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
		Pool: config.ExitPoolConfig{Size: 2, Mux: mux.EngineSmux, Prewarm: true},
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

	syncCtx, syncCancel := context.WithTimeout(ctx, 12*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("https WaitSynced: %v", err)
	}
	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 32*1024)
}

func TestE2E_DirectHTTPS_Echo(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	kp, tlsCfg := buildTestTLSBundle(t, "decoy.example.com", "tunnel.internal")
	const secret = "e2e-direct-https-secret-0123456789abcdef"

	backend := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 27000, 1)
	exitTunnelPort := findFreeContiguousPorts(t, "127.0.0.1", listenPort+3, 1)

	certPath := filepath.Join(t.TempDir(), "inner.crt")
	keyPath := filepath.Join(t.TempDir(), "inner.key")
	if err := gtcrypto.GenerateSelfSignedCert("tunnel.internal", certPath, keyPath); err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}

	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Link: config.LinkConfig{
			Topology:  config.TopologyDirect,
			Transport: config.TransportHTTPS,
			PeerAddr:  fmt.Sprintf("127.0.0.1:%d", exitTunnelPort),
		},
		Listen: config.EdgeListenConfig{
			PublicHost:  "127.0.0.1",
			AdminSocket: filepath.Join(t.TempDir(), "edge.sock"),
		},
		TLS: config.EdgeTLSConfig{
			CertFile:           "in-memory",
			KeyFile:            "in-memory",
			InnerSNI:           "tunnel.internal",
			OuterSNI:           "decoy.example.com",
			ECHConfigList:      kp.ConfigListBase64(),
			ECHPrivateKey:      kp.PrivateKeyBase64(),
			Engine:             config.TLSEngineUTLS,
			Fingerprint:        "chrome",
			InsecureSkipVerify: true,
		},
		Auth: config.EdgeAuthConfig{Secret: secret},
		Pool: config.EdgePoolConfig{Mux: mux.EngineSmux, Size: 2},
		Forwards: []config.ForwardRuleConfig{
			{
				Name:   "direct-https-echo",
				Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
				Target: backend,
			},
		},
	}
	edgeCfg.ApplyDefaults()

	srv, err := edge.NewServer(edgeCfg, tlsCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	if _, err := srv.StartListeners(ctx); err != nil {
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
		Link: config.LinkConfig{
			Topology:  config.TopologyDirect,
			Transport: config.TransportHTTPS,
		},
		Listen: config.ExitListenConfig{
			TunnelAddr: fmt.Sprintf("127.0.0.1:%d", exitTunnelPort),
		},
		Server: config.ExitServerConfig{
			Addr:        fmt.Sprintf("127.0.0.1:%d", exitTunnelPort),
			AdminSocket: filepath.Join(t.TempDir(), "exit.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:        config.TLSEngineUTLS,
			Fingerprint:   "chrome",
			InnerSNI:      "tunnel.internal",
			OuterSNI:      "decoy.example.com",
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
			CertFile:      certPath,
			KeyFile:       keyPath,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{Size: 2, Mux: mux.EngineSmux},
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

	syncCtx, syncCancel := context.WithTimeout(ctx, 12*time.Second)
	defer syncCancel()
	if err := cli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("direct https WaitSynced: %v", err)
	}
	verifyEchoSHA256(t, fmt.Sprintf("127.0.0.1:%d", listenPort), 32*1024)
}

func startBufferingHTTPSProxy(t *testing.T, originAddr string, tlsCfg *tls.Config) string {
	t.Helper()
	originURL, err := url.Parse("http://" + originAddr)
	if err != nil {
		t.Fatalf("parse origin: %v", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(originURL)
	proxy.FlushInterval = -1
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cdn listen: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			body, readErr := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if readErr != nil {
				http.Error(w, readErr.Error(), http.StatusBadGateway)
				return
			}
			r.Body = io.NopCloser(bytesNewReader(body))
			r.ContentLength = int64(len(body))
		}
		proxy.ServeHTTP(w, r)
	})}
	go func() {
		_ = srv.Serve(tls.NewListener(ln, tlsCfg))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

type staticBytes struct {
	b []byte
	i int
}

func bytesNewReader(b []byte) *staticBytes { return &staticBytes{b: b} }

func (r *staticBytes) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
