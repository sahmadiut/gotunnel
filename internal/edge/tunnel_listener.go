package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/link"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
	"github.com/sahmadiut/gotunnel/internal/transport"
)

// TunnelListener accepts incoming connections on Edge's public tunnel port (:443),
// performs L4 ClientHello ECH inspection, TLS 1.3 ECH termination, EKM-HMAC auth,
// two-stage decoy routing on any failure, and registers authenticated mux sessions.
type TunnelListener struct {
	cfg        *config.EdgeConfig
	tlsCfg     *tls.Config
	nonceCache *gtcrypto.NonceCache
	decoy      *transport.DecoyRouter
	pool       *SessionPool
	control    *ControlServer
	logger     *slog.Logger

	AuthFailures   atomic.Uint64
	RejectedUnauth atomic.Uint64
	RejectedDecoy  atomic.Uint64
	unauthSem      chan struct{}
	decoySem       chan struct{}

	ln         net.Listener
	icmpLn     *link.ICMPListener
	httpsLn    *link.HTTPSListener
	boundAddr  net.Addr
	connSeq    atomic.Uint64
	wg         sync.WaitGroup
	mu         sync.Mutex
	closed     bool
	connCancel context.CancelFunc
}

// NewTunnelListener builds a TunnelListener with loaded certificates and ECH keys.
// If tlsCfg is nil, certificates and ECH keys are loaded from cfg.TLS.
func NewTunnelListener(
	cfg *config.EdgeConfig,
	tlsCfg *tls.Config,
	pool *SessionPool,
	control *ControlServer,
	logger *slog.Logger,
) (*TunnelListener, error) {
	if logger == nil {
		logger = slog.Default()
	}

	if tlsCfg == nil {
		var err error
		tlsCfg, err = buildEdgeTLSConfig(cfg.TLS)
		if err != nil {
			return nil, err
		}
	}

	nonceCache := gtcrypto.NewNonceCache(
		cfg.Auth.NonceCacheSize,
		2*cfg.Auth.MaxClockSkew.Std(),
		nil,
	)

	decoy := &transport.DecoyRouter{
		TLSAddr:      cfg.Decoy.TLSAddr,
		HTTPUpstream: cfg.Decoy.HTTPUpstream,
		DialTimeout:  cfg.Decoy.DialTimeout.Std(),
		IdleTimeout:  cfg.Decoy.IdleTimeout.Std(),
	}

	var unauthSem chan struct{}
	if cfg.Limits.MaxUnauthConns > 0 {
		unauthSem = make(chan struct{}, cfg.Limits.MaxUnauthConns)
	}
	var decoySem chan struct{}
	if cfg.Limits.MaxDecoyConns > 0 {
		decoySem = make(chan struct{}, cfg.Limits.MaxDecoyConns)
	}
	return &TunnelListener{
		cfg:        cfg,
		unauthSem:  unauthSem,
		decoySem:   decoySem,
		tlsCfg:     tlsCfg,
		nonceCache: nonceCache,
		decoy:      decoy,
		pool:       pool,
		control:    control,
		logger:     logger,
	}, nil
}

func buildEdgeTLSConfig(tcfg config.EdgeTLSConfig) (*tls.Config, error) {
	innerCert, err := tls.LoadX509KeyPair(tcfg.CertFile, tcfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load inner TLS certificate: %w", err)
	}
	certs := []tls.Certificate{innerCert}
	if tcfg.OuterCertFile != "" && tcfg.OuterKeyFile != "" {
		outerCert, err := tls.LoadX509KeyPair(tcfg.OuterCertFile, tcfg.OuterKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load outer TLS certificate: %w", err)
		}
		certs = append(certs, outerCert)
	}

	echKeys, err := gtcrypto.BuildServerECHKeys(tcfg.ECHConfigList, tcfg.ECHPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("build server ECH keys: %w", err)
	}

	return &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             certs,
		EncryptedClientHelloKeys: echKeys,
	}, nil
}

// DecoyRouter exposes the underlying DecoyRouter (including Stage 1/2 hit counters).
func (t *TunnelListener) DecoyRouter() *transport.DecoyRouter {
	return t.decoy
}

// Listening reports whether the tunnel acceptor has been bound.
func (t *TunnelListener) Listening() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ln != nil || t.icmpLn != nil || t.httpsLn != nil
}

// Listen binds the Edge tunnel TCP, ICMP, or HTTPS listener.
func (t *TunnelListener) Listen(ctx context.Context) (net.Addr, error) {
	if config.IsHTTPS(t.cfg.Link.Transport) {
		httpsLn, err := link.ListenHTTPS(t.cfg.Listen.TunnelAddr, link.HTTPSOptions{
			Secret:    []byte(t.cfg.Auth.Secret),
			Path:      t.cfg.Link.HTTPPath,
			ChunkSize: t.cfg.Link.HTTPChunkSize,
			TLSConfig: link.HTTPSOriginTLSConfig(t.tlsCfg.Certificates),
		})
		if err != nil {
			return nil, err
		}
		t.mu.Lock()
		t.httpsLn = httpsLn
		t.boundAddr = httpsLn.Addr()
		t.mu.Unlock()
		return httpsLn.Addr(), nil
	}
	if config.IsICMP(t.cfg.Link.Transport) {
		icmpLn, err := link.ListenICMP([]byte(t.cfg.Auth.Secret), t.cfg.Link.ICMPMTU)
		if err != nil {
			return nil, err
		}
		host := t.cfg.Listen.PublicHost
		if host == "" {
			host = t.cfg.Listen.TunnelAddr
		}
		addr := icmpListenAddr{host: host}
		t.mu.Lock()
		t.icmpLn = icmpLn
		t.boundAddr = addr
		t.mu.Unlock()
		return addr, nil
	}

	lc := transport.NewListenConfig(transport.SocketOptions{
		TCPUserTimeout:    t.cfg.Resilience.TCPUserTimeout.Std(),
		KeepAliveIdle:     t.cfg.Resilience.TCPKeepaliveIdle.Std(),
		KeepAliveInterval: t.cfg.Resilience.TCPKeepaliveInterval.Std(),
		KeepAliveCount:    t.cfg.Resilience.TCPKeepaliveCount,
	})
	ln, err := lc.Listen(ctx, "tcp", t.cfg.Listen.TunnelAddr)
	if err != nil {
		return nil, fmt.Errorf("listen tunnel addr %s: %w", t.cfg.Listen.TunnelAddr, err)
	}
	t.mu.Lock()
	t.ln = ln
	t.boundAddr = ln.Addr()
	t.mu.Unlock()
	return ln.Addr(), nil
}

type icmpListenAddr struct{ host string }

func (a icmpListenAddr) Network() string { return "icmp" }
func (a icmpListenAddr) String() string  { return a.host }

// Serve accepts incoming tunnel connections until ctx is cancelled or Close is called.
// Active sessions remain alive until the caller completes graceful Drain and calls CancelConnections.
func (t *TunnelListener) Serve(ctx context.Context) error {
	t.mu.Lock()
	ln := t.ln
	icmpLn := t.icmpLn
	httpsLn := t.httpsLn
	connCtx, connCancel := context.WithCancel(context.Background())
	t.connCancel = connCancel
	t.mu.Unlock()

	if ln == nil && icmpLn == nil && httpsLn == nil {
		if _, err := t.Listen(ctx); err != nil {
			connCancel()
			return err
		}
		t.mu.Lock()
		ln = t.ln
		icmpLn = t.icmpLn
		httpsLn = t.httpsLn
		t.mu.Unlock()
	}

	stop := context.AfterFunc(ctx, func() {
		_ = t.Close()
	})
	defer stop()

	if icmpLn != nil {
		return t.serveICMP(ctx, connCtx, icmpLn)
	}
	if httpsLn != nil {
		return t.serveHTTPS(ctx, connCtx, httpsLn)
	}

	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || t.isClosed() {
				return nil
			}
			t.logger.Debug("tunnel listener accept error", "err", err)
			continue
		}

		if t.unauthSem != nil {
			select {
			case t.unauthSem <- struct{}{}:
			default:
				t.RejectedUnauth.Add(1)
				_ = rawConn.Close()
				continue
			}
		}

		t.wg.Add(1)
		go func(c net.Conn) {
			defer t.wg.Done()
			t.handleConn(connCtx, c)
		}(rawConn)
	}
}

func (t *TunnelListener) serveHTTPS(ctx context.Context, connCtx context.Context, httpsLn *link.HTTPSListener) error {
	for {
		rawConn, err := httpsLn.Accept()
		if err != nil {
			if ctx.Err() != nil || t.isClosed() {
				return nil
			}
			t.logger.Debug("https tunnel accept error", "err", err)
			continue
		}
		if t.unauthSem != nil {
			select {
			case t.unauthSem <- struct{}{}:
			default:
				t.RejectedUnauth.Add(1)
				_ = rawConn.Close()
				continue
			}
		}
		t.wg.Add(1)
		go func(c net.Conn) {
			defer t.wg.Done()
			t.handleAccepted(connCtx, c, false)
		}(rawConn)
	}
}

func (t *TunnelListener) serveICMP(ctx context.Context, connCtx context.Context, icmpLn *link.ICMPListener) error {
	for {
		rawConn, err := icmpLn.Accept()
		if err != nil {
			if ctx.Err() != nil || t.isClosed() {
				return nil
			}
			t.logger.Debug("icmp tunnel accept error", "err", err)
			continue
		}
		if t.unauthSem != nil {
			select {
			case t.unauthSem <- struct{}{}:
			default:
				t.RejectedUnauth.Add(1)
				_ = rawConn.Close()
				continue
			}
		}
		t.wg.Add(1)
		go func(c net.Conn) {
			defer t.wg.Done()
			t.handleAccepted(connCtx, c, false)
		}(rawConn)
	}
}

// Close closes the underlying listener (stopping new tunnel connections).
func (t *TunnelListener) Close() error {
	t.mu.Lock()
	t.closed = true
	ln := t.ln
	icmpLn := t.icmpLn
	httpsLn := t.httpsLn
	t.mu.Unlock()
	if icmpLn != nil {
		return icmpLn.Close()
	}
	if httpsLn != nil {
		return httpsLn.Close()
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// CancelConnections cancels the internal connection context and waits for all handler goroutines to exit.
func (t *TunnelListener) CancelConnections() {
	t.mu.Lock()
	cancel := t.connCancel
	t.connCancel = nil
	t.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	t.wg.Wait()
}

func (t *TunnelListener) isClosed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

func roleLabel(role byte) string {
	switch role {
	case gtcrypto.RoleControl:
		return "control"
	case gtcrypto.RoleData:
		return "data"
	default:
		return fmt.Sprintf("0x%02x", role)
	}
}

func logEdgeSessionJoined(logger *slog.Logger, id string, prevCount, newCount int, remoteAddr, role string) {
	if prevCount == 0 && newCount > 0 {
		logger.Info("tunnel UP: Exit connected",
			"session_id", id,
			"healthy_sessions", newCount,
			"remote_addr", remoteAddr,
			"role", role,
		)
		return
	}
	logger.Info("exit session joined",
		"session_id", id,
		"healthy_sessions", newCount,
		"remote_addr", remoteAddr,
		"role", role,
	)
}

func logEdgeSessionLeft(logger *slog.Logger, id string, prevCount, newCount int) {
	if prevCount > 0 && newCount == 0 {
		logger.Warn("tunnel DOWN: all Exit sessions disconnected, waiting for reconnect",
			"session_id", id,
			"healthy_sessions", 0,
		)
		return
	}
	if prevCount > newCount {
		logger.Warn("exit session disconnected",
			"session_id", id,
			"healthy_sessions", newCount,
		)
	}
}

func (t *TunnelListener) handshakeTimeout() time.Duration {
	timeout := t.cfg.Auth.AuthTimeout.Std()
	if peek := t.cfg.Decoy.PeekTimeout.Std(); peek > timeout {
		timeout = peek
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return timeout
}

// enterDecoy releases the unauthenticated handshake slot before acquiring a dedicated
// decoy slot so long-lived decoy connections can never starve legitimate Exit handshakes.
func (t *TunnelListener) enterDecoy(conn net.Conn, releaseUnauth func()) (func(), bool) {
	releaseUnauth()
	if t.decoySem == nil {
		return func() {}, true
	}
	select {
	case t.decoySem <- struct{}{}:
		return func() { <-t.decoySem }, true
	default:
		t.RejectedDecoy.Add(1)
		_ = conn.Close()
		return nil, false
	}
}

func (t *TunnelListener) handleConn(ctx context.Context, rawConn net.Conn) {
	t.handleAccepted(ctx, rawConn, true)
}

func (t *TunnelListener) handleAccepted(ctx context.Context, rawConn net.Conn, camouflage bool) {
	unauthReleased := false
	releaseUnauth := func() {
		if !unauthReleased && t.unauthSem != nil {
			unauthReleased = true
			<-t.unauthSem
		}
	}
	defer releaseUnauth()
	remoteAddr := ""
	if rawConn.RemoteAddr() != nil {
		remoteAddr = rawConn.RemoteAddr().String()
	}

	stream := rawConn
	if camouflage {
		peeked, info, err := transport.InspectClientHello(rawConn, t.cfg.Decoy.PeekTimeout.Std())
		if err != nil {
			_ = rawConn.Close()
			return
		}

		// Stage 1: Non-TLS or non-ECH traffic splices directly to L4 TLS decoy.
		if !info.IsTLS || !info.HasECH {
			releaseDecoy, ok := t.enterDecoy(peeked, releaseUnauth)
			if !ok {
				return
			}
			defer releaseDecoy()
			_ = t.decoy.SpliceToTLSDecoy(ctx, peeked)
			return
		}
		stream = peeked
	}

	// TLS 1.3 + ECH termination with strict handshake deadline so stalled probes release unauthSem promptly.
	tlsConn := tls.Server(stream, t.tlsCfg)
	hsCtx, hsCancel := context.WithTimeout(ctx, t.handshakeTimeout())
	err := tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	cs := tlsConn.ConnectionState()
	// Stage 2: GREASE ECH or non-matching inner SNI falls back silently to HTTP decoy.
	if !cs.ECHAccepted || cs.ServerName != t.cfg.TLS.InnerSNI {
		releaseDecoy, ok := t.enterDecoy(tlsConn, releaseUnauth)
		if !ok {
			return
		}
		defer releaseDecoy()
		_ = t.decoy.FallbackToHTTPDecoy(ctx, tlsConn, nil)
		return
	}

	// EKM-HMAC mutual authentication.
	role, buffered, err := gtcrypto.ServerHandshake(tlsConn, &cs, gtcrypto.ServerAuthConfig{
		Secret:       []byte(t.cfg.Auth.Secret),
		MaxClockSkew: t.cfg.Auth.MaxClockSkew.Std(),
		AuthTimeout:  t.cfg.Auth.AuthTimeout.Std(),
		NonceCache:   t.nonceCache,
	})
	if err != nil {
		t.AuthFailures.Add(1)
		releaseDecoy, ok := t.enterDecoy(tlsConn, releaseUnauth)
		if !ok {
			return
		}
		defer releaseDecoy()
		_ = t.decoy.FallbackToHTTPDecoy(ctx, tlsConn, buffered)
		return
	}

	// Authentication succeeded; release the unauthenticated handshake slot immediately.
	releaseUnauth()

	activity := mux.NewActivityTracker()
	actConn := mux.WrapActivityConn(tlsConn, activity)
	muxSess, err := mux.NewServer(actConn, mux.Config{
		Engine:            t.cfg.Pool.Mux,
		KeepAliveInterval: t.cfg.Resilience.SmuxKeepaliveInterval.Std(),
		KeepAliveTimeout:  t.cfg.Resilience.SmuxKeepaliveTimeout.Std(),
		MaxReceiveBuffer:  t.cfg.Performance.SmuxMaxRecvBuffer,
		MaxStreamBuffer:   t.cfg.Performance.SmuxMaxStreamBuffer,
		MaxFrameSize:      t.cfg.Performance.SmuxMaxFrameSize,
	})
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	id := fmt.Sprintf("sess-%d", t.connSeq.Add(1))
	ps := &PooledSession{
		ID:       id,
		Session:  muxSess,
		Activity: activity,
	}
	prevCount, newCount := t.pool.AddSession(ps)
	logEdgeSessionJoined(t.logger, id, prevCount, newCount, remoteAddr, roleLabel(role))

	defer func() {
		prev, curr := t.pool.RemoveSession(id)
		_ = muxSess.Close()
		logEdgeSessionLeft(t.logger, id, prev, curr)
	}()

	// Accept inbound streams opened by Exit on this session (used for Control Channel attach & failover).
	for {
		stream, err := muxSess.AcceptStream()
		if err != nil {
			return
		}
		t.wg.Add(1)
		go func(st mux.MuxStream) {
			defer t.wg.Done()
			t.handleInboundExitStream(ctx, st)
		}(stream)
	}
}

func (t *TunnelListener) handleInboundExitStream(ctx context.Context, st mux.MuxStream) {
	handleInboundExitStream(ctx, t.control, st)
}

func handleInboundExitStream(ctx context.Context, control *ControlServer, st mux.MuxStream) {
	// Briefly peek for an immediate data-path echo probe header (sent by Exit `gotunnel ping`).
	// Control streams wait for Edge's MsgPortSync first, so they time out immediately after 15ms
	// and fall through to ControlServer.ServeStream with zero breaking changes for older peers.
	_ = st.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
	var first [1]byte
	n, err := st.Read(first[:])
	_ = st.SetReadDeadline(time.Time{})
	if err == nil && n == 1 && first[0] == protocol.StreamHeaderVersion {
		var rest [protocol.StreamHeaderLen - 1]byte
		if _, err := io.ReadFull(st, rest[:]); err != nil {
			_ = st.Close()
			return
		}
		if rest[4]&protocol.FlagEchoProbe != 0 {
			defer func() { _ = st.Close() }()
			if probeID, err := protocol.ReadEchoID(st); err == nil {
				_ = protocol.WriteEchoID(st, probeID)
			}
			return
		}
		_ = st.Close()
		return
	}
	if err != nil {
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			_ = st.Close()
			return
		}
	}
	control.ServeStream(ctx, st)
}
