package edge

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/link"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

type directDialAddr string

func (a directDialAddr) Network() string { return "direct" }
func (a directDialAddr) String() string  { return string(a) }

// DirectDialer maintains Edge-originated tunnel sessions to a listening Exit.
type DirectDialer struct {
	cfg     *config.EdgeConfig
	pool    *SessionPool
	control *ControlServer
	logger  *slog.Logger
	ech     []byte

	mu     sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
	seq    int
}

// NewDirectDialer constructs an Edge direct-topology dialer.
func NewDirectDialer(cfg *config.EdgeConfig, pool *SessionPool, control *ControlServer, logger *slog.Logger) *DirectDialer {
	if logger == nil {
		logger = slog.Default()
	}
	var ech []byte
	if cfg.TLS.ECHConfigList != "" {
		ech, _ = base64.StdEncoding.DecodeString(cfg.TLS.ECHConfigList)
	}
	return &DirectDialer{
		cfg:     cfg,
		pool:    pool,
		control: control,
		logger:  logger,
		ech:     ech,
	}
}

// Run dials and supervises the configured number of sessions until ctx is cancelled.
func (d *DirectDialer) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	d.mu.Lock()
	d.cancel = cancel
	d.mu.Unlock()
	defer cancel()

	size := d.cfg.Pool.Size
	if size < 1 {
		size = 1
	}
	for i := 0; i < size; i++ {
		d.wg.Add(1)
		go func(slot int) {
			defer d.wg.Done()
			d.superviseSlot(runCtx, slot)
		}(i)
	}
	<-runCtx.Done()
	d.wg.Wait()
	return nil
}

// Close stops outstanding dial loops.
func (d *DirectDialer) Close() {
	d.mu.Lock()
	cancel := d.cancel
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (d *DirectDialer) superviseSlot(ctx context.Context, slot int) {
	backoff := 300 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		role := gtcrypto.RoleData
		if slot == 0 {
			role = gtcrypto.RoleControl
		}
		if err := d.runSession(ctx, slot, role); err != nil && ctx.Err() == nil {
			d.logger.Warn("direct tunnel session ended; reconnecting",
				"slot", slot,
				"peer_addr", d.cfg.Link.PeerAddr,
				"err", err,
			)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 8*time.Second {
			backoff *= 2
		}
	}
}

func (d *DirectDialer) runSession(ctx context.Context, slot int, role byte) error {
	raw, err := d.dialRaw(ctx)
	if err != nil {
		return err
	}
	tlsConn, err := gtcrypto.HandshakeTLS(ctx, raw, gtcrypto.DialConfig{
		Engine:             d.cfg.TLS.Engine,
		Fingerprint:        d.cfg.TLS.Fingerprint,
		InnerSNI:           d.cfg.TLS.InnerSNI,
		OuterSNI:           d.cfg.TLS.OuterSNI,
		ECHConfigList:      d.ech,
		InsecureSkipVerify: d.cfg.TLS.InsecureSkipVerify,
		DialTimeout:        d.cfg.Pool.DialTimeout.Std(),
	})
	if err != nil {
		_ = raw.Close()
		return err
	}
	if err := gtcrypto.ClientHandshake(tlsConn, tlsConn, gtcrypto.ClientAuthConfig{
		Secret:      []byte(d.cfg.Auth.Secret),
		Role:        role,
		AuthTimeout: d.cfg.Auth.AuthTimeout.Std(),
	}); err != nil {
		_ = tlsConn.Close()
		return fmt.Errorf("EKM-HMAC client handshake: %w", err)
	}

	activity := mux.NewActivityTracker()
	actConn := mux.WrapActivityConn(tlsConn, activity)
	muxSess, err := mux.NewServer(actConn, mux.Config{
		Engine:            d.cfg.Pool.Mux,
		KeepAliveInterval: d.cfg.Resilience.SmuxKeepaliveInterval.Std(),
		KeepAliveTimeout:  d.cfg.Resilience.SmuxKeepaliveTimeout.Std(),
		MaxReceiveBuffer:  d.cfg.Performance.SmuxMaxRecvBuffer,
		MaxStreamBuffer:   d.cfg.Performance.SmuxMaxStreamBuffer,
		MaxFrameSize:      d.cfg.Performance.SmuxMaxFrameSize,
	})
	if err != nil {
		_ = tlsConn.Close()
		return err
	}

	d.mu.Lock()
	d.seq++
	id := fmt.Sprintf("direct-%d", d.seq)
	d.mu.Unlock()
	ps := &PooledSession{ID: id, Session: muxSess, Activity: activity}
	prev, curr := d.pool.AddSession(ps)
	logEdgeSessionJoined(d.logger, id, prev, curr, d.cfg.Link.PeerAddr, roleLabel(role))
	defer func() {
		prev, curr := d.pool.RemoveSession(id)
		_ = muxSess.Close()
		logEdgeSessionLeft(d.logger, id, prev, curr)
	}()

	stop := context.AfterFunc(ctx, func() { _ = muxSess.Close() })
	defer stop()

	for {
		stream, err := muxSess.AcceptStream()
		if err != nil {
			return err
		}
		go handleInboundExitStream(ctx, d.control, stream)
	}
}

func (d *DirectDialer) dialRaw(ctx context.Context) (net.Conn, error) {
	if config.IsICMP(d.cfg.Link.Transport) {
		return link.DialICMP(ctx, d.cfg.Link.PeerAddr, link.Options{
			Secret:       []byte(d.cfg.Auth.Secret),
			MTU:          d.cfg.Link.ICMPMTU,
			PollInterval: d.cfg.Link.ICMPPollInterval.Std(),
			Timeout:      d.cfg.Pool.DialTimeout.Std(),
		})
	}
	if config.IsHTTPS(d.cfg.Link.Transport) {
		return link.DialHTTPS(ctx, d.cfg.Link.PeerAddr, link.HTTPSOptions{
			Secret:             []byte(d.cfg.Auth.Secret),
			Path:               d.cfg.Link.HTTPPath,
			Host:               d.cfg.Link.HTTPHost,
			ChunkSize:          d.cfg.Link.HTTPChunkSize,
			InsecureSkipVerify: d.cfg.TLS.InsecureSkipVerify,
			Fingerprint:        d.cfg.TLS.Fingerprint,
			Timeout:            d.cfg.Pool.DialTimeout.Std(),
		})
	}
	timeout := d.cfg.Pool.DialTimeout.Std()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", d.cfg.Link.PeerAddr)
}
