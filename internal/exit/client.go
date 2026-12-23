package exit

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"sync"

	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

// Client orchestrates Exit's outbound TLS+ECH pool, multiplexed sessions, ControlClient, and Forwarder.
type Client struct {
	cfg           *config.ExitConfig
	echConfigList []byte
	forwarder     *Forwarder
	control       *ControlClient
	logger        *slog.Logger

	mu         sync.RWMutex
	stopCancel context.CancelFunc
	sessions   []mux.MuxSession
	wg         sync.WaitGroup
}

// NewClient creates a validated Exit Client ready to connect to Edge.
func NewClient(cfg *config.ExitConfig, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid exit config: %w", err)
	}

	var echBytes []byte
	if cfg.TLS.ECHConfigList != "" {
		var err error
		echBytes, err = base64.StdEncoding.DecodeString(cfg.TLS.ECHConfigList)
		if err != nil {
			return nil, fmt.Errorf("decode tls.ech_config_list: %w", err)
		}
	}

	c := &Client{
		cfg:           cfg,
		echConfigList: echBytes,
		forwarder:     NewForwarder(cfg, logger),
		logger:        logger,
	}
	c.control = NewControlClient(
		c,
		c.forwarder,
		cfg.Resilience.HeartbeatInterval.Std(),
		cfg.Resilience.HeartbeatTimeout.Std(),
		logger,
	)
	return c, nil
}

// Forwarder returns Exit's Forwarder.
func (c *Client) Forwarder() *Forwarder { return c.forwarder }

// Control returns Exit's ControlClient.
func (c *Client) Control() *ControlClient { return c.control }

// TargetPoolSize implements SessionProvider.
func (c *Client) TargetPoolSize() int {
	return c.cfg.Pool.Size
}

// HealthySessions implements SessionProvider.
func (c *Client) HealthySessions() []mux.MuxSession {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]mux.MuxSession, 0, len(c.sessions))
	for _, s := range c.sessions {
		if s != nil && !s.IsClosed() {
			out = append(out, s)
		}
	}
	return out
}

// Start establishes pool.size outbound TLS+ECH mux sessions, starts stream accept loops,
// and launches ControlClient in the background.
func (c *Client) Start(ctx context.Context) error {
	stopCtx, stopCancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.stopCancel = stopCancel
	c.mu.Unlock()

	for i := 0; i < c.cfg.Pool.Size; i++ {
		role := gtcrypto.RoleData
		if i == 0 {
			role = gtcrypto.RoleControl
		}
		sess, err := c.dialSession(stopCtx, role)
		if err != nil {
			c.Close()
			return fmt.Errorf("establish pool slot %d: %w", i, err)
		}

		c.mu.Lock()
		c.sessions = append(c.sessions, sess)
		c.mu.Unlock()

		c.wg.Add(1)
		go func(s mux.MuxSession) {
			defer c.wg.Done()
			c.acceptLoop(stopCtx, s)
		}(sess)
	}

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.control.Run(stopCtx)
	}()

	return nil
}

// Run starts the Exit client and blocks until ctx is cancelled, then shuts down cleanly.
func (c *Client) Run(ctx context.Context) error {
	if err := c.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	c.Close()
	return nil
}

// Close cancels internal background loops, closes all pooled mux sessions,
// and waits for background goroutines to exit.
func (c *Client) Close() {
	c.mu.Lock()
	cancel := c.stopCancel
	c.stopCancel = nil
	all := c.sessions
	c.sessions = nil
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, s := range all {
		if s != nil {
			_ = s.Close()
		}
	}
	c.wg.Wait()
}

func (c *Client) dialSession(ctx context.Context, role byte) (mux.MuxSession, error) {
	tlsConn, err := gtcrypto.DialTLS(ctx, c.cfg.Server.Addr, gtcrypto.DialConfig{
		Engine:             c.cfg.TLS.Engine,
		Fingerprint:        c.cfg.TLS.Fingerprint,
		InnerSNI:           c.cfg.TLS.InnerSNI,
		OuterSNI:           c.cfg.TLS.OuterSNI,
		ECHConfigList:      c.echConfigList,
		InsecureSkipVerify: c.cfg.TLS.InsecureSkipVerify,
		DialTimeout:        c.cfg.Pool.DialTimeout.Std(),
	})
	if err != nil {
		return nil, err
	}

	if err := gtcrypto.ClientHandshake(tlsConn, tlsConn, gtcrypto.ClientAuthConfig{
		Secret:      []byte(c.cfg.Auth.Secret),
		Role:        role,
		AuthTimeout: c.cfg.Pool.DialTimeout.Std(),
	}); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("EKM-HMAC client handshake: %w", err)
	}

	sess, err := mux.NewClient(tlsConn, mux.Config{
		Engine:            c.cfg.Pool.Mux,
		KeepAliveInterval: c.cfg.Resilience.SmuxKeepaliveInterval.Std(),
		KeepAliveTimeout:  c.cfg.Resilience.SmuxKeepaliveTimeout.Std(),
		MaxReceiveBuffer:  c.cfg.Performance.SmuxMaxRecvBuffer,
		MaxStreamBuffer:   c.cfg.Performance.SmuxMaxStreamBuffer,
	})
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return sess, nil
}

func (c *Client) acceptLoop(ctx context.Context, sess mux.MuxSession) {
	stop := context.AfterFunc(ctx, func() {
		_ = sess.Close()
	})
	defer stop()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		c.wg.Add(1)
		go func(st mux.MuxStream) {
			defer c.wg.Done()
			c.forwarder.HandleStream(ctx, st)
		}(stream)
	}
}
