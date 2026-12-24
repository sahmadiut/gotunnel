package exit

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/logging"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
	"github.com/sahmadiut/gotunnel/internal/service"
)

// Client orchestrates Exit's supervised outbound TLS+ECH pool, ControlClient, Forwarder, and AdminServer.
type Client struct {
	cfg           *config.ExitConfig
	echConfigList []byte
	forwarder     *Forwarder
	pool          *PoolManager
	control       *ControlClient
	adminSrv      *admin.Server
	logger        *slog.Logger
	startedAt     time.Time
	version       string
	commit        string

	mu           sync.Mutex
	stopCancel   context.CancelFunc
	wg           sync.WaitGroup
	shutdownOnce sync.Once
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
		startedAt:     time.Now(),
		version:       "dev",
		commit:        "none",
	}

	backoffCfg := BackoffConfig{
		BaseDelay:    cfg.Pool.ReconnectMinBackoff.Std(),
		MaxDelay:     cfg.Pool.ReconnectMaxBackoff.Std(),
		Multiplier:   cfg.Pool.ReconnectMultiplier,
		HealthyReset: defaultHealthyReset,
	}
	c.pool = NewPoolManager(
		cfg.Pool.Size,
		cfg.Pool.Prewarm,
		backoffCfg,
		c.dialSlot,
		c.serveSlot,
		logger,
	)
	c.pool.SetLogMeta(PoolLogMeta{
		ServerAddr:          cfg.Server.Addr,
		Mux:                 cfg.Pool.Mux,
		TLSEngine:           cfg.TLS.Engine,
		DialSummaryInterval: defaultDialSummaryInterval,
	})
	c.pool.SetLiveness(LivenessConfig{
		SuspectAfter: cfg.Resilience.SuspectAfter.Std(),
		DeadAfter:    cfg.Resilience.DeadAfter.Std(),
	})
	c.pool.SetRotation(RotationConfig{
		MinAge:             cfg.Pool.RotationMinAge.Std(),
		MaxAge:             cfg.Pool.RotationMaxAge.Std(),
		MaxDrainingPerSlot: defaultMaxDrainingPerSlot,
	})
	c.pool.SetStagger(100*time.Millisecond, 500*time.Millisecond)
	c.control = NewControlClient(
		c.pool,
		c.forwarder,
		cfg.Resilience.HeartbeatInterval.Std(),
		cfg.Resilience.HeartbeatTimeout.Std(),
		logger,
	)
	c.control.SetHeartbeatRange(
		cfg.Resilience.HeartbeatMinInterval.Std(),
		cfg.Resilience.HeartbeatMaxInterval.Std(),
	)
	c.adminSrv = admin.NewServer(cfg.Server.AdminSocket, c.Status)
	return c, nil
}

// SetVersion sets the build version string reported by the AdminServer and startup logs.
func (c *Client) SetVersion(v string) {
	if v != "" {
		c.version = v
	}
}

// SetBuildInfo sets the build version and commit hash reported in startup logs and AdminServer.
func (c *Client) SetBuildInfo(version, commit string) {
	if version != "" {
		c.version = version
	}
	if commit != "" {
		c.commit = commit
	}
}

// Forwarder returns Exit's Forwarder.
func (c *Client) Forwarder() *Forwarder { return c.forwarder }

// Control returns Exit's ControlClient.
func (c *Client) Control() *ControlClient { return c.control }

// Pool returns Exit's supervised PoolManager.
func (c *Client) Pool() *PoolManager { return c.pool }

// TargetPoolSize implements SessionProvider.
func (c *Client) TargetPoolSize() int {
	return c.pool.TargetPoolSize()
}

// HealthySessions implements SessionProvider.
func (c *Client) HealthySessions() []mux.MuxSession {
	return c.pool.HealthySessions()
}

// Status builds a live admin.StatusResponse snapshot for Exit.
func (c *Client) Status(verbose bool) admin.StatusResponse {
	stats := c.pool.Stats()
	return admin.StatusResponse{
		Mode:          config.ModeExit,
		UptimeSeconds: time.Since(c.startedAt).Seconds(),
		Version:       c.version,
		Pool: admin.PoolStatus{
			Healthy:      stats.HealthyCount,
			Total:        stats.TotalSlots,
			Mux:          c.cfg.Pool.Mux,
			TLSEngine:    c.cfg.TLS.Engine,
			ControlRTTMs: c.control.SmoothedRTTMs(),
			Reconnects:   stats.ReconnectCount,
		},
		Rules: c.forwarder.RuleStatuses(verbose),
	}
}

func (c *Client) logStartupSummary() {
	c.logger.Info(logging.RunSeparator)
	c.logger.Info("GoTunnel Exit started",
		"version", c.version,
		"commit", c.commit,
		"mode", config.ModeExit,
		"server_addr", c.cfg.Server.Addr,
		"pool_size", c.cfg.Pool.Size,
		"tls_engine", c.cfg.TLS.Engine,
		"fingerprint", c.cfg.TLS.Fingerprint,
		"mux", c.cfg.Pool.Mux,
		"admin_socket", c.cfg.Server.AdminSocket,
	)
	c.logger.Info("connecting to Edge",
		"server_addr", c.cfg.Server.Addr,
		"pool_target", c.cfg.Pool.Size,
	)
}

// Start starts the local AdminServer, logs the startup summary, launches all per-slot pool supervisors
// concurrently, and starts ControlClient in the background.
func (c *Client) Start(_ context.Context) error {
	stopCtx, stopCancel := context.WithCancel(context.Background())

	c.mu.Lock()
	c.stopCancel = stopCancel
	c.mu.Unlock()

	if c.adminSrv != nil && c.adminSrv.SocketPath() != "" {
		if err := c.adminSrv.Start(); err != nil {
			c.logger.Warn("admin unix socket unavailable; continuing without local status socket",
				"socket", c.adminSrv.SocketPath(), "err", err)
		}
	}

	c.logStartupSummary()
	c.pool.Start(stopCtx)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.control.Run(stopCtx)
	}()

	_ = service.NotifyReady()
	return nil
}

// Run starts the Exit client and blocks until ctx is cancelled, then performs graceful Drain shutdown.
func (c *Client) Run(ctx context.Context) error {
	if err := c.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	c.Shutdown()
	return nil
}

// Close is an alias for Shutdown.
func (c *Client) Close() {
	c.Shutdown()
}

// Shutdown performs graceful Drain: sends MsgDrain over the control channel, stops opening new slots,
// waits briefly for active streams to complete, closes pool connections, and removes the admin socket file.
func (c *Client) Shutdown() {
	c.shutdownOnce.Do(func() {
		drainWindow := c.cfg.Resilience.GracePeriod.Std()
		if drainWindow <= 0 {
			drainWindow = 4 * time.Second
		}

		// 1. Notify Edge via MsgDrain and stop opening new reconnect slots.
		_ = c.control.SendDrain(protocol.DrainPayload{
			GraceMs: drainWindow.Milliseconds(),
			Reason:  "exit shutdown",
		})
		c.pool.StopReconnecting()

		// 2. Wait briefly for active streams to complete.
		if !c.forwarder.WaitActiveStreams(drainWindow) {
			c.logger.Warn("exit drain window expired; closing remaining active streams", "drain_window", drainWindow)
		}

		// 3. Cancel internal loops, close all pool sessions, wait for goroutines, and remove admin socket.
		c.mu.Lock()
		stopCancel := c.stopCancel
		c.stopCancel = nil
		c.mu.Unlock()

		if stopCancel != nil {
			stopCancel()
		}
		c.pool.Close()
		c.wg.Wait()

		if c.adminSrv != nil {
			_ = c.adminSrv.Close()
		}
		c.logger.Info("GoTunnel Exit stopped")
		c.logger.Info(logging.RunSeparator)
	})
}

func (c *Client) dialSlot(ctx context.Context, _ int, role byte) (mux.MuxSession, error) {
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

	activity := mux.NewActivityTracker()
	actConn := mux.WrapActivityConn(tlsConn, activity)
	sess, err := mux.NewClient(actConn, mux.Config{
		Engine:            c.cfg.Pool.Mux,
		KeepAliveInterval: c.cfg.Resilience.SmuxKeepaliveInterval.Std(),
		KeepAliveTimeout:  c.cfg.Resilience.SmuxKeepaliveTimeout.Std(),
		MaxReceiveBuffer:  c.cfg.Performance.SmuxMaxRecvBuffer,
		MaxStreamBuffer:   c.cfg.Performance.SmuxMaxStreamBuffer,
		MaxFrameSize:      c.cfg.Performance.SmuxMaxFrameSize,
	})
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return mux.WithActivity(sess, activity), nil
}

func (c *Client) serveSlot(ctx context.Context, _ int, sess mux.MuxSession) {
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
