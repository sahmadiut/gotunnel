package exit

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/link"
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
	pool          sessionHub
	directLn      *exitTunnelListener
	control       *ControlClient
	adminSrv      *admin.Server
	rateSampler   *admin.RateSampler
	healthTracker *admin.HealthTracker
	logger        *slog.Logger
	startedAt     time.Time
	version       string
	commit        string
	pingProbeSeq  atomic.Uint64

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

	fwd := NewForwarder(cfg, logger)
	c := &Client{
		cfg:           cfg,
		echConfigList: echBytes,
		forwarder:     fwd,
		rateSampler:   admin.NewRateSampler(fwd.ByteTotals, time.Second),
		healthTracker: admin.NewHealthTracker(admin.DefaultHealthHoldDuration),
		logger:        logger,
		startedAt:     time.Now(),
		version:       "dev",
		commit:        "none",
	}

	if config.IsDirect(cfg.Link.Topology) {
		c.pool = NewAcceptPool(cfg.Pool.Size)
	} else {
		backoffCfg := BackoffConfig{
			BaseDelay:    cfg.Pool.ReconnectMinBackoff.Std(),
			MaxDelay:     cfg.Pool.ReconnectMaxBackoff.Std(),
			Multiplier:   cfg.Pool.ReconnectMultiplier,
			HealthyReset: defaultHealthyReset,
		}
		dialPool := NewPoolManager(
			cfg.Pool.Size,
			cfg.Pool.Prewarm,
			backoffCfg,
			c.dialSlot,
			c.serveSlot,
			logger,
		)
		dialPool.SetLogMeta(PoolLogMeta{
			ServerAddr:          cfg.Server.Addr,
			Mux:                 cfg.Pool.Mux,
			TLSEngine:           cfg.TLS.Engine,
			DialSummaryInterval: defaultDialSummaryInterval,
		})
		dialPool.SetLiveness(LivenessConfig{
			SuspectAfter: cfg.Resilience.SuspectAfter.Std(),
			DeadAfter:    cfg.Resilience.DeadAfter.Std(),
		})
		dialPool.SetRotation(RotationConfig{
			MinAge:             cfg.Pool.RotationMinAge.Std(),
			MaxAge:             cfg.Pool.RotationMaxAge.Std(),
			MaxDrainingPerSlot: defaultMaxDrainingPerSlot,
		})
		dialPool.SetStagger(100*time.Millisecond, 500*time.Millisecond)
		c.pool = dialPool
	}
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
	c.adminSrv.SetPingHandlers(c.Ping, c.CheckTargets)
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

// SessionHub is the Exit session pool used by reverse dialing or direct accepting.
type sessionHub interface {
	SetLogMeta(PoolLogMeta)
	SetLiveness(LivenessConfig)
	SetRotation(RotationConfig)
	SetStagger(time.Duration, time.Duration)
	Start(context.Context)
	StopReconnecting()
	Close()
	TargetPoolSize() int
	HealthySessions() []mux.MuxSession
	AcquireLeastLoaded() (NamedSession, error)
	AllNonDrainingSessions() []NamedSession
	SessionSnapshots(time.Time) []admin.SessionStatus
	Stats() PoolManagerStats
}

// Pool returns Exit's session hub.
func (c *Client) Pool() sessionHub { return c.pool }

// RateSampler returns Exit's live throughput sampler.
func (c *Client) RateSampler() *admin.RateSampler { return c.rateSampler }

// TargetPoolSize implements SessionProvider.
func (c *Client) TargetPoolSize() int {
	return c.pool.TargetPoolSize()
}

// HealthySessions implements SessionProvider.
func (c *Client) HealthySessions() []mux.MuxSession {
	return c.pool.HealthySessions()
}

func instanceNameFromSocket(sock string) string {
	sock = strings.TrimSpace(sock)
	if sock == "" {
		return ""
	}
	return strings.TrimSuffix(filepath.Base(sock), ".sock")
}

// Ping executes an on-demand data-path echo probe through the encrypted tunnel to Edge.
func (c *Client) Ping(ctx context.Context, timeout time.Duration, allSessions bool) admin.PingResponse {
	timeout = admin.ClampProbeTimeout(timeout, 3*time.Second)
	stats := c.pool.Stats()

	if c.control.IsSynced() && !c.control.PeerSupports(protocol.CapDataEcho) {
		return admin.PingResponse{
			OK:              false,
			Unsupported:     true,
			HealthySessions: stats.HealthyCount,
			TotalSessions:   stats.TotalSlots,
			Error:           "peer does not support data-path echo probes (older Edge)",
		}
	}

	if allSessions {
		list := c.pool.AllNonDrainingSessions()
		if len(list) == 0 {
			return admin.PingResponse{
				OK:              false,
				HealthySessions: stats.HealthyCount,
				TotalSessions:   stats.TotalSlots,
				Error:           ErrNoHealthySessions.Error(),
			}
		}
		results := make([]admin.SessionPingResult, 0, len(list))
		var (
			okCount int
			sumRTT  float64
		)
		for _, ns := range list {
			rttMs, err := c.probeSession(ctx, ns.Session, timeout)
			if err != nil {
				results = append(results, admin.SessionPingResult{
					SessionID: ns.ID,
					OK:        false,
					Error:     err.Error(),
				})
			} else {
				okCount++
				sumRTT += rttMs
				results = append(results, admin.SessionPingResult{
					SessionID: ns.ID,
					OK:        true,
					RTTMs:     rttMs,
				})
			}
		}
		avgRTT := 0.0
		if okCount > 0 {
			avgRTT = sumRTT / float64(okCount)
		}
		resp := admin.PingResponse{
			OK:              okCount == len(results),
			RTTMs:           avgRTT,
			HealthySessions: stats.HealthyCount,
			TotalSessions:   stats.TotalSlots,
			Sessions:        results,
		}
		if !resp.OK {
			resp.Error = fmt.Sprintf("%d/%d sessions failed echo probe", len(results)-okCount, len(results))
		}
		return resp
	}

	ns, err := c.pool.AcquireLeastLoaded()
	if err != nil {
		return admin.PingResponse{
			OK:              false,
			HealthySessions: stats.HealthyCount,
			TotalSessions:   stats.TotalSlots,
			Error:           err.Error(),
		}
	}

	rttMs, err := c.probeSession(ctx, ns.Session, timeout)
	if err != nil {
		return admin.PingResponse{
			OK:              false,
			SessionID:       ns.ID,
			HealthySessions: stats.HealthyCount,
			TotalSessions:   stats.TotalSlots,
			Error:           err.Error(),
		}
	}

	return admin.PingResponse{
		OK:              true,
		SessionID:       ns.ID,
		RTTMs:           rttMs,
		HealthySessions: stats.HealthyCount,
		TotalSessions:   stats.TotalSlots,
	}
}

func (c *Client) probeSession(ctx context.Context, sess mux.MuxSession, timeout time.Duration) (float64, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return 0, fmt.Errorf("open echo stream: %w", err)
	}
	defer func() { _ = stream.Close() }()

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stop := context.AfterFunc(probeCtx, func() {
		_ = stream.Close()
	})
	defer stop()

	_ = stream.SetDeadline(time.Now().Add(timeout))
	probeID := c.pingProbeSeq.Add(1)
	start := time.Now() // Monotonic clock only.
	if err := protocol.WriteEchoProbe(stream, probeID); err != nil {
		return 0, err
	}
	gotID, err := protocol.ReadEchoID(stream)
	if err != nil {
		if probeCtx.Err() != nil {
			return 0, fmt.Errorf("timeout after %s", timeout)
		}
		return 0, err
	}
	if gotID != probeID {
		return 0, fmt.Errorf("echo probe_id mismatch: got %d, want %d", gotID, probeID)
	}
	return float64(time.Since(start)) / float64(time.Millisecond), nil
}

// CheckTargets verifies TCP reachability for Exit's own configured forwarding rules.
func (c *Client) CheckTargets(ctx context.Context, timeout time.Duration) admin.TargetCheckResponse {
	return admin.TargetCheckResponse{
		Targets: c.forwarder.CheckTargets(ctx, nil, timeout),
	}
}

// Status builds a live admin.StatusResponse snapshot for Exit.
func (c *Client) Status(verbose bool) admin.StatusResponse {
	now := time.Now()
	stats := c.pool.Stats()
	controlActive := c.control.HasActiveControl()
	minRequired := stats.TotalSlots
	if minRequired <= 0 {
		minRequired = 1
	}
	state := c.healthTracker.Evaluate(now, stats.HealthyCount, minRequired, controlActive)
	lat := c.control.LatencySnapshot()
	rates := c.rateSampler.Snapshot()

	var sessions []admin.SessionStatus
	if verbose {
		sessions = c.pool.SessionSnapshots(now)
	}

	return admin.StatusResponse{
		InstanceName:  instanceNameFromSocket(c.cfg.Server.AdminSocket),
		Mode:          config.ModeExit,
		State:         state,
		UptimeSeconds: now.Sub(c.startedAt).Seconds(),
		Version:       c.version,
		Pool: admin.PoolStatus{
			Healthy:       stats.HealthyCount,
			Suspect:       stats.SuspectCount,
			Draining:      stats.DrainingCount,
			Total:         stats.TotalSlots,
			MinRequired:   minRequired,
			Mux:           c.cfg.Pool.Mux,
			TLSEngine:     c.cfg.TLS.Engine,
			Fingerprint:   c.cfg.TLS.Fingerprint,
			ControlActive: controlActive,
			ControlRTTMs:  c.control.SmoothedRTTMs(),
			Reconnects:    stats.ReconnectCount,
			Rotations:     stats.RotationCount,
		},
		Latency: lat,
		Traffic: admin.TrafficStatus{
			RXBytes:       c.forwarder.RxBytes.Load(),
			TXBytes:       c.forwarder.TxBytes.Load(),
			RXBytesPerSec: rates.TotalRXBytesPerSec,
			TXBytesPerSec: rates.TotalTXBytesPerSec,
		},
		Sessions: sessions,
		Rules:    c.forwarder.RuleStatusesWithRates(verbose, rates),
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
// concurrently, and starts ControlClient and the live RateSampler in the background.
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

	c.rateSampler.Start(stopCtx)
	c.logStartupSummary()
	if config.IsDirect(c.cfg.Link.Topology) {
		if err := c.startDirectListener(stopCtx); err != nil {
			stopCancel()
			return err
		}
	} else {
		c.pool.Start(stopCtx)
	}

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
		c.rateSampler.Stop()
		if c.directLn != nil {
			_ = c.directLn.Close()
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
	dialCfg := gtcrypto.DialConfig{
		Engine:             c.cfg.TLS.Engine,
		Fingerprint:        c.cfg.TLS.Fingerprint,
		InnerSNI:           c.cfg.TLS.InnerSNI,
		OuterSNI:           c.cfg.TLS.OuterSNI,
		ECHConfigList:      c.echConfigList,
		InsecureSkipVerify: c.cfg.TLS.InsecureSkipVerify,
		DialTimeout:        c.cfg.Pool.DialTimeout.Std(),
	}
	var tlsConn gtcrypto.TLSConn
	var err error
	if config.IsICMP(c.cfg.Link.Transport) {
		raw, dialErr := link.DialICMP(ctx, c.cfg.Server.Addr, link.Options{
			Secret:       []byte(c.cfg.Auth.Secret),
			MTU:          c.cfg.Link.ICMPMTU,
			PollInterval: c.cfg.Link.ICMPPollInterval.Std(),
			Timeout:      c.cfg.Pool.DialTimeout.Std(),
		})
		if dialErr != nil {
			return nil, dialErr
		}
		tlsConn, err = gtcrypto.HandshakeTLS(ctx, raw, dialCfg)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	} else if config.IsHTTPS(c.cfg.Link.Transport) {
		raw, dialErr := link.DialHTTPS(ctx, c.cfg.Server.Addr, link.HTTPSOptions{
			Secret:             []byte(c.cfg.Auth.Secret),
			Path:               c.cfg.Link.HTTPPath,
			Host:               c.cfg.Link.HTTPHost,
			ChunkSize:          c.cfg.Link.HTTPChunkSize,
			InsecureSkipVerify: c.cfg.TLS.InsecureSkipVerify,
			Fingerprint:        c.cfg.TLS.Fingerprint,
			Timeout:            c.cfg.Pool.DialTimeout.Std(),
		})
		if dialErr != nil {
			return nil, dialErr
		}
		tlsConn, err = gtcrypto.HandshakeTLS(ctx, raw, dialCfg)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	} else {
		tlsConn, err = gtcrypto.DialTLS(ctx, c.cfg.Server.Addr, dialCfg)
		if err != nil {
			return nil, err
		}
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
