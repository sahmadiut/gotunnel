package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

// Server orchestrates the Edge TunnelListener, SessionPool, ControlServer, ForwardManager, and AdminServer.
type Server struct {
	cfg       *config.EdgeConfig
	rules     []config.ResolvedForwardRule
	pool      *SessionPool
	control   *ControlServer
	tunnel    *TunnelListener
	forward   *ForwardManager
	adminSrv  *admin.Server
	logger    *slog.Logger
	startedAt time.Time
	version   string

	shutdownOnce sync.Once
}

// NewServer constructs a fully validated Edge Server.
// Pass tlsCfg == nil in production to load certs/ECH keys from cfg.TLS; tests may inject an in-memory *tls.Config.
func NewServer(cfg *config.EdgeConfig, tlsCfg *tls.Config, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid edge config: %w", err)
	}
	rules, err := config.ParseAndValidateForwards(cfg.Forwards, cfg.Performance.MaxTotalListeners)
	if err != nil {
		return nil, fmt.Errorf("parse forwards: %w", err)
	}

	pool := NewSessionPool()
	control := NewControlServer(rules, logger)
	tunnel, err := NewTunnelListener(cfg, tlsCfg, pool, control, logger)
	if err != nil {
		return nil, err
	}
	forward := NewForwardManager(cfg, rules, pool, logger)
	pool.SetOnReady(forward.GraceQueue().NotifyPoolReady)

	s := &Server{
		cfg:       cfg,
		rules:     rules,
		pool:      pool,
		control:   control,
		tunnel:    tunnel,
		forward:   forward,
		logger:    logger,
		startedAt: time.Now(),
		version:   "dev",
	}
	s.adminSrv = admin.NewServer(cfg.Listen.AdminSocket, s.Status)
	return s, nil
}

// SetVersion sets the build version string reported by the AdminServer.
func (s *Server) SetVersion(v string) {
	if v != "" {
		s.version = v
	}
}

// Pool returns the Edge SessionPool.
func (s *Server) Pool() *SessionPool { return s.pool }

// Control returns the Edge ControlServer.
func (s *Server) Control() *ControlServer { return s.control }

// ForwardManager returns the Edge ForwardManager.
func (s *Server) ForwardManager() *ForwardManager { return s.forward }

// Status builds a live admin.StatusResponse snapshot for Edge.
func (s *Server) Status(verbose bool) admin.StatusResponse {
	lastStats := s.control.LastPoolStats()
	total := lastStats.TargetSize
	healthy := s.pool.Count()
	if total < healthy {
		total = healthy
	}
	decoy := s.tunnel.DecoyRouter()
	gq := s.forward.GraceQueue()

	return admin.StatusResponse{
		Mode:          config.ModeEdge,
		UptimeSeconds: time.Since(s.startedAt).Seconds(),
		Version:       s.version,
		Pool: admin.PoolStatus{
			Healthy:      healthy,
			Total:        total,
			Mux:          s.cfg.Pool.Mux,
			TLSEngine:    config.TLSEngineStdlib,
			ControlRTTMs: lastStats.SmoothedRTTMs,
		},
		Decoy: &admin.DecoyStatus{
			Stage1Hits:   decoy.Stage1DecoyHits.Load(),
			Stage2Hits:   decoy.Stage2DecoyHits.Load(),
			AuthFailures: s.tunnel.AuthFailures.Load(),
		},
		GraceQueue: &admin.GraceQueueStatus{
			CurrentQueued: gq.CurrentQueued(),
			FlushedTotal:  gq.FlushedTotal.Load(),
			TimedOutTotal: gq.TimedOutTotal.Load(),
			DroppedTotal:  gq.DroppedTotal.Load(),
		},
		Rules: s.forward.RuleStatuses(verbose),
	}
}

// StartListeners binds the tunnel listener, forward listeners, and local admin Unix socket,
// returning the bound tunnel address.
func (s *Server) StartListeners(ctx context.Context) (net.Addr, error) {
	tunnelAddr, err := s.tunnel.Listen(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.forward.Start(ctx); err != nil {
		_ = s.tunnel.Close()
		return nil, err
	}
	if s.adminSrv != nil && s.adminSrv.SocketPath() != "" {
		if err := s.adminSrv.Start(); err != nil {
			s.logger.Warn("admin unix socket unavailable; continuing without local status socket",
				"socket", s.adminSrv.SocketPath(), "err", err)
		}
	}
	return tunnelAddr, nil
}

// Run starts listeners (if not already started) and serves until ctx is cancelled,
// then performs graceful Drain shutdown.
func (s *Server) Run(ctx context.Context) error {
	if s.tunnel.ln == nil {
		if _, err := s.StartListeners(ctx); err != nil {
			return err
		}
	}
	err := s.tunnel.Serve(ctx)
	s.Shutdown()
	return err
}

// Shutdown performs graceful Drain: stops accepting new user connections, sends MsgDrain over
// the control channel, marks sessions draining, waits up to grace_period for in-flight streams
// to complete, then closes remaining sockets and removes the admin Unix socket file.
func (s *Server) Shutdown() {
	s.shutdownOnce.Do(func() {
		drainWindow := s.cfg.Resilience.GracePeriod.Std()
		if drainWindow <= 0 {
			drainWindow = defaultGracePeriod
		}

		// 1. Stop accepting new user connections.
		s.forward.StopAccepting()

		// 2. Notify Exit via MsgDrain and mark pooled sessions draining.
		_ = s.control.SendDrain(protocol.DrainPayload{
			GraceMs: drainWindow.Milliseconds(),
			Reason:  "edge shutdown",
		})
		s.pool.MarkAllDraining()

		// 3. Wait up to drainWindow for active streams to finish cleanly.
		if !s.forward.WaitDrain(drainWindow) {
			s.logger.Warn("edge drain window expired; closing remaining active streams", "drain_window", drainWindow)
		}

		// 4. Force-close remaining streams, tunnel listener, pooled sessions, and admin socket.
		s.forward.Close()
		_ = s.tunnel.Close()
		s.pool.CloseAll()
		s.tunnel.CancelConnections()
		if s.adminSrv != nil {
			_ = s.adminSrv.Close()
		}
	})
}
