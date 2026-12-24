package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/logging"
	"github.com/sahmadiut/gotunnel/internal/protocol"
	"github.com/sahmadiut/gotunnel/internal/service"
)

// Server orchestrates the Edge TunnelListener, SessionPool, ControlServer, ForwardManager, and AdminServer.
type Server struct {
	cfg            *config.EdgeConfig
	rules          []config.ResolvedForwardRule
	pool           *SessionPool
	control        *ControlServer
	tunnel         *TunnelListener
	forward        *ForwardManager
	adminSrv       *admin.Server
	logger         *slog.Logger
	startedAt      time.Time
	version        string
	commit         string
	livenessCancel context.CancelFunc
	livenessDone   chan struct{}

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
	pool.SetLivenessThresholds(cfg.Resilience.SuspectAfter.Std(), cfg.Resilience.DeadAfter.Std())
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
		commit:    "none",
	}
	s.adminSrv = admin.NewServer(cfg.Listen.AdminSocket, s.Status)
	return s, nil
}

// SetVersion sets the build version string reported by the AdminServer and startup logs.
func (s *Server) SetVersion(v string) {
	if v != "" {
		s.version = v
	}
}

// SetBuildInfo sets the build version and commit hash reported in startup logs and AdminServer.
func (s *Server) SetBuildInfo(version, commit string) {
	if version != "" {
		s.version = version
	}
	if commit != "" {
		s.commit = commit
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

func formatRuleSummary(r config.ResolvedForwardRule) string {
	if r.ListenStart == r.ListenEnd && len(r.ActivePorts) == 1 {
		listenAddr := net.JoinHostPort(r.ListenIP, strconv.Itoa(int(r.ListenStart)))
		targetAddr := net.JoinHostPort(r.TargetHost, strconv.Itoa(int(r.TargetStart)))
		return fmt.Sprintf("listening forward rule: %s (%s -> %s)", r.Name, listenAddr, targetAddr)
	}
	listenSpec := fmt.Sprintf("%s:%d-%d", r.ListenIP, r.ListenStart, r.ListenEnd)
	targetSpec := fmt.Sprintf("%s:%d-%d", r.TargetHost, r.TargetStart, r.TargetEnd)
	if r.TargetStart == r.TargetEnd {
		targetSpec = net.JoinHostPort(r.TargetHost, strconv.Itoa(int(r.TargetStart)))
	}
	return fmt.Sprintf("listening forward rule: %s (%s -> %s, %d ports)", r.Name, listenSpec, targetSpec, len(r.ActivePorts))
}

func (s *Server) logStartupSummary(boundTunnelAddr string) {
	s.logger.Info(logging.RunSeparator)
	s.logger.Info("GoTunnel Edge started",
		"version", s.version,
		"commit", s.commit,
		"mode", config.ModeEdge,
		"tunnel_addr", boundTunnelAddr,
		"mux", s.cfg.Pool.Mux,
		"outer_sni", s.cfg.TLS.OuterSNI,
		"inner_sni", s.cfg.TLS.InnerSNI,
		"grace_period", s.cfg.Resilience.GracePeriod.Std().String(),
		"grace_queue_size", s.cfg.Resilience.GraceQueueSize,
		"admin_socket", s.cfg.Listen.AdminSocket,
	)
	for _, r := range s.rules {
		s.logger.Info(formatRuleSummary(r))
	}
	s.logger.Info("waiting for Exit node to connect", "tunnel_addr", boundTunnelAddr)
}

// StartListeners binds the tunnel listener, forward listeners, and local admin Unix socket,
// logs the startup summary, and returns the bound tunnel address.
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
	s.startLivenessLoop()
	s.logStartupSummary(tunnelAddr.String())
	_ = service.NotifyReady()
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
		s.stopLivenessLoop()
		if s.adminSrv != nil {
			_ = s.adminSrv.Close()
		}
		s.logger.Info("GoTunnel Edge stopped")
		s.logger.Info(logging.RunSeparator)
	})
}

func (s *Server) startLivenessLoop() {
	if s.cfg.Resilience.SuspectAfter.Std() <= 0 && s.cfg.Resilience.DeadAfter.Std() <= 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.livenessCancel = cancel
	s.livenessDone = done
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				_, evicted := s.pool.EvaluateLiveness(now)
				for _, ps := range evicted {
					s.logger.Warn("evicted dead Exit session due to inactivity",
						"session_id", ps.ID,
						"dead_after", s.cfg.Resilience.DeadAfter.Std().String(),
					)
				}
			}
		}
	}()
}

func (s *Server) stopLivenessLoop() {
	if s.livenessCancel != nil {
		s.livenessCancel()
		s.livenessCancel = nil
	}
	if s.livenessDone != nil {
		<-s.livenessDone
		s.livenessDone = nil
	}
}
