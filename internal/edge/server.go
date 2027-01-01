package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	dialer         *DirectDialer
	forward        *ForwardManager
	adminSrv       *admin.Server
	rateSampler    *admin.RateSampler
	healthTracker  *admin.HealthTracker
	logger         *slog.Logger
	startedAt      time.Time
	version        string
	commit         string
	livenessCancel context.CancelFunc
	livenessDone   chan struct{}
	pingProbeSeq   atomic.Uint64

	shutdownOnce     sync.Once
	listenersStarted bool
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

	var dialer *DirectDialer
	if config.IsDirect(cfg.Link.Topology) {
		dialer = NewDirectDialer(cfg, pool, control, logger)
	}

	s := &Server{
		cfg:           cfg,
		rules:         rules,
		pool:          pool,
		control:       control,
		tunnel:        tunnel,
		dialer:        dialer,
		forward:       forward,
		rateSampler:   admin.NewRateSampler(forward.ByteTotals, time.Second),
		healthTracker: admin.NewHealthTracker(admin.DefaultHealthHoldDuration),
		logger:        logger,
		startedAt:     time.Now(),
		version:       "dev",
		commit:        "none",
	}
	s.adminSrv = admin.NewServer(cfg.Listen.AdminSocket, s.Status)
	s.adminSrv.SetPingHandlers(s.Ping, s.CheckTargets)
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

// RateSampler returns the Edge live throughput sampler.
func (s *Server) RateSampler() *admin.RateSampler { return s.rateSampler }

func instanceNameFromSocket(sock string) string {
	sock = strings.TrimSpace(sock)
	if sock == "" {
		return ""
	}
	return strings.TrimSuffix(filepath.Base(sock), ".sock")
}

// Ping executes an on-demand data-path echo probe through the encrypted tunnel.
// When allSessions is false, it picks a session using the same AcquireLeastLoaded balancer as user traffic.
// When allSessions is true, it probes every non-draining live session in the pool.
func (s *Server) Ping(ctx context.Context, timeout time.Duration, allSessions bool) admin.PingResponse {
	timeout = admin.ClampProbeTimeout(timeout, 3*time.Second)

	healthy, _, total := s.poolCounts()
	if s.control.IsSynced() && !s.control.PeerSupports(protocol.CapDataEcho) {
		return admin.PingResponse{
			OK:              false,
			Unsupported:     true,
			HealthySessions: healthy,
			TotalSessions:   total,
			Error:           "peer does not support data-path echo probes (older Exit)",
		}
	}

	if allSessions {
		list := s.pool.List()
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		results := make([]admin.SessionPingResult, 0, len(list))
		var (
			okCount int
			sumRTT  float64
		)
		for _, ps := range list {
			if ps.Session == nil || ps.Session.IsClosed() || ps.Draining.Load() {
				continue
			}
			rttMs, err := s.probeSession(ctx, ps, timeout)
			if err != nil {
				results = append(results, admin.SessionPingResult{
					SessionID: ps.ID,
					OK:        false,
					Error:     err.Error(),
				})
			} else {
				okCount++
				sumRTT += rttMs
				results = append(results, admin.SessionPingResult{
					SessionID: ps.ID,
					OK:        true,
					RTTMs:     rttMs,
				})
			}
		}
		if len(results) == 0 {
			return admin.PingResponse{
				OK:              false,
				HealthySessions: healthy,
				TotalSessions:   total,
				Error:           ErrNoHealthySessions.Error(),
			}
		}
		avgRTT := 0.0
		if okCount > 0 {
			avgRTT = sumRTT / float64(okCount)
		}
		resp := admin.PingResponse{
			OK:              okCount == len(results),
			RTTMs:           avgRTT,
			HealthySessions: healthy,
			TotalSessions:   total,
			Sessions:        results,
		}
		if !resp.OK {
			resp.Error = fmt.Sprintf("%d/%d sessions failed echo probe", len(results)-okCount, len(results))
		}
		return resp
	}

	ps, err := s.pool.AcquireLeastLoaded()
	if err != nil {
		return admin.PingResponse{
			OK:              false,
			HealthySessions: healthy,
			TotalSessions:   total,
			Error:           err.Error(),
		}
	}

	rttMs, err := s.probeSession(ctx, ps, timeout)
	if err != nil {
		return admin.PingResponse{
			OK:              false,
			SessionID:       ps.ID,
			HealthySessions: healthy,
			TotalSessions:   total,
			Error:           err.Error(),
		}
	}

	return admin.PingResponse{
		OK:              true,
		SessionID:       ps.ID,
		RTTMs:           rttMs,
		HealthySessions: healthy,
		TotalSessions:   total,
	}
}

func (s *Server) probeSession(ctx context.Context, ps *PooledSession, timeout time.Duration) (float64, error) {
	stream, err := ps.Session.OpenStream()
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
	probeID := s.pingProbeSeq.Add(1)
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

// CheckTargets asks Exit to verify TCP reachability for configured rules via the control channel.
func (s *Server) CheckTargets(ctx context.Context, timeout time.Duration) admin.TargetCheckResponse {
	return s.control.CheckTargets(ctx, nil, timeout)
}

func (s *Server) poolCounts() (healthy, suspect, total int) {
	now := time.Now()
	_ = now
	list := s.pool.List()
	draining := 0
	for _, ps := range list {
		if ps.Session == nil || ps.Session.IsClosed() {
			continue
		}
		if ps.Draining.Load() {
			draining++
			continue
		}
		if ps.Suspect.Load() {
			suspect++
			continue
		}
		healthy++
	}
	lastStats := s.control.LastPoolStats()
	total = lastStats.TargetSize
	if total < healthy+suspect {
		total = healthy + suspect
	}
	return healthy, suspect, total
}

// Status builds a live admin.StatusResponse snapshot for Edge.
func (s *Server) Status(verbose bool) admin.StatusResponse {
	now := time.Now()
	lastStats := s.control.LastPoolStats()

	list := s.pool.List()
	var healthy, suspect, draining int
	var sessions []admin.SessionStatus
	if verbose {
		sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
		sessions = make([]admin.SessionStatus, 0, len(list))
	}
	for _, ps := range list {
		if ps.Session == nil || ps.Session.IsClosed() {
			continue
		}
		stLabel := "healthy"
		switch {
		case ps.Draining.Load():
			draining++
			stLabel = "draining"
		case ps.Suspect.Load():
			suspect++
			stLabel = "suspect"
		default:
			healthy++
		}
		if verbose {
			lastSeenMs := time.Since(ps.LastInbound()).Milliseconds()
			if lastSeenMs < 0 {
				lastSeenMs = 0
			}
			sessions = append(sessions, admin.SessionStatus{
				ID:            ps.ID,
				State:         stLabel,
				ActiveStreams: ps.ActiveStreams.Load(),
				AgeSec:        time.Since(ps.CreatedAt).Seconds(),
				LastSeenMs:    lastSeenMs,
			})
		}
	}

	total := lastStats.TargetSize
	if total < healthy+suspect {
		total = healthy + suspect
	}
	minReq := s.cfg.Pool.MinConnections
	if minReq <= 0 {
		minReq = 1
	}
	controlActive := s.control.HasActiveControl()
	state := s.healthTracker.Evaluate(now, healthy, minReq, controlActive)

	rates := s.rateSampler.Snapshot()
	rules := s.forward.RuleStatuses(verbose)
	var totalRX, totalTX int64
	for i := range rules {
		totalRX += rules[i].RXBytes
		totalTX += rules[i].TXBytes
		if rRate, ok := rates.PerRule[rules[i].Name]; ok {
			rules[i].RXBytesPerSec = rRate[0]
			rules[i].TXBytesPerSec = rRate[1]
		}
	}

	latency := admin.LatencyStatus{
		HasSamples: lastStats.RTTSamples > 0,
		Samples:    lastStats.RTTSamples,
		RTTLastMs:  lastStats.RTTLastMs,
		RTTMinMs:   lastStats.RTTMinMs,
		RTTAvgMs:   lastStats.RTTAvgMs,
		RTTMaxMs:   lastStats.RTTMaxMs,
		JitterMs:   lastStats.JitterMs,
		TimeoutPct: lastStats.TimeoutPct,
	}

	decoy := s.tunnel.DecoyRouter()
	gq := s.forward.GraceQueue()

	return admin.StatusResponse{
		InstanceName:  instanceNameFromSocket(s.cfg.Listen.AdminSocket),
		Mode:          config.ModeEdge,
		State:         state,
		UptimeSeconds: time.Since(s.startedAt).Seconds(),
		Version:       s.version,
		Pool: admin.PoolStatus{
			Healthy:       healthy,
			Suspect:       suspect,
			Draining:      draining,
			Total:         total,
			MinRequired:   minReq,
			Mux:           s.cfg.Pool.Mux,
			TLSEngine:     config.TLSEngineStdlib,
			ControlActive: controlActive,
			ControlRTTMs:  lastStats.SmoothedRTTMs,
			Reconnects:    lastStats.Reconnects,
			Rotations:     lastStats.Rotations,
		},
		Latency: latency,
		Traffic: admin.TrafficStatus{
			RXBytes:       totalRX,
			TXBytes:       totalTX,
			RXBytesPerSec: rates.TotalRXBytesPerSec,
			TXBytesPerSec: rates.TotalTXBytesPerSec,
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
		Sessions: sessions,
		Rules:    rules,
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
	var tunnelAddr net.Addr
	if s.dialer != nil {
		tunnelAddr = directDialAddr(s.cfg.Link.PeerAddr)
	} else {
		var err error
		tunnelAddr, err = s.tunnel.Listen(ctx)
		if err != nil {
			return nil, err
		}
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
	s.rateSampler.Start(context.Background())
	s.startLivenessLoop()
	s.logStartupSummary(tunnelAddr.String())
	s.listenersStarted = true
	_ = service.NotifyReady()
	return tunnelAddr, nil
}

// Run starts listeners (if not already started) and serves until ctx is cancelled,
// then performs graceful Drain shutdown.
func (s *Server) Run(ctx context.Context) error {
	if !s.listenersStarted {
		if _, err := s.StartListeners(ctx); err != nil {
			return err
		}
	}
	var err error
	if s.dialer != nil {
		err = s.dialer.Run(ctx)
	} else {
		err = s.tunnel.Serve(ctx)
	}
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
		if s.dialer != nil {
			s.dialer.Close()
		}
		s.pool.CloseAll()
		s.tunnel.CancelConnections()
		s.stopLivenessLoop()
		if s.rateSampler != nil {
			s.rateSampler.Stop()
		}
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
