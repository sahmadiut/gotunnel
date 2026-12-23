package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"

	"github.com/sahmadiut/gotunnel/internal/config"
)

// Server orchestrates the Edge TunnelListener, SessionPool, ControlServer, and ForwardManager.
type Server struct {
	cfg     *config.EdgeConfig
	rules   []config.ResolvedForwardRule
	pool    *SessionPool
	control *ControlServer
	tunnel  *TunnelListener
	forward *ForwardManager
	logger  *slog.Logger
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

	return &Server{
		cfg:     cfg,
		rules:   rules,
		pool:    pool,
		control: control,
		tunnel:  tunnel,
		forward: forward,
		logger:  logger,
	}, nil
}

// Pool returns the Edge SessionPool.
func (s *Server) Pool() *SessionPool { return s.pool }

// Control returns the Edge ControlServer.
func (s *Server) Control() *ControlServer { return s.control }

// ForwardManager returns the Edge ForwardManager.
func (s *Server) ForwardManager() *ForwardManager { return s.forward }

// StartListeners binds the tunnel listener and all forward listeners, returning the bound tunnel address.
func (s *Server) StartListeners(ctx context.Context) (net.Addr, error) {
	tunnelAddr, err := s.tunnel.Listen(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.forward.Start(ctx); err != nil {
		_ = s.tunnel.Close()
		return nil, err
	}
	return tunnelAddr, nil
}

// Run starts listeners (if not already started) and serves until ctx is cancelled.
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

// Shutdown cleanly closes forward listeners, tunnel listener, and pooled sessions.
func (s *Server) Shutdown() {
	s.forward.Close()
	_ = s.tunnel.Close()
	s.pool.CloseAll()
}
