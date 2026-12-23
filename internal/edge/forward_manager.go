package edge

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/logging"
	"github.com/sahmadiut/gotunnel/internal/protocol"
	"github.com/sahmadiut/gotunnel/internal/relay"
	"github.com/sahmadiut/gotunnel/internal/transport"
)

// RuleMetrics tracks atomic forwarding telemetry for a rule or port.
type RuleMetrics struct {
	ActiveStreams    atomic.Int64
	TotalConnections atomic.Uint64
	TxBytes          atomic.Int64
	RxBytes          atomic.Int64
}

type boundListener struct {
	rule config.ResolvedForwardRule
	port uint16
	ln   net.Listener
}

// ForwardManager binds TCP listeners for all active ports across resolved forwarding rules
// and relays accepted client connections over pooled mux streams to Exit.
type ForwardManager struct {
	cfg    *config.EdgeConfig
	rules  []config.ResolvedForwardRule
	pool   *SessionPool
	logger *slog.Logger

	mu          sync.Mutex
	listeners   []boundListener
	ruleMetrics map[uint16]*RuleMetrics
	portMetrics map[uint16]*RuleMetrics
	closed      bool
	wg          sync.WaitGroup
}

// NewForwardManager constructs a ForwardManager for the validated rules.
func NewForwardManager(cfg *config.EdgeConfig, rules []config.ResolvedForwardRule, pool *SessionPool, logger *slog.Logger) *ForwardManager {
	if logger == nil {
		logger = slog.Default()
	}
	rm := make(map[uint16]*RuleMetrics, len(rules))
	pm := make(map[uint16]*RuleMetrics)
	for _, r := range rules {
		rm[r.RuleID] = &RuleMetrics{}
		for _, p := range r.ActivePorts {
			pm[p] = &RuleMetrics{}
		}
	}
	return &ForwardManager{
		cfg:         cfg,
		rules:       rules,
		pool:        pool,
		logger:      logger,
		ruleMetrics: rm,
		portMetrics: pm,
	}
}

// Start binds all active rule listeners and starts accepting client traffic.
func (fm *ForwardManager) Start(ctx context.Context) error {
	lc := transport.NewListenConfig(transport.SocketOptions{
		TCPUserTimeout:    fm.cfg.Resilience.TCPUserTimeout.Std(),
		KeepAliveIdle:     fm.cfg.Resilience.TCPKeepaliveIdle.Std(),
		KeepAliveInterval: fm.cfg.Resilience.TCPKeepaliveInterval.Std(),
		KeepAliveCount:    fm.cfg.Resilience.TCPKeepaliveCount,
	})

	fm.mu.Lock()
	for _, rule := range fm.rules {
		for _, port := range rule.ActivePorts {
			addr := net.JoinHostPort(rule.ListenIP, strconv.Itoa(int(port)))
			ln, err := lc.Listen(ctx, "tcp", addr)
			if err != nil {
				// Close already-bound listeners on partial failure.
				for _, b := range fm.listeners {
					_ = b.ln.Close()
				}
				fm.listeners = nil
				fm.mu.Unlock()
				return fmt.Errorf("bind forward rule %q on %s: %w", rule.Name, addr, err)
			}
			fm.listeners = append(fm.listeners, boundListener{
				rule: rule,
				port: port,
				ln:   ln,
			})
		}
	}
	bound := append([]boundListener(nil), fm.listeners...)
	fm.mu.Unlock()

	for _, b := range bound {
		fm.wg.Add(1)
		go func(bl boundListener) {
			defer fm.wg.Done()
			fm.acceptLoop(ctx, bl)
		}(b)
	}
	return nil
}

// Close closes all bound forward listeners and waits for accept loops to exit.
func (fm *ForwardManager) Close() {
	fm.mu.Lock()
	fm.closed = true
	for _, b := range fm.listeners {
		_ = b.ln.Close()
	}
	fm.mu.Unlock()
	fm.wg.Wait()
}

// RuleStats returns the atomic metrics struct for a rule ID (or nil if unknown).
func (fm *ForwardManager) RuleStats(ruleID uint16) *RuleMetrics {
	return fm.ruleMetrics[ruleID]
}

// PortStats returns the atomic metrics struct for a listen port (or nil if unknown).
func (fm *ForwardManager) PortStats(port uint16) *RuleMetrics {
	return fm.portMetrics[port]
}

func (fm *ForwardManager) acceptLoop(ctx context.Context, bl boundListener) {
	for {
		userConn, err := bl.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || fm.isClosed() {
				return
			}
			fm.logger.Warn("forward listener accept error", logging.Rule(bl.rule.Name), logging.Port(bl.port), "err", err)
			continue
		}

		fm.wg.Add(1)
		go func(c net.Conn) {
			defer fm.wg.Done()
			fm.handleUserConn(ctx, bl.rule, bl.port, c)
		}(userConn)
	}
}

func (fm *ForwardManager) isClosed() bool {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return fm.closed
}

func (fm *ForwardManager) handleUserConn(ctx context.Context, rule config.ResolvedForwardRule, listenPort uint16, userConn net.Conn) {
	defer func() { _ = userConn.Close() }()

	ps, err := fm.pool.AcquireLeastLoaded()
	if err != nil {
		fm.logger.Warn("no healthy tunnel session for inbound connection", logging.Rule(rule.Name), logging.Port(listenPort))
		return
	}

	stream, err := ps.Session.OpenStream()
	if err != nil {
		if ps.Session.IsClosed() {
			fm.pool.Remove(ps.ID)
		}
		fm.logger.Warn("open mux stream failed", logging.Rule(rule.Name), logging.Port(listenPort), "err", err)
		return
	}
	defer func() { _ = stream.Close() }()

	var flags byte
	if rule.ProxyProtocol {
		flags |= protocol.FlagProxyProtocolV2
	}
	hdr := protocol.StreamHeader{
		Version:    protocol.StreamHeaderVersion,
		RuleID:     rule.RuleID,
		PortOffset: listenPort - rule.ListenStart,
		Flags:      flags,
	}
	if err := protocol.WriteStreamHeader(stream, hdr); err != nil {
		fm.logger.Warn("write stream header failed", logging.Rule(rule.Name), logging.Port(listenPort), "err", err)
		return
	}

	if rule.ProxyProtocol {
		if err := transport.WriteProxyProtocolV2(stream, userConn.RemoteAddr(), userConn.LocalAddr()); err != nil {
			fm.logger.Warn("write PROXY protocol v2 header failed", logging.Rule(rule.Name), logging.Port(listenPort), "err", err)
			return
		}
	}

	ps.ActiveStreams.Add(1)
	defer ps.ActiveStreams.Add(-1)

	rm := fm.ruleMetrics[rule.RuleID]
	pm := fm.portMetrics[listenPort]
	if rm != nil {
		rm.ActiveStreams.Add(1)
		rm.TotalConnections.Add(1)
		defer rm.ActiveStreams.Add(-1)
	}
	if pm != nil {
		pm.ActiveStreams.Add(1)
		pm.TotalConnections.Add(1)
		defer pm.ActiveStreams.Add(-1)
	}

	tx, rx, _ := relay.Relay(ctx, userConn, stream, fm.cfg.Performance.CopyBufferSize)
	if rm != nil {
		rm.TxBytes.Add(tx)
		rm.RxBytes.Add(rx)
	}
	if pm != nil {
		pm.TxBytes.Add(tx)
		pm.RxBytes.Add(rx)
	}
}
