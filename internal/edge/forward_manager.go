package edge

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/logging"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
	"github.com/sahmadiut/gotunnel/internal/relay"
	"github.com/sahmadiut/gotunnel/internal/transport"
)

const defaultDropSummaryInterval = 15 * time.Second

// RuleMetrics tracks atomic forwarding telemetry for a rule or port.
type RuleMetrics struct {
	ActiveStreams    atomic.Int64
	TotalConnections atomic.Uint64
	TxBytes          atomic.Int64
	RxBytes          atomic.Int64
}

// DropSummaryReporter periodically emits a single rate-limited WARN summary whenever
// inbound connections were dropped (timed out or queue full) during the interval.
// When zero connections were dropped, nothing is logged.
type DropSummaryReporter struct {
	gq           *GraceQueue
	logger       *slog.Logger
	interval     time.Duration
	lastTimedOut uint64
	lastDropped  uint64
}

// NewDropSummaryReporter creates a reporter for gq emitting at most one WARN per interval.
func NewDropSummaryReporter(gq *GraceQueue, logger *slog.Logger, interval time.Duration) *DropSummaryReporter {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = defaultDropSummaryInterval
	}
	return &DropSummaryReporter{
		gq:       gq,
		logger:   logger,
		interval: interval,
	}
}

// ReportOnce checks delta drops since the previous call and logs a single WARN if > 0.
func (r *DropSummaryReporter) ReportOnce() bool {
	curTimedOut := r.gq.TimedOutTotal.Load()
	curDropped := r.gq.DroppedTotal.Load()

	deltaTimedOut := curTimedOut - r.lastTimedOut
	deltaDropped := curDropped - r.lastDropped
	r.lastTimedOut = curTimedOut
	r.lastDropped = curDropped

	total := deltaTimedOut + deltaDropped
	if total == 0 {
		return false
	}
	r.logger.Warn("dropped inbound connections while waiting for Exit",
		"dropped_total", total,
		"timed_out", deltaTimedOut,
		"queue_full", deltaDropped,
		"interval", r.interval.String(),
	)
	return true
}

// Run ticks every interval until ctx cancels.
func (r *DropSummaryReporter) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.ReportOnce()
		}
	}
}

type boundListener struct {
	rule config.ResolvedForwardRule
	port uint16
	ln   net.Listener
}

// ForwardManager binds TCP listeners for all active ports across resolved forwarding rules
// and relays accepted client connections over pooled mux streams to Exit.
type ForwardManager struct {
	cfg                 *config.EdgeConfig
	rules               []config.ResolvedForwardRule
	pool                *SessionPool
	graceQueue          *GraceQueue
	dropSummaryInterval time.Duration
	logger              *slog.Logger

	RejectedPortLimit atomic.Uint64
	RejectedIPLimit   atomic.Uint64

	limitMu          sync.Mutex
	portConns        map[uint16]*atomic.Int64
	dynamicPortConns sync.Map // fallback for ports not pre-populated in rules (e.g. unit tests)
	ipConns          map[string]int

	mu             sync.Mutex
	listeners      []boundListener
	ruleMetrics    map[uint16]*RuleMetrics
	portMetrics    map[uint16]*RuleMetrics
	closed         bool
	streamCancel   context.CancelFunc
	reporterCancel context.CancelFunc
	acceptWg       sync.WaitGroup
	activeWg       sync.WaitGroup
	reporterWg     sync.WaitGroup
}

// NewForwardManager constructs a ForwardManager for the validated rules.
func NewForwardManager(cfg *config.EdgeConfig, rules []config.ResolvedForwardRule, pool *SessionPool, logger *slog.Logger) *ForwardManager {
	if logger == nil {
		logger = slog.Default()
	}
	rm := make(map[uint16]*RuleMetrics, len(rules))
	pm := make(map[uint16]*RuleMetrics)
	pc := make(map[uint16]*atomic.Int64)
	for _, r := range rules {
		rm[r.RuleID] = &RuleMetrics{}
		for _, p := range r.ActivePorts {
			pm[p] = &RuleMetrics{}
			pc[p] = &atomic.Int64{}
		}
	}
	gq := NewGraceQueue(cfg.Resilience.GraceQueueSize, cfg.Resilience.GracePeriod.Std())
	return &ForwardManager{
		cfg:                 cfg,
		rules:               rules,
		pool:                pool,
		graceQueue:          gq,
		dropSummaryInterval: defaultDropSummaryInterval,
		logger:              logger,
		portConns:           pc,
		ipConns:             make(map[string]int),
		ruleMetrics:         rm,
		portMetrics:         pm,
	}
}

// GraceQueue returns the ForwardManager's event-driven GraceQueue.
func (fm *ForwardManager) GraceQueue() *GraceQueue {
	return fm.graceQueue
}

// Start binds all active rule listeners, starts accepting client traffic,
// and launches the periodic drop summary reporter.
func (fm *ForwardManager) Start(ctx context.Context) error {
	lc := transport.NewListenConfig(transport.SocketOptions{
		TCPUserTimeout:    fm.cfg.Resilience.TCPUserTimeout.Std(),
		KeepAliveIdle:     fm.cfg.Resilience.TCPKeepaliveIdle.Std(),
		KeepAliveInterval: fm.cfg.Resilience.TCPKeepaliveInterval.Std(),
		KeepAliveCount:    fm.cfg.Resilience.TCPKeepaliveCount,
	})

	streamCtx, streamCancel := context.WithCancel(context.Background())
	reporterCtx, reporterCancel := context.WithCancel(context.Background())

	fm.mu.Lock()
	fm.streamCancel = streamCancel
	fm.reporterCancel = reporterCancel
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
				fm.streamCancel = nil
				fm.reporterCancel = nil
				fm.mu.Unlock()
				streamCancel()
				reporterCancel()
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
		fm.acceptWg.Add(1)
		go func(bl boundListener) {
			defer fm.acceptWg.Done()
			fm.acceptLoop(ctx, streamCtx, bl)
		}(b)
	}

	reporter := NewDropSummaryReporter(fm.graceQueue, fm.logger, fm.dropSummaryInterval)
	fm.reporterWg.Add(1)
	go func() {
		defer fm.reporterWg.Done()
		reporter.Run(reporterCtx)
	}()

	return nil
}

// StopAccepting closes all bound forward listeners so no new user connections are accepted,
// while allowing existing in-flight streams to continue draining.
func (fm *ForwardManager) StopAccepting() {
	fm.mu.Lock()
	fm.closed = true
	for _, b := range fm.listeners {
		_ = b.ln.Close()
	}
	fm.mu.Unlock()
	fm.acceptWg.Wait()
}

// WaitDrain waits up to timeout for all currently active user streams to finish cleanly.
// Returns true if all streams finished before timeout, false otherwise.
func (fm *ForwardManager) WaitDrain(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		fm.activeWg.Wait()
		close(done)
	}()
	if timeout <= 0 {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// Close stops accepting new connections, stops the drop reporter, cancels any remaining active streams,
// and waits for all goroutines.
func (fm *ForwardManager) Close() {
	fm.StopAccepting()
	fm.mu.Lock()
	streamCancel := fm.streamCancel
	reporterCancel := fm.reporterCancel
	fm.streamCancel = nil
	fm.reporterCancel = nil
	fm.mu.Unlock()
	if reporterCancel != nil {
		reporterCancel()
	}
	if streamCancel != nil {
		streamCancel()
	}
	fm.activeWg.Wait()
	fm.reporterWg.Wait()
}

// ByteTotals returns current cumulative RX/TX byte counters for all configured rules.
func (fm *ForwardManager) ByteTotals() []admin.RuleByteTotals {
	out := make([]admin.RuleByteTotals, 0, len(fm.rules))
	for _, r := range fm.rules {
		var rx, tx int64
		if rm := fm.ruleMetrics[r.RuleID]; rm != nil {
			rx = rm.RxBytes.Load()
			tx = rm.TxBytes.Load()
		}
		out = append(out, admin.RuleByteTotals{
			Name:    r.Name,
			RXBytes: rx,
			TXBytes: tx,
		})
	}
	return out
}

// RuleStats returns the atomic metrics struct for a rule ID (or nil if unknown).
func (fm *ForwardManager) RuleStats(ruleID uint16) *RuleMetrics {
	return fm.ruleMetrics[ruleID]
}

// PortStats returns the atomic metrics struct for a listen port (or nil if unknown).
func (fm *ForwardManager) PortStats(port uint16) *RuleMetrics {
	return fm.portMetrics[port]
}

// RuleStatuses builds admin RuleStatus snapshots for all configured rules.
// When verbose is true, range rules include per-port entries for ports with active streams or non-zero traffic.
func (fm *ForwardManager) RuleStatuses(verbose bool) []admin.RuleStatus {
	out := make([]admin.RuleStatus, 0, len(fm.rules))
	for _, r := range fm.rules {
		listenSpec := fmt.Sprintf("%d", r.ListenStart)
		if r.ListenEnd > r.ListenStart {
			listenSpec = fmt.Sprintf("%d-%d", r.ListenStart, r.ListenEnd)
		}
		targetSpec := net.JoinHostPort(r.TargetHost, strconv.Itoa(int(r.TargetStart)))
		if r.TargetEnd > r.TargetStart {
			targetSpec = fmt.Sprintf("%s:%d-%d", r.TargetHost, r.TargetStart, r.TargetEnd)
		}

		rs := admin.RuleStatus{
			Name:       r.Name,
			ListenSpec: listenSpec,
			TargetSpec: targetSpec,
			PortCount:  len(r.ActivePorts),
		}
		if rm := fm.ruleMetrics[r.RuleID]; rm != nil {
			rs.ActiveStreams = rm.ActiveStreams.Load()
			rs.RXBytes = rm.RxBytes.Load()
			rs.TXBytes = rm.TxBytes.Load()
		}
		if verbose && len(r.ActivePorts) > 1 {
			for _, p := range r.ActivePorts {
				pm := fm.portMetrics[p]
				if pm == nil {
					continue
				}
				active := pm.ActiveStreams.Load()
				rx := pm.RxBytes.Load()
				tx := pm.TxBytes.Load()
				if active > 0 || rx > 0 || tx > 0 {
					rs.ActivePorts = append(rs.ActivePorts, admin.PortStatus{
						Port:          p,
						ActiveStreams: active,
						RXBytes:       rx,
						TXBytes:       tx,
					})
				}
			}
		}
		out = append(out, rs)
	}
	return out
}

func (fm *ForwardManager) acceptLoop(acceptCtx context.Context, streamCtx context.Context, bl boundListener) {
	for {
		userConn, err := bl.ln.Accept()
		if err != nil {
			if acceptCtx.Err() != nil || fm.isClosed() {
				return
			}
			fm.logger.Debug("forward listener accept error", logging.Rule(bl.rule.Name), logging.Port(bl.port), "err", err)
			continue
		}

		var clientIP string
		if fm.cfg.Limits.MaxConnsPerIP > 0 {
			clientIP = remoteIPOnly(userConn.RemoteAddr())
		}
		if !fm.tryAcquireClientSlot(bl.port, clientIP) {
			_ = userConn.Close()
			continue
		}

		fm.activeWg.Add(1)
		go func(c net.Conn, ip string) {
			defer fm.activeWg.Done()
			defer fm.releaseClientSlot(bl.port, ip)
			fm.handleUserConn(streamCtx, bl.rule, bl.port, c)
		}(userConn, clientIP)
	}
}

func (fm *ForwardManager) isClosed() bool {
	fm.mu.Lock()
	defer fm.mu.Unlock()
	return fm.closed
}

const maxOpenStreamAttempts = 3

func (fm *ForwardManager) handleUserConn(ctx context.Context, rule config.ResolvedForwardRule, listenPort uint16, userConn net.Conn) {
	defer func() { _ = userConn.Close() }()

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

	// Coalesce StreamHeader (+ optional PROXY protocol v2) into a single Write (1 smux frame / 1 TLS record).
	var stackBuf [64]byte
	hdrBuf := bytes.NewBuffer(stackBuf[:0])
	if err := protocol.WriteStreamHeader(hdrBuf, hdr); err != nil {
		fm.logger.Debug("encode stream header failed", logging.Rule(rule.Name), logging.Port(listenPort), "err", err)
		return
	}
	if rule.ProxyProtocol {
		if err := transport.WriteProxyProtocolV2(hdrBuf, userConn.RemoteAddr(), userConn.LocalAddr()); err != nil {
			fm.logger.Debug("encode PROXY protocol v2 header failed", logging.Rule(rule.Name), logging.Port(listenPort), "err", err)
			return
		}
	}
	hdrBytes := hdrBuf.Bytes()

	var (
		ps     *PooledSession
		stream mux.MuxStream
	)
	for attempt := 0; attempt < maxOpenStreamAttempts; attempt++ {
		if ctx.Err() != nil {
			return
		}
		cand, err := fm.graceQueue.WaitForSession(ctx, userConn, fm.pool.AcquireLeastLoaded)
		if err != nil {
			fm.logger.Debug("no healthy tunnel session for inbound connection", logging.Rule(rule.Name), logging.Port(listenPort), "err", err)
			return
		}

		// Reserve session load immediately before OpenStream/header write to prevent burst thundering-herd.
		cand.ActiveStreams.Add(1)

		st, err := cand.Session.OpenStream()
		if err != nil {
			cand.ActiveStreams.Add(-1)
			fm.pool.Remove(cand.ID)
			fm.logger.Debug("open mux stream failed, evicting session and retrying",
				logging.Rule(rule.Name), logging.Port(listenPort), "session_id", cand.ID, "attempt", attempt+1, "err", err)
			continue
		}

		if err := writeFull(st, hdrBytes); err != nil {
			_ = st.Close()
			cand.ActiveStreams.Add(-1)
			fm.pool.Remove(cand.ID)
			fm.logger.Debug("write stream header failed, evicting session and retrying",
				logging.Rule(rule.Name), logging.Port(listenPort), "session_id", cand.ID, "attempt", attempt+1, "err", err)
			continue
		}

		ps = cand
		stream = st
		break
	}
	if stream == nil {
		return
	}
	defer ps.ActiveStreams.Add(-1)
	defer func() { _ = stream.Close() }()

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

	var txCounters, rxCounters []*atomic.Int64
	if rm != nil {
		txCounters = append(txCounters, &rm.TxBytes)
		rxCounters = append(rxCounters, &rm.RxBytes)
	}
	if pm != nil {
		txCounters = append(txCounters, &pm.TxBytes)
		rxCounters = append(rxCounters, &pm.RxBytes)
	}
	_, _, _ = relay.RelayWithOptions(ctx, userConn, stream, relay.RelayOptions{
		BufSize:          fm.cfg.Performance.CopyBufferSize,
		HalfCloseTimeout: relay.DefaultHalfCloseTimeout,
		TXCounters:       txCounters,
		RXCounters:       rxCounters,
		OnBytes:          ps.RecordBytes,
	})
}

func remoteIPOnly(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func writeFull(w net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (fm *ForwardManager) portCounter(port uint16) *atomic.Int64 {
	if c := fm.portConns[port]; c != nil {
		return c
	}
	if v, ok := fm.dynamicPortConns.Load(port); ok {
		return v.(*atomic.Int64)
	}
	c := &atomic.Int64{}
	actual, _ := fm.dynamicPortConns.LoadOrStore(port, c)
	return actual.(*atomic.Int64)
}

func (fm *ForwardManager) tryAcquireClientSlot(port uint16, clientIP string) bool {
	maxPerPort := int64(fm.cfg.Limits.MaxConnsPerPort)
	maxPerIP := fm.cfg.Limits.MaxConnsPerIP

	// Lock-free per-port limiter using pre-allocated atomic.Int64 counter.
	var portCounter *atomic.Int64
	if maxPerPort > 0 {
		portCounter = fm.portCounter(port)
		if portCounter != nil {
			for {
				cur := portCounter.Load()
				if cur >= maxPerPort {
					fm.RejectedPortLimit.Add(1)
					return false
				}
				if portCounter.CompareAndSwap(cur, cur+1) {
					break
				}
			}
		}
	}

	// Only acquire limitMu when per-IP limiting is actually enabled.
	if maxPerIP > 0 && clientIP != "" {
		fm.limitMu.Lock()
		if fm.ipConns[clientIP] >= maxPerIP {
			fm.limitMu.Unlock()
			if portCounter != nil {
				portCounter.Add(-1)
			}
			fm.RejectedIPLimit.Add(1)
			return false
		}
		fm.ipConns[clientIP]++
		fm.limitMu.Unlock()
	}
	return true
}

func (fm *ForwardManager) releaseClientSlot(port uint16, clientIP string) {
	if fm.cfg.Limits.MaxConnsPerPort > 0 {
		if portCounter := fm.portCounter(port); portCounter != nil {
			portCounter.Add(-1)
		}
	}
	if fm.cfg.Limits.MaxConnsPerIP > 0 && clientIP != "" {
		fm.limitMu.Lock()
		if fm.ipConns[clientIP] <= 1 {
			delete(fm.ipConns, clientIP)
		} else {
			fm.ipConns[clientIP]--
		}
		fm.limitMu.Unlock()
	}
}
