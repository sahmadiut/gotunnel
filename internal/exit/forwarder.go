package exit

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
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

type ruleMetrics struct {
	activeStreams atomic.Int64
	txBytes       atomic.Int64
	rxBytes       atomic.Int64
}

type resolvedTargetRule struct {
	descriptor  protocol.RuleDescriptor
	targetHost  string
	targetStart uint16
	targetEnd   uint16
	dialTimeout time.Duration
	metrics     *ruleMetrics
	portMetrics map[uint16]*ruleMetrics
}

// Forwarder maintains synced forwarding rules merged with local target_overrides,
// handles inbound data streams from Edge, and dials local/upstream backends.
type Forwarder struct {
	overrides      map[string]config.TargetOverride
	defaultTimeout time.Duration
	copyBufSize    int
	sockOpts       transport.SocketOptions
	logger         *slog.Logger

	mu         sync.RWMutex
	rules      map[uint16]*resolvedTargetRule
	activeWg   sync.WaitGroup
	synced     atomic.Bool
	syncedOnce sync.Once
	syncedCh   chan struct{}

	ActiveStreams atomic.Int64
	TxBytes       atomic.Int64
	RxBytes       atomic.Int64
}

// NewForwarder constructs a Forwarder using Exit configuration.
func NewForwarder(cfg *config.ExitConfig, logger *slog.Logger) *Forwarder {
	if logger == nil {
		logger = slog.Default()
	}
	return &Forwarder{
		overrides:      cfg.TargetOverrides,
		defaultTimeout: cfg.Pool.DialTimeout.Std(),
		copyBufSize:    cfg.Performance.CopyBufferSize,
		sockOpts: transport.SocketOptions{
			TCPUserTimeout:    cfg.Resilience.TCPUserTimeout.Std(),
			KeepAliveIdle:     cfg.Resilience.TCPKeepaliveIdle.Std(),
			KeepAliveInterval: cfg.Resilience.TCPKeepaliveInterval.Std(),
			KeepAliveCount:    cfg.Resilience.TCPKeepaliveCount,
		},
		logger:   logger,
		rules:    make(map[uint16]*resolvedTargetRule),
		syncedCh: make(chan struct{}),
	}
}

// UpdateRules replaces the synced forwarding rule map, applying any local target_overrides.
func (f *Forwarder) UpdateRules(descs []protocol.RuleDescriptor) {
	f.mu.Lock()
	next := make(map[uint16]*resolvedTargetRule, len(descs))
	for _, d := range descs {
		resolved := &resolvedTargetRule{
			descriptor:  d,
			targetHost:  d.TargetHost,
			targetStart: d.TargetStart,
			targetEnd:   d.TargetEnd,
			dialTimeout: f.defaultTimeout,
			metrics:     &ruleMetrics{},
			portMetrics: make(map[uint16]*ruleMetrics),
		}
		// Preserve existing counters if the rule ID already existed.
		if prev, ok := f.rules[d.RuleID]; ok && prev.descriptor.Name == d.Name {
			resolved.metrics = prev.metrics
			resolved.portMetrics = prev.portMetrics
		}
		if ov, ok := f.overrides[d.Name]; ok {
			applyTargetOverride(resolved, ov)
		}
		next[d.RuleID] = resolved
	}
	f.rules = next
	f.mu.Unlock()

	f.synced.Store(true)
	f.syncedOnce.Do(func() { close(f.syncedCh) })
}

func applyTargetOverride(r *resolvedTargetRule, ov config.TargetOverride) {
	if ov.DialTimeout.Std() > 0 {
		r.dialTimeout = ov.DialTimeout.Std()
	}
	if strings.TrimSpace(ov.Target) != "" {
		if host, portStr, err := net.SplitHostPort(strings.TrimSpace(ov.Target)); err == nil {
			if port, err := config.ParsePort(portStr); err == nil {
				r.targetHost = host
				r.targetStart = port
				r.targetEnd = port
				return
			}
		}
	}
	if strings.TrimSpace(ov.TargetHost) != "" {
		r.targetHost = strings.TrimSpace(ov.TargetHost)
	}
	if strings.TrimSpace(ov.TargetRange) != "" {
		if start, end, err := config.ParsePortRange(ov.TargetRange); err == nil {
			r.targetStart = start
			r.targetEnd = end
		}
	}
}

// RuleCount returns the number of currently synced forwarding rules.
func (f *Forwarder) RuleCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.rules)
}

// WaitActiveStreams waits up to timeout for all currently active streams to finish cleanly.
func (f *Forwarder) WaitActiveStreams(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		f.activeWg.Wait()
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

// RuleStatuses builds admin.RuleStatus snapshots for Exit's AdminServer.
func (f *Forwarder) RuleStatuses(verbose bool) []admin.RuleStatus {
	f.mu.RLock()
	defer f.mu.RUnlock()

	ids := make([]int, 0, len(f.rules))
	for id := range f.rules {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)

	out := make([]admin.RuleStatus, 0, len(ids))
	for _, id := range ids {
		r := f.rules[uint16(id)]
		listenSpec := fmt.Sprintf("%d", r.descriptor.ListenStart)
		portCount := 1
		if r.descriptor.ListenEnd > r.descriptor.ListenStart {
			listenSpec = fmt.Sprintf("%d-%d", r.descriptor.ListenStart, r.descriptor.ListenEnd)
			portCount = int(r.descriptor.ListenEnd-r.descriptor.ListenStart) + 1
		}
		targetSpec := net.JoinHostPort(r.targetHost, strconv.Itoa(int(r.targetStart)))
		if r.targetEnd > r.targetStart {
			targetSpec = fmt.Sprintf("%s:%d-%d", r.targetHost, r.targetStart, r.targetEnd)
		}

		rs := admin.RuleStatus{
			Name:          r.descriptor.Name,
			ListenSpec:    listenSpec,
			TargetSpec:    targetSpec,
			PortCount:     portCount,
			ActiveStreams: r.metrics.activeStreams.Load(),
			RXBytes:       r.metrics.rxBytes.Load(),
			TXBytes:       r.metrics.txBytes.Load(),
		}

		if verbose && portCount > 1 {
			ports := make([]int, 0, len(r.portMetrics))
			for p := range r.portMetrics {
				ports = append(ports, int(p))
			}
			sort.Ints(ports)
			for _, p := range ports {
				pm := r.portMetrics[uint16(p)]
				active := pm.activeStreams.Load()
				rx := pm.rxBytes.Load()
				tx := pm.txBytes.Load()
				if active > 0 || rx > 0 || tx > 0 {
					rs.ActivePorts = append(rs.ActivePorts, admin.PortStatus{
						Port:          uint16(p),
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

// ResolveTarget computes the destination host:port for a given StreamHeader.
func (f *Forwarder) ResolveTarget(hdr protocol.StreamHeader) (addr string, timeout time.Duration, ruleName string, err error) {
	f.mu.RLock()
	rule, ok := f.rules[hdr.RuleID]
	f.mu.RUnlock()
	if !ok {
		return "", 0, "", fmt.Errorf("unknown rule_id %d", hdr.RuleID)
	}

	var dstPort uint16
	if rule.targetStart == rule.targetEnd {
		dstPort = rule.targetStart
	} else {
		candidate := int(rule.targetStart) + int(hdr.PortOffset)
		if candidate > int(rule.targetEnd) {
			return "", 0, rule.descriptor.Name, fmt.Errorf("rule %q: port offset %d exceeds target range %d-%d",
				rule.descriptor.Name, hdr.PortOffset, rule.targetStart, rule.targetEnd)
		}
		dstPort = uint16(candidate)
	}

	return net.JoinHostPort(rule.targetHost, strconv.Itoa(int(dstPort))), rule.dialTimeout, rule.descriptor.Name, nil
}

func (f *Forwarder) getMetrics(ruleID uint16, listenPort uint16) (*ruleMetrics, *ruleMetrics) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.rules[ruleID]
	if !ok {
		return nil, nil
	}
	pm, ok := r.portMetrics[listenPort]
	if !ok {
		pm = &ruleMetrics{}
		r.portMetrics[listenPort] = pm
	}
	return r.metrics, pm
}

// HandleStream reads the 6-byte StreamHeader, resolves the target, dials it, and relays bytes.
// Any PROXY protocol v2 header written by Edge immediately after the 6-byte header passes through untouched.
func (f *Forwarder) HandleStream(ctx context.Context, stream mux.MuxStream) {
	defer func() { _ = stream.Close() }()

	hdr, err := protocol.ReadStreamHeader(stream)
	if err != nil {
		f.logger.Debug("read stream header failed", "err", err)
		return
	}

	// If a GraceQueue-flushed data stream arrives milliseconds before initial PortSync completes,
	// wait briefly for the first rule table sync instead of dropping the stream.
	if !f.synced.Load() {
		waitDur := f.defaultTimeout
		if waitDur <= 0 || waitDur > 5*time.Second {
			waitDur = 5 * time.Second
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-f.syncedCh:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}

	targetAddr, dialTimeout, ruleName, err := f.ResolveTarget(hdr)
	if err != nil {
		f.logger.Debug("resolve stream target failed", "rule_id", hdr.RuleID, "offset", hdr.PortOffset, "err", err)
		return
	}

	f.mu.RLock()
	var listenPort uint16
	if r, ok := f.rules[hdr.RuleID]; ok {
		listenPort = r.descriptor.ListenStart + hdr.PortOffset
	}
	f.mu.RUnlock()

	dialer := transport.NewDialer(dialTimeout, f.sockOpts)
	targetConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		f.logger.Debug("dial target failed", logging.Rule(ruleName), "target", targetAddr, "err", err)
		return
	}
	defer func() { _ = targetConn.Close() }()

	f.activeWg.Add(1)
	defer f.activeWg.Done()

	f.ActiveStreams.Add(1)
	defer f.ActiveStreams.Add(-1)

	rm, pm := f.getMetrics(hdr.RuleID, listenPort)
	if rm != nil {
		rm.activeStreams.Add(1)
		defer rm.activeStreams.Add(-1)
	}
	if pm != nil {
		pm.activeStreams.Add(1)
		defer pm.activeStreams.Add(-1)
	}

	tx, rx, _ := relay.Relay(ctx, stream, targetConn, f.copyBufSize)
	f.TxBytes.Add(tx)
	f.RxBytes.Add(rx)
	if rm != nil {
		rm.txBytes.Add(tx)
		rm.rxBytes.Add(rx)
	}
	if pm != nil {
		pm.txBytes.Add(tx)
		pm.rxBytes.Add(rx)
	}
}
