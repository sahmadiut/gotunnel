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

const maxConcurrentTargetChecks = 8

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

// ByteTotals returns cumulative per-rule RX/TX byte counters for the live RateSampler.
func (f *Forwarder) ByteTotals() []admin.RuleByteTotals {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]admin.RuleByteTotals, 0, len(f.rules))
	for _, r := range f.rules {
		out = append(out, admin.RuleByteTotals{
			Name:    r.descriptor.Name,
			RXBytes: r.metrics.rxBytes.Load(),
			TXBytes: r.metrics.txBytes.Load(),
		})
	}
	return out
}

// RuleStatuses builds admin.RuleStatus snapshots for Exit's AdminServer.
func (f *Forwarder) RuleStatuses(verbose bool) []admin.RuleStatus {
	return f.RuleStatusesWithRates(verbose, admin.RateSnapshot{})
}

// RuleStatusesWithRates builds admin.RuleStatus snapshots populated with live per-rule throughput rates.
func (f *Forwarder) RuleStatusesWithRates(verbose bool, rates admin.RateSnapshot) []admin.RuleStatus {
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

		var rxBps, txBps float64
		if pair, ok := rates.PerRule[r.descriptor.Name]; ok {
			rxBps, txBps = pair[0], pair[1]
		}

		rs := admin.RuleStatus{
			Name:          r.descriptor.Name,
			ListenSpec:    listenSpec,
			TargetSpec:    targetSpec,
			PortCount:     portCount,
			ActiveStreams: r.metrics.activeStreams.Load(),
			RXBytes:       r.metrics.rxBytes.Load(),
			TXBytes:       r.metrics.txBytes.Load(),
			RXBytesPerSec: rxBps,
			TXBytesPerSec: txBps,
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

// CheckTargets verifies TCP reachability for Exit's own configured forwarding rules.
// Only rule names synced from Edge (merged with local target_overrides) are dialed; arbitrary
// host:port inputs are never accepted. Range rules test their first port only; UDP rules report unsupported.
func (f *Forwarder) CheckTargets(ctx context.Context, ruleNames []string, timeout time.Duration) []protocol.TargetCheckResult {
	timeout = admin.ClampProbeTimeout(timeout, 2*time.Second)

	type targetJob struct {
		idx         int
		name        string
		proto       string
		targetAddr  string
		firstOnly   bool
		unknownRule bool
	}

	f.mu.RLock()
	var jobs []targetJob
	if len(ruleNames) > 0 {
		byName := make(map[string]*resolvedTargetRule, len(f.rules))
		for _, r := range f.rules {
			byName[r.descriptor.Name] = r
		}
		for i, name := range ruleNames {
			r, ok := byName[name]
			if !ok {
				jobs = append(jobs, targetJob{idx: i, name: name, unknownRule: true})
				continue
			}
			jobs = append(jobs, targetJob{
				idx:        i,
				name:       r.descriptor.Name,
				proto:      r.descriptor.Protocol,
				targetAddr: net.JoinHostPort(r.targetHost, strconv.Itoa(int(r.targetStart))),
				firstOnly:  r.targetEnd > r.targetStart,
			})
		}
	} else {
		ids := make([]int, 0, len(f.rules))
		for id := range f.rules {
			ids = append(ids, int(id))
		}
		sort.Ints(ids)
		for i, id := range ids {
			r := f.rules[uint16(id)]
			jobs = append(jobs, targetJob{
				idx:        i,
				name:       r.descriptor.Name,
				proto:      r.descriptor.Protocol,
				targetAddr: net.JoinHostPort(r.targetHost, strconv.Itoa(int(r.targetStart))),
				firstOnly:  r.targetEnd > r.targetStart,
			})
		}
	}
	f.mu.RUnlock()

	results := make([]protocol.TargetCheckResult, len(jobs))
	sem := make(chan struct{}, maxConcurrentTargetChecks)
	var wg sync.WaitGroup

	for _, job := range jobs {
		if job.unknownRule {
			results[job.idx] = protocol.TargetCheckResult{
				Rule:   job.name,
				Status: "error",
				OK:     false,
				Error:  "unknown rule",
			}
			continue
		}
		if strings.EqualFold(job.proto, "udp") {
			results[job.idx] = protocol.TargetCheckResult{
				Rule:               job.name,
				Target:             job.targetAddr,
				Status:             "unsupported",
				OK:                 false,
				RangeFirstPortOnly: job.firstOnly,
				Error:              "udp target check unsupported",
			}
			continue
		}

		wg.Add(1)
		go func(j targetJob) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[j.idx] = protocol.TargetCheckResult{
					Rule:               j.name,
					Target:             j.targetAddr,
					Status:             "error",
					OK:                 false,
					RangeFirstPortOnly: j.firstOnly,
					Error:              ctx.Err().Error(),
				}
				return
			}

			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			dialer := &net.Dialer{Timeout: timeout}
			start := time.Now()
			conn, err := dialer.DialContext(dialCtx, "tcp", j.targetAddr)
			elapsedMs := float64(time.Since(start)) / float64(time.Millisecond)
			if err != nil {
				results[j.idx] = protocol.TargetCheckResult{
					Rule:               j.name,
					Target:             j.targetAddr,
					Status:             "error",
					OK:                 false,
					RangeFirstPortOnly: j.firstOnly,
					Error:              err.Error(),
				}
				return
			}
			_ = conn.Close()
			results[j.idx] = protocol.TargetCheckResult{
				Rule:               j.name,
				Target:             j.targetAddr,
				Status:             "ok",
				OK:                 true,
				RTTMs:              elapsedMs,
				RangeFirstPortOnly: j.firstOnly,
			}
		}(job)
	}
	wg.Wait()
	return results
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
	f.mu.RLock()
	r, ok := f.rules[ruleID]
	if !ok {
		f.mu.RUnlock()
		return nil, nil
	}
	if pm, exists := r.portMetrics[listenPort]; exists {
		rm := r.metrics
		f.mu.RUnlock()
		return rm, pm
	}
	f.mu.RUnlock()

	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok = f.rules[ruleID]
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

// HandleStream reads the 6-byte StreamHeader, handles echo probes immediately, or resolves the target,
// dials it, and relays bytes with live atomic byte counting.
// Any PROXY protocol v2 header written by Edge immediately after the 6-byte header passes through untouched.
func (f *Forwarder) HandleStream(ctx context.Context, stream mux.MuxStream) {
	defer func() { _ = stream.Close() }()

	hdr, err := protocol.ReadStreamHeader(stream)
	if err != nil {
		f.logger.Debug("read stream header failed", "err", err)
		return
	}

	// Data-path echo probe from Edge (gotunnel ping): echo 8-byte probe_id and close immediately.
	if hdr.IsEchoProbe() {
		_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
		probeID, err := protocol.ReadEchoID(stream)
		if err != nil {
			f.logger.Debug("read echo probe id failed", "err", err)
			return
		}
		_ = protocol.WriteEchoID(stream, probeID)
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
	txCounters := make([]*atomic.Int64, 0, 3)
	rxCounters := make([]*atomic.Int64, 0, 3)
	txCounters = append(txCounters, &f.TxBytes)
	rxCounters = append(rxCounters, &f.RxBytes)
	if rm != nil {
		rm.activeStreams.Add(1)
		defer rm.activeStreams.Add(-1)
		txCounters = append(txCounters, &rm.txBytes)
		rxCounters = append(rxCounters, &rm.rxBytes)
	}
	if pm != nil {
		pm.activeStreams.Add(1)
		defer pm.activeStreams.Add(-1)
		txCounters = append(txCounters, &pm.txBytes)
		rxCounters = append(rxCounters, &pm.rxBytes)
	}

	// Direction convention: stream->targetConn (a->b) is TX (↑ from end user);
	// targetConn->stream (b->a) is RX (↓ toward end user).
	_, _, _ = relay.RelayWithOptions(ctx, stream, targetConn, relay.RelayOptions{
		BufSize:    f.copyBufSize,
		TXCounters: txCounters,
		RXCounters: rxCounters,
	})
}
