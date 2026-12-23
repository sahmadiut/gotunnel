package exit

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/logging"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
	"github.com/sahmadiut/gotunnel/internal/relay"
	"github.com/sahmadiut/gotunnel/internal/transport"
)

type resolvedTargetRule struct {
	descriptor  protocol.RuleDescriptor
	targetHost  string
	targetStart uint16
	targetEnd   uint16
	dialTimeout time.Duration
}

// Forwarder maintains synced forwarding rules merged with local target_overrides,
// handles inbound data streams from Edge, and dials local/upstream backends.
type Forwarder struct {
	overrides      map[string]config.TargetOverride
	defaultTimeout time.Duration
	copyBufSize    int
	sockOpts       transport.SocketOptions
	logger         *slog.Logger

	mu    sync.RWMutex
	rules map[uint16]resolvedTargetRule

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
		logger: logger,
		rules:  make(map[uint16]resolvedTargetRule),
	}
}

// UpdateRules replaces the synced forwarding rule map, applying any local target_overrides.
func (f *Forwarder) UpdateRules(descs []protocol.RuleDescriptor) {
	next := make(map[uint16]resolvedTargetRule, len(descs))
	for _, d := range descs {
		resolved := resolvedTargetRule{
			descriptor:  d,
			targetHost:  d.TargetHost,
			targetStart: d.TargetStart,
			targetEnd:   d.TargetEnd,
			dialTimeout: f.defaultTimeout,
		}
		if ov, ok := f.overrides[d.Name]; ok {
			applyTargetOverride(&resolved, ov)
		}
		next[d.RuleID] = resolved
	}

	f.mu.Lock()
	f.rules = next
	f.mu.Unlock()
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

// HandleStream reads the 6-byte StreamHeader, resolves the target, dials it, and relays bytes.
// Any PROXY protocol v2 header written by Edge immediately after the 6-byte header passes through untouched.
func (f *Forwarder) HandleStream(ctx context.Context, stream mux.MuxStream) {
	defer func() { _ = stream.Close() }()

	hdr, err := protocol.ReadStreamHeader(stream)
	if err != nil {
		f.logger.Warn("read stream header failed", "err", err)
		return
	}

	targetAddr, dialTimeout, ruleName, err := f.ResolveTarget(hdr)
	if err != nil {
		f.logger.Warn("resolve stream target failed", "rule_id", hdr.RuleID, "offset", hdr.PortOffset, "err", err)
		return
	}

	dialer := transport.NewDialer(dialTimeout, f.sockOpts)
	targetConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		f.logger.Warn("dial target failed", logging.Rule(ruleName), "target", targetAddr, "err", err)
		return
	}
	defer func() { _ = targetConn.Close() }()

	f.ActiveStreams.Add(1)
	defer f.ActiveStreams.Add(-1)

	tx, rx, _ := relay.Relay(ctx, stream, targetConn, f.copyBufSize)
	f.TxBytes.Add(tx)
	f.RxBytes.Add(rx)
}
