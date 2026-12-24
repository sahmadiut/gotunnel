package edge

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

// ControlServer handles the Edge side of the Control Channel (PortSync, Heartbeat, PoolStats, Drain, TargetCheck).
type ControlServer struct {
	logger     *slog.Logger
	rules      []protocol.RuleDescriptor
	totalPorts int

	syncVersion atomic.Uint64
	probeSeq    atomic.Uint64

	mu                  sync.RWMutex
	lastStats           protocol.PoolStatsPayload
	lastSyncAck         protocol.PortSyncAckPayload
	peerCaps            []string
	synced              bool
	onDrain             func(protocol.DrainPayload)
	activeWrite         func(byte, any) error
	activeSeq           uint64
	pendingTargetChecks map[uint64]chan protocol.TargetCheckAckPayload
}

// NewControlServer creates a ControlServer initialized with the resolved forwarding rules.
func NewControlServer(rules []config.ResolvedForwardRule, logger *slog.Logger) *ControlServer {
	if logger == nil {
		logger = slog.Default()
	}
	descs := make([]protocol.RuleDescriptor, 0, len(rules))
	totalPorts := 0
	for _, r := range rules {
		totalPorts += len(r.ActivePorts)
		descs = append(descs, protocol.RuleDescriptor{
			RuleID:          r.RuleID,
			Name:            r.Name,
			Protocol:        "tcp",
			ListenStart:     r.ListenStart,
			ListenEnd:       r.ListenEnd,
			TargetHost:      r.TargetHost,
			TargetStart:     r.TargetStart,
			TargetEnd:       r.TargetEnd,
			ProxyProtocolV2: r.ProxyProtocol,
		})
	}
	cs := &ControlServer{
		logger:              logger,
		rules:               descs,
		totalPorts:          totalPorts,
		pendingTargetChecks: make(map[uint64]chan protocol.TargetCheckAckPayload),
	}
	cs.syncVersion.Store(1)
	return cs
}

// SetOnDrain registers an optional callback invoked when Exit sends MsgDrain.
func (c *ControlServer) SetOnDrain(fn func(protocol.DrainPayload)) {
	c.mu.Lock()
	c.onDrain = fn
	c.mu.Unlock()
}

// HasActiveControl reports whether a live control stream is currently attached.
func (c *ControlServer) HasActiveControl() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.activeWrite != nil
}

// PeerSupports reports whether the connected Exit peer advertised capName in PortSyncAck.
func (c *ControlServer) PeerSupports(capName string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return protocol.HasCapability(c.peerCaps, capName)
}

// IsSynced reports whether the current or most recent control peer completed PortSyncAck.
func (c *ControlServer) IsSynced() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.synced
}

// SendDrain transmits a MsgDrain control frame over the currently active control stream.
func (c *ControlServer) SendDrain(payload protocol.DrainPayload) error {
	c.mu.RLock()
	wf := c.activeWrite
	c.mu.RUnlock()
	if wf == nil {
		return errors.New("no active control stream")
	}
	return wf(protocol.MsgDrain, payload)
}

// CheckTargets sends a MsgTargetCheck frame carrying rule names only and awaits Exit's TargetCheckAck.
// If the connected Exit peer does not advertise CapTargetCheck, it reports unsupported without dropping the tunnel.
func (c *ControlServer) CheckTargets(ctx context.Context, ruleNames []string, timeout time.Duration) admin.TargetCheckResponse {
	timeout = admin.ClampProbeTimeout(timeout, 2*time.Second)

	c.mu.RLock()
	wf := c.activeWrite
	caps := append([]string(nil), c.peerCaps...)
	synced := c.synced
	c.mu.RUnlock()

	if wf == nil {
		return admin.TargetCheckResponse{Error: "no active control stream"}
	}
	if synced && !protocol.HasCapability(caps, protocol.CapTargetCheck) {
		return admin.TargetCheckResponse{
			Unsupported: true,
			Error:       "peer does not support target checks (older Exit)",
		}
	}

	probeID := c.probeSeq.Add(1)
	ch := make(chan protocol.TargetCheckAckPayload, 1)

	c.mu.Lock()
	c.pendingTargetChecks[probeID] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pendingTargetChecks, probeID)
		c.mu.Unlock()
	}()

	err := wf(protocol.MsgTargetCheck, protocol.TargetCheckPayload{
		ProbeID:   probeID,
		Rules:     ruleNames,
		TimeoutMs: int(timeout.Milliseconds()),
	})
	if err != nil {
		return admin.TargetCheckResponse{Error: err.Error()}
	}

	waitTimer := time.NewTimer(timeout + 500*time.Millisecond)
	defer waitTimer.Stop()

	select {
	case ack := <-ch:
		return admin.TargetCheckResponse{Targets: ack.Results}
	case <-waitTimer.C:
		return admin.TargetCheckResponse{Error: "target check timed out"}
	case <-ctx.Done():
		return admin.TargetCheckResponse{Error: ctx.Err().Error()}
	}
}

// LastPoolStats returns the most recent PoolStatsPayload reported by Exit.
func (c *ControlServer) LastPoolStats() protocol.PoolStatsPayload {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastStats
}

// LastSyncAck returns the most recent PortSyncAckPayload received from Exit.
func (c *ControlServer) LastSyncAck() protocol.PortSyncAckPayload {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastSyncAck
}

// ServeStream attaches a newly accepted Exit control stream, pushes PortSync immediately,
// and serves Heartbeat / PoolStats / Drain / TargetCheckAck frames until the stream closes or ctx cancels.
func (c *ControlServer) ServeStream(ctx context.Context, stream mux.MuxStream) {
	defer func() { _ = stream.Close() }()

	stop := context.AfterFunc(ctx, func() {
		_ = stream.Close()
	})
	defer stop()

	var writeMu sync.Mutex
	writeFrame := func(msgType byte, payload any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteControlFrame(stream, msgType, payload)
	}

	c.mu.Lock()
	c.activeSeq++
	mySeq := c.activeSeq
	c.activeWrite = writeFrame
	c.peerCaps = nil
	c.synced = false
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.activeSeq == mySeq {
			c.activeWrite = nil
			c.peerCaps = nil
			c.synced = false
		}
		c.mu.Unlock()
	}()

	// Push PortSync immediately on control stream attach.
	if err := writeFrame(protocol.MsgPortSync, protocol.PortSyncPayload{
		Version:      c.syncVersion.Load(),
		Rules:        c.rules,
		Capabilities: protocol.DefaultCapabilities(),
	}); err != nil {
		c.logger.Debug("failed to send initial PortSync", "err", err)
		return
	}

	for {
		msgType, raw, err := protocol.ReadControlFrame(stream)
		if err != nil {
			return
		}

		switch msgType {
		case protocol.MsgPortSyncAck:
			var ack protocol.PortSyncAckPayload
			if err := json.Unmarshal(raw, &ack); err == nil {
				c.mu.Lock()
				c.lastSyncAck = ack
				c.peerCaps = append([]string(nil), ack.Capabilities...)
				c.synced = true
				c.mu.Unlock()
				c.logger.Info("synced forward rules to Exit",
					"rule_count", ack.RuleCount,
					"total_ports", c.totalPorts,
				)
			}
		case protocol.MsgHeartbeat:
			var hb protocol.HeartbeatPayload
			if err := json.Unmarshal(raw, &hb); err == nil {
				_ = writeFrame(protocol.MsgHeartbeatAck, protocol.HeartbeatAckPayload{
					Seq:       hb.Seq,
					ProbeID:   hb.ProbeID,
					SentAt:    hb.SentAt,
					RepliedAt: time.Now().UnixNano(),
				})
			}
		case protocol.MsgPoolStats:
			var stats protocol.PoolStatsPayload
			if err := json.Unmarshal(raw, &stats); err == nil {
				c.mu.Lock()
				c.lastStats = stats
				c.mu.Unlock()
			}
		case protocol.MsgTargetCheckAck:
			var ack protocol.TargetCheckAckPayload
			if err := json.Unmarshal(raw, &ack); err == nil {
				c.mu.RLock()
				ch := c.pendingTargetChecks[ack.ProbeID]
				c.mu.RUnlock()
				if ch != nil {
					select {
					case ch <- ack:
					default:
					}
				}
			}
		case protocol.MsgDrain:
			var drain protocol.DrainPayload
			if err := json.Unmarshal(raw, &drain); err == nil {
				c.mu.RLock()
				fn := c.onDrain
				c.mu.RUnlock()
				if fn != nil {
					fn(drain)
				}
			}
		}
	}
}
