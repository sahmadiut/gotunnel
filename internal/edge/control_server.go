package edge

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

// ControlServer handles the Edge side of the Control Channel (PortSync, Heartbeat, PoolStats, Drain).
type ControlServer struct {
	logger     *slog.Logger
	rules      []protocol.RuleDescriptor
	totalPorts int

	syncVersion atomic.Uint64
	mu          sync.RWMutex
	lastStats   protocol.PoolStatsPayload
	lastSyncAck protocol.PortSyncAckPayload
	onDrain     func(protocol.DrainPayload)
	activeWrite func(byte, any) error
	activeSeq   uint64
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
			ListenStart:     r.ListenStart,
			ListenEnd:       r.ListenEnd,
			TargetHost:      r.TargetHost,
			TargetStart:     r.TargetStart,
			TargetEnd:       r.TargetEnd,
			ProxyProtocolV2: r.ProxyProtocol,
		})
	}
	cs := &ControlServer{
		logger:     logger,
		rules:      descs,
		totalPorts: totalPorts,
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
// and serves Heartbeat / PoolStats / Drain frames until the stream closes or ctx cancels.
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
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.activeSeq == mySeq {
			c.activeWrite = nil
		}
		c.mu.Unlock()
	}()

	// Push PortSync immediately on control stream attach.
	if err := writeFrame(protocol.MsgPortSync, protocol.PortSyncPayload{
		Version: c.syncVersion.Load(),
		Rules:   c.rules,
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
