package exit

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

// SessionProvider supplies healthy pooled sessions to ControlClient for initial attach and failover.
type SessionProvider interface {
	HealthySessions() []mux.MuxSession
	TargetPoolSize() int
}

// ControlClient maintains a dedicated Control Stream over one healthy pooled session,
// automatically failing over to another healthy session if the active control session drops.
type ControlClient struct {
	provider             SessionProvider
	forwarder            *Forwarder
	heartbeatInterval    time.Duration
	heartbeatMinInterval time.Duration
	heartbeatMaxInterval time.Duration
	heartbeatTimeout     time.Duration
	logger               *slog.Logger

	mu             sync.RWMutex
	activeSession  mux.MuxSession
	activeWrite    func(byte, any) error
	activeSeq      uint64
	onDrain        func(protocol.DrainPayload)
	smoothedRTTMs  float64
	syncedOnceCh   chan struct{}
	syncedOnce     sync.Once
	heartbeatCount atomic.Uint64
	failoverCount  atomic.Uint64
}

// NewControlClient creates a failover-capable ControlClient.
func NewControlClient(
	provider SessionProvider,
	forwarder *Forwarder,
	heartbeatInterval time.Duration,
	heartbeatTimeout time.Duration,
	logger *slog.Logger,
) *ControlClient {
	if heartbeatInterval <= 0 {
		heartbeatInterval = 2 * time.Second
	}
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = 6 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &ControlClient{
		provider:             provider,
		forwarder:            forwarder,
		heartbeatInterval:    heartbeatInterval,
		heartbeatMinInterval: heartbeatInterval,
		heartbeatMaxInterval: heartbeatInterval,
		heartbeatTimeout:     heartbeatTimeout,
		logger:               logger,
		syncedOnceCh:         make(chan struct{}),
	}
}

// SetHeartbeatRange configures randomized control heartbeat intervals within [min, max].
func (c *ControlClient) SetHeartbeatRange(minInterval, maxInterval time.Duration) {
	if minInterval <= 0 && maxInterval <= 0 {
		return
	}
	if minInterval <= 0 {
		minInterval = maxInterval
	}
	if maxInterval < minInterval {
		maxInterval = minInterval
	}
	c.mu.Lock()
	c.heartbeatMinInterval = minInterval
	c.heartbeatMaxInterval = maxInterval
	c.mu.Unlock()
}

func (c *ControlClient) nextHeartbeatDelay() time.Duration {
	c.mu.RLock()
	minD := c.heartbeatMinInterval
	maxD := c.heartbeatMaxInterval
	fallback := c.heartbeatInterval
	c.mu.RUnlock()
	if minD <= 0 {
		minD = fallback
	}
	if maxD < minD {
		maxD = minD
	}
	if maxD == minD {
		return minD
	}
	return minD + time.Duration(rand.Int64N(int64(maxD-minD)+1))
}

func randomHeartbeatPadding() string {
	// 8..40 random bytes so heartbeat frames do not have a fixed packet length signature.
	n := 8 + rand.IntN(33)
	buf := make([]byte, n)
	_, _ = crand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// SetOnDrain registers an optional callback invoked when Edge sends MsgDrain.
func (c *ControlClient) SetOnDrain(fn func(protocol.DrainPayload)) {
	c.mu.Lock()
	c.onDrain = fn
	c.mu.Unlock()
}

// SendDrain transmits a MsgDrain control frame over the active control stream.
func (c *ControlClient) SendDrain(payload protocol.DrainPayload) error {
	c.mu.RLock()
	wf := c.activeWrite
	c.mu.RUnlock()
	if wf == nil {
		return errors.New("no active control stream")
	}
	return wf(protocol.MsgDrain, payload)
}

// WaitSynced blocks until the first PortSync is applied or ctx cancels.
func (c *ControlClient) WaitSynced(ctx context.Context) error {
	select {
	case <-c.syncedOnceCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ActiveSession returns the MuxSession currently carrying the control stream (or nil).
func (c *ControlClient) ActiveSession() mux.MuxSession {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.activeSession
}

// SmoothedRTTMs returns the exponentially weighted moving average RTT in milliseconds.
func (c *ControlClient) SmoothedRTTMs() float64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.smoothedRTTMs
}

// HeartbeatCount returns the number of HeartbeatAck frames received.
func (c *ControlClient) HeartbeatCount() uint64 {
	return c.heartbeatCount.Load()
}

// FailoverCount returns how many times the control stream was promoted to another session.
func (c *ControlClient) FailoverCount() uint64 {
	return c.failoverCount.Load()
}

// Run maintains the control stream until ctx is cancelled, promoting a new healthy session on failure.
func (c *ControlClient) Run(ctx context.Context) {
	firstAttach := true
	for {
		if ctx.Err() != nil {
			return
		}

		sess := c.pickHealthySession()
		if sess == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}

		stream, err := sess.OpenStream()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
				continue
			}
		}

		c.mu.Lock()
		c.activeSession = sess
		c.mu.Unlock()

		if !firstAttach {
			c.failoverCount.Add(1)
			c.logger.Info("control channel promoted to healthy session")
		}
		firstAttach = false

		c.runControlStream(ctx, stream)

		c.mu.Lock()
		if c.activeSession == sess {
			c.activeSession = nil
		}
		c.mu.Unlock()
	}
}

func (c *ControlClient) pickHealthySession() mux.MuxSession {
	sessions := c.provider.HealthySessions()
	for _, s := range sessions {
		if s != nil && !s.IsClosed() {
			return s
		}
	}
	return nil
}

func (c *ControlClient) runControlStream(ctx context.Context, stream mux.MuxStream) {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer func() { _ = stream.Close() }()

	stop := context.AfterFunc(streamCtx, func() {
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

	var lastAckNano atomic.Int64
	lastAckNano.Store(time.Now().UnixNano())

	// Heartbeat + PoolStats sender goroutine.
	var hbSeq atomic.Uint64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		timer := time.NewTimer(c.nextHeartbeatDelay())
		defer timer.Stop()

		for {
			select {
			case <-streamCtx.Done():
				return
			case <-timer.C:
				if time.Since(time.Unix(0, lastAckNano.Load())) > c.heartbeatTimeout {
					c.logger.Warn("control channel heartbeat timed out; triggering failover")
					cancel()
					return
				}

				seq := hbSeq.Add(1)
				if err := writeFrame(protocol.MsgHeartbeat, protocol.HeartbeatPayload{
					Seq:     seq,
					SentAt:  time.Now().UnixNano(),
					Padding: randomHeartbeatPadding(),
				}); err != nil {
					cancel()
					return
				}

				sessions := c.provider.HealthySessions()
				_ = writeFrame(protocol.MsgPoolStats, protocol.PoolStatsPayload{
					TargetSize:      c.provider.TargetPoolSize(),
					HealthySessions: len(sessions),
					ActiveStreams:   c.forwarder.ActiveStreams.Load(),
					SmoothedRTTMs:   c.SmoothedRTTMs(),
				})
				timer.Reset(c.nextHeartbeatDelay())
			}
		}
	}()

	// Reader loop.
	for {
		msgType, raw, err := protocol.ReadControlFrame(stream)
		if err != nil {
			cancel()
			break
		}

		switch msgType {
		case protocol.MsgPortSync:
			var ps protocol.PortSyncPayload
			if err := json.Unmarshal(raw, &ps); err == nil {
				c.forwarder.UpdateRules(ps.Rules)
				_ = writeFrame(protocol.MsgPortSyncAck, protocol.PortSyncAckPayload{
					Version:   ps.Version,
					RuleCount: len(ps.Rules),
				})
				totalPorts := 0
				for _, r := range ps.Rules {
					if r.ListenEnd >= r.ListenStart {
						totalPorts += int(r.ListenEnd-r.ListenStart) + 1
					} else {
						totalPorts++
					}
				}
				c.logger.Info("synced forward rules from Edge",
					"rule_count", len(ps.Rules),
					"total_ports", totalPorts,
				)
				c.syncedOnce.Do(func() { close(c.syncedOnceCh) })
			}
		case protocol.MsgHeartbeatAck:
			var ack protocol.HeartbeatAckPayload
			if err := json.Unmarshal(raw, &ack); err == nil {
				now := time.Now()
				lastAckNano.Store(now.UnixNano())
				rttMs := float64(now.UnixNano()-ack.SentAt) / float64(time.Millisecond)
				if rttMs < 0 {
					rttMs = 0
				}
				c.mu.Lock()
				if c.smoothedRTTMs == 0 {
					c.smoothedRTTMs = rttMs
				} else {
					c.smoothedRTTMs = 0.8*c.smoothedRTTMs + 0.2*rttMs
				}
				c.mu.Unlock()
				c.heartbeatCount.Add(1)
			}
		case protocol.MsgDrain:
			var drain protocol.DrainPayload
			if err := json.Unmarshal(raw, &drain); err == nil {
				c.logger.Info("received Drain signal from Edge", "grace_ms", drain.GraceMs, "reason", drain.Reason)
				c.mu.RLock()
				fn := c.onDrain
				c.mu.RUnlock()
				if fn != nil {
					fn(drain)
				}
			}
		}
	}

	wg.Wait()
}
