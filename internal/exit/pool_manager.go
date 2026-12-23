package exit

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

const (
	defaultBackoffBase         = 200 * time.Millisecond
	defaultBackoffMax          = 10 * time.Second
	defaultBackoffMultiplier   = 1.8
	defaultHealthyReset        = 5 * time.Second
	defaultDialSummaryInterval = 15 * time.Second
)

// BackoffConfig configures per-slot Exponential Backoff + Full Jitter reconnect delays.
type BackoffConfig struct {
	BaseDelay    time.Duration
	MaxDelay     time.Duration
	Multiplier   float64
	HealthyReset time.Duration
}

func (c BackoffConfig) withDefaults() BackoffConfig {
	if c.BaseDelay <= 0 {
		c.BaseDelay = defaultBackoffBase
	}
	if c.MaxDelay <= 0 {
		c.MaxDelay = defaultBackoffMax
	}
	if c.Multiplier <= 1.0 {
		c.Multiplier = defaultBackoffMultiplier
	}
	if c.HealthyReset <= 0 {
		c.HealthyReset = defaultHealthyReset
	}
	return c
}

// ComputeBackoff calculates:
//
//	delay = min(MaxDelay, BaseDelay * Multiplier^attempt) * (0.5 + 0.5*randFloat())
//
// where randFloat returns a uniform sample in [0.0, 1.0), yielding jitter strictly in [0.5x, 1.0x].
func ComputeBackoff(attempt int, cfg BackoffConfig, randFloat func() float64) time.Duration {
	cfg = cfg.withDefaults()
	if attempt < 0 {
		attempt = 0
	}
	if randFloat == nil {
		randFloat = rand.Float64
	}

	raw := float64(cfg.BaseDelay) * math.Pow(cfg.Multiplier, float64(attempt))
	capped := float64(cfg.MaxDelay)
	if raw < capped {
		capped = raw
	}

	r := randFloat()
	if r < 0 {
		r = 0
	}
	if r > 1 {
		r = 1
	}
	jitter := 0.5 + 0.5*r
	return time.Duration(capped * jitter)
}

// NextBackoffAttempt applies the Healthy Reset rule: if a session remained alive for at least
// HealthyReset (default 5s), attempt resets to 0; otherwise it increments by 1.
func NextBackoffAttempt(currentAttempt int, sessionDuration time.Duration, healthyReset time.Duration) int {
	if healthyReset <= 0 {
		healthyReset = defaultHealthyReset
	}
	if sessionDuration >= healthyReset {
		return 0
	}
	return currentAttempt + 1
}

// PoolManagerStats holds a live snapshot of Exit's managed connection pool.
type PoolManagerStats struct {
	HealthyCount   int
	TotalSlots     int
	ReconnectCount uint64
	LastError      string
}

// PoolLogMeta supplies display metadata for Exit pool lifecycle logs.
type PoolLogMeta struct {
	ServerAddr          string
	Mux                 string
	TLSEngine           string
	DialSummaryInterval time.Duration
}

// DialSlotFunc establishes one authenticated multiplexed session for a given slot index and role.
type DialSlotFunc func(ctx context.Context, slotIdx int, role byte) (mux.MuxSession, error)

// ServeSessionFunc runs the inbound stream accept loop for a slot's active session until disconnect or ctx cancel.
type ServeSessionFunc func(ctx context.Context, slotIdx int, sess mux.MuxSession)

// PoolManager supervises N independent outbound Exit tunnel slots with Exponential Backoff + Full Jitter.
type PoolManager struct {
	size    int
	prewarm bool
	backoff BackoffConfig
	dialFn  DialSlotFunc
	serveFn ServeSessionFunc
	logger  *slog.Logger
	meta    PoolLogMeta

	mu                   sync.RWMutex
	slots                []mux.MuxSession
	lastError            string
	reconnectCount       atomic.Uint64
	draining             atomic.Bool
	downWarned           atomic.Bool
	dialFailuresInWindow atomic.Uint64

	cancelMu   sync.Mutex
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
}

// NewPoolManager creates a PoolManager for size independent slots.
func NewPoolManager(
	size int,
	prewarm bool,
	backoff BackoffConfig,
	dialFn DialSlotFunc,
	serveFn ServeSessionFunc,
	logger *slog.Logger,
) *PoolManager {
	if size <= 0 {
		size = 1
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &PoolManager{
		size:    size,
		prewarm: prewarm,
		backoff: backoff.withDefaults(),
		dialFn:  dialFn,
		serveFn: serveFn,
		logger:  logger,
		meta: PoolLogMeta{
			DialSummaryInterval: defaultDialSummaryInterval,
		},
		slots: make([]mux.MuxSession, size),
	}
}

// SetLogMeta configures display metadata and dial-failure summary interval for lifecycle logging.
func (pm *PoolManager) SetLogMeta(meta PoolLogMeta) {
	if meta.DialSummaryInterval <= 0 {
		meta.DialSummaryInterval = defaultDialSummaryInterval
	}
	pm.mu.Lock()
	pm.meta = meta
	pm.mu.Unlock()
}

// Start launches all per-slot supervisor goroutines concurrently plus the rate-limited dial-failure reporter.
func (pm *PoolManager) Start(ctx context.Context) {
	stopCtx, stopCancel := context.WithCancel(ctx)
	pm.cancelMu.Lock()
	pm.stopCancel = stopCancel
	pm.cancelMu.Unlock()

	for i := 0; i < pm.size; i++ {
		pm.wg.Add(1)
		go func(slotIdx int) {
			defer pm.wg.Done()
			pm.superviseSlot(stopCtx, slotIdx)
		}(i)
	}

	pm.wg.Add(1)
	go func() {
		defer pm.wg.Done()
		pm.runDialFailureSummary(stopCtx)
	}()
}

func (pm *PoolManager) healthyCountLocked() int {
	healthy := 0
	for _, s := range pm.slots {
		if s != nil && !s.IsClosed() {
			healthy++
		}
	}
	return healthy
}

func (pm *PoolManager) runDialFailureSummary(ctx context.Context) {
	pm.mu.RLock()
	interval := pm.meta.DialSummaryInterval
	pm.mu.RUnlock()
	if interval <= 0 {
		interval = defaultDialSummaryInterval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if pm.draining.Load() {
				continue
			}
			failures := pm.dialFailuresInWindow.Swap(0)
			if failures == 0 {
				continue
			}
			pm.mu.RLock()
			healthy := pm.healthyCountLocked()
			lastErr := pm.lastError
			serverAddr := pm.meta.ServerAddr
			pm.mu.RUnlock()
			if healthy == 0 {
				pm.logger.Warn("still unable to reach Edge; reconnecting",
					"server_addr", serverAddr,
					"healthy", fmt.Sprintf("0/%d", pm.size),
					"failed_attempts", failures,
					"last_err", lastErr,
					"interval", interval.String(),
				)
			}
		}
	}
}

func (pm *PoolManager) logSlotConnected(prev, curr int) {
	pm.mu.RLock()
	meta := pm.meta
	pm.mu.RUnlock()

	healthyStr := fmt.Sprintf("%d/%d", curr, pm.size)
	if prev == 0 && curr > 0 {
		pm.logger.Info("tunnel UP: connected to Edge",
			"server_addr", meta.ServerAddr,
			"healthy", healthyStr,
		)
	}
	if curr == pm.size && prev < pm.size {
		pm.logger.Info("tunnel pool ready",
			"healthy", healthyStr,
			"mux", meta.Mux,
			"tls_engine", meta.TLSEngine,
		)
	}
}

func (pm *PoolManager) logSlotDisconnected(slotIdx, prev, curr int) {
	if pm.draining.Load() {
		return
	}
	healthyStr := fmt.Sprintf("%d/%d", curr, pm.size)
	if prev > 0 && curr == 0 {
		pm.logger.Warn("tunnel DOWN: all sessions disconnected, reconnecting",
			"slot", slotIdx,
			"healthy", healthyStr,
		)
		return
	}
	if curr < prev && curr > 0 {
		pm.logger.Warn("tunnel degraded",
			"slot", slotIdx,
			"healthy", healthyStr,
		)
	}
}

func (pm *PoolManager) superviseSlot(ctx context.Context, slotIdx int) {
	role := gtcrypto.RoleData
	if slotIdx == 0 {
		role = gtcrypto.RoleControl
	}

	attempt := 0
	everConnected := false

	for {
		if ctx.Err() != nil || pm.draining.Load() {
			return
		}

		sess, err := pm.dialFn(ctx, slotIdx, role)
		if err != nil {
			if ctx.Err() != nil || pm.draining.Load() {
				return
			}
			pm.mu.Lock()
			pm.lastError = err.Error()
			healthy := pm.healthyCountLocked()
			serverAddr := pm.meta.ServerAddr
			pm.mu.Unlock()
			pm.reconnectCount.Add(1)

			delay := ComputeBackoff(attempt, pm.backoff, nil)
			if healthy == 0 && pm.downWarned.CompareAndSwap(false, true) {
				pm.logger.Warn("failed to connect to Edge; retrying with backoff",
					"server_addr", serverAddr,
					"err", err,
				)
			} else {
				pm.dialFailuresInWindow.Add(1)
				pm.logger.Debug("exit pool slot dial failed; backing off",
					"slot", slotIdx, "attempt", attempt, "backoff", delay, "err", err)
			}
			attempt++

			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				continue
			}
		}

		if everConnected {
			pm.reconnectCount.Add(1)
		}
		everConnected = true
		connectedAt := time.Now()

		pm.mu.Lock()
		prevHealthy := pm.healthyCountLocked()
		pm.slots[slotIdx] = sess
		currHealthy := pm.healthyCountLocked()
		pm.mu.Unlock()

		pm.downWarned.Store(false)
		pm.dialFailuresInWindow.Store(0)
		pm.logSlotConnected(prevHealthy, currHealthy)

		// Serve inbound streams on this slot until the session dies or ctx cancels.
		if pm.serveFn != nil {
			pm.serveFn(ctx, slotIdx, sess)
		} else {
			<-ctx.Done()
		}

		pm.mu.Lock()
		prevHealthy = pm.healthyCountLocked()
		if pm.slots[slotIdx] == sess {
			pm.slots[slotIdx] = nil
		}
		currHealthy = pm.healthyCountLocked()
		pm.mu.Unlock()
		_ = sess.Close()

		if ctx.Err() != nil || pm.draining.Load() {
			return
		}

		pm.logSlotDisconnected(slotIdx, prevHealthy, currHealthy)

		uptime := time.Since(connectedAt)
		attempt = NextBackoffAttempt(attempt, uptime, pm.backoff.HealthyReset)
		delay := ComputeBackoff(attempt, pm.backoff, nil)
		pm.logger.Debug("exit pool slot disconnected; scheduling reconnect",
			"slot", slotIdx, "uptime", uptime.Round(time.Millisecond), "next_attempt", attempt, "backoff", delay)

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// TargetPoolSize implements SessionProvider.
func (pm *PoolManager) TargetPoolSize() int {
	return pm.size
}

// HealthySessions implements SessionProvider.
func (pm *PoolManager) HealthySessions() []mux.MuxSession {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	out := make([]mux.MuxSession, 0, pm.size)
	for _, s := range pm.slots {
		if s != nil && !s.IsClosed() {
			out = append(out, s)
		}
	}
	return out
}

// SlotSession returns the current session in slot idx (or nil).
func (pm *PoolManager) SlotSession(idx int) mux.MuxSession {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if idx < 0 || idx >= len(pm.slots) {
		return nil
	}
	return pm.slots[idx]
}

// Stats returns a live snapshot of pool health, total slots, reconnect count, and last error.
func (pm *PoolManager) Stats() PoolManagerStats {
	pm.mu.RLock()
	healthy := pm.healthyCountLocked()
	lastErr := pm.lastError
	pm.mu.RUnlock()

	return PoolManagerStats{
		HealthyCount:   healthy,
		TotalSlots:     pm.size,
		ReconnectCount: pm.reconnectCount.Load(),
		LastError:      lastErr,
	}
}

// StopReconnecting prevents disconnected slots from opening new connections (used during graceful Drain).
func (pm *PoolManager) StopReconnecting() {
	pm.draining.Store(true)
}

// Close cancels all slot supervisors, closes all active mux sessions, and waits for all goroutines to exit.
func (pm *PoolManager) Close() {
	pm.draining.Store(true)

	pm.cancelMu.Lock()
	cancel := pm.stopCancel
	pm.stopCancel = nil
	pm.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}

	pm.mu.Lock()
	all := make([]mux.MuxSession, 0, len(pm.slots))
	for i, s := range pm.slots {
		if s != nil {
			all = append(all, s)
			pm.slots[i] = nil
		}
	}
	pm.mu.Unlock()

	for _, s := range all {
		_ = s.Close()
	}
	pm.wg.Wait()
}
