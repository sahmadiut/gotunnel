package exit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

const (
	defaultBackoffBase         = 200 * time.Millisecond
	defaultBackoffMax          = 10 * time.Second
	defaultBackoffMultiplier   = 1.8
	defaultHealthyReset        = 5 * time.Second
	defaultDialSummaryInterval = 15 * time.Second
	defaultMaxDrainingPerSlot  = 2
	defaultRotationDrainPoll   = 50 * time.Millisecond
)

// ErrNoHealthySessions indicates that Exit currently has no healthy active sessions.
var ErrNoHealthySessions = errors.New("no healthy sessions available in Exit pool")

// NamedSession pairs a stable slot identifier (e.g. "slot-0") with its MuxSession.
type NamedSession struct {
	ID      string
	Session mux.MuxSession
}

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

// LivenessConfig configures two-stage per-session liveness (Suspect and Dead) on Exit.
type LivenessConfig struct {
	SuspectAfter time.Duration
	DeadAfter    time.Duration
}

// RotationConfig configures graceful age-based connection rotation on Exit slots.
// Setting MaxAge <= 0 disables rotation.
type RotationConfig struct {
	MinAge             time.Duration
	MaxAge             time.Duration
	MaxDrainingPerSlot int
}

// PoolManagerStats holds a live snapshot of Exit's managed connection pool.
type PoolManagerStats struct {
	HealthyCount   int
	SuspectCount   int
	DrainingCount  int
	TotalSlots     int
	ReconnectCount uint64
	RotationCount  uint64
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

// PoolManager supervises N independent outbound Exit tunnel slots with Exponential Backoff + Full Jitter,
// staggered startup, two-stage Suspect/Dead liveness, and graceful connection rotation.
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
	slotActivity         []*mux.ActivityTracker
	slotCreatedAt        []time.Time
	slotSuspect          []bool
	drainingPerSlot      []atomic.Int32
	liveness             LivenessConfig
	rotation             RotationConfig
	staggerMin           time.Duration
	staggerMax           time.Duration
	lastError            string
	reconnectCount       atomic.Uint64
	rotationCount        atomic.Uint64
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
		slots:           make([]mux.MuxSession, size),
		slotActivity:    make([]*mux.ActivityTracker, size),
		slotCreatedAt:   make([]time.Time, size),
		slotSuspect:     make([]bool, size),
		drainingPerSlot: make([]atomic.Int32, size),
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

// SetLiveness configures two-stage Suspect/Dead per-session liveness thresholds.
func (pm *PoolManager) SetLiveness(cfg LivenessConfig) {
	pm.mu.Lock()
	pm.liveness = cfg
	pm.mu.Unlock()
}

// SetRotation configures graceful age-based connection rotation.
func (pm *PoolManager) SetRotation(cfg RotationConfig) {
	if cfg.MaxAge > 0 && cfg.MinAge <= 0 {
		cfg.MinAge = cfg.MaxAge / 2
	}
	if cfg.MaxAge > 0 && cfg.MinAge > cfg.MaxAge {
		cfg.MinAge = cfg.MaxAge
	}
	if cfg.MaxDrainingPerSlot <= 0 {
		cfg.MaxDrainingPerSlot = defaultMaxDrainingPerSlot
	}
	pm.mu.Lock()
	pm.rotation = cfg
	pm.mu.Unlock()
}

// SetStagger configures the per-slot startup dial stagger delay for slots 1..N-1 (slot 0 dials immediately).
func (pm *PoolManager) SetStagger(minDelay, maxDelay time.Duration) {
	if minDelay < 0 {
		minDelay = 0
	}
	if maxDelay < minDelay {
		maxDelay = minDelay
	}
	pm.mu.Lock()
	pm.staggerMin = minDelay
	pm.staggerMax = maxDelay
	pm.mu.Unlock()
}

// Start launches all per-slot supervisor goroutines, the rate-limited dial-failure reporter,
// and the liveness monitor.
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

	pm.mu.RLock()
	hasLiveness := pm.liveness.SuspectAfter > 0 || pm.liveness.DeadAfter > 0
	pm.mu.RUnlock()
	if hasLiveness {
		pm.wg.Add(1)
		go func() {
			defer pm.wg.Done()
			pm.runLivenessLoop(stopCtx)
		}()
	}
}

func (pm *PoolManager) healthyCountLocked() int {
	healthy := 0
	for i, s := range pm.slots {
		if s != nil && !s.IsClosed() && !pm.slotSuspect[i] {
			healthy++
		}
	}
	return healthy
}

func (pm *PoolManager) suspectCountLocked() int {
	suspect := 0
	for i, s := range pm.slots {
		if s != nil && !s.IsClosed() && pm.slotSuspect[i] {
			suspect++
		}
	}
	return suspect
}

func (pm *PoolManager) drainingCount() int {
	total := 0
	for i := range pm.drainingPerSlot {
		total += int(pm.drainingPerSlot[i].Load())
	}
	return total
}

func (pm *PoolManager) runLivenessLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			_, evicted := pm.EvaluateLiveness(now)
			for _, slotIdx := range evicted {
				pm.logger.Warn("evicted dead Exit session due to inactivity", "slot", slotIdx)
			}
		}
	}
}

// EvaluateLiveness checks all active slot sessions against SuspectAfter and DeadAfter:
//   - Slots idle >= DeadAfter are closed and evicted so their supervisor reconnects.
//   - Slots idle >= SuspectAfter are marked Suspect (excluded from HealthySessions while
//     keeping existing streams alive).
func (pm *PoolManager) EvaluateLiveness(now time.Time) (suspectCount int, evictedSlots []int) {
	pm.mu.Lock()
	cfg := pm.liveness
	var toClose []mux.MuxSession
	for i, s := range pm.slots {
		if s == nil || s.IsClosed() {
			pm.slotSuspect[i] = false
			continue
		}
		tracker := pm.slotActivity[i]
		if tracker == nil {
			continue
		}
		idle := tracker.IdleFor(now)
		if cfg.DeadAfter > 0 && idle >= cfg.DeadAfter {
			toClose = append(toClose, s)
			pm.slots[i] = nil
			pm.slotActivity[i] = nil
			pm.slotCreatedAt[i] = time.Time{}
			pm.slotSuspect[i] = false
			evictedSlots = append(evictedSlots, i)
			continue
		}
		if cfg.SuspectAfter > 0 && idle >= cfg.SuspectAfter {
			pm.slotSuspect[i] = true
			suspectCount++
		} else {
			pm.slotSuspect[i] = false
		}
	}
	pm.mu.Unlock()

	for _, s := range toClose {
		_ = s.Close()
	}
	return suspectCount, evictedSlots
}

// SlotActivity returns the ActivityTracker for slot idx (or nil if unconnected).
func (pm *PoolManager) SlotActivity(idx int) *mux.ActivityTracker {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if idx < 0 || idx >= len(pm.slotActivity) {
		return nil
	}
	return pm.slotActivity[idx]
}

// IsSlotSuspect reports whether slot idx is currently marked Suspect.
func (pm *PoolManager) IsSlotSuspect(idx int) bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	if idx < 0 || idx >= len(pm.slotSuspect) {
		return false
	}
	return pm.slotSuspect[idx]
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

func (pm *PoolManager) pickRotationAge() time.Duration {
	pm.mu.RLock()
	rot := pm.rotation
	pm.mu.RUnlock()
	if rot.MaxAge <= 0 {
		return 0
	}
	if rot.MinAge >= rot.MaxAge {
		return rot.MaxAge
	}
	return rot.MinAge + time.Duration(rand.Int64N(int64(rot.MaxAge-rot.MinAge)+1))
}

func (pm *PoolManager) pickStaggerDelay(slotIdx int) time.Duration {
	if slotIdx == 0 {
		return 0
	}
	pm.mu.RLock()
	minD, maxD := pm.staggerMin, pm.staggerMax
	pm.mu.RUnlock()
	if maxD <= 0 {
		return 0
	}
	if minD >= maxD {
		return maxD
	}
	return minD + time.Duration(rand.Int64N(int64(maxD-minD)+1))
}

func extractTracker(sess mux.MuxSession) *mux.ActivityTracker {
	if ap, ok := sess.(mux.ActivityProvider); ok {
		if t := ap.ActivityTracker(); t != nil {
			return t
		}
	}
	return mux.NewActivityTracker()
}

func (pm *PoolManager) registerSlotSession(slotIdx int, sess mux.MuxSession) (prevHealthy, currHealthy int) {
	tracker := extractTracker(sess)
	now := time.Now()
	pm.mu.Lock()
	prevHealthy = pm.healthyCountLocked()
	pm.slots[slotIdx] = sess
	pm.slotActivity[slotIdx] = tracker
	pm.slotCreatedAt[slotIdx] = now
	pm.slotSuspect[slotIdx] = false
	currHealthy = pm.healthyCountLocked()
	pm.mu.Unlock()
	return prevHealthy, currHealthy
}

func (pm *PoolManager) drainRotatedSession(ctx context.Context, slotIdx int, oldSess mux.MuxSession, serveDone <-chan struct{}) {
	defer pm.drainingPerSlot[slotIdx].Add(-1)
	defer func() { _ = oldSess.Close() }()

	ticker := time.NewTicker(defaultRotationDrainPoll)
	defer ticker.Stop()

	for {
		if oldSess.IsClosed() || oldSess.NumStreams() == 0 {
			_ = oldSess.Close()
			<-serveDone
			return
		}
		select {
		case <-serveDone:
			return
		case <-ctx.Done():
			_ = oldSess.Close()
			<-serveDone
			return
		case <-ticker.C:
		}
	}
}

func (pm *PoolManager) superviseSlot(ctx context.Context, slotIdx int) {
	role := gtcrypto.RoleData
	if slotIdx == 0 {
		role = gtcrypto.RoleControl
	}

	// Stagger non-primary slots so all N connections do not dial simultaneously on startup.
	if stagger := pm.pickStaggerDelay(slotIdx); stagger > 0 {
		timer := time.NewTimer(stagger)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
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

		prevHealthy, currHealthy := pm.registerSlotSession(slotIdx, sess)
		pm.downWarned.Store(false)
		pm.dialFailuresInWindow.Store(0)
		pm.logSlotConnected(prevHealthy, currHealthy)

		// Serve loop with optional graceful connection rotation.
		for {
			serveDone := make(chan struct{})
			curSess := sess
			go func() {
				defer close(serveDone)
				if pm.serveFn != nil {
					pm.serveFn(ctx, slotIdx, curSess)
				} else {
					<-ctx.Done()
				}
			}()

			rotAge := pm.pickRotationAge()
			var rotTimer *time.Timer
			var rotCh <-chan time.Time
			if rotAge > 0 {
				rotTimer = time.NewTimer(rotAge)
				rotCh = rotTimer.C
			}

			rotated := false
			for !rotated {
				select {
				case <-serveDone:
					if rotTimer != nil {
						rotTimer.Stop()
					}
					goto disconnected
				case <-rotCh:
					if ctx.Err() != nil || pm.draining.Load() {
						<-serveDone
						return
					}
					pm.mu.RLock()
					maxDrain := pm.rotation.MaxDrainingPerSlot
					pm.mu.RUnlock()
					if maxDrain <= 0 {
						maxDrain = defaultMaxDrainingPerSlot
					}
					if int(pm.drainingPerSlot[slotIdx].Load()) >= maxDrain {
						retry := rotAge
						if retry > 10*time.Second {
							retry = 10 * time.Second
						}
						rotTimer.Reset(retry)
						continue
					}

					newSess, dialErr := pm.dialFn(ctx, slotIdx, role)
					if dialErr != nil {
						pm.logger.Debug("exit slot rotation dial failed; keeping current session",
							"slot", slotIdx, "err", dialErr)
						rotTimer.Reset(ComputeBackoff(0, pm.backoff, nil))
						continue
					}

					// Register the fresh session first, then drain the old session cleanly.
					pm.registerSlotSession(slotIdx, newSess)
					pm.rotationCount.Add(1)
					pm.drainingPerSlot[slotIdx].Add(1)
					oldSess := curSess
					oldDone := serveDone
					pm.wg.Add(1)
					go func() {
						defer pm.wg.Done()
						pm.drainRotatedSession(ctx, slotIdx, oldSess, oldDone)
					}()

					pm.logger.Debug("rotated exit pool session gracefully", "slot", slotIdx)
					sess = newSess
					connectedAt = time.Now()
					rotated = true
				}
			}
		}

	disconnected:
		pm.mu.Lock()
		prevHealthy = pm.healthyCountLocked()
		if pm.slots[slotIdx] == sess {
			pm.slots[slotIdx] = nil
			pm.slotActivity[slotIdx] = nil
			pm.slotCreatedAt[slotIdx] = time.Time{}
			pm.slotSuspect[slotIdx] = false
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

// HealthySessions implements SessionProvider, excluding closed and Suspect slots.
func (pm *PoolManager) HealthySessions() []mux.MuxSession {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	out := make([]mux.MuxSession, 0, pm.size)
	for i, s := range pm.slots {
		if s != nil && !s.IsClosed() && !pm.slotSuspect[i] {
			out = append(out, s)
		}
	}
	return out
}

// AcquireLeastLoaded selects the healthy, non-suspect slot with the fewest active streams.
func (pm *PoolManager) AcquireLeastLoaded() (NamedSession, error) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	var best NamedSession
	bestStreams := int(^uint(0) >> 1)
	for i, s := range pm.slots {
		if s == nil || s.IsClosed() || pm.slotSuspect[i] {
			continue
		}
		n := s.NumStreams()
		if n < bestStreams {
			bestStreams = n
			best = NamedSession{ID: fmt.Sprintf("slot-%d", i), Session: s}
		}
	}
	if best.Session == nil {
		return NamedSession{}, ErrNoHealthySessions
	}
	return best, nil
}

// AllNonDrainingSessions returns every open, non-draining active slot session (healthy or suspect).
func (pm *PoolManager) AllNonDrainingSessions() []NamedSession {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	out := make([]NamedSession, 0, pm.size)
	for i, s := range pm.slots {
		if s == nil || s.IsClosed() {
			continue
		}
		out = append(out, NamedSession{
			ID:      fmt.Sprintf("slot-%d", i),
			Session: s,
		})
	}
	return out
}

// SessionSnapshots returns per-session health details for verbose status output.
func (pm *PoolManager) SessionSnapshots(now time.Time) []admin.SessionStatus {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	out := make([]admin.SessionStatus, 0, pm.size)
	for i, s := range pm.slots {
		if s == nil || s.IsClosed() {
			continue
		}
		state := "healthy"
		if pm.slotSuspect[i] {
			state = "suspect"
		}
		var ageSec float64
		if !pm.slotCreatedAt[i].IsZero() {
			ageSec = now.Sub(pm.slotCreatedAt[i]).Seconds()
			if ageSec < 0 {
				ageSec = 0
			}
		}
		var lastSeenMs int64
		if tr := pm.slotActivity[i]; tr != nil {
			lastSeenMs = tr.IdleFor(now).Milliseconds()
		}
		out = append(out, admin.SessionStatus{
			ID:            fmt.Sprintf("slot-%d", i),
			State:         state,
			ActiveStreams: int64(s.NumStreams()),
			AgeSec:        ageSec,
			LastSeenMs:    lastSeenMs,
		})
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

// Stats returns a live snapshot of pool health, suspect/draining counts, total slots, reconnect/rotation counts, and last error.
func (pm *PoolManager) Stats() PoolManagerStats {
	pm.mu.RLock()
	healthy := pm.healthyCountLocked()
	suspect := pm.suspectCountLocked()
	lastErr := pm.lastError
	pm.mu.RUnlock()

	return PoolManagerStats{
		HealthyCount:   healthy,
		SuspectCount:   suspect,
		DrainingCount:  pm.drainingCount(),
		TotalSlots:     pm.size,
		ReconnectCount: pm.reconnectCount.Load(),
		RotationCount:  pm.rotationCount.Load(),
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
			pm.slotActivity[i] = nil
			pm.slotCreatedAt[i] = time.Time{}
			pm.slotSuspect[i] = false
		}
	}
	pm.mu.Unlock()

	for _, s := range all {
		_ = s.Close()
	}
	pm.wg.Wait()
}
