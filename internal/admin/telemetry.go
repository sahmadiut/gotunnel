package admin

import (
	"context"
	"math"
	"sync"
	"time"
)

const (
	// DefaultRTTWindowSize is the number of recent control heartbeat outcomes tracked.
	DefaultRTTWindowSize = 60
	// DefaultHealthHoldDuration is the hysteresis hold window for non-DOWN state transitions.
	DefaultHealthHoldDuration = 5 * time.Second
)

type rttEntry struct {
	ok    bool
	rttMs float64
}

// RTTTracker maintains a thread-safe rolling ring buffer of recent heartbeat RTT samples
// and missed-heartbeat timeouts.
type RTTTracker struct {
	mu      sync.Mutex
	entries []rttEntry
	cap     int
	next    int
	count   int
}

// NewRTTTracker creates a rolling RTT tracker retaining the last windowSize outcomes (default 60).
func NewRTTTracker(windowSize int) *RTTTracker {
	if windowSize <= 0 {
		windowSize = DefaultRTTWindowSize
	}
	return &RTTTracker{
		entries: make([]rttEntry, windowSize),
		cap:     windowSize,
	}
}

// RecordSample records a successful RTT measurement in milliseconds.
func (t *RTTTracker) RecordSample(rttMs float64) {
	if rttMs < 0 {
		rttMs = 0
	}
	t.mu.Lock()
	t.entries[t.next] = rttEntry{ok: true, rttMs: rttMs}
	t.next = (t.next + 1) % t.cap
	if t.count < t.cap {
		t.count++
	}
	t.mu.Unlock()
}

// RecordTimeout records a missed/timed-out heartbeat outcome.
func (t *RTTTracker) RecordTimeout() {
	t.mu.Lock()
	t.entries[t.next] = rttEntry{ok: false}
	t.next = (t.next + 1) % t.cap
	if t.count < t.cap {
		t.count++
	}
	t.mu.Unlock()
}

// Snapshot computes last, min, avg, max, jitter (mean abs diff between consecutive successful samples),
// and timeout_pct (missed heartbeat percentage) across the rolling window.
func (t *RTTTracker) Snapshot() LatencyStatus {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.count == 0 {
		return LatencyStatus{}
	}

	start := 0
	if t.count == t.cap {
		start = t.next
	}

	var (
		okCount   int
		timeouts  int
		lastMs    float64
		minMs     = math.MaxFloat64
		maxMs     float64
		sumMs     float64
		prevOK    bool
		prevMs    float64
		jitterSum float64
		jitterCnt int
	)

	for i := 0; i < t.count; i++ {
		e := t.entries[(start+i)%t.cap]
		if !e.ok {
			timeouts++
			prevOK = false
			continue
		}
		okCount++
		lastMs = e.rttMs
		if e.rttMs < minMs {
			minMs = e.rttMs
		}
		if e.rttMs > maxMs {
			maxMs = e.rttMs
		}
		sumMs += e.rttMs
		if prevOK {
			jitterSum += math.Abs(e.rttMs - prevMs)
			jitterCnt++
		}
		prevMs = e.rttMs
		prevOK = true
	}

	st := LatencyStatus{
		Samples:    t.count,
		TimeoutPct: (float64(timeouts) / float64(t.count)) * 100.0,
	}
	if okCount > 0 {
		st.HasSamples = true
		st.RTTLastMs = lastMs
		st.RTTMinMs = minMs
		st.RTTAvgMs = sumMs / float64(okCount)
		st.RTTMaxMs = maxMs
		if jitterCnt > 0 {
			st.JitterMs = jitterSum / float64(jitterCnt)
		}
	}
	return st
}

// RuleByteTotals carries cumulative RX/TX byte counters for one named rule.
type RuleByteTotals struct {
	Name    string
	RXBytes int64
	TXBytes int64
}

// ByteCounterSnapshotFn returns current cumulative byte totals for all rules.
type ByteCounterSnapshotFn func() []RuleByteTotals

// RateSnapshot holds computed live throughput rates (bytes/sec) for totals and per-rule.
type RateSnapshot struct {
	TotalRXBytesPerSec float64
	TotalTXBytesPerSec float64
	PerRule            map[string][2]float64 // ruleName -> {rxBytesPerSec, txBytesPerSec}
}

type prevByteSample struct {
	rx int64
	tx int64
}

// RateSampler periodically samples cumulative RX/TX counters to compute live bytes/sec rates.
type RateSampler struct {
	provider ByteCounterSnapshotFn
	interval time.Duration

	mu        sync.RWMutex
	lastAt    time.Time
	prevTotal prevByteSample
	prevRule  map[string]prevByteSample
	cur       RateSnapshot

	cancel context.CancelFunc
	done   chan struct{}
}

// NewRateSampler creates a 1-second bandwidth sampler for provider.
func NewRateSampler(provider ByteCounterSnapshotFn, interval time.Duration) *RateSampler {
	if interval <= 0 {
		interval = time.Second
	}
	return &RateSampler{
		provider: provider,
		interval: interval,
		prevRule: make(map[string]prevByteSample),
		cur: RateSnapshot{
			PerRule: make(map[string][2]float64),
		},
	}
}

// Start launches the background sampling goroutine.
func (s *RateSampler) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.SampleAt(time.Now())

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.mu.Lock()
	s.cancel = cancel
	s.done = done
	s.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case now := <-ticker.C:
				s.SampleAt(now)
			}
		}
	}()
}

// Stop halts the background sampling goroutine.
func (s *RateSampler) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	done := s.done
	s.cancel = nil
	s.done = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// SampleAt captures one delta sample at timestamp now.
func (s *RateSampler) SampleAt(now time.Time) {
	if s.provider == nil {
		return
	}
	rows := s.provider()
	var totalRX, totalTX int64
	for _, r := range rows {
		totalRX += r.RXBytes
		totalTX += r.TXBytes
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastAt.IsZero() {
		s.lastAt = now
		s.prevTotal = prevByteSample{rx: totalRX, tx: totalTX}
		for _, r := range rows {
			s.prevRule[r.Name] = prevByteSample{rx: r.RXBytes, tx: r.TXBytes}
		}
		return
	}

	dt := now.Sub(s.lastAt).Seconds()
	if dt <= 0 {
		return
	}

	dTotalRX := totalRX - s.prevTotal.rx
	if dTotalRX < 0 {
		dTotalRX = 0
	}
	dTotalTX := totalTX - s.prevTotal.tx
	if dTotalTX < 0 {
		dTotalTX = 0
	}

	nextPerRule := make(map[string][2]float64, len(rows))
	nextPrevRule := make(map[string]prevByteSample, len(rows))
	for _, r := range rows {
		prev := s.prevRule[r.Name]
		drx := r.RXBytes - prev.rx
		if drx < 0 {
			drx = 0
		}
		dtx := r.TXBytes - prev.tx
		if dtx < 0 {
			dtx = 0
		}
		nextPerRule[r.Name] = [2]float64{float64(drx) / dt, float64(dtx) / dt}
		nextPrevRule[r.Name] = prevByteSample{rx: r.RXBytes, tx: r.TXBytes}
	}

	s.lastAt = now
	s.prevTotal = prevByteSample{rx: totalRX, tx: totalTX}
	s.prevRule = nextPrevRule
	s.cur = RateSnapshot{
		TotalRXBytesPerSec: float64(dTotalRX) / dt,
		TotalTXBytesPerSec: float64(dTotalTX) / dt,
		PerRule:            nextPerRule,
	}
}

// Snapshot returns the most recently computed live rates.
func (s *RateSampler) Snapshot() RateSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	perRule := make(map[string][2]float64, len(s.cur.PerRule))
	for k, v := range s.cur.PerRule {
		perRule[k] = v
	}
	return RateSnapshot{
		TotalRXBytesPerSec: s.cur.TotalRXBytesPerSec,
		TotalTXBytesPerSec: s.cur.TotalTXBytesPerSec,
		PerRule:            perRule,
	}
}

// HealthTracker computes the stabilized tunnel health state (UP / DEGRADED / DOWN) with
// hysteresis: transitions to DOWN are immediate; all other state transitions require the
// target state to hold for holdDuration (default 5s).
type HealthTracker struct {
	mu           sync.Mutex
	holdDuration time.Duration
	initialized  bool
	current      string
	pending      string
	pendingSince time.Time
}

// NewHealthTracker creates a HealthTracker with the given hysteresis hold duration (default 5s).
func NewHealthTracker(holdDuration time.Duration) *HealthTracker {
	if holdDuration <= 0 {
		holdDuration = DefaultHealthHoldDuration
	}
	return &HealthTracker{
		holdDuration: holdDuration,
		current:      HealthStateDOWN,
	}
}

// Evaluate computes the raw health state from current pool/control metrics and applies hysteresis.
// Draining sessions are excluded from healthy/suspect counts and do not count against health.
func (h *HealthTracker) Evaluate(now time.Time, healthy, minRequired int, controlActive bool) string {
	raw := computeRawHealth(healthy, minRequired, controlActive)

	h.mu.Lock()
	defer h.mu.Unlock()

	if !h.initialized {
		h.initialized = true
		h.current = raw
		h.pending = ""
		h.pendingSince = time.Time{}
		return h.current
	}

	// Transitions to DOWN are always immediate.
	if raw == HealthStateDOWN {
		h.current = HealthStateDOWN
		h.pending = ""
		h.pendingSince = time.Time{}
		return h.current
	}

	if raw == h.current {
		h.pending = ""
		h.pendingSince = time.Time{}
		return h.current
	}

	if h.pending != raw {
		h.pending = raw
		h.pendingSince = now
		return h.current
	}

	if now.Sub(h.pendingSince) >= h.holdDuration {
		h.current = raw
		h.pending = ""
		h.pendingSince = time.Time{}
	}
	return h.current
}

func computeRawHealth(healthy, minRequired int, controlActive bool) string {
	if healthy <= 0 {
		return HealthStateDOWN
	}
	if minRequired <= 0 {
		minRequired = 1
	}
	if !controlActive || healthy < minRequired {
		return HealthStateDEGRADED
	}
	return HealthStateUP
}
