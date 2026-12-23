package edge

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultGraceQueueMaxPending = 256
	defaultGracePeriod          = 4 * time.Second
)

var (
	// ErrGraceQueueFull is returned immediately when GraceQueue is at max_pending capacity.
	ErrGraceQueueFull = errors.New("grace queue is full")
	// ErrGracePeriodExpired is returned when no healthy session becomes available within grace_period.
	ErrGracePeriodExpired = errors.New("grace period expired while waiting for healthy session")
)

// GraceQueue is an event-driven, zero-polling bounded FIFO queue that parks incoming user sockets
// during brief full-pool outages and wakes all parked waiters immediately on NotifyPoolReady().
type GraceQueue struct {
	maxPending  int
	gracePeriod time.Duration

	mu          sync.Mutex
	poolReadyCh chan struct{}

	currentQueued atomic.Int64
	FlushedTotal  atomic.Uint64
	TimedOutTotal atomic.Uint64
	DroppedTotal  atomic.Uint64
}

// NewGraceQueue constructs a GraceQueue with the given capacity and timeout (applying defaults if <= 0).
func NewGraceQueue(maxPending int, gracePeriod time.Duration) *GraceQueue {
	if maxPending <= 0 {
		maxPending = defaultGraceQueueMaxPending
	}
	if gracePeriod <= 0 {
		gracePeriod = defaultGracePeriod
	}
	return &GraceQueue{
		maxPending:  maxPending,
		gracePeriod: gracePeriod,
		poolReadyCh: make(chan struct{}),
	}
}

// CurrentQueued returns the number of connections currently parked in the GraceQueue.
func (q *GraceQueue) CurrentQueued() int64 {
	return q.currentQueued.Load()
}

// NotifyPoolReady wakes all currently parked waiters immediately by closing and replacing poolReadyCh.
func (q *GraceQueue) NotifyPoolReady() {
	q.mu.Lock()
	close(q.poolReadyCh)
	q.poolReadyCh = make(chan struct{})
	q.mu.Unlock()
}

func (q *GraceQueue) readyChannel() <-chan struct{} {
	q.mu.Lock()
	ch := q.poolReadyCh
	q.mu.Unlock()
	return ch
}

// tryClaimSlot atomically reserves one queue slot up to maxPending.
func (q *GraceQueue) tryClaimSlot() bool {
	for {
		cur := q.currentQueued.Load()
		if int(cur) >= q.maxPending {
			return false
		}
		if q.currentQueued.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// WaitForSession acquires a healthy session immediately if available (zero queue overhead),
// or parks the connection up to grace_period until NotifyPoolReady() wakes it.
func (q *GraceQueue) WaitForSession(
	ctx context.Context,
	_ net.Conn,
	acquire func() (*PooledSession, error),
) (*PooledSession, error) {
	// Fast path: zero queue overhead when pool already has a healthy session.
	if ps, err := acquire(); err == nil {
		return ps, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Bounded capacity check.
	if !q.tryClaimSlot() {
		q.DroppedTotal.Add(1)
		return nil, ErrGraceQueueFull
	}
	defer q.currentQueued.Add(-1)

	timer := time.NewTimer(q.gracePeriod)
	defer timer.Stop()

	for {
		// Capture broadcast channel BEFORE retrying acquire() so no NotifyPoolReady() can be missed.
		readyCh := q.readyChannel()
		if ps, err := acquire(); err == nil {
			q.FlushedTotal.Add(1)
			return ps, nil
		}

		select {
		case <-readyCh:
			// Pool signaled ready; loop immediately to retry acquire().
		case <-timer.C:
			q.TimedOutTotal.Add(1)
			return nil, ErrGracePeriodExpired
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
