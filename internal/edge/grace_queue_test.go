package edge

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGraceQueue_ImmediateFlushOnReconnect(t *testing.T) {
	q := NewGraceQueue(16, 4*time.Second)

	var ready atomic.Bool
	dummySess := &PooledSession{ID: "sess-1"}
	acquire := func() (*PooledSession, error) {
		if ready.Load() {
			return dummySess, nil
		}
		return nil, ErrNoHealthySessions
	}

	const waiters = 5
	results := make(chan error, waiters)
	start := time.Now()

	var wg sync.WaitGroup
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ps, err := q.WaitForSession(context.Background(), nil, acquire)
			if err != nil {
				results <- err
				return
			}
			if ps != dummySess {
				results <- errors.New("unexpected session returned")
				return
			}
			results <- nil
		}()
	}

	// Wait until all 5 are parked.
	deadline := time.Now().Add(time.Second)
	for q.CurrentQueued() < waiters && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := q.CurrentQueued(); got != waiters {
		t.Fatalf("expected %d parked waiters, got %d", waiters, got)
	}

	// Simulate Exit reconnect after 50ms.
	time.Sleep(50 * time.Millisecond)
	ready.Store(true)
	q.NotifyPoolReady()

	wg.Wait()
	close(results)
	elapsed := time.Since(start)

	for err := range results {
		if err != nil {
			t.Fatalf("waiter returned error: %v", err)
		}
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("expected immediate flush well before grace_period, took %v", elapsed)
	}
	if q.FlushedTotal.Load() != waiters {
		t.Fatalf("expected FlushedTotal=%d, got %d", waiters, q.FlushedTotal.Load())
	}
	if q.CurrentQueued() != 0 {
		t.Fatalf("expected CurrentQueued=0 after flush, got %d", q.CurrentQueued())
	}
}

func TestGraceQueue_TimeoutExpiry(t *testing.T) {
	q := NewGraceQueue(8, 100*time.Millisecond)
	acquire := func() (*PooledSession, error) { return nil, ErrNoHealthySessions }

	_, err := q.WaitForSession(context.Background(), nil, acquire)
	if !errors.Is(err, ErrGracePeriodExpired) {
		t.Fatalf("expected ErrGracePeriodExpired, got %v", err)
	}
	if q.TimedOutTotal.Load() != 1 {
		t.Fatalf("expected TimedOutTotal=1, got %d", q.TimedOutTotal.Load())
	}
	if q.CurrentQueued() != 0 {
		t.Fatalf("expected CurrentQueued=0, got %d", q.CurrentQueued())
	}
}

func TestGraceQueue_OverflowProtection(t *testing.T) {
	q := NewGraceQueue(3, 2*time.Second)
	acquire := func() (*PooledSession, error) { return nil, ErrNoHealthySessions }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = q.WaitForSession(ctx, nil, acquire)
		}()
	}

	deadline := time.Now().Add(time.Second)
	for q.CurrentQueued() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := q.CurrentQueued(); got != 3 {
		t.Fatalf("expected 3 parked waiters, got %d", got)
	}

	// 4th connection must fail immediately with ErrGraceQueueFull.
	start := time.Now()
	_, err := q.WaitForSession(context.Background(), nil, acquire)
	if !errors.Is(err, ErrGraceQueueFull) {
		t.Fatalf("expected ErrGraceQueueFull for 4th waiter, got %v", err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("expected immediate rejection on overflow, took %v", time.Since(start))
	}
	if q.DroppedTotal.Load() != 1 {
		t.Fatalf("expected DroppedTotal=1, got %d", q.DroppedTotal.Load())
	}

	cancel()
	wg.Wait()
	if q.CurrentQueued() != 0 {
		t.Fatalf("expected CurrentQueued=0 after cancel, got %d", q.CurrentQueued())
	}
}

func TestGraceQueue_ContextCancellationNoLeaks(t *testing.T) {
	q := NewGraceQueue(10, 5*time.Second)
	acquire := func() (*PooledSession, error) { return nil, ErrNoHealthySessions }

	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := q.WaitForSession(ctx, nil, acquire)
			errs <- err
		}()
	}

	deadline := time.Now().Add(time.Second)
	for q.CurrentQueued() < 4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	wg.Wait()
	close(errs)

	for err := range errs {
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	}
	if q.CurrentQueued() != 0 {
		t.Fatalf("expected CurrentQueued=0, got %d", q.CurrentQueued())
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("potential goroutine leak: before=%d after=%d", before, after)
	}
}
