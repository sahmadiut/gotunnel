package edge

import (
	"sync/atomic"
	"testing"

	"github.com/sahmadiut/gotunnel/internal/mux"
)

type fakeMuxSession struct {
	closed atomic.Bool
}

func (f *fakeMuxSession) OpenStream() (mux.MuxStream, error)   { return nil, nil }
func (f *fakeMuxSession) AcceptStream() (mux.MuxStream, error) { return nil, nil }
func (f *fakeMuxSession) NumStreams() int                      { return 0 }
func (f *fakeMuxSession) IsClosed() bool                       { return f.closed.Load() }
func (f *fakeMuxSession) Close() error                         { f.closed.Store(true); return nil }

func TestSessionPool_LeastLoadedAndDeadEviction(t *testing.T) {
	pool := NewSessionPool()

	sessions := make([]*PooledSession, 4)
	fakes := make([]*fakeMuxSession, 4)
	for i := 0; i < 4; i++ {
		fakes[i] = &fakeMuxSession{}
		sessions[i] = &PooledSession{
			ID:      string(rune('A' + i)),
			Session: fakes[i],
		}
		pool.Add(sessions[i])
	}

	// Acquire 12 times, incrementing ActiveStreams each time -> should distribute 3 each.
	for i := 0; i < 12; i++ {
		ps, err := pool.AcquireLeastLoaded()
		if err != nil {
			t.Fatalf("AcquireLeastLoaded %d failed: %v", i, err)
		}
		ps.ActiveStreams.Add(1)
	}

	for i, ps := range sessions {
		if got := ps.ActiveStreams.Load(); got != 3 {
			t.Errorf("session %d load = %d, want 3 (balanced)", i, got)
		}
	}

	// Mark session 0 closed and session 1 draining.
	_ = fakes[0].Close()
	sessions[1].Draining.Store(true)
	sessions[2].ActiveStreams.Store(10)
	sessions[3].ActiveStreams.Store(1)

	ps, err := pool.AcquireLeastLoaded()
	if err != nil {
		t.Fatalf("AcquireLeastLoaded after eviction failed: %v", err)
	}
	if ps.ID != sessions[3].ID {
		t.Fatalf("expected least-loaded healthy session %q, got %q", sessions[3].ID, ps.ID)
	}
	if pool.Count() != 3 {
		t.Fatalf("expected dead session 0 evicted (count=3), got %d", pool.Count())
	}
}
