package exit

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/mux"
)

type rotatableMockSession struct {
	id        int
	streams   atomic.Int32
	closed    atomic.Bool
	closeCh   chan struct{}
	closeOnce sync.Once
	activity  *mux.ActivityTracker
}

func newRotatableMockSession(id int) *rotatableMockSession {
	return &rotatableMockSession{
		id:       id,
		closeCh:  make(chan struct{}),
		activity: mux.NewActivityTracker(),
	}
}

func (m *rotatableMockSession) OpenStream() (mux.MuxStream, error)   { return nil, io.EOF }
func (m *rotatableMockSession) AcceptStream() (mux.MuxStream, error) { <-m.closeCh; return nil, io.EOF }
func (m *rotatableMockSession) NumStreams() int                      { return int(m.streams.Load()) }
func (m *rotatableMockSession) IsClosed() bool                       { return m.closed.Load() }
func (m *rotatableMockSession) ActivityTracker() *mux.ActivityTracker {
	return m.activity
}
func (m *rotatableMockSession) Close() error {
	m.closeOnce.Do(func() {
		m.closed.Store(true)
		close(m.closeCh)
	})
	return nil
}

func TestPoolManager_GracefulConnectionRotation_ActiveStreamSurvives(t *testing.T) {
	var dialSeq atomic.Int32
	var mu sync.Mutex
	var created []*rotatableMockSession

	dialFn := func(_ context.Context, _ int, _ byte) (mux.MuxSession, error) {
		id := int(dialSeq.Add(1))
		s := newRotatableMockSession(id)
		if id == 1 {
			// Simulate an active long-lived stream on the first session.
			s.streams.Store(1)
		}
		mu.Lock()
		created = append(created, s)
		mu.Unlock()
		return s, nil
	}
	serveFn := func(_ context.Context, _ int, sess mux.MuxSession) {
		_, _ = sess.AcceptStream()
	}

	pm := NewPoolManager(1, true, BackoffConfig{
		BaseDelay:  10 * time.Millisecond,
		MaxDelay:   50 * time.Millisecond,
		Multiplier: 1.5,
	}, dialFn, serveFn, nil)
	pm.SetRotation(RotationConfig{
		MinAge:             80 * time.Millisecond,
		MaxAge:             100 * time.Millisecond,
		MaxDrainingPerSlot: 2,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm.Start(ctx)
	defer pm.Close()

	// Wait until rotation has dialed session #2 and registered it as the active slot session.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if pm.Stats().RotationCount >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if pm.Stats().RotationCount < 1 {
		t.Fatalf("expected at least 1 graceful rotation, got %d", pm.Stats().RotationCount)
	}

	mu.Lock()
	if len(created) < 2 {
		mu.Unlock()
		t.Fatalf("expected >=2 dialed sessions, got %d", len(created))
	}
	first := created[0]
	second := created[1]
	mu.Unlock()

	// Active slot must already point to the replacement session (or newer), while the first
	// session stays open because its active stream is still in flight.
	if pm.SlotSession(0) == first {
		t.Fatalf("expected slot 0 to be swapped to replacement session before draining old one")
	}
	if first.IsClosed() {
		t.Fatalf("expected old session to stay open while its active stream is still running")
	}
	if second.IsClosed() {
		t.Fatalf("expected replacement session to be open")
	}

	// Finish the active stream on the old session; it should now drain and close promptly.
	first.streams.Store(0)
	closeDeadline := time.Now().Add(2 * time.Second)
	for !first.IsClosed() && time.Now().Before(closeDeadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !first.IsClosed() {
		t.Fatalf("expected draining old session to close after its active streams reached 0")
	}
}

func TestPoolManager_TwoStageSuspectAndDeadLiveness(t *testing.T) {
	s1 := newRotatableMockSession(1)
	s2 := newRotatableMockSession(2)
	base := time.Now()
	s1.activity.TouchAt(base)
	s2.activity.TouchAt(base)

	pm := NewPoolManager(2, true, BackoffConfig{}, nil, nil, nil)
	pm.SetLiveness(LivenessConfig{
		SuspectAfter: 8 * time.Second,
		DeadAfter:    25 * time.Second,
	})
	pm.registerSlotSession(0, s1)
	pm.registerSlotSession(1, s2)

	// At +10s: slot 0 idle 10s (Suspect), slot 1 active.
	t10 := base.Add(10 * time.Second)
	s2.activity.TouchAt(t10)
	suspects, evicted := pm.EvaluateLiveness(t10)
	if suspects != 1 || len(evicted) != 0 {
		t.Fatalf("at +10s: suspects=%d evicted=%v, want 1 and empty", suspects, evicted)
	}
	if !pm.IsSlotSuspect(0) || s1.IsClosed() {
		t.Fatalf("slot 0 should be Suspect and still open")
	}
	if got := len(pm.HealthySessions()); got != 1 {
		t.Fatalf("HealthySessions() = %d, want 1 (Suspect slot excluded)", got)
	}

	// At +26s: slot 0 idle 26s (Dead) -> closed and evicted.
	t26 := base.Add(26 * time.Second)
	s2.activity.TouchAt(t26)
	_, evicted = pm.EvaluateLiveness(t26)
	if len(evicted) != 1 || evicted[0] != 0 {
		t.Fatalf("expected slot 0 evicted as Dead, got %v", evicted)
	}
	if !s1.IsClosed() {
		t.Fatalf("expected Dead slot 0 session to be closed")
	}
}
