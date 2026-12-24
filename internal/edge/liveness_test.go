package edge

import (
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/mux"
)

type fakeLivenessSession struct {
	closed bool
}

func (f *fakeLivenessSession) OpenStream() (mux.MuxStream, error)   { return nil, nil }
func (f *fakeLivenessSession) AcceptStream() (mux.MuxStream, error) { return nil, nil }
func (f *fakeLivenessSession) NumStreams() int                      { return 0 }
func (f *fakeLivenessSession) IsClosed() bool                       { return f.closed }
func (f *fakeLivenessSession) Close() error                         { f.closed = true; return nil }

func TestSessionPool_TwoStageSuspectAndDeadLiveness(t *testing.T) {
	pool := NewSessionPool()
	pool.SetLivenessThresholds(8*time.Second, 25*time.Second)

	base := time.Now()
	s1 := &fakeLivenessSession{}
	s2 := &fakeLivenessSession{}
	act1 := mux.NewActivityTracker()
	act2 := mux.NewActivityTracker()
	act1.TouchAt(base)
	act2.TouchAt(base)

	ps1 := &PooledSession{ID: "sess-1", Session: s1, Activity: act1, CreatedAt: base}
	ps2 := &PooledSession{ID: "sess-2", Session: s2, Activity: act2, CreatedAt: base}
	pool.Add(ps1)
	pool.Add(ps2)

	// Keep sess-2 fresh while sess-1 goes idle for 10s (past suspect_after=8s, before dead_after=25s).
	tSuspect := base.Add(10 * time.Second)
	act2.TouchAt(tSuspect)

	suspectCount, evicted := pool.EvaluateLiveness(tSuspect)
	if suspectCount != 1 || len(evicted) != 0 {
		t.Fatalf("at +10s: suspectCount=%d evicted=%d, want 1 and 0", suspectCount, len(evicted))
	}
	if !ps1.Suspect.Load() || s1.IsClosed() {
		t.Fatalf("sess-1 should be Suspect and still open (existing streams alive)")
	}

	// New streams must never be assigned to Suspect sess-1.
	for i := 0; i < 10; i++ {
		got, err := pool.AcquireLeastLoaded()
		if err != nil {
			t.Fatalf("AcquireLeastLoaded: %v", err)
		}
		if got.ID != "sess-2" {
			t.Fatalf("AcquireLeastLoaded returned %q, want sess-2 (sess-1 is Suspect)", got.ID)
		}
	}

	// Inbound activity recovers sess-1 from Suspect.
	act1.TouchAt(tSuspect)
	suspectCount, evicted = pool.EvaluateLiveness(tSuspect.Add(time.Second))
	if suspectCount != 0 || len(evicted) != 0 || ps1.Suspect.Load() {
		t.Fatalf("expected sess-1 to recover from Suspect on inbound activity")
	}

	// Advance 26s past sess-1's last inbound activity -> Dead: closed and evicted.
	tDead := tSuspect.Add(26 * time.Second)
	act2.TouchAt(tDead)
	_, evicted = pool.EvaluateLiveness(tDead)
	if len(evicted) != 1 || evicted[0].ID != "sess-1" {
		t.Fatalf("expected sess-1 to be evicted as Dead, got %v", evicted)
	}
	if !s1.IsClosed() {
		t.Fatalf("expected evicted Dead session sess-1 to be closed")
	}
	if pool.Count() != 1 {
		t.Fatalf("expected pool.Count()=1 after evicting sess-1, got %d", pool.Count())
	}
}
