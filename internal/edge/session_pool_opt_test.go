package edge

import (
	"testing"

	"github.com/sahmadiut/gotunnel/internal/mux"
)

type stubOpenSession struct{}

func (stubOpenSession) OpenStream() (mux.MuxStream, error)   { return nil, nil }
func (stubOpenSession) AcceptStream() (mux.MuxStream, error) { return nil, nil }
func (stubOpenSession) Close() error                         { return nil }
func (stubOpenSession) IsClosed() bool                       { return false }
func (stubOpenSession) NumStreams() int                      { return 0 }

func TestSessionPool_ThroughputWeightedSchedulingAvoidsBulkSession(t *testing.T) {
	pool := NewSessionPool()

	bulkSess := &PooledSession{ID: "bulk", Session: stubOpenSession{}}
	bulkSess.ActiveStreams.Store(1)
	// Simulate 64 MiB transferred in the current 1s window (+8 stream-equivalent weight => score 9).
	bulkSess.RecordBytes(64 * 1024 * 1024)

	idleInteractive := &PooledSession{ID: "interactive", Session: stubOpenSession{}}
	idleInteractive.ActiveStreams.Store(2) // 2 idle SSH streams => score 2

	pool.Add(bulkSess)
	pool.Add(idleInteractive)

	for i := 0; i < 10; i++ {
		picked, err := pool.AcquireLeastLoaded()
		if err != nil {
			t.Fatalf("AcquireLeastLoaded: %v", err)
		}
		if picked.ID != "interactive" {
			t.Fatalf("expected throughput-weighted scheduler to avoid saturated bulk session, got %q", picked.ID)
		}
	}
}

func TestSessionPool_RoundRobinTieBreaking(t *testing.T) {
	pool := NewSessionPool()
	pool.Add(&PooledSession{ID: "s1", Session: stubOpenSession{}})
	pool.Add(&PooledSession{ID: "s2", Session: stubOpenSession{}})
	pool.Add(&PooledSession{ID: "s3", Session: stubOpenSession{}})

	seen := make(map[string]int)
	for i := 0; i < 9; i++ {
		picked, err := pool.AcquireLeastLoaded()
		if err != nil {
			t.Fatalf("AcquireLeastLoaded: %v", err)
		}
		seen[picked.ID]++
	}
	if len(seen) != 3 {
		t.Fatalf("expected round-robin across all 3 equal-load sessions, got distribution %v", seen)
	}
}
