package exit

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/mux"
)

func TestBackoff_ExponentialJitterAndHealthyReset(t *testing.T) {
	cfg := BackoffConfig{
		BaseDelay:    200 * time.Millisecond,
		MaxDelay:     10 * time.Second,
		Multiplier:   1.8,
		HealthyReset: 5 * time.Second,
	}

	// Deterministic min (r=0.0 -> 0.5x) and max (r=1.0 -> 1.0x) bounds.
	min0 := ComputeBackoff(0, cfg, func() float64 { return 0.0 })
	max0 := ComputeBackoff(0, cfg, func() float64 { return 1.0 })
	if min0 != 100*time.Millisecond || max0 != 200*time.Millisecond {
		t.Fatalf("attempt 0 bounds = [%v, %v], want [100ms, 200ms]", min0, max0)
	}

	// Verify exponential growth on attempt 1 (200ms * 1.8 = 360ms -> [180ms, 360ms]).
	min1 := ComputeBackoff(1, cfg, func() float64 { return 0.0 })
	max1 := ComputeBackoff(1, cfg, func() float64 { return 1.0 })
	if min1 != 180*time.Millisecond || max1 != 360*time.Millisecond {
		t.Fatalf("attempt 1 bounds = [%v, %v], want [180ms, 360ms]", min1, max1)
	}

	// Verify cap at MaxDelay (attempt 20 >> 10s -> [5s, 10s]).
	minCap := ComputeBackoff(20, cfg, func() float64 { return 0.0 })
	maxCap := ComputeBackoff(20, cfg, func() float64 { return 1.0 })
	if minCap != 5*time.Second || maxCap != 10*time.Second {
		t.Fatalf("capped bounds = [%v, %v], want [5s, 10s]", minCap, maxCap)
	}

	// Randomized jitter must always fall within [0.5x, 1.0x].
	for i := 0; i < 100; i++ {
		d := ComputeBackoff(2, cfg, nil) // raw = 200ms * 1.8^2 = 648ms
		if d < 324*time.Millisecond || d > 648*time.Millisecond {
			t.Fatalf("random backoff out of [0.5x, 1.0x]: got %v", d)
		}
	}

	// Healthy reset: >= 5s resets attempt to 0; < 5s increments attempt.
	if next := NextBackoffAttempt(4, 5*time.Second, cfg.HealthyReset); next != 0 {
		t.Fatalf("expected healthy reset to 0 after 5s uptime, got %d", next)
	}
	if next := NextBackoffAttempt(4, 4999*time.Millisecond, cfg.HealthyReset); next != 5 {
		t.Fatalf("expected attempt increment to 5 after <5s uptime, got %d", next)
	}
}

// mockEdgeMuxServer accepts TCP connections, wraps them in smux server sessions,
// and lets tests open echo streams over any live session.
type mockEdgeMuxServer struct {
	mu       sync.Mutex
	ln       net.Listener
	addr     string
	sessions []mux.MuxSession
	wg       sync.WaitGroup
}

func startMockEdgeMuxServer(t *testing.T, addr string) *mockEdgeMuxServer {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen mock edge %s: %v", addr, err)
	}
	m := &mockEdgeMuxServer{
		ln:   ln,
		addr: ln.Addr().String(),
	}
	m.wg.Add(1)
	go m.acceptLoop()
	return m
}

func (m *mockEdgeMuxServer) acceptLoop() {
	defer m.wg.Done()
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		sess, err := mux.NewServer(conn, mux.Config{Engine: mux.EngineSmux})
		if err != nil {
			_ = conn.Close()
			continue
		}
		m.mu.Lock()
		m.sessions = append(m.sessions, sess)
		m.mu.Unlock()
	}
}

func (m *mockEdgeMuxServer) Stop() {
	_ = m.ln.Close()
	m.mu.Lock()
	all := m.sessions
	m.sessions = nil
	m.mu.Unlock()
	for _, s := range all {
		_ = s.Close()
	}
	m.wg.Wait()
}

func (m *mockEdgeMuxServer) Restart(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", m.addr)
	if err != nil {
		t.Fatalf("restart mock edge on %s: %v", m.addr, err)
	}
	m.mu.Lock()
	m.ln = ln
	m.mu.Unlock()
	m.wg.Add(1)
	go m.acceptLoop()
}

func (m *mockEdgeMuxServer) LiveSessions() []mux.MuxSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []mux.MuxSession
	for _, s := range m.sessions {
		if !s.IsClosed() {
			out = append(out, s)
		}
	}
	return out
}

func waitForHealthy(t *testing.T, pm *PoolManager, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pm.Stats().HealthyCount == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d healthy slots, got %+v", want, pm.Stats())
}

func TestPoolManager_PartialFailureIsolationAndFullOutageRecovery(t *testing.T) {
	mockEdge := startMockEdgeMuxServer(t, "127.0.0.1:0")
	t.Cleanup(mockEdge.Stop)

	dialFn := func(ctx context.Context, _ int, _ byte) (mux.MuxSession, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", mockEdge.addr)
		if err != nil {
			return nil, err
		}
		sess, err := mux.NewClient(conn, mux.Config{Engine: mux.EngineSmux})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return sess, nil
	}

	// Serve echo streams on Exit side so we can verify uninterrupted forwarding on healthy slots.
	serveFn := func(ctx context.Context, _ int, sess mux.MuxSession) {
		stop := context.AfterFunc(ctx, func() { _ = sess.Close() })
		defer stop()
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go func(s mux.MuxStream) {
				defer func() { _ = s.Close() }()
				_, _ = io.Copy(s, s)
			}(st)
		}
	}

	pm := NewPoolManager(4, true, BackoffConfig{
		BaseDelay:    30 * time.Millisecond,
		MaxDelay:     200 * time.Millisecond,
		Multiplier:   1.5,
		HealthyReset: 5 * time.Second,
	}, dialFn, serveFn, nil)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		pm.Close()
	})

	pm.Start(ctx)
	waitForHealthy(t, pm, 4, 3*time.Second)

	// 1. Partial failure isolation: kill slots 0 and 1, verify slots 2 and 3 keep forwarding uninterrupted,
	// and slots 0 and 1 automatically reconnect to restore 4/4 healthy.
	s0 := pm.SlotSession(0)
	s1 := pm.SlotSession(1)
	s2 := pm.SlotSession(2)
	s3 := pm.SlotSession(3)
	if s0 == nil || s1 == nil || s2 == nil || s3 == nil {
		t.Fatalf("expected all 4 slots populated")
	}

	_ = s0.Close()
	_ = s1.Close()

	// Healthy slots 2 and 3 remain open immediately after killing 0 and 1.
	if s2.IsClosed() || s3.IsClosed() {
		t.Fatalf("healthy slots 2/3 were unexpectedly closed when slots 0/1 died")
	}

	// Verify active forwarding over a surviving Edge-side session works uninterrupted.
	var echoOK bool
	for _, edgeSess := range mockEdge.LiveSessions() {
		st, err := edgeSess.OpenStream()
		if err != nil {
			continue
		}
		_, _ = st.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(st, buf); err == nil && string(buf) == "ping" {
			echoOK = true
			_ = st.Close()
			break
		}
		_ = st.Close()
	}
	if !echoOK {
		t.Fatalf("expected surviving healthy slots to continue forwarding uninterrupted")
	}

	// Wait for slots 0 and 1 to auto-reconnect and restore 4/4 healthy.
	waitForHealthy(t, pm, 4, 3*time.Second)
	if pm.SlotSession(0) == s0 || pm.SlotSession(1) == s1 {
		t.Fatalf("expected slots 0 and 1 to have fresh reconnected sessions")
	}
	if pm.Stats().ReconnectCount < 2 {
		t.Fatalf("expected ReconnectCount >= 2, got %d", pm.Stats().ReconnectCount)
	}

	// 2. Full outage + recovery: stop Edge listener briefly, confirm 0 healthy, then restart Edge
	// and confirm all 4 slots reconnect automatically without restarting Exit.
	mockEdge.Stop()
	waitForHealthy(t, pm, 0, 3*time.Second)

	time.Sleep(80 * time.Millisecond)
	mockEdge.Restart(t)
	waitForHealthy(t, pm, 4, 5*time.Second)
}
