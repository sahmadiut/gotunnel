package exit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sahmadiut/gotunnel/internal/admin"
	"github.com/sahmadiut/gotunnel/internal/mux"
)

type acceptedSession struct {
	id        string
	session   mux.MuxSession
	createdAt time.Time
}

// AcceptPool tracks inbound tunnel sessions accepted by a direct-topology Exit.
type AcceptPool struct {
	mu       sync.RWMutex
	sessions map[string]acceptedSession
	target   int
	closed   bool
}

// NewAcceptPool creates an empty inbound session pool.
func NewAcceptPool(target int) *AcceptPool {
	if target < 1 {
		target = 1
	}
	return &AcceptPool{
		sessions: make(map[string]acceptedSession),
		target:   target,
	}
}

func (p *AcceptPool) SetLogMeta(PoolLogMeta)                  {}
func (p *AcceptPool) SetLiveness(LivenessConfig)              {}
func (p *AcceptPool) SetRotation(RotationConfig)              {}
func (p *AcceptPool) SetStagger(time.Duration, time.Duration) {}
func (p *AcceptPool) Start(context.Context)                   {}
func (p *AcceptPool) StopReconnecting()                       {}

// Add registers an accepted mux session.
func (p *AcceptPool) Add(id string, sess mux.MuxSession) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = sess.Close()
		return
	}
	p.sessions[id] = acceptedSession{id: id, session: sess, createdAt: time.Now()}
}

// Remove drops a session from the pool.
func (p *AcceptPool) Remove(id string) {
	p.mu.Lock()
	delete(p.sessions, id)
	p.mu.Unlock()
}

// Close closes every accepted session.
func (p *AcceptPool) Close() {
	p.mu.Lock()
	p.closed = true
	sessions := p.sessions
	p.sessions = make(map[string]acceptedSession)
	p.mu.Unlock()
	for _, s := range sessions {
		_ = s.session.Close()
	}
}

// TargetPoolSize implements SessionProvider.
func (p *AcceptPool) TargetPoolSize() int { return p.target }

// HealthySessions implements SessionProvider.
func (p *AcceptPool) HealthySessions() []mux.MuxSession {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]mux.MuxSession, 0, len(p.sessions))
	for _, s := range p.sessions {
		if s.session != nil && !s.session.IsClosed() {
			out = append(out, s.session)
		}
	}
	return out
}

// AcquireLeastLoaded selects a live accepted session with the fewest streams.
func (p *AcceptPool) AcquireLeastLoaded() (NamedSession, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var best NamedSession
	bestStreams := int(^uint(0) >> 1)
	for _, s := range p.sessions {
		if s.session == nil || s.session.IsClosed() {
			continue
		}
		n := s.session.NumStreams()
		if n < bestStreams {
			bestStreams = n
			best = NamedSession{ID: s.id, Session: s.session}
		}
	}
	if best.Session == nil {
		return NamedSession{}, ErrNoHealthySessions
	}
	return best, nil
}

// AllNonDrainingSessions returns every live accepted session.
func (p *AcceptPool) AllNonDrainingSessions() []NamedSession {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]NamedSession, 0, len(p.sessions))
	for _, s := range p.sessions {
		if s.session != nil && !s.session.IsClosed() {
			out = append(out, NamedSession{ID: s.id, Session: s.session})
		}
	}
	return out
}

// SessionSnapshots returns verbose session status rows.
func (p *AcceptPool) SessionSnapshots(now time.Time) []admin.SessionStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]admin.SessionStatus, 0, len(p.sessions))
	for _, s := range p.sessions {
		if s.session == nil || s.session.IsClosed() {
			continue
		}
		out = append(out, admin.SessionStatus{
			ID:            s.id,
			State:         "healthy",
			ActiveStreams: int64(s.session.NumStreams()),
			AgeSec:        now.Sub(s.createdAt).Seconds(),
		})
	}
	return out
}

// Stats returns a live snapshot compatible with PoolManagerStats.
func (p *AcceptPool) Stats() PoolManagerStats {
	healthy := len(p.HealthySessions())
	return PoolManagerStats{
		HealthyCount: healthy,
		TotalSlots:   p.target,
	}
}

func (p *AcceptPool) nextID(seq int) string {
	return fmt.Sprintf("in-%d", seq)
}
