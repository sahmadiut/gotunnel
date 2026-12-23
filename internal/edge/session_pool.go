package edge

import (
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/mux"
)

// ErrNoHealthySessions is returned when no live, non-draining mux session is available.
var ErrNoHealthySessions = errors.New("no healthy tunnel sessions available")

// PooledSession represents one authenticated multiplexed Exit connection registered on Edge.
type PooledSession struct {
	ID            string
	Session       mux.MuxSession
	ActiveStreams atomic.Int64
	Draining      atomic.Bool
	CreatedAt     time.Time
}

// SessionPool maintains all live Exit mux sessions on Edge and routes streams to the least-loaded healthy session.
type SessionPool struct {
	mu       sync.RWMutex
	sessions map[string]*PooledSession
	readyCh  chan struct{}
	onReady  func()
}

// NewSessionPool creates an empty SessionPool.
func NewSessionPool() *SessionPool {
	return &SessionPool{
		sessions: make(map[string]*PooledSession),
		readyCh:  make(chan struct{}, 1),
	}
}

// SetOnReady registers a callback invoked whenever a new healthy session is added to the pool
// (e.g. GraceQueue.NotifyPoolReady).
func (p *SessionPool) SetOnReady(fn func()) {
	p.mu.Lock()
	p.onReady = fn
	p.mu.Unlock()
}

// Add registers a new PooledSession, signals NotifyReady(), and invokes any registered onReady callback.
func (p *SessionPool) Add(ps *PooledSession) {
	if ps == nil {
		return
	}
	if ps.CreatedAt.IsZero() {
		ps.CreatedAt = time.Now()
	}
	p.mu.Lock()
	p.sessions[ps.ID] = ps
	onReady := p.onReady
	p.mu.Unlock()

	select {
	case p.readyCh <- struct{}{}:
	default:
	}
	if onReady != nil {
		onReady()
	}
}

// Remove unregisters a session by ID.
func (p *SessionPool) Remove(id string) {
	p.mu.Lock()
	delete(p.sessions, id)
	p.mu.Unlock()
}

// MarkAllDraining marks every currently registered session as draining so no new streams are routed to them.
func (p *SessionPool) MarkAllDraining() {
	p.mu.RLock()
	for _, ps := range p.sessions {
		ps.Draining.Store(true)
	}
	p.mu.RUnlock()
}

// TotalActiveStreams returns the sum of active streams across all registered sessions.
func (p *SessionPool) TotalActiveStreams() int64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var total int64
	for _, ps := range p.sessions {
		total += ps.ActiveStreams.Load()
	}
	return total
}

// AcquireLeastLoaded returns the healthy, non-draining session with the fewest active streams,
// evicting any closed sessions encountered inline.
func (p *SessionPool) AcquireLeastLoaded() (*PooledSession, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var best *PooledSession
	var bestLoad int64 = math.MaxInt64

	for id, ps := range p.sessions {
		if ps.Session == nil || ps.Session.IsClosed() {
			delete(p.sessions, id)
			continue
		}
		if ps.Draining.Load() {
			continue
		}
		load := ps.ActiveStreams.Load()
		if load < bestLoad {
			best = ps
			bestLoad = load
		}
	}

	if best == nil {
		return nil, ErrNoHealthySessions
	}
	return best, nil
}

// EvictClosed removes all closed sessions and returns the number evicted.
func (p *SessionPool) EvictClosed() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	evicted := 0
	for id, ps := range p.sessions {
		if ps.Session == nil || ps.Session.IsClosed() {
			delete(p.sessions, id)
			evicted++
		}
	}
	return evicted
}

// Count returns the number of currently registered live sessions.
func (p *SessionPool) Count() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	count := 0
	for _, ps := range p.sessions {
		if ps.Session != nil && !ps.Session.IsClosed() {
			count++
		}
	}
	return count
}

// List returns a snapshot of all registered sessions.
func (p *SessionPool) List() []*PooledSession {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*PooledSession, 0, len(p.sessions))
	for _, ps := range p.sessions {
		out = append(out, ps)
	}
	return out
}

// NotifyReady returns a channel that receives a non-blocking signal whenever a session is added.
func (p *SessionPool) NotifyReady() <-chan struct{} {
	return p.readyCh
}

// CloseAll closes and removes all sessions in the pool.
func (p *SessionPool) CloseAll() {
	p.mu.Lock()
	all := make([]*PooledSession, 0, len(p.sessions))
	for _, ps := range p.sessions {
		all = append(all, ps)
	}
	p.sessions = make(map[string]*PooledSession)
	p.mu.Unlock()

	for _, ps := range all {
		if ps.Session != nil {
			_ = ps.Session.Close()
		}
	}
}
