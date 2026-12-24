package mux

import (
	"net"
	"sync/atomic"
	"time"
)

// ActivityTracker records the timestamp (UnixNano) of the most recent inbound traffic
// received on a physical tunnel connection (control or data frames).
type ActivityTracker struct {
	lastInbound atomic.Int64
}

// NewActivityTracker creates an ActivityTracker initialized to the current time.
func NewActivityTracker() *ActivityTracker {
	t := &ActivityTracker{}
	t.Touch()
	return t
}

// Touch updates the last inbound activity timestamp to time.Now().
func (t *ActivityTracker) Touch() {
	t.TouchAt(time.Now())
}

// TouchAt updates the last inbound activity timestamp to ts.
func (t *ActivityTracker) TouchAt(ts time.Time) {
	t.lastInbound.Store(ts.UnixNano())
}

// LastInbound returns the time of the most recent inbound activity.
func (t *ActivityTracker) LastInbound() time.Time {
	ns := t.lastInbound.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// IdleFor returns how long has elapsed since the last inbound activity relative to now.
func (t *ActivityTracker) IdleFor(now time.Time) time.Duration {
	last := t.LastInbound()
	if last.IsZero() {
		return 0
	}
	d := now.Sub(last)
	if d < 0 {
		return 0
	}
	return d
}

// ActivityConn wraps a net.Conn and touches its ActivityTracker whenever inbound bytes are read.
type ActivityConn struct {
	net.Conn
	tracker *ActivityTracker
}

// WrapActivityConn wraps conn with an ActivityTracker that updates on every successful Read.
func WrapActivityConn(conn net.Conn, tracker *ActivityTracker) *ActivityConn {
	if tracker == nil {
		tracker = NewActivityTracker()
	}
	return &ActivityConn{Conn: conn, tracker: tracker}
}

// Read delegates to the underlying net.Conn and records inbound activity whenever n > 0.
func (c *ActivityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.tracker != nil {
		c.tracker.Touch()
	}
	return n, err
}

// Tracker returns the underlying ActivityTracker.
func (c *ActivityConn) Tracker() *ActivityTracker {
	return c.tracker
}

// ActivityProvider is optionally implemented by a MuxSession that tracks inbound activity.
type ActivityProvider interface {
	ActivityTracker() *ActivityTracker
}

type activitySession struct {
	MuxSession
	tracker *ActivityTracker
}

// WithActivity attaches an ActivityTracker to a MuxSession without changing its interface.
func WithActivity(sess MuxSession, tracker *ActivityTracker) MuxSession {
	if sess == nil {
		return nil
	}
	if tracker == nil {
		tracker = NewActivityTracker()
	}
	return &activitySession{MuxSession: sess, tracker: tracker}
}

// ActivityTracker returns the underlying ActivityTracker.
func (a *activitySession) ActivityTracker() *ActivityTracker {
	return a.tracker
}
