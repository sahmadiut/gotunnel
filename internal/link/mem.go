package link

import (
	"io"
	"net"
	"sync"
	"time"
)

type memDatagram struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   *sync.Once
	local  net.Addr
	remote net.Addr

	mu       sync.Mutex
	deadline time.Time
}

// Pipe returns a pair of in-memory datagram endpoints for tests.
func Pipe() (DatagramIO, DatagramIO) {
	a2b := make(chan []byte, 64)
	b2a := make(chan []byte, 64)
	closed := make(chan struct{})
	once := &sync.Once{}
	a := &memDatagram{in: b2a, out: a2b, closed: closed, once: once, local: staticAddr{"mem", "a"}, remote: staticAddr{"mem", "b"}}
	b := &memDatagram{in: a2b, out: b2a, closed: closed, once: once, local: staticAddr{"mem", "b"}, remote: staticAddr{"mem", "a"}}
	return a, b
}

func (m *memDatagram) Send(p []byte) error {
	cp := append([]byte(nil), p...)
	select {
	case <-m.closed:
		return io.ErrClosedPipe
	case m.out <- cp:
		return nil
	}
}

func (m *memDatagram) Recv() ([]byte, error) {
	m.mu.Lock()
	dl := m.deadline
	m.mu.Unlock()

	var timer <-chan time.Time
	var t *time.Timer
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return nil, timeoutError{}
		}
		t = time.NewTimer(d)
		defer t.Stop()
		timer = t.C
	}

	select {
	case <-m.closed:
		return nil, io.EOF
	case p := <-m.in:
		return p, nil
	case <-timer:
		return nil, timeoutError{}
	}
}

func (m *memDatagram) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *memDatagram) LocalAddr() net.Addr  { return m.local }
func (m *memDatagram) RemoteAddr() net.Addr { return m.remote }

func (m *memDatagram) SetReadDeadline(t time.Time) error {
	m.mu.Lock()
	m.deadline = t
	m.mu.Unlock()
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
