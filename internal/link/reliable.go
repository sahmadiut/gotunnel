package link

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	defaultWindow    = 32
	defaultRTO       = 250 * time.Millisecond
	handshakeTimeout = 8 * time.Second
	maxFramePayload  = 1100
)

type pending struct {
	frame frame
	sent  time.Time
}

// Conn is a reliable, encrypted stream over a datagram underlay.
type Conn struct {
	io     DatagramIO
	key    []byte
	sess   [8]byte
	mtu    int
	dialer bool

	mu            sync.Mutex
	cond          *sync.Cond
	closed        bool
	established   bool
	nextSend      uint32
	sendUna       uint32
	nextRecv      uint32
	unacked       map[uint32]pending
	recvBuf       map[uint32][]byte
	readBuf       []byte
	finRecv       bool
	finSent       bool
	readDeadline  time.Time
	writeDeadline time.Time
	lastErr       error

	closeOnce sync.Once
	done      chan struct{}
}

// ClientHandshake completes the reliable session as the dialer.
func ClientHandshake(io DatagramIO, secret []byte, mtu int, timeout time.Duration) (*Conn, error) {
	key, err := deriveKey(secret)
	if err != nil {
		return nil, err
	}
	sess, err := randomSessionID()
	if err != nil {
		return nil, err
	}
	c := newConn(io, key, sess, mtu, true)
	if timeout <= 0 {
		timeout = handshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	syn := frame{Type: frameSYN, Session: sess, Seq: 0, Ack: 0}
	if err := c.sendRaw(syn); err != nil {
		_ = c.Close()
		return nil, err
	}
	for time.Now().Before(deadline) {
		_ = io.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		pkt, err := io.Recv()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				_ = c.sendRaw(syn)
				continue
			}
			_ = c.Close()
			return nil, err
		}
		fr, err := c.openFrame(pkt)
		if err != nil {
			continue
		}
		if fr.Type == frameSYNACK && fr.Session == sess {
			c.mu.Lock()
			c.established = true
			c.nextSend = 1
			c.sendUna = 1
			c.nextRecv = 1
			c.mu.Unlock()
			_ = io.SetReadDeadline(time.Time{})
			go c.readLoop()
			go c.retransmitLoop()
			return c, nil
		}
	}
	_ = c.Close()
	return nil, errors.New("reliable handshake timed out")
}

// AcceptHandshake completes the reliable session as the listener after a SYN datagram.
func AcceptHandshake(io DatagramIO, secret []byte, synDatagram []byte, mtu int) (*Conn, error) {
	key, err := deriveKey(secret)
	if err != nil {
		return nil, err
	}
	plain, err := open(key, synDatagram)
	if err != nil {
		return nil, err
	}
	syn, err := parseFrame(plain)
	if err != nil {
		return nil, err
	}
	if syn.Type != frameSYN {
		return nil, errors.New("expected SYN frame")
	}
	c := newConn(io, key, syn.Session, mtu, false)
	c.nextSend = 1
	c.sendUna = 1
	c.nextRecv = 1
	c.established = true
	if err := c.sendRaw(frame{Type: frameSYNACK, Session: syn.Session, Seq: 0, Ack: 1}); err != nil {
		_ = c.Close()
		return nil, err
	}
	go c.readLoop()
	go c.retransmitLoop()
	return c, nil
}

func newConn(io DatagramIO, key []byte, sess [8]byte, mtu int, dialer bool) *Conn {
	if mtu <= 0 {
		mtu = 1200
	}
	maxPayload := mtu - nonceSize - aeadOverhead - frameHeaderLen
	if maxPayload < 256 {
		maxPayload = 256
	}
	if maxPayload > maxFramePayload {
		maxPayload = maxFramePayload
	}
	c := &Conn{
		io:      io,
		key:     key,
		sess:    sess,
		mtu:     maxPayload,
		dialer:  dialer,
		unacked: make(map[uint32]pending),
		recvBuf: make(map[uint32][]byte),
		done:    make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *Conn) sendRaw(f frame) error {
	sealed, err := seal(c.key, marshalFrame(f))
	if err != nil {
		return err
	}
	return c.io.Send(sealed)
}

func (c *Conn) openFrame(pkt []byte) (frame, error) {
	plain, err := open(c.key, pkt)
	if err != nil {
		return frame{}, err
	}
	return parseFrame(plain)
}

func (c *Conn) readLoop() {
	for {
		_ = c.io.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		pkt, err := c.io.Recv()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-c.done:
					return
				default:
					continue
				}
			}
			c.fail(err)
			return
		}
		fr, err := c.openFrame(pkt)
		if err != nil || fr.Session != c.sess {
			continue
		}
		c.handleFrame(fr)
	}
}

func (c *Conn) handleFrame(fr frame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.ackLocked(fr.Ack)
	switch fr.Type {
	case frameDATA:
		if fr.Seq >= c.nextRecv {
			if _, exists := c.recvBuf[fr.Seq]; !exists {
				c.recvBuf[fr.Seq] = append([]byte(nil), fr.Payload...)
			}
			for {
				payload, ok := c.recvBuf[c.nextRecv]
				if !ok {
					break
				}
				c.readBuf = append(c.readBuf, payload...)
				delete(c.recvBuf, c.nextRecv)
				c.nextRecv++
			}
		}
		c.cond.Broadcast()
		go c.sendACK()
	case frameFIN:
		c.finRecv = true
		c.cond.Broadcast()
		go c.sendACK()
	case frameACK, framePOLL, frameSYN, frameSYNACK:
		c.cond.Broadcast()
	}
}

func (c *Conn) ackLocked(ack uint32) {
	if ack <= c.sendUna {
		return
	}
	for seq := c.sendUna; seq < ack; seq++ {
		delete(c.unacked, seq)
	}
	c.sendUna = ack
	c.cond.Broadcast()
}

func (c *Conn) sendACK() {
	c.mu.Lock()
	ack := c.nextRecv
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return
	}
	_ = c.sendRaw(frame{Type: frameACK, Session: c.sess, Ack: ack})
}

func (c *Conn) retransmitLoop() {
	ticker := time.NewTicker(defaultRTO)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			c.mu.Lock()
			var resend []frame
			for _, p := range c.unacked {
				if now.Sub(p.sent) >= defaultRTO {
					resend = append(resend, p.frame)
				}
			}
			c.mu.Unlock()
			for _, fr := range resend {
				_ = c.sendRaw(fr)
			}
			c.mu.Lock()
			for seq, p := range c.unacked {
				p.sent = now
				c.unacked[seq] = p
			}
			c.mu.Unlock()
		}
	}
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	if c.lastErr == nil && !c.closed {
		c.lastErr = err
	}
	c.closed = true
	c.cond.Broadcast()
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.done) })
	_ = c.io.Close()
}

// Read implements net.Conn.
func (c *Conn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if len(c.readBuf) > 0 {
			n := copy(p, c.readBuf)
			c.readBuf = c.readBuf[n:]
			return n, nil
		}
		if c.finRecv {
			return 0, io.EOF
		}
		if c.closed {
			if c.lastErr != nil {
				return 0, c.lastErr
			}
			return 0, io.EOF
		}
		if err := c.waitLocked(c.readDeadline); err != nil {
			return 0, err
		}
	}
}

// Write implements net.Conn.
func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		c.mu.Lock()
		for len(c.unacked) >= defaultWindow {
			if c.closed {
				c.mu.Unlock()
				return written, io.ErrClosedPipe
			}
			if err := c.waitLocked(c.writeDeadline); err != nil {
				c.mu.Unlock()
				return written, err
			}
		}
		if c.closed {
			c.mu.Unlock()
			return written, io.ErrClosedPipe
		}
		n := len(p) - written
		if n > c.mtu {
			n = c.mtu
		}
		seq := c.nextSend
		fr := frame{
			Type:    frameDATA,
			Session: c.sess,
			Seq:     seq,
			Ack:     c.nextRecv,
			Payload: append([]byte(nil), p[written:written+n]...),
		}
		c.unacked[seq] = pending{frame: fr, sent: time.Now()}
		c.nextSend++
		c.mu.Unlock()
		if err := c.sendRaw(fr); err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

func (c *Conn) waitLocked(deadline time.Time) error {
	if deadline.IsZero() {
		c.cond.Wait()
		return nil
	}
	for {
		if time.Now().After(deadline) {
			return timeoutError{}
		}
		remain := time.Until(deadline)
		timer := time.AfterFunc(remain, func() {
			c.mu.Lock()
			c.cond.Broadcast()
			c.mu.Unlock()
		})
		c.cond.Wait()
		timer.Stop()
		if !deadline.IsZero() && time.Now().After(deadline) && len(c.readBuf) == 0 {
			return timeoutError{}
		}
		return nil
	}
}

// Close implements net.Conn.
func (c *Conn) Close() error {
	c.mu.Lock()
	if !c.finSent && c.established {
		c.finSent = true
		fr := frame{Type: frameFIN, Session: c.sess, Seq: c.nextSend, Ack: c.nextRecv}
		c.mu.Unlock()
		_ = c.sendRaw(fr)
	} else {
		c.mu.Unlock()
	}
	c.fail(io.EOF)
	return nil
}

func (c *Conn) LocalAddr() net.Addr  { return c.io.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.io.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

// PeekSYN reports whether a sealed datagram is a session SYN for this secret.
func PeekSYN(secret, datagram []byte) (session [8]byte, ok bool) {
	key, err := deriveKey(secret)
	if err != nil {
		return session, false
	}
	plain, err := open(key, datagram)
	if err != nil {
		return session, false
	}
	fr, err := parseFrame(plain)
	if err != nil || fr.Type != frameSYN {
		return session, false
	}
	return fr.Session, true
}

// SessionOf decrypts a datagram and returns its session ID.
func SessionOf(secret, datagram []byte) ([8]byte, bool) {
	var zero [8]byte
	key, err := deriveKey(secret)
	if err != nil {
		return zero, false
	}
	plain, err := open(key, datagram)
	if err != nil {
		return zero, false
	}
	fr, err := parseFrame(plain)
	if err != nil {
		return zero, false
	}
	return fr.Session, true
}
