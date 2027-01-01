package link

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Options configures ICMP session setup.
type Options struct {
	Secret       []byte
	MTU          int
	PollInterval time.Duration
	Timeout      time.Duration
}

func (o Options) withDefaults() Options {
	if o.MTU <= 0 {
		o.MTU = 1200
	}
	if o.PollInterval <= 0 {
		o.PollInterval = 20 * time.Millisecond
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	return o
}

// ICMPAvailable reports whether this process can open an ICMP socket.
func ICMPAvailable() error {
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return fmt.Errorf("ICMP sockets require root or CAP_NET_RAW: %w", err)
	}
	return c.Close()
}

type icmpPacketConn struct {
	c *icmp.PacketConn
}

func listenICMPSocket() (*icmpPacketConn, error) {
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("listen ICMP: %w (need root or CAP_NET_RAW)", err)
	}
	return &icmpPacketConn{c: c}, nil
}

func (p *icmpPacketConn) close() error { return p.c.Close() }

func (p *icmpPacketConn) setReadDeadline(t time.Time) error {
	return p.c.SetReadDeadline(t)
}

func stripIPv4Header(b []byte) []byte {
	if len(b) >= 20 && b[0]>>4 == 4 {
		ihl := int(b[0]&0x0f) * 4
		if ihl >= 20 && ihl <= len(b) {
			return b[ihl:]
		}
	}
	return b
}

func (p *icmpPacketConn) readICMP() (*icmp.Message, net.Addr, error) {
	buf := make([]byte, 2048)
	n, peer, err := p.c.ReadFrom(buf)
	if err != nil {
		return nil, nil, err
	}
	payload := stripIPv4Header(buf[:n])
	msg, err := icmp.ParseMessage(1, payload)
	if err != nil {
		return nil, peer, err
	}
	return msg, peer, nil
}

func (p *icmpPacketConn) writeEcho(peer net.Addr, typ icmp.Type, id, seq int, data []byte) error {
	msg := icmp.Message{
		Type: typ,
		Code: 0,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: data},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return err
	}
	_, err = p.c.WriteTo(wb, peer)
	return err
}

func echoBody(msg *icmp.Message) (id, seq int, data []byte, ok bool) {
	if msg == nil {
		return 0, 0, nil, false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		return 0, 0, nil, false
	}
	return echo.ID, echo.Seq, echo.Data, true
}

// DialICMP opens an encrypted reliable stream to host over ICMP echo.
func DialICMP(ctx context.Context, host string, opt Options) (*Conn, error) {
	opt = opt.withDefaults()
	ip, err := ResolveIPv4(host)
	if err != nil {
		return nil, err
	}
	sock, err := listenICMPSocket()
	if err != nil {
		return nil, err
	}
	id, err := randomUint16()
	if err != nil {
		_ = sock.close()
		return nil, err
	}
	dio := newDialICMP(sock, &net.IPAddr{IP: net.ParseIP(ip)}, int(id), opt.PollInterval)
	timeout := opt.Timeout
	if deadline, ok := ctx.Deadline(); ok {
		if remain := time.Until(deadline); remain > 0 && remain < timeout {
			timeout = remain
		}
	}
	conn, err := ClientHandshake(dio, opt.Secret, opt.MTU, timeout)
	if err != nil {
		_ = dio.Close()
		return nil, err
	}
	dio.startPoll(conn)
	return conn, nil
}

type dialICMP struct {
	sock   *icmpPacketConn
	peer   net.Addr
	id     int
	seq    int
	poll   time.Duration
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	echoes map[string]int
}

func newDialICMP(sock *icmpPacketConn, peer net.Addr, id int, poll time.Duration) *dialICMP {
	return &dialICMP{sock: sock, peer: peer, id: id, poll: poll, closed: make(chan struct{}), echoes: make(map[string]int)}
}

func (d *dialICMP) Send(p []byte) error {
	d.mu.Lock()
	d.seq++
	seq := d.seq
	d.echoes[string(p)]++
	if len(d.echoes) > 512 {
		d.echoes = make(map[string]int)
		d.echoes[string(p)] = 1
	}
	d.mu.Unlock()
	select {
	case <-d.closed:
		return io.ErrClosedPipe
	default:
	}
	return d.sock.writeEcho(d.peer, ipv4.ICMPTypeEcho, d.id, seq, p)
}

func (d *dialICMP) Recv() ([]byte, error) {
	for {
		select {
		case <-d.closed:
			return nil, io.EOF
		default:
		}
		msg, _, err := d.sock.readICMP()
		if err != nil {
			return nil, err
		}
		if msg.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		id, _, data, ok := echoBody(msg)
		if !ok || id != d.id || len(data) == 0 {
			continue
		}
		// Linux raw sockets also deliver the kernel's automatic echo reply, which
		// copies the request payload. Drop those so only the peer's userspace reply remains.
		d.mu.Lock()
		if n := d.echoes[string(data)]; n > 0 {
			if n == 1 {
				delete(d.echoes, string(data))
			} else {
				d.echoes[string(data)] = n - 1
			}
			d.mu.Unlock()
			continue
		}
		d.mu.Unlock()
		return append([]byte(nil), data...), nil
	}
}

func (d *dialICMP) Close() error {
	d.once.Do(func() {
		close(d.closed)
		_ = d.sock.close()
	})
	return nil
}

func (d *dialICMP) LocalAddr() net.Addr  { return staticAddr{"icmp", "local"} }
func (d *dialICMP) RemoteAddr() net.Addr { return d.peer }
func (d *dialICMP) SetReadDeadline(t time.Time) error {
	return d.sock.setReadDeadline(t)
}

func (d *dialICMP) startPoll(conn *Conn) {
	go func() {
		ticker := time.NewTicker(d.poll)
		defer ticker.Stop()
		for {
			select {
			case <-d.closed:
				return
			case <-conn.done:
				return
			case <-ticker.C:
				_ = conn.sendRaw(frame{Type: framePOLL, Session: conn.sess})
			}
		}
	}()
}

// ICMPListener accepts encrypted ICMP sessions.
type ICMPListener struct {
	sock    *icmpPacketConn
	secret  []byte
	mtu     int
	accept  chan *Conn
	closed  chan struct{}
	once    sync.Once
	mu      sync.Mutex
	session map[string]*listenSession
}

type listenSession struct {
	ln       *ICMPListener
	peer     net.Addr
	id       int
	seq      int
	inbox    chan []byte
	closed   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	waiting  [][]byte
	haveReq  bool
	deadline time.Time
}

// ListenICMP binds an ICMP listener for encrypted tunnel sessions.
func ListenICMP(secret []byte, mtu int) (*ICMPListener, error) {
	if mtu <= 0 {
		mtu = 1200
	}
	sock, err := listenICMPSocket()
	if err != nil {
		return nil, err
	}
	ln := &ICMPListener{
		sock:    sock,
		secret:  append([]byte(nil), secret...),
		mtu:     mtu,
		accept:  make(chan *Conn, 16),
		closed:  make(chan struct{}),
		session: make(map[string]*listenSession),
	}
	go ln.readLoop()
	return ln, nil
}

func sessionKey(peer net.Addr, id int) string {
	return fmt.Sprintf("%s/%d", peer.String(), id)
}

func (ln *ICMPListener) readLoop() {
	for {
		_ = ln.sock.setReadDeadline(time.Now().Add(time.Second))
		msg, peer, err := ln.sock.readICMP()
		if err != nil {
			select {
			case <-ln.closed:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				if errors.Is(err, os.ErrClosed) || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		if msg.Type != ipv4.ICMPTypeEcho {
			continue
		}
		id, seq, data, ok := echoBody(msg)
		if !ok || len(data) == 0 {
			continue
		}
		sessID, ok := SessionOf(ln.secret, data)
		if !ok {
			continue
		}
		key := sessionKey(peer, id)
		ln.mu.Lock()
		sess := ln.session[key]
		if sess == nil {
			if _, isSYN := PeekSYN(ln.secret, data); !isSYN {
				ln.mu.Unlock()
				continue
			}
			sess = &listenSession{
				ln:     ln,
				peer:   peer,
				id:     id,
				inbox:  make(chan []byte, 64),
				closed: make(chan struct{}),
			}
			ln.session[key] = sess
			ln.mu.Unlock()
			sess.noteRequest(seq)
			go ln.finishAccept(sess, append([]byte(nil), data...), key)
			continue
		}
		ln.mu.Unlock()
		_ = sessID
		sess.noteRequest(seq)
		select {
		case sess.inbox <- append([]byte(nil), data...):
		default:
		}
	}
}

func (ln *ICMPListener) finishAccept(sess *listenSession, syn []byte, key string) {
	conn, err := AcceptHandshake(sess, ln.secret, syn, ln.mtu)
	if err != nil {
		_ = sess.Close()
		ln.mu.Lock()
		delete(ln.session, key)
		ln.mu.Unlock()
		return
	}
	select {
	case ln.accept <- conn:
	case <-ln.closed:
		_ = conn.Close()
	}
}

// Accept waits for the next authenticated ICMP session stream.
func (ln *ICMPListener) Accept() (*Conn, error) {
	select {
	case <-ln.closed:
		return nil, net.ErrClosed
	case c := <-ln.accept:
		return c, nil
	}
}

// Close stops the ICMP listener.
func (ln *ICMPListener) Close() error {
	ln.once.Do(func() {
		close(ln.closed)
		_ = ln.sock.close()
		ln.mu.Lock()
		for _, s := range ln.session {
			_ = s.Close()
		}
		ln.mu.Unlock()
	})
	return nil
}

// Addr returns a dummy ICMP listen address.
func (ln *ICMPListener) Addr() net.Addr {
	return icmpAddr("0.0.0.0")
}

func (s *listenSession) noteRequest(seq int) {
	s.mu.Lock()
	s.seq = seq
	s.haveReq = true
	var flush [][]byte
	if len(s.waiting) > 0 {
		flush = s.waiting
		s.waiting = nil
		s.haveReq = false
	}
	s.mu.Unlock()
	for _, p := range flush {
		_ = s.ln.sock.writeEcho(s.peer, ipv4.ICMPTypeEchoReply, s.id, seq, p)
	}
}

func (s *listenSession) Send(p []byte) error {
	cp := append([]byte(nil), p...)
	s.mu.Lock()
	if s.haveReq {
		seq := s.seq
		s.haveReq = false
		s.mu.Unlock()
		return s.ln.sock.writeEcho(s.peer, ipv4.ICMPTypeEchoReply, s.id, seq, cp)
	}
	s.waiting = append(s.waiting, cp)
	s.mu.Unlock()
	return nil
}

func (s *listenSession) Recv() ([]byte, error) {
	s.mu.Lock()
	dl := s.deadline
	s.mu.Unlock()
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
	case <-s.closed:
		return nil, io.EOF
	case p := <-s.inbox:
		return p, nil
	case <-timer:
		return nil, timeoutError{}
	}
}

func (s *listenSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *listenSession) LocalAddr() net.Addr  { return icmpAddr("0.0.0.0") }
func (s *listenSession) RemoteAddr() net.Addr { return s.peer }
func (s *listenSession) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	return nil
}
