package link

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	DefaultHTTPPath      = "/api/v1/session"
	DefaultHTTPChunkSize = 32 * 1024
	httpsMACSkew         = 120 * time.Second
	httpsPairTimeout     = 15 * time.Second
)

// HTTPSOptions configures the HTTPS/HTTP tunnel underlay used for direct and CDN paths.
type HTTPSOptions struct {
	Secret             []byte
	Path               string
	Host               string
	ChunkSize          int
	TLSConfig          *tls.Config
	InsecureSkipVerify bool
	Fingerprint        string
	Timeout            time.Duration
}

func (o HTTPSOptions) path() string {
	p := strings.TrimSpace(o.Path)
	if p == "" {
		p = DefaultHTTPPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func (o HTTPSOptions) chunkSize() int {
	if o.ChunkSize <= 0 {
		return DefaultHTTPChunkSize
	}
	return o.ChunkSize
}

func (o HTTPSOptions) timeout() time.Duration {
	if o.Timeout <= 0 {
		return 10 * time.Second
	}
	return o.Timeout
}

// HTTPSListener accepts TCP connections, terminates optional TLS, and pairs
// CDN-safe HTTP downlink/uplink requests into net.Conn pipes.
type HTTPSListener struct {
	opts      HTTPSOptions
	tcpLn     net.Listener
	httpLn    *chanListener
	server    *http.Server
	sessions  *httpsHub
	acceptCh  chan net.Conn
	closeCh   chan struct{}
	closeOnce sync.Once
}

// ListenHTTPS binds addr and serves the HTTPS tunnel protocol.
// Incoming TLS and plain HTTP are both accepted so a CDN can use Full or Flexible origin SSL.
func ListenHTTPS(addr string, opts HTTPSOptions) (*HTTPSListener, error) {
	if len(opts.Secret) == 0 {
		return nil, errors.New("https transport secret must not be empty")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen https tunnel %s: %w", addr, err)
	}
	return ServeHTTPS(ln, opts)
}

// ServeHTTPS serves the HTTPS tunnel protocol on an existing listener.
func ServeHTTPS(ln net.Listener, opts HTTPSOptions) (*HTTPSListener, error) {
	if ln == nil {
		return nil, errors.New("https listener must not be nil")
	}
	if len(opts.Secret) == 0 {
		return nil, errors.New("https transport secret must not be empty")
	}
	h := &HTTPSListener{
		opts:     opts,
		tcpLn:    ln,
		httpLn:   newChanListener(ln.Addr()),
		sessions: newHTTPSHub(opts),
		acceptCh: make(chan net.Conn, 16),
		closeCh:  make(chan struct{}),
	}
	mux := http.NewServeMux()
	base := opts.path()
	mux.HandleFunc(base+"/down", h.handleDown)
	mux.HandleFunc(base+"/up", h.handleUp)
	mux.HandleFunc("/", h.handleDecoy)
	h.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go h.acceptLoop()
	go func() {
		_ = h.server.Serve(h.httpLn)
	}()
	return h, nil
}

func (h *HTTPSListener) acceptLoop() {
	for {
		raw, err := h.tcpLn.Accept()
		if err != nil {
			_ = h.httpLn.Close()
			return
		}
		go h.enqueue(raw)
	}
}

func (h *HTTPSListener) enqueue(raw net.Conn) {
	conn, err := wrapHTTPSOrigin(raw, h.opts.TLSConfig)
	if err != nil {
		_ = raw.Close()
		return
	}
	if err := h.httpLn.Put(conn); err != nil {
		_ = conn.Close()
	}
}

func wrapHTTPSOrigin(raw net.Conn, tlsCfg *tls.Config) (net.Conn, error) {
	_ = raw.SetReadDeadline(time.Now().Add(8 * time.Second))
	var first [1]byte
	n, err := raw.Read(first[:])
	_ = raw.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	peeked := &prefixConn{Conn: raw, prefix: first[:n]}
	if n == 1 && first[0] == 0x16 && tlsCfg != nil {
		return tls.Server(peeked, tlsCfg), nil
	}
	return peeked, nil
}

// Accept returns the next paired HTTPS tunnel stream.
func (h *HTTPSListener) Accept() (net.Conn, error) {
	select {
	case <-h.closeCh:
		return nil, net.ErrClosed
	case c, ok := <-h.acceptCh:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	}
}

// Addr returns the bound TCP address.
func (h *HTTPSListener) Addr() net.Addr {
	if h == nil || h.tcpLn == nil {
		return staticAddr{network: "tcp", addr: ""}
	}
	return h.tcpLn.Addr()
}

// Close stops the HTTPS tunnel listener.
func (h *HTTPSListener) Close() error {
	if h == nil {
		return nil
	}
	var err error
	h.closeOnce.Do(func() {
		close(h.closeCh)
		if h.server != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = h.server.Shutdown(ctx)
			cancel()
		}
		if h.httpLn != nil {
			_ = h.httpLn.Close()
		}
		if h.tcpLn != nil {
			err = h.tcpLn.Close()
		}
		h.sessions.closeAll()
	})
	return err
}

func (h *HTTPSListener) handleDecoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "<!doctype html><title>OK</title><p>OK</p>")
}

func (h *HTTPSListener) handleDown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	sid, ok := verifyHTTPSAuth(h.opts.Secret, r, "down", "")
	if !ok {
		http.NotFound(w, r)
		return
	}
	sess, err := h.sessions.getOrCreate(sid)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}
	sess.markDown()
	h.publish(sess)

	buf := make([]byte, 32*1024)
	for {
		n, readErr := sess.downR.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				sess.close()
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			sess.close()
			return
		}
	}
}

func (h *HTTPSListener) handleUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	seq := strings.TrimSpace(r.URL.Query().Get("seq"))
	sid, ok := verifyHTTPSAuth(h.opts.Secret, r, "up", seq)
	if !ok {
		http.NotFound(w, r)
		return
	}
	n, err := strconv.ParseUint(seq, 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sess, err := h.sessions.getOrCreate(sid)
	if err != nil {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(h.opts.chunkSize())+1))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if len(body) > h.opts.chunkSize() {
		http.Error(w, "chunk too large", http.StatusRequestEntityTooLarge)
		return
	}
	if err := sess.pushUp(n, body); err != nil {
		http.Error(w, "sequence", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *HTTPSListener) publish(sess *httpsSession) {
	if !sess.markPublished() {
		return
	}
	conn := sess.serverConn()
	select {
	case h.acceptCh <- conn:
	case <-h.closeCh:
		_ = conn.Close()
	case <-time.After(httpsPairTimeout):
		_ = conn.Close()
	}
}

// DialHTTPS opens a CDN-safe HTTPS tunnel stream to addr (host:port).
func DialHTTPS(ctx context.Context, addr string, opts HTTPSOptions) (net.Conn, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("https dial address must not be empty")
	}
	if len(opts.Secret) == 0 {
		return nil, errors.New("https transport secret must not be empty")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "443"
		addr = net.JoinHostPort(host, port)
	}
	httpHost := strings.TrimSpace(opts.Host)
	if httpHost == "" {
		httpHost = host
	}

	sidBytes := make([]byte, 16)
	if _, err := rand.Read(sidBytes); err != nil {
		return nil, err
	}
	sid := hex.EncodeToString(sidBytes)
	client := newHTTPSHTTPClient(addr, httpHost, opts)

	downURL := httpsURL(httpHost, port, opts.path()+"/down", sid, opts.Secret, "down", "")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downURL, nil)
	if err != nil {
		return nil, err
	}
	req.Host = httpHost
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("https downlink: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("https downlink status %d", resp.StatusCode)
	}

	return &httpsClientConn{
		addr:     addr,
		host:     httpHost,
		port:     port,
		sid:      sid,
		opts:     opts,
		client:   client,
		down:     resp.Body,
		chunk:    opts.chunkSize(),
		closedCh: make(chan struct{}),
	}, nil
}

func newHTTPSHTTPClient(dialAddr, serverName string, opts HTTPSOptions) *http.Client {
	timeout := opts.timeout()
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
		MaxIdleConns:        8,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: timeout,
		DialContext: (&net.Dialer{
			Timeout: timeout,
		}).DialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialOuterHTTPS(ctx, addr, serverName, opts)
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   0,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func dialOuterHTTPS(ctx context.Context, addr, serverName string, opts HTTPSOptions) (net.Conn, error) {
	timeout := opts.timeout()
	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	fp := strings.ToLower(strings.TrimSpace(opts.Fingerprint))
	if fp == "" {
		fp = "chrome"
	}
	helloID := utls.HelloChrome_Auto
	switch fp {
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	case "safari":
		helloID = utls.HelloSafari_Auto
	}
	uConn := utls.UClient(raw, &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: opts.InsecureSkipVerify,
		MinVersion:         utls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
	}, helloID)
	if err := uConn.HandshakeContext(hsCtx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("outer https handshake: %w", err)
	}
	return uConn, nil
}

func httpsURL(host, port, path, sid string, secret []byte, dir, seq string) string {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := httpsMAC(secret, sid, ts, dir, seq)
	q := url.Values{}
	q.Set("sid", sid)
	q.Set("ts", ts)
	q.Set("mac", mac)
	if seq != "" {
		q.Set("seq", seq)
	}
	return "https://" + net.JoinHostPort(host, port) + path + "?" + q.Encode()
}

func verifyHTTPSAuth(secret []byte, r *http.Request, dir, seq string) (string, bool) {
	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	ts := strings.TrimSpace(r.URL.Query().Get("ts"))
	mac := strings.TrimSpace(r.URL.Query().Get("mac"))
	if sid == "" || ts == "" || mac == "" {
		return "", false
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return "", false
	}
	delta := time.Since(time.Unix(unix, 0))
	if delta < 0 {
		delta = -delta
	}
	if delta > httpsMACSkew {
		return "", false
	}
	want := httpsMAC(secret, sid, ts, dir, seq)
	if !hmac.Equal([]byte(want), []byte(mac)) {
		return "", false
	}
	return sid, true
}

func httpsMAC(secret []byte, sid, ts, dir, seq string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, sid+"\n"+ts+"\n"+dir+"\n"+seq)
	return hex.EncodeToString(mac.Sum(nil))
}

type httpsHub struct {
	opts     HTTPSOptions
	mu       sync.Mutex
	sessions map[string]*httpsSession
}

func newHTTPSHub(opts HTTPSOptions) *httpsHub {
	return &httpsHub{opts: opts, sessions: make(map[string]*httpsSession)}
}

func (h *httpsHub) getOrCreate(sid string) (*httpsSession, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sess, ok := h.sessions[sid]; ok {
		return sess, nil
	}
	if len(h.sessions) > 4096 {
		return nil, errors.New("too many https sessions")
	}
	sess := newHTTPSSession(sid)
	h.sessions[sid] = sess
	return sess, nil
}

func (h *httpsHub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sess := range h.sessions {
		sess.close()
	}
	h.sessions = map[string]*httpsSession{}
}

type httpsSession struct {
	sid       string
	downR     *io.PipeReader
	downW     *io.PipeWriter
	upR       *io.PipeReader
	upW       *io.PipeWriter
	mu        sync.Mutex
	nextSeq   uint64
	pending   map[uint64][]byte
	downOnce  sync.Once
	downReady chan struct{}
	pubOnce   sync.Once
	published bool
	closeOnce sync.Once
}

func newHTTPSSession(sid string) *httpsSession {
	downR, downW := io.Pipe()
	upR, upW := io.Pipe()
	return &httpsSession{
		sid:       sid,
		downR:     downR,
		downW:     downW,
		upR:       upR,
		upW:       upW,
		pending:   make(map[uint64][]byte),
		downReady: make(chan struct{}),
	}
}

func (s *httpsSession) markDown() {
	s.downOnce.Do(func() { close(s.downReady) })
}

func (s *httpsSession) markPublished() bool {
	first := false
	s.pubOnce.Do(func() {
		s.published = true
		first = true
	})
	return first
}

func (s *httpsSession) pushUp(seq uint64, body []byte) error {
	s.mu.Lock()
	if seq < s.nextSeq {
		s.mu.Unlock()
		return nil
	}
	if seq > s.nextSeq {
		if _, exists := s.pending[seq]; !exists {
			cp := make([]byte, len(body))
			copy(cp, body)
			s.pending[seq] = cp
		}
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	if _, err := s.upW.Write(body); err != nil {
		return err
	}

	s.mu.Lock()
	s.nextSeq++
	for {
		next, ok := s.pending[s.nextSeq]
		if !ok {
			break
		}
		delete(s.pending, s.nextSeq)
		s.mu.Unlock()
		if _, err := s.upW.Write(next); err != nil {
			return err
		}
		s.mu.Lock()
		s.nextSeq++
	}
	s.mu.Unlock()
	return nil
}

func (s *httpsSession) serverConn() net.Conn {
	return &httpsServerConn{sess: s}
}

func (s *httpsSession) close() {
	s.closeOnce.Do(func() {
		_ = s.downW.Close()
		_ = s.downR.Close()
		_ = s.upW.Close()
		_ = s.upR.Close()
	})
}

type httpsServerConn struct {
	sess *httpsSession
}

func (c *httpsServerConn) Read(p []byte) (int, error)  { return c.sess.upR.Read(p) }
func (c *httpsServerConn) Write(p []byte) (int, error) { return c.sess.downW.Write(p) }
func (c *httpsServerConn) Close() error {
	c.sess.close()
	return nil
}
func (c *httpsServerConn) LocalAddr() net.Addr {
	return staticAddr{network: "https", addr: "local"}
}
func (c *httpsServerConn) RemoteAddr() net.Addr {
	return staticAddr{network: "https", addr: c.sess.sid}
}
func (c *httpsServerConn) SetDeadline(time.Time) error      { return nil }
func (c *httpsServerConn) SetReadDeadline(time.Time) error  { return nil }
func (c *httpsServerConn) SetWriteDeadline(time.Time) error { return nil }

type httpsClientConn struct {
	addr      string
	host      string
	port      string
	sid       string
	opts      HTTPSOptions
	client    *http.Client
	down      io.ReadCloser
	chunk     int
	seq       uint64
	wmu       sync.Mutex
	closeOnce sync.Once
	closedCh  chan struct{}
}

func (c *httpsClientConn) Read(p []byte) (int, error) { return c.down.Read(p) }

func (c *httpsClientConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		n := c.chunk
		if n > len(p) {
			n = len(p)
		}
		if err := c.postChunk(p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
		c.seq++
	}
	return written, nil
}

func (c *httpsClientConn) postChunk(body []byte) error {
	seq := strconv.FormatUint(c.seq, 10)
	u := httpsURL(c.host, c.port, c.opts.path()+"/up", c.sid, c.opts.Secret, "up", seq)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Host = c.host
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	req.ContentLength = int64(len(body))
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("https uplink: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("https uplink status %d", resp.StatusCode)
	}
	return nil
}

func (c *httpsClientConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
		if c.down != nil {
			_ = c.down.Close()
		}
		if c.client != nil {
			c.client.CloseIdleConnections()
		}
	})
	return nil
}
func (c *httpsClientConn) LocalAddr() net.Addr {
	return staticAddr{network: "https", addr: "client"}
}
func (c *httpsClientConn) RemoteAddr() net.Addr {
	return staticAddr{network: "https", addr: c.addr}
}
func (c *httpsClientConn) SetDeadline(time.Time) error      { return nil }
func (c *httpsClientConn) SetReadDeadline(time.Time) error  { return nil }
func (c *httpsClientConn) SetWriteDeadline(time.Time) error { return nil }

type prefixConn struct {
	net.Conn
	prefix []byte
	off    int
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if c.off < len(c.prefix) {
		n := copy(b, c.prefix[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(b)
}

type chanListener struct {
	addr    net.Addr
	ch      chan net.Conn
	closeCh chan struct{}
	once    sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:    addr,
		ch:      make(chan net.Conn),
		closeCh: make(chan struct{}),
	}
}

func (l *chanListener) Put(c net.Conn) error {
	select {
	case <-l.closeCh:
		return net.ErrClosed
	case l.ch <- c:
		return nil
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.closeCh:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closeCh) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// HTTPSOriginTLSConfig builds a TLS 1.2+ origin config from existing certificates.
func HTTPSOriginTLSConfig(certs []tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: certs,
		NextProtos:   []string{"http/1.1"},
	}
}

// ProbeHTTPS checks whether an HTTPS HTTP response can be fetched from host:port.
func ProbeHTTPS(host, port string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(host, port)
	client := newHTTPSHTTPClient(addr, host, HTTPSOptions{
		Host:               host,
		InsecureSkipVerify: true,
		Timeout:            timeout,
		Fingerprint:        "chrome",
	})
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/", nil)
	if err != nil {
		return err
	}
	req.Host = host
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	if resp.StatusCode >= 500 {
		return fmt.Errorf("https status %d", resp.StatusCode)
	}
	return nil
}
