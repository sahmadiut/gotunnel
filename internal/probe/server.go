package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sahmadiut/gotunnel/internal/link"
)

// Server accepts inbound probe traffic for TCP, TLS, HTTPS, and optional ICMP.
type Server struct {
	ln      net.Listener
	tlsCfg  *tls.Config
	icmpLn  *link.ICMPListener
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	inbound atomic.Uint64
}

// Listen starts a probe listener on addr.
func Listen(addr string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	cert, err := selfSignedCert()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	s := &Server{
		ln: ln,
		tlsCfg: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"http/1.1"},
		},
	}
	if link.ICMPAvailable() == nil {
		if icmpLn, err := link.ListenICMP([]byte(ProbeSecret), 1200); err == nil {
			s.icmpLn = icmpLn
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.serveTCP(ctx)
	}()
	if s.icmpLn != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.serveICMP(ctx)
		}()
	}
	return s, nil
}

// Addr returns the bound TCP address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// ICMPReady reports whether the encrypted ICMP probe listener is active.
func (s *Server) ICMPReady() bool { return s != nil && s.icmpLn != nil }

// Inbound returns how many probe sessions were served.
func (s *Server) Inbound() uint64 { return s.inbound.Load() }

// Close stops the probe server.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.icmpLn != nil {
		_ = s.icmpLn.Close()
	}
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) serveTCP(ctx context.Context) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) serveICMP(ctx context.Context) {
	for {
		conn, err := s.icmpLn.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.inbound.Add(1)
			handleBinary(c, 30*time.Second)
			_ = c.Close()
		}(conn)
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(raw)
	kind, err := classifyPrefix(br)
	if err != nil {
		return
	}
	conn := &bufConn{Conn: raw, r: br}
	s.inbound.Add(1)
	switch kind {
	case prefixTLS:
		tlsConn := tls.Server(conn, s.tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		s.handlePlainOrBinary(tlsConn)
	case prefixHTTP:
		s.serveHTTPConn(conn)
	default:
		handleBinary(conn, 30*time.Second)
	}
	_ = ctx
}

func (s *Server) handlePlainOrBinary(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(conn)
	kind, err := classifyPrefix(br)
	if err != nil {
		return
	}
	wrapped := &bufConn{Conn: conn, r: br}
	if kind == prefixHTTP {
		s.serveHTTPConn(wrapped)
		return
	}
	handleBinary(wrapped, 30*time.Second)
}

func (s *Server) serveHTTPConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	rec := newResponseWriter(conn)
	probeMux().ServeHTTP(rec, req)
	_ = rec.flush()
}

func probeMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/probe/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})
	mux.HandleFunc("/probe/bulk", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodPost:
			n, _ := io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "%d", n)
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/octet-stream")
			dur := bulkDuration(r.URL.Query().Get("ms"))
			buf := make([]byte, 32*1024)
			deadline := time.Now().Add(dur)
			for time.Now().Before(deadline) {
				if _, err := w.Write(buf); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "gotunnel-probe")
	})
	return mux
}

func bulkDuration(ms string) time.Duration {
	if ms == "" {
		return DefaultHeavyDuration
	}
	n, err := strconv.Atoi(ms)
	if err != nil || n <= 0 {
		return DefaultHeavyDuration
	}
	if n > 30000 {
		n = 30000
	}
	return time.Duration(n) * time.Millisecond
}

func handleBinary(conn net.Conn, timeout time.Duration) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := readMagic(conn); err != nil {
		return
	}
	for {
		typ, payload, err := readMsg(conn)
		if err != nil {
			return
		}
		switch typ {
		case msgPing:
			_ = writeMsg(conn, msgPong, payload)
		case msgBulkUp:
			start := time.Now()
			n, _ := io.Copy(io.Discard, conn)
			_ = writeMsg(conn, msgResult, resultPayload(n, time.Since(start)))
			return
		case msgBulkDn:
			dur := durationFromPayload(payload)
			_ = conn.SetDeadline(time.Now().Add(dur + 5*time.Second))
			buf := make([]byte, 32*1024)
			deadline := time.Now().Add(dur)
			for time.Now().Before(deadline) {
				if _, err := conn.Write(buf); err != nil {
					break
				}
			}
			return
		default:
			return
		}
	}
}

func durationFromPayload(payload []byte) time.Duration {
	if len(payload) < 8 {
		return DefaultHeavyDuration
	}
	ms := binary.BigEndian.Uint64(payload[:8])
	if ms == 0 {
		return DefaultHeavyDuration
	}
	if ms > 30000 {
		ms = 30000
	}
	return time.Duration(ms) * time.Millisecond
}

func durationPayload(d time.Duration) []byte {
	if d <= 0 {
		d = DefaultHeavyDuration
	}
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(d.Milliseconds()))
	return buf
}

func resultPayload(n int64, d time.Duration) []byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint64(buf[0:8], uint64(n))
	binary.BigEndian.PutUint64(buf[8:16], uint64(d.Milliseconds()))
	return buf
}

type prefixKind int

const (
	prefixBinary prefixKind = iota
	prefixTLS
	prefixHTTP
)

func classifyPrefix(br *bufio.Reader) (prefixKind, error) {
	first, err := br.Peek(1)
	if err != nil {
		return prefixBinary, err
	}
	if first[0] == 0x16 {
		return prefixTLS, nil
	}
	if buf, err := br.Peek(len(magic)); err == nil && string(buf) == magic {
		return prefixBinary, nil
	}
	if n, err := br.Peek(4); err == nil && stringsHasHTTPMethod(string(n)) {
		return prefixHTTP, nil
	}
	return prefixBinary, nil
}

func stringsHasHTTPMethod(s string) bool {
	if len(s) >= 4 && (s[:4] == "POST" || s[:4] == "HEAD") {
		return true
	}
	return len(s) >= 3 && (s[:3] == "GET" || s[:3] == "PUT")
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type responseWriter struct {
	conn        net.Conn
	header      http.Header
	status      int
	wroteHeader bool
}

func newResponseWriter(conn net.Conn) *responseWriter {
	return &responseWriter{conn: conn, header: make(http.Header), status: http.StatusOK}
}

func (w *responseWriter) Header() http.Header { return w.header }

func (w *responseWriter) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.status = status
	w.wroteHeader = true
	if w.header.Get("Content-Type") == "" {
		w.header.Set("Content-Type", "text/plain")
	}
	w.header.Set("Connection", "close")
	_, _ = fmt.Fprintf(w.conn, "HTTP/1.1 %d %s\r\n", w.status, http.StatusText(w.status))
	_ = w.header.Write(w.conn)
	_, _ = io.WriteString(w.conn, "\r\n")
}

func (w *responseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.conn.Write(p)
}

func (w *responseWriter) flush() error {
	if !w.wroteHeader {
		w.WriteHeader(w.status)
	}
	return nil
}
