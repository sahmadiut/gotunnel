package mux

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	h2MaxFrameSize = 16384
)

var (
	errH2SessionClosed = errors.New("h2 mux session closed")
	errH2StreamClosed  = errors.New("h2 mux stream closed")
)

// h2Session implements a symmetric full-duplex HTTP/2 frame multiplexer using golang.org/x/net/http2.Framer.
// Client opens odd stream IDs (1, 3, 5, ...) and accepts even stream IDs (2, 4, 6, ...);
// Server opens even stream IDs (2, 4, 6, ...) and accepts odd stream IDs (1, 3, 5, ...).
type h2Session struct {
	conn     net.Conn
	isClient bool
	framer   *http2.Framer
	bw       *bufio.Writer

	writeMu      sync.Mutex
	hpackBuf     bytes.Buffer
	hpackEnc     *hpack.Encoder
	nextStreamID atomic.Uint32

	mu       sync.Mutex
	streams  map[uint32]*h2Stream
	closed   atomic.Bool
	closeCh  chan struct{}
	acceptCh chan *h2Stream

	initWindowSize int32
}

func newH2Client(conn net.Conn, cfg Config) (MuxSession, error) {
	return newH2Session(conn, true, cfg)
}

func newH2Server(conn net.Conn, cfg Config) (MuxSession, error) {
	return newH2Session(conn, false, cfg)
}

func newH2Session(conn net.Conn, isClient bool, cfg Config) (*h2Session, error) {
	br := bufio.NewReaderSize(conn, 64*1024)
	bw := bufio.NewWriterSize(conn, 64*1024)

	winSize := int32(cfg.MaxStreamBuffer)
	if winSize <= 0 {
		winSize = DefaultMaxStreamBuffer
	}

	s := &h2Session{
		conn:           conn,
		isClient:       isClient,
		bw:             bw,
		streams:        make(map[uint32]*h2Stream),
		closeCh:        make(chan struct{}),
		acceptCh:       make(chan *h2Stream, 256),
		initWindowSize: winSize,
	}
	s.hpackEnc = hpack.NewEncoder(&s.hpackBuf)
	s.framer = http2.NewFramer(bw, br)
	s.framer.SetMaxReadFrameSize(h2MaxFrameSize)

	if isClient {
		s.nextStreamID.Store(1)
	} else {
		s.nextStreamID.Store(2)
	}

	// Exchange HTTP/2 connection preface and initial SETTINGS concurrently to avoid deadlocks on net.Pipe().
	errCh := make(chan error, 1)
	go func() {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
		if isClient {
			if _, err := s.bw.WriteString(http2.ClientPreface); err != nil {
				errCh <- err
				return
			}
		}
		if err := s.framer.WriteSettings(
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(winSize)},
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: h2MaxFrameSize},
		); err != nil {
			errCh <- err
			return
		}
		errCh <- s.bw.Flush()
	}()

	if !isClient {
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(br, preface); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("h2 read client preface: %w", err)
		}
		if string(preface) != http2.ClientPreface {
			_ = conn.Close()
			return nil, errors.New("h2 invalid client preface")
		}
	}

	if err := <-errCh; err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("h2 preface/settings write: %w", err)
	}

	go s.readLoop()
	return s, nil
}

func (s *h2Session) OpenStream() (MuxStream, error) {
	if s.closed.Load() {
		return nil, errH2SessionClosed
	}

	id := s.nextStreamID.Add(2) - 2
	st := newH2Stream(s, id)

	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil, errH2SessionClosed
	}
	s.streams[id] = st
	s.mu.Unlock()

	s.writeMu.Lock()
	s.hpackBuf.Reset()
	_ = s.hpackEnc.WriteField(hpack.HeaderField{Name: ":method", Value: "POST"})
	_ = s.hpackEnc.WriteField(hpack.HeaderField{Name: ":path", Value: "/stream"})
	_ = s.hpackEnc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
	headerBlock := append([]byte(nil), s.hpackBuf.Bytes()...)

	err := s.framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      id,
		BlockFragment: headerBlock,
		EndHeaders:    true,
		EndStream:     false,
	})
	if err == nil {
		err = s.bw.Flush()
	}
	s.writeMu.Unlock()

	if err != nil {
		s.removeStream(id)
		return nil, err
	}
	return st, nil
}

func (s *h2Session) AcceptStream() (MuxStream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-s.closeCh:
		return nil, errH2SessionClosed
	}
}

func (s *h2Session) NumStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

func (s *h2Session) IsClosed() bool {
	return s.closed.Load()
}

func (s *h2Session) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(s.closeCh)

	s.mu.Lock()
	streams := make([]*h2Stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*h2Stream)
	s.mu.Unlock()

	for _, st := range streams {
		st.abort(errH2SessionClosed)
	}
	return s.conn.Close()
}

func (s *h2Session) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *h2Session) readLoop() {
	defer func() { _ = s.Close() }()

	for {
		frame, err := s.framer.ReadFrame()
		if err != nil {
			return
		}

		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				// Dispatch ACK asynchronously so readLoop never deadlocks on synchronous pipes or full TCP buffers.
				go func() {
					if s.closed.Load() {
						return
					}
					s.writeMu.Lock()
					_ = s.framer.WriteSettingsAck()
					_ = s.bw.Flush()
					s.writeMu.Unlock()
				}()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				pingData := f.Data
				go func() {
					if s.closed.Load() {
						return
					}
					s.writeMu.Lock()
					_ = s.framer.WritePing(true, pingData)
					_ = s.bw.Flush()
					s.writeMu.Unlock()
				}()
			}
		case *http2.HeadersFrame:
			id := f.StreamID
			st := newH2Stream(s, id)
			s.mu.Lock()
			if s.closed.Load() {
				s.mu.Unlock()
				return
			}
			s.streams[id] = st
			s.mu.Unlock()

			if f.StreamEnded() {
				st.markPeerEOF()
			}

			select {
			case s.acceptCh <- st:
			case <-s.closeCh:
				return
			}
		case *http2.DataFrame:
			id := f.StreamID
			s.mu.Lock()
			st := s.streams[id]
			s.mu.Unlock()
			if st != nil {
				data := f.Data()
				if len(data) > 0 {
					st.enqueueData(data)
				}
				if f.StreamEnded() {
					st.markPeerEOF()
				}
			}
		case *http2.RSTStreamFrame:
			s.mu.Lock()
			st := s.streams[f.StreamID]
			delete(s.streams, f.StreamID)
			s.mu.Unlock()
			if st != nil {
				st.abort(io.EOF)
			}
		case *http2.GoAwayFrame:
			return
		case *http2.WindowUpdateFrame:
			// Handled permissively; peer window updates are acknowledged.
		}
	}
}

type h2Stream struct {
	sess *h2Session
	id   uint32

	mu           sync.Mutex
	cond         *sync.Cond
	buf          bytes.Buffer
	peerEOF      bool
	writeClosed  bool
	closed       bool
	readErr      error
	readDeadline time.Time
}

func newH2Stream(sess *h2Session, id uint32) *h2Stream {
	st := &h2Stream{
		sess: sess,
		id:   id,
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

func (st *h2Stream) enqueueData(p []byte) {
	st.mu.Lock()
	if !st.closed {
		_, _ = st.buf.Write(p)
		st.cond.Broadcast()
	}
	st.mu.Unlock()
}

func (st *h2Stream) markPeerEOF() {
	st.mu.Lock()
	st.peerEOF = true
	shouldRemove := st.writeClosed
	st.cond.Broadcast()
	st.mu.Unlock()
	if shouldRemove {
		st.sess.removeStream(st.id)
	}
}

func (st *h2Stream) abort(err error) {
	st.mu.Lock()
	if st.readErr == nil {
		st.readErr = err
	}
	st.closed = true
	st.writeClosed = true
	st.peerEOF = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *h2Stream) Read(p []byte) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()

	for st.buf.Len() == 0 {
		if st.peerEOF {
			if st.readErr != nil {
				return 0, st.readErr
			}
			return 0, io.EOF
		}
		if st.closed {
			if st.readErr != nil {
				return 0, st.readErr
			}
			return 0, errH2StreamClosed
		}
		if !st.readDeadline.IsZero() {
			rem := time.Until(st.readDeadline)
			if rem <= 0 {
				return 0, osTimeoutError{}
			}
			timer := time.AfterFunc(rem, func() {
				st.mu.Lock()
				st.cond.Broadcast()
				st.mu.Unlock()
			})
			st.cond.Wait()
			timer.Stop()
		} else {
			st.cond.Wait()
		}
	}

	return st.buf.Read(p)
}

func (st *h2Stream) Write(p []byte) (int, error) {
	st.mu.Lock()
	if st.closed || st.writeClosed {
		st.mu.Unlock()
		return 0, errH2StreamClosed
	}
	st.mu.Unlock()

	if st.sess.closed.Load() {
		return 0, errH2SessionClosed
	}

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > h2MaxFrameSize {
			chunk = p[:h2MaxFrameSize]
		}
		st.sess.writeMu.Lock()
		err := st.sess.framer.WriteData(st.id, false, chunk)
		if err == nil {
			err = st.sess.bw.Flush()
		}
		st.sess.writeMu.Unlock()
		if err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// CloseWrite sends an HTTP/2 DATA frame with EndStream=true (clean half-close).
func (st *h2Stream) CloseWrite() error {
	st.mu.Lock()
	if st.writeClosed || st.closed {
		st.mu.Unlock()
		return nil
	}
	st.writeClosed = true
	shouldRemove := st.peerEOF
	st.mu.Unlock()

	if !st.sess.closed.Load() {
		st.sess.writeMu.Lock()
		_ = st.sess.framer.WriteData(st.id, true, nil)
		_ = st.sess.bw.Flush()
		st.sess.writeMu.Unlock()
	}
	if shouldRemove {
		st.sess.removeStream(st.id)
	}
	return nil
}

func (st *h2Stream) Close() error {
	st.mu.Lock()
	alreadyClosed := st.closed
	alreadyWriteClosed := st.writeClosed
	st.closed = true
	st.writeClosed = true
	st.cond.Broadcast()
	st.mu.Unlock()

	if alreadyClosed {
		return nil
	}

	st.sess.removeStream(st.id)
	if !st.sess.closed.Load() && !alreadyWriteClosed {
		st.sess.writeMu.Lock()
		_ = st.sess.framer.WriteData(st.id, true, nil)
		_ = st.sess.bw.Flush()
		st.sess.writeMu.Unlock()
	}
	return nil
}

func (st *h2Stream) LocalAddr() net.Addr  { return st.sess.conn.LocalAddr() }
func (st *h2Stream) RemoteAddr() net.Addr { return st.sess.conn.RemoteAddr() }

func (st *h2Stream) SetDeadline(t time.Time) error {
	return st.SetReadDeadline(t)
}

func (st *h2Stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadline = t
	st.cond.Broadcast()
	st.mu.Unlock()
	return nil
}

func (st *h2Stream) SetWriteDeadline(_ time.Time) error {
	return nil
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
