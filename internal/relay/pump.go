package relay

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultCopyBufferSize is the default pooled relay buffer size (64 KiB).
	DefaultCopyBufferSize = 64 * 1024
	// DefaultHalfCloseTimeout caps how long a stream may remain in a half-closed state
	// after one side has sent EOF, preventing goroutine leaks on wedged peers.
	DefaultHalfCloseTimeout = 30 * time.Second
	// counterFlushThreshold batches shared atomic counter increments every 256 KiB
	// after the initial write to avoid cross-core cache-line bouncing on bulk streams.
	counterFlushThreshold = 256 * 1024
)

var bufferPools sync.Map // map[int]*sync.Pool

func getBufferPool(size int) *sync.Pool {
	if size <= 0 {
		size = DefaultCopyBufferSize
	}
	if p, ok := bufferPools.Load(size); ok {
		return p.(*sync.Pool)
	}
	pool := &sync.Pool{
		New: func() any {
			buf := make([]byte, size)
			return &buf
		},
	}
	actual, _ := bufferPools.LoadOrStore(size, pool)
	return actual.(*sync.Pool)
}

type closeWriter interface {
	CloseWrite() error
}

// readerOnly hides io.WriterTo (such as *net.TCPConn.WriteTo) so io.CopyBuffer
// actually uses the caller-supplied sync.Pool buffer instead of bypassing it.
type readerOnly struct {
	io.Reader
}

// countingWriter wraps a destination io.Writer and batches atomic counter increments
// into a local accumulator flushed on the first write, every 256 KiB, and on stream close.
// This keeps live throughput visible on small/long-lived streams while avoiding cross-core
// atomic contention on high-throughput bulk transfers and preserving source io.WriterTo.
type countingWriter struct {
	dst         io.Writer
	counters    []*atomic.Int64
	onBytes     func(int64)
	pending     int64
	flushedOnce bool
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.dst.Write(p)
	if n > 0 {
		cw.pending += int64(n)
		if !cw.flushedOnce || cw.pending >= counterFlushThreshold {
			cw.flush()
		}
	}
	return n, err
}

func (cw *countingWriter) flush() {
	if cw.pending <= 0 {
		return
	}
	delta := cw.pending
	cw.pending = 0
	cw.flushedOnce = true
	for _, c := range cw.counters {
		if c != nil {
			c.Add(delta)
		}
	}
	if cw.onBytes != nil {
		cw.onBytes(delta)
	}
}

// RelayOptions configures buffer size, half-close idle timeout, and optional live atomic byte counters.
type RelayOptions struct {
	BufSize          int
	HalfCloseTimeout time.Duration
	// TXCounters are incremented live in the a->b direction (batched every 256 KiB + on close).
	TXCounters []*atomic.Int64
	// RXCounters are incremented live in the b->a direction (batched every 256 KiB + on close).
	RXCounters []*atomic.Int64
	// OnBytes is an optional callback invoked with batched byte counts on each flush in either direction.
	OnBytes func(int64)
}

// Relay performs zero-allocation bidirectional byte forwarding between a and b using sync.Pool
// byte buffers of size bufSize (default 64 KiB) and DefaultHalfCloseTimeout (30s).
// txBytes counts a->b and rxBytes counts b->a.
func Relay(ctx context.Context, a, b net.Conn, bufSize int) (txBytes, rxBytes int64, err error) {
	return RelayWithOptions(ctx, a, b, RelayOptions{
		BufSize:          bufSize,
		HalfCloseTimeout: DefaultHalfCloseTimeout,
	})
}

// RelayWithOptions performs bidirectional forwarding between a and b with configurable
// copy buffer size, half-close idle timeout, and optional live byte counters.
//
// When src is a *net.TCPConn, it is wrapped in struct{ io.Reader } so io.CopyBuffer uses
// the pooled buffer rather than bypassing it via TCPConn.WriteTo. Non-TCP sources (such as
// smux.Stream) retain their native WriteTo implementation where beneficial.
func RelayWithOptions(ctx context.Context, a, b net.Conn, opts RelayOptions) (txBytes, rxBytes int64, err error) {
	bufSize := opts.BufSize
	if bufSize <= 0 {
		bufSize = DefaultCopyBufferSize
	}
	halfCloseTimeout := opts.HalfCloseTimeout
	if halfCloseTimeout <= 0 {
		halfCloseTimeout = DefaultHalfCloseTimeout
	}
	pool := getBufferPool(bufSize)

	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	type copyResult struct {
		n   int64
		err error
	}
	txCh := make(chan copyResult, 1)
	rxCh := make(chan copyResult, 1)

	copyDir := func(dst, src net.Conn, counters []*atomic.Int64, ch chan<- copyResult) {
		bufPtr := pool.Get().(*[]byte)
		defer pool.Put(bufPtr)

		var reader io.Reader = src
		if _, isTCP := src.(*net.TCPConn); isTCP {
			reader = readerOnly{Reader: src}
		}

		var writer io.Writer = dst
		var cw *countingWriter
		if len(counters) > 0 || opts.OnBytes != nil {
			cw = &countingWriter{
				dst:      dst,
				counters: counters,
				onBytes:  opts.OnBytes,
			}
			writer = cw
		}

		n, copyErr := io.CopyBuffer(writer, reader, *bufPtr)
		if cw != nil {
			cw.flush()
		}

		if copyErr == nil {
			if cwr, ok := dst.(closeWriter); ok {
				_ = cwr.CloseWrite()
			}
			// Bound how long the reverse direction can stay open in a half-closed state.
			if halfCloseTimeout > 0 {
				deadline := time.Now().Add(halfCloseTimeout)
				_ = dst.SetReadDeadline(deadline)
				_ = src.SetWriteDeadline(deadline)
			}
		} else {
			_ = dst.Close()
			_ = src.Close()
		}
		ch <- copyResult{n: n, err: copyErr}
	}

	go copyDir(b, a, opts.TXCounters, txCh)
	go copyDir(a, b, opts.RXCounters, rxCh)

	r1 := <-txCh
	r2 := <-rxCh

	txBytes = r1.n
	rxBytes = r2.n
	if r1.err != nil {
		err = r1.err
	} else if r2.err != nil {
		err = r2.err
	}
	return txBytes, rxBytes, err
}
