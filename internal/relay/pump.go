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

// countingWriter wraps a destination io.Writer and atomically increments counters on each Write,
// counting bytes live as they flow while allowing the source's io.WriterTo (e.g. smux.Stream.WriteTo)
// to continue working unmodified.
type countingWriter struct {
	dst      io.Writer
	counters []*atomic.Int64
}

func (cw countingWriter) Write(p []byte) (int, error) {
	n, err := cw.dst.Write(p)
	if n > 0 {
		delta := int64(n)
		for _, c := range cw.counters {
			if c != nil {
				c.Add(delta)
			}
		}
	}
	return n, err
}

// RelayOptions configures buffer size, half-close idle timeout, and optional live atomic byte counters.
type RelayOptions struct {
	BufSize          int
	HalfCloseTimeout time.Duration
	// TXCounters are incremented live on every Write in the a->b direction.
	TXCounters []*atomic.Int64
	// RXCounters are incremented live on every Write in the b->a direction.
	RXCounters []*atomic.Int64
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
	if halfCloseTimeout < 0 {
		halfCloseTimeout = 0
	}
	pool := getBufferPool(bufSize)

	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	var (
		wg         sync.WaitGroup
		txErr      error
		rxErr      error
		halfClosed atomic.Bool
	)
	wg.Add(2)

	copyDir := func(dst, src net.Conn, counters []*atomic.Int64, written *int64, outErr *error) {
		defer wg.Done()
		bufPtr := pool.Get().(*[]byte)
		defer pool.Put(bufPtr)

		var reader io.Reader = src
		if _, isTCP := src.(*net.TCPConn); isTCP {
			reader = readerOnly{src}
		}

		var writer io.Writer = dst
		if len(counters) > 0 {
			writer = countingWriter{dst: dst, counters: counters}
		}

		n, copyErr := io.CopyBuffer(writer, reader, *bufPtr)
		*written = n
		*outErr = copyErr

		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}

		// When the first direction reaches EOF/error, bound the remaining half-closed
		// direction with a read deadline so a wedged peer cannot leak this goroutine.
		if halfCloseTimeout > 0 && halfClosed.CompareAndSwap(false, true) {
			_ = dst.SetReadDeadline(time.Now().Add(halfCloseTimeout))
		}
	}

	go copyDir(b, a, opts.TXCounters, &txBytes, &txErr)
	go copyDir(a, b, opts.RXCounters, &rxBytes, &rxErr)
	wg.Wait()

	_ = a.Close()
	_ = b.Close()

	if ctx.Err() != nil {
		return txBytes, rxBytes, ctx.Err()
	}
	if txErr != nil && txErr != io.EOF {
		return txBytes, rxBytes, txErr
	}
	if rxErr != nil && rxErr != io.EOF {
		return txBytes, rxBytes, rxErr
	}
	return txBytes, rxBytes, nil
}
