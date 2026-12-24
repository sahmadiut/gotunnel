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

// RelayOptions configures buffer size and half-close idle timeout for RelayWithOptions.
type RelayOptions struct {
	BufSize          int
	HalfCloseTimeout time.Duration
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
// copy buffer size and half-close idle timeout.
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

	copyDir := func(dst, src net.Conn, written *int64, outErr *error) {
		defer wg.Done()
		bufPtr := pool.Get().(*[]byte)
		defer pool.Put(bufPtr)

		var reader io.Reader = src
		if _, isTCP := src.(*net.TCPConn); isTCP {
			reader = readerOnly{src}
		}

		n, copyErr := io.CopyBuffer(dst, reader, *bufPtr)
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

	go copyDir(b, a, &txBytes, &txErr)
	go copyDir(a, b, &rxBytes, &rxErr)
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
