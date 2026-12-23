package relay

import (
	"context"
	"io"
	"net"
	"sync"
)

const DefaultCopyBufferSize = 64 * 1024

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

// Relay performs zero-allocation bidirectional byte forwarding between a and b using sync.Pool
// byte buffers of size bufSize (default 64 KiB). txBytes counts a->b and rxBytes counts b->a.
// Both connections are cleanly half-closed when supported and closed deterministically on return
// or context cancellation to prevent goroutine leaks.
func Relay(ctx context.Context, a, b net.Conn, bufSize int) (txBytes, rxBytes int64, err error) {
	if bufSize <= 0 {
		bufSize = DefaultCopyBufferSize
	}
	pool := getBufferPool(bufSize)

	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	var (
		wg    sync.WaitGroup
		txErr error
		rxErr error
	)
	wg.Add(2)

	copyDir := func(dst, src net.Conn, written *int64, outErr *error) {
		defer wg.Done()
		bufPtr := pool.Get().(*[]byte)
		defer pool.Put(bufPtr)

		n, copyErr := io.CopyBuffer(dst, src, *bufPtr)
		*written = n
		*outErr = copyErr

		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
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
