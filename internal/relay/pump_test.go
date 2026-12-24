package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func TestRelay_10MiBIntegrityAndCounters(t *testing.T) {
	const payloadSize = 10 * 1024 * 1024 // 10 MiB
	payload := make([]byte, payloadSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	// Backend echo server over loopback TCP so CloseWrite half-close is exercised cleanly.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	t.Cleanup(func() { _ = backendLn.Close() })

	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(conn, conn)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })

	type relayResult struct {
		tx, rx int64
		err    error
	}
	resCh := make(chan relayResult, 1)
	go func() {
		clientSide, err := proxyLn.Accept()
		if err != nil {
			resCh <- relayResult{err: err}
			return
		}
		backendSide, err := net.Dial("tcp", backendLn.Addr().String())
		if err != nil {
			_ = clientSide.Close()
			resCh <- relayResult{err: err}
			return
		}
		tx, rx, err := Relay(context.Background(), clientSide, backendSide, 64*1024)
		resCh <- relayResult{tx: tx, rx: rx, err: err}
	}()

	cli, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	writeErr := make(chan error, 1)
	go func() {
		_, err := cli.Write(payload)
		if tc, ok := cli.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		writeErr <- err
	}()

	received, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write 10MiB failed: %v", err)
	}

	if !bytes.Equal(received, payload) {
		t.Fatalf("10MiB payload mismatch: got %d bytes, want %d", len(received), len(payload))
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("Relay returned error: %v", res.err)
	}
	if res.tx != payloadSize || res.rx != payloadSize {
		t.Fatalf("byte counters mismatch: tx=%d rx=%d, want %d/%d", res.tx, res.rx, payloadSize, payloadSize)
	}
}

// TestRelay_HalfCloseRequest10MiBResponse verifies that a client sending a short request and
// immediately calling CloseWrite() still receives a complete 10 MiB response cleanly.
func TestRelay_HalfCloseRequest10MiBResponse(t *testing.T) {
	const respSize = 10 * 1024 * 1024 // 10 MiB
	respPayload := make([]byte, respSize)
	if _, err := rand.Read(respPayload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	t.Cleanup(func() { _ = backendLn.Close() })

	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Wait until client finishes sending request and calls CloseWrite (EOF).
		req, err := io.ReadAll(conn)
		if err != nil || string(req) != "GET /10mb" {
			return
		}
		_, _ = conn.Write(respPayload)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })

	resCh := make(chan error, 1)
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			resCh <- err
			return
		}
		b, err := net.Dial("tcp", backendLn.Addr().String())
		if err != nil {
			_ = c.Close()
			resCh <- err
			return
		}
		_, _, err = Relay(context.Background(), c, b, 32*1024)
		resCh <- err
	}()

	cli, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	if _, err := cli.Write([]byte("GET /10mb")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if err := cli.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("ReadAll response: %v", err)
	}
	if !bytes.Equal(got, respPayload) {
		t.Fatalf("response mismatch: got %d bytes, want %d", len(got), respSize)
	}
	if err := <-resCh; err != nil {
		t.Fatalf("Relay returned error: %v", err)
	}
}

// TestRelay_HalfCloseIdleTimeout verifies that a stream stuck in a half-closed state
// exits promptly after HalfCloseTimeout rather than leaking goroutines.
func TestRelay_HalfCloseIdleTimeout(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	t.Cleanup(func() { _ = backendLn.Close() })

	backendHold := make(chan struct{})
	t.Cleanup(func() { close(backendHold) })
	go func() {
		conn, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Read request EOF, then intentionally stall forever without writing or closing.
		_, _ = io.ReadAll(conn)
		<-backendHold
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })

	doneCh := make(chan error, 1)
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			doneCh <- err
			return
		}
		b, err := net.Dial("tcp", backendLn.Addr().String())
		if err != nil {
			_ = c.Close()
			doneCh <- err
			return
		}
		_, _, err = RelayWithOptions(context.Background(), c, b, RelayOptions{
			BufSize:          32 * 1024,
			HalfCloseTimeout: 120 * time.Millisecond,
		})
		doneCh <- err
	}()

	cli, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	_, _ = cli.Write([]byte("ping"))
	_ = cli.(*net.TCPConn).CloseWrite()

	start := time.Now()
	select {
	case err := <-doneCh:
		if err == nil {
			t.Fatalf("expected timeout error from stuck half-closed stream, got nil")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("half-close timeout took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Relay hung on stuck half-closed stream (goroutine leak)")
	}
}

// BenchmarkRelay_CopyBuffer_ZeroAlloc verifies zero per-copy buffer allocations when copying
// through readerOnly with a sync.Pool buffer.
func BenchmarkRelay_CopyBuffer_ZeroAlloc(b *testing.B) {
	pool := getBufferPool(32 * 1024)
	srcData := make([]byte, 64*1024)
	var r bytes.Reader

	// Warm up pool.
	p := pool.Get().(*[]byte)
	pool.Put(p)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Reset(srcData)
		bufPtr := pool.Get().(*[]byte)
		if _, err := io.CopyBuffer(io.Discard, readerOnly{&r}, *bufPtr); err != nil {
			b.Fatal(err)
		}
		pool.Put(bufPtr)
	}
}
