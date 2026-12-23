package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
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
