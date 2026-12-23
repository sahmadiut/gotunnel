package transport

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
)

func TestDecoyRouter_Stage1_SpliceToTLSDecoy(t *testing.T) {
	// Local mock decoy server that echoes a banner after receiving client bytes.
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen decoy: %v", err)
	}
	t.Cleanup(func() { _ = decoyLn.Close() })

	go func() {
		conn, err := decoyLn.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		_, _ = conn.Write([]byte("DECOY_ECHO:" + string(buf[:n])))
	}()

	router := &DecoyRouter{
		TLSAddr:     decoyLn.Addr().String(),
		DialTimeout: 2 * time.Second,
	}

	edgeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen edge: %v", err)
	}
	t.Cleanup(func() { _ = edgeLn.Close() })

	done := make(chan error, 1)
	go func() {
		conn, err := edgeLn.Accept()
		if err != nil {
			done <- err
			return
		}
		peeked, info, err := InspectClientHello(conn, 2*time.Second)
		if err != nil {
			done <- err
			return
		}
		if info.HasECH {
			done <- io.ErrUnexpectedEOF
			return
		}
		done <- router.SpliceToTLSDecoy(context.Background(), peeked)
	}()

	client, err := net.DialTimeout("tcp", edgeLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial edge: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	_, _ = client.Write([]byte("SSH-2.0-Prober"))
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}

	resp, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = client.Close()

	if string(resp) != "DECOY_ECHO:SSH-2.0-Prober" {
		t.Fatalf("unexpected Stage 1 decoy response: %q", string(resp))
	}
	if err := <-done; err != nil {
		t.Fatalf("Stage 1 splice returned error: %v", err)
	}
	if router.Stage1DecoyHits.Load() != 1 {
		t.Fatalf("expected Stage1DecoyHits=1, got %d", router.Stage1DecoyHits.Load())
	}
}

func TestDecoyRouter_Stage2_FallbackToHTTPDecoy(t *testing.T) {
	httpDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hello" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("authentic-decoy-page"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(httpDecoy.Close)

	router := &DecoyRouter{
		HTTPUpstream: httpDecoy.URL,
		DialTimeout:  2 * time.Second,
	}

	// Simulate a decrypted TLS connection where ServerHandshake fails on an HTTP GET prober,
	// returning the buffered bytes to replay into Stage 2 HTTP decoy fallback.
	edgeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen edge: %v", err)
	}
	t.Cleanup(func() { _ = edgeLn.Close() })

	done := make(chan error, 1)
	go func() {
		conn, err := edgeLn.Accept()
		if err != nil {
			done <- err
			return
		}
		_, buffered, authErr := gtcrypto.ServerHandshake(conn, dummyEKM{}, gtcrypto.ServerAuthConfig{
			Secret:      []byte("real-secret"),
			AuthTimeout: 2 * time.Second,
		})
		if authErr == nil {
			done <- io.ErrUnexpectedEOF
			return
		}
		done <- router.FallbackToHTTPDecoy(context.Background(), conn, buffered)
	}()

	client, err := net.DialTimeout("tcp", edgeLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial edge: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	req := "GET /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
	if _, err := client.Write([]byte(req)); err != nil {
		t.Fatalf("write HTTP probe: %v", err)
	}

	respBytes, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read HTTP decoy response: %v", err)
	}
	_ = client.Close()

	respStr := string(respBytes)
	if !strings.Contains(respStr, "200 OK") || !strings.Contains(respStr, "authentic-decoy-page") {
		t.Fatalf("expected authentic HTTP 200 decoy response, got:\n%s", respStr)
	}
	if err := <-done; err != nil {
		t.Fatalf("Stage 2 fallback returned error: %v", err)
	}
	if router.Stage2DecoyHits.Load() != 1 {
		t.Fatalf("expected Stage2DecoyHits=1, got %d", router.Stage2DecoyHits.Load())
	}
}

type dummyEKM struct{}

func (dummyEKM) ExportKeyingMaterial(_ string, _ []byte, length int) ([]byte, error) {
	return make([]byte, length), nil
}
