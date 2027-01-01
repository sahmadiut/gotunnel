package link

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
)

func TestHTTPSPipe_DirectAndBufferedCDN(t *testing.T) {
	secret := []byte("https-test-secret-0123456789abcdef")
	cert, _, _, err := gtcrypto.GenerateSelfSignedCertInMemory("edge.example.com")
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	tlsCfg := HTTPSOriginTLSConfig([]tls.Certificate{cert})

	ln, err := ListenHTTPS("127.0.0.1:0", HTTPSOptions{
		Secret:    secret,
		TLSConfig: tlsCfg,
		ChunkSize: 1024,
	})
	if err != nil {
		t.Fatalf("ListenHTTPS: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go acceptEcho(t, ln)

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	directAddr := net.JoinHostPort("127.0.0.1", port)
	roundTripHTTPS(t, directAddr, "127.0.0.1", secret)

	originURL, _ := url.Parse("http://" + ln.Addr().String())
	proxy := httputil.NewSingleHostReverseProxy(originURL)
	proxy.FlushInterval = -1
	cdnLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("cdn listen: %v", err)
	}
	cdnSrv := &http.Server{
		Handler: bufferingHandler{next: proxy},
	}
	go func() {
		_ = cdnSrv.Serve(tls.NewListener(cdnLn, tlsCfg))
	}()
	t.Cleanup(func() {
		_ = cdnSrv.Close()
	})

	_, cdnPort, _ := net.SplitHostPort(cdnLn.Addr().String())
	roundTripHTTPS(t, net.JoinHostPort("127.0.0.1", cdnPort), "127.0.0.1", secret)
}

func acceptEcho(t *testing.T, ln *HTTPSListener) {
	t.Helper()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}

func roundTripHTTPS(t *testing.T, addr, host string, secret []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := DialHTTPS(ctx, addr, HTTPSOptions{
		Secret:             secret,
		Host:               host,
		InsecureSkipVerify: true,
		ChunkSize:          1024,
		Timeout:            5 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialHTTPS %s: %v", addr, err)
	}
	defer conn.Close()

	payload := []byte("gotunnel-https-cdn-pipe-payload-0123456789")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
}

type bufferingHandler struct {
	next http.Handler
}

func (h bufferingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		r.Body = io.NopCloser(bytesReader(body))
		r.ContentLength = int64(len(body))
	}
	h.next.ServeHTTP(w, r)
}

type sliceReader struct {
	b []byte
	i int
}

func bytesReader(b []byte) *sliceReader { return &sliceReader{b: b} }

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}

func TestHTTPSAuthRejectsBadMAC(t *testing.T) {
	ln, err := ListenHTTPS("127.0.0.1:0", HTTPSOptions{Secret: []byte("secret-secret-secret-secret")})
	if err != nil {
		t.Fatalf("ListenHTTPS: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	resp, err := http.Get(fmt.Sprintf("http://%s/api/v1/session/down?sid=aa&ts=1&mac=00", ln.Addr().String()))
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}
