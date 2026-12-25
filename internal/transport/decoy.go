package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DecoyRouter implements GoTunnel's Two-Stage Active-Probing Defense:
//   - Stage 1: Raw L4 TCP splice to decoy.tls_addr (for non-TLS / non-ECH traffic)
//   - Stage 2: Decrypted HTTP upstream fallback to decoy.http_upstream (for GREASE ECH / failed auth)
type DecoyRouter struct {
	TLSAddr      string
	HTTPUpstream string
	DialTimeout  time.Duration
	IdleTimeout  time.Duration

	Stage1DecoyHits atomic.Uint64
	Stage2DecoyHits atomic.Uint64
}

// SpliceToTLSDecoy dials the Stage 1 TLS decoy target and splices clientConn bidirectionally.
func (d *DecoyRouter) SpliceToTLSDecoy(ctx context.Context, clientConn net.Conn) error {
	d.Stage1DecoyHits.Add(1)
	defer func() { _ = clientConn.Close() }()

	addr := strings.TrimSpace(d.TLSAddr)
	if addr == "" {
		return errors.New("stage 1 decoy tls_addr is not configured")
	}

	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	upstream, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("dial stage 1 decoy %s: %w", addr, err)
	}
	defer func() { _ = upstream.Close() }()

	spliceBidirectional(ctx, clientConn, upstream, d.IdleTimeout)
	return nil
}

// FallbackToHTTPDecoy replays buffered bytes followed by the decrypted clientConn stream
// to decoy.http_upstream so active probers receive a genuine HTTP response.
func (d *DecoyRouter) FallbackToHTTPDecoy(ctx context.Context, clientConn net.Conn, buffered []byte) error {
	d.Stage2DecoyHits.Add(1)
	defer func() { _ = clientConn.Close() }()

	rawUpstream := strings.TrimSpace(d.HTTPUpstream)
	if rawUpstream == "" {
		return errors.New("stage 2 decoy http_upstream is not configured")
	}

	addr, useTLS, serverName, err := parseHTTPUpstream(rawUpstream)
	if err != nil {
		return fmt.Errorf("parse stage 2 decoy http_upstream %q: %w", rawUpstream, err)
	}

	timeout := d.DialTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	var upstream net.Conn
	if useTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{ServerName: serverName},
		}
		upstream, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		upstream, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dial stage 2 decoy %s: %w", addr, err)
	}
	defer func() { _ = upstream.Close() }()

	replayedClient := NewPeekedConn(clientConn, buffered)
	spliceBidirectional(ctx, replayedClient, upstream, d.IdleTimeout)
	return nil
}

func parseHTTPUpstream(raw string) (addr string, useTLS bool, serverName string, err error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, "", err
	}
	if u.Host == "" {
		return "", false, "", errors.New("missing upstream host")
	}

	host := u.Hostname()
	port := u.Port()
	switch strings.ToLower(u.Scheme) {
	case "https":
		useTLS = true
		if port == "" {
			port = "443"
		}
	case "http":
		if port == "" {
			port = "80"
		}
	default:
		return "", false, "", fmt.Errorf("unsupported upstream scheme %q", u.Scheme)
	}

	return net.JoinHostPort(host, port), useTLS, host, nil
}

type closeWriter interface {
	CloseWrite() error
}

func spliceBidirectional(ctx context.Context, a, b net.Conn, idleTimeout time.Duration) {
	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		if idleTimeout <= 0 {
			_, _ = io.Copy(dst, src)
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
			return
		}

		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rErr := src.Read(buf)
			if n > 0 {
				lastActivity.Store(time.Now().UnixNano())
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				if _, wErr := dst.Write(buf[:n]); wErr != nil {
					_ = a.Close()
					_ = b.Close()
					return
				}
			}
			if rErr != nil {
				if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
					if time.Since(time.Unix(0, lastActivity.Load())) < idleTimeout {
						continue
					}
					_ = a.Close()
					_ = b.Close()
					return
				}
				if cw, ok := dst.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
				return
			}
		}
	}

	go copyDir(b, a)
	go copyDir(a, b)
	wg.Wait()
}
