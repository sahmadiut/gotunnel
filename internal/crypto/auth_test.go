package crypto

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

type staticEKM []byte

func (s staticEKM) ExportKeyingMaterial(_ string, _ []byte, length int) ([]byte, error) {
	out := make([]byte, length)
	copy(out, s)
	return out, nil
}

func TestAuthHandshake_SuccessControlAndData(t *testing.T) {
	secret := []byte("shared-secret-32-bytes-minimum!!")
	ekm := staticEKM(bytes.Repeat([]byte{0xAB}, 32))
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cache := NewNonceCache(1024, 60*time.Second, func() time.Time { return now })

	for _, role := range []byte{RoleControl, RoleData} {
		c1, c2 := net.Pipe()
		srvErrCh := make(chan error, 1)
		var gotRole byte
		go func() {
			var err error
			gotRole, _, err = ServerHandshake(c1, ekm, ServerAuthConfig{
				Secret:       secret,
				MaxClockSkew: 30 * time.Second,
				AuthTimeout:  2 * time.Second,
				NonceCache:   cache,
				Now:          func() time.Time { return now },
			})
			srvErrCh <- err
		}()

		err := ClientHandshake(c2, ekm, ClientAuthConfig{
			Secret:       secret,
			Role:         role,
			MaxClockSkew: 30 * time.Second,
			AuthTimeout:  2 * time.Second,
			Now:          func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("ClientHandshake(role=%d) failed: %v", role, err)
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("ServerHandshake(role=%d) failed: %v", role, err)
		}
		if gotRole != role {
			t.Fatalf("got role %d, want %d", gotRole, role)
		}
		_ = c1.Close()
		_ = c2.Close()
	}
}

func TestAuthHandshake_WrongSecretSilentFail(t *testing.T) {
	ekm := staticEKM(bytes.Repeat([]byte{0x11}, 32))
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	c1, c2 := net.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		_, _, err := ServerHandshake(c1, ekm, ServerAuthConfig{
			Secret:       []byte("server-secret"),
			MaxClockSkew: 30 * time.Second,
			AuthTimeout:  1 * time.Second,
			Now:          func() time.Time { return now },
		})
		_ = c1.Close()
		srvDone <- err
	}()

	// Send valid-format frame with wrong secret, then confirm server wrote 0 bytes before closing.
	var req [ClientAuthMsgLen]byte
	req[0] = AuthVersion
	req[1] = RoleControl
	binary.BigEndian.PutUint64(req[2:10], uint64(now.UnixMilli()))
	mac := computeClientMAC([]byte("wrong-secret"), req[0], req[1], req[2:10], req[10:26], ekm)
	copy(req[26:58], mac)

	if _, err := c2.Write(req[:]); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	reply, _ := io.ReadAll(c2)
	_ = c2.Close()

	if err := <-srvDone; err == nil {
		t.Fatal("expected ServerHandshake to fail on wrong secret")
	}
	if len(reply) != 0 {
		t.Fatalf("expected server to write 0 bytes on failure, got %d bytes", len(reply))
	}
}

func TestAuthHandshake_ClockSkewReplayAndMismatchedEKM(t *testing.T) {
	secret := []byte("shared-secret")
	ekmA := staticEKM(bytes.Repeat([]byte{0xAA}, 32))
	ekmB := staticEKM(bytes.Repeat([]byte{0xBB}, 32))
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cache := NewNonceCache(1024, 60*time.Second, func() time.Time { return now })

	t.Run("clock skew rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		errCh := make(chan error, 1)
		go func() {
			_, _, err := ServerHandshake(c1, ekmA, ServerAuthConfig{
				Secret:       secret,
				MaxClockSkew: 30 * time.Second,
				AuthTimeout:  1 * time.Second,
				Now:          func() time.Time { return now },
			})
			_ = c1.Close()
			errCh <- err
		}()

		_ = ClientHandshake(c2, ekmA, ClientAuthConfig{
			Secret:       secret,
			Role:         RoleData,
			MaxClockSkew: 30 * time.Second,
			AuthTimeout:  1 * time.Second,
			Now:          func() time.Time { return now.Add(2 * time.Minute) },
		})
		if err := <-errCh; err == nil {
			t.Fatal("expected clock skew rejection")
		}
	})

	t.Run("mismatched EKM rejected (MITM protection)", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		errCh := make(chan error, 1)
		go func() {
			_, _, err := ServerHandshake(c1, ekmA, ServerAuthConfig{
				Secret:       secret,
				MaxClockSkew: 30 * time.Second,
				AuthTimeout:  1 * time.Second,
				Now:          func() time.Time { return now },
			})
			_ = c1.Close()
			errCh <- err
		}()

		_ = ClientHandshake(c2, ekmB, ClientAuthConfig{
			Secret:       secret,
			Role:         RoleData,
			MaxClockSkew: 30 * time.Second,
			AuthTimeout:  1 * time.Second,
			Now:          func() time.Time { return now },
		})
		if err := <-errCh; err == nil {
			t.Fatal("expected mismatched EKM rejection")
		}
	})

	t.Run("replayed nonce rejected", func(t *testing.T) {
		var req [ClientAuthMsgLen]byte
		req[0] = AuthVersion
		req[1] = RoleData
		binary.BigEndian.PutUint64(req[2:10], uint64(now.UnixMilli()))
		copy(req[10:26], []byte("fixed-nonce-1234"))
		copy(req[26:58], computeClientMAC(secret, req[0], req[1], req[2:10], req[10:26], ekmA))

		// First attempt succeeds.
		c1, c2 := net.Pipe()
		done1 := make(chan error, 1)
		go func() {
			_, _, err := ServerHandshake(c1, ekmA, ServerAuthConfig{
				Secret:       secret,
				MaxClockSkew: 30 * time.Second,
				AuthTimeout:  1 * time.Second,
				NonceCache:   cache,
				Now:          func() time.Time { return now },
			})
			_ = c1.Close()
			done1 <- err
		}()
		_, _ = c2.Write(req[:])
		_, _ = io.ReadAll(c2)
		_ = c2.Close()
		if err := <-done1; err != nil {
			t.Fatalf("first handshake with nonce failed: %v", err)
		}

		// Exact replay must fail.
		c3, c4 := net.Pipe()
		done2 := make(chan error, 1)
		go func() {
			_, _, err := ServerHandshake(c3, ekmA, ServerAuthConfig{
				Secret:       secret,
				MaxClockSkew: 30 * time.Second,
				AuthTimeout:  1 * time.Second,
				NonceCache:   cache,
				Now:          func() time.Time { return now },
			})
			_ = c3.Close()
			done2 <- err
		}()
		_, _ = c4.Write(req[:])
		_ = c4.Close()
		if err := <-done2; err == nil {
			t.Fatal("expected replayed nonce to be rejected")
		}
	})
}

func TestAuthHandshake_BufferedBytesPreservedOnHTTPProber(t *testing.T) {
	ekm := staticEKM(bytes.Repeat([]byte{0xCC}, 32))
	httpProbe := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	go func() {
		_, _ = c2.Write(httpProbe)
	}()

	_, buffered, err := ServerHandshake(c1, ekm, ServerAuthConfig{
		Secret:      []byte("secret"),
		AuthTimeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected ServerHandshake to fail on HTTP probe")
	}
	if !bytes.Equal(buffered, httpProbe) {
		t.Fatalf("buffered bytes mismatch:\ngot:  %q\nwant: %q", buffered, httpProbe)
	}
}
