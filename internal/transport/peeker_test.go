package transport

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	gtcrypto "github.com/sahmadiut/gotunnel/internal/crypto"
)

func TestInspectClientHello_PlainHTTP(t *testing.T) {
	payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	go func() {
		_, _ = c2.Write(payload)
		_ = c2.Close()
	}()

	peeked, info, err := InspectClientHello(c1, 2*time.Second)
	if err != nil {
		t.Fatalf("InspectClientHello failed: %v", err)
	}
	if info.IsTLS || info.IsTLS13 || info.HasECH {
		t.Fatalf("expected non-TLS info for HTTP, got %+v", info)
	}

	replayed, err := io.ReadAll(peeked)
	if err != nil {
		t.Fatalf("ReadAll on PeekedConn failed: %v", err)
	}
	if !bytes.Equal(replayed, payload) {
		t.Fatalf("replayed bytes mismatch:\ngot:  %q\nwant: %q", replayed, payload)
	}
}

func TestInspectClientHello_TLS13WithoutECH(t *testing.T) {
	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	go func() {
		cli := tls.Client(c2, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         "plain.example.com",
			InsecureSkipVerify: true,
		})
		_ = cli.Handshake()
		_ = c2.Close()
	}()

	peeked, info, err := InspectClientHello(c1, 2*time.Second)
	if err != nil {
		t.Fatalf("InspectClientHello failed: %v", err)
	}
	if !info.IsTLS || !info.IsTLS13 || info.HasECH {
		t.Fatalf("expected IsTLS=true IsTLS13=true HasECH=false, got %+v", info)
	}
	if info.OuterSNI != "plain.example.com" {
		t.Fatalf("expected OuterSNI=plain.example.com, got %q", info.OuterSNI)
	}

	// Verify peeked bytes begin with TLS handshake record (0x16 0x03).
	var head [2]byte
	if _, err := io.ReadFull(peeked, head[:]); err != nil {
		t.Fatalf("reading from PeekedConn failed: %v", err)
	}
	if head[0] != 0x16 || head[1] != 0x03 {
		t.Fatalf("expected TLS record header 0x16 0x03, got 0x%02x 0x%02x", head[0], head[1])
	}
}

func TestInspectClientHello_TLS13WithRealECH(t *testing.T) {
	kp, err := gtcrypto.GenerateECHKeyPair("outer.example-decoy.com")
	if err != nil {
		t.Fatalf("GenerateECHKeyPair: %v", err)
	}

	c1, c2 := net.Pipe()
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

	go func() {
		cli := tls.Client(c2, &tls.Config{
			MinVersion:                     tls.VersionTLS13,
			ServerName:                     "tunnel.internal",
			EncryptedClientHelloConfigList: kp.ECHConfigList,
			InsecureSkipVerify:             true,
		})
		_ = cli.Handshake()
		_ = c2.Close()
	}()

	peeked, info, err := InspectClientHello(c1, 2*time.Second)
	if err != nil {
		t.Fatalf("InspectClientHello failed: %v", err)
	}
	if !info.IsTLS || !info.IsTLS13 || !info.HasECH {
		t.Fatalf("expected IsTLS=true IsTLS13=true HasECH=true, got %+v", info)
	}
	if info.OuterSNI != "outer.example-decoy.com" {
		t.Fatalf("expected OuterSNI=outer.example-decoy.com, got %q", info.OuterSNI)
	}

	// Confirm peeked bytes still start cleanly with TLS record header.
	var head [5]byte
	if _, err := io.ReadFull(peeked, head[:]); err != nil {
		t.Fatalf("reading peeked header failed: %v", err)
	}
	if head[0] != 0x16 {
		t.Fatalf("expected 0x16 record type, got 0x%02x", head[0])
	}
}

func TestInspectClientHello_TruncatedGarbageAndTimeout(t *testing.T) {
	cases := []struct {
		name string
		data []byte
	}{
		{name: "short 2 bytes", data: []byte{0x16, 0x03}},
		{name: "truncated TLS record", data: []byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00}},
		{name: "random garbage", data: []byte{0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xFA}},
		{name: "ssh banner", data: []byte("SSH-2.0-OpenSSH_9.6\r\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

			go func() {
				_, _ = c2.Write(tc.data)
				_ = c2.Close()
			}()

			peeked, info, err := InspectClientHello(c1, 2*time.Second)
			if err != nil {
				t.Fatalf("InspectClientHello failed: %v", err)
			}
			if info.HasECH {
				t.Fatalf("garbage/truncated input should not report HasECH=true")
			}
			got, _ := io.ReadAll(peeked)
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("peeked bytes not preserved: got %x, want %x", got, tc.data)
			}
		})
	}

	t.Run("timeout on silent client", func(t *testing.T) {
		c1, c2 := net.Pipe()
		t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })

		_, _, err := InspectClientHello(c1, 50*time.Millisecond)
		if err == nil {
			t.Fatal("expected timeout error on silent client")
		}
	})
}
