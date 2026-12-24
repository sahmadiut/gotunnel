package crypto

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestDialTLS_RealECHInterop_StdlibAndUTLS(t *testing.T) {
	kp, err := GenerateECHKeyPair("www.example-decoy.com")
	if err != nil {
		t.Fatalf("GenerateECHKeyPair failed: %v", err)
	}
	echKeys, err := BuildServerECHKeys(kp.ConfigListBase64(), kp.PrivateKeyBase64())
	if err != nil {
		t.Fatalf("BuildServerECHKeys failed: %v", err)
	}

	innerCert, _, _, err := GenerateSelfSignedCertInMemory("tunnel.internal")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCertInMemory inner failed: %v", err)
	}
	outerCert, _, _, err := GenerateSelfSignedCertInMemory("www.example-decoy.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCertInMemory outer failed: %v", err)
	}

	secret := []byte("real-ech-interop-test-secret-32b!")
	nonceCache := NewNonceCache(1024, 60*time.Second, nil)

	srvTLSConfig := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{innerCert, outerCert},
		EncryptedClientHelloKeys: echKeys,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	type serverResult struct {
		serverName  string
		echAccepted bool
		role        byte
		err         error
	}

	cases := []struct {
		name        string
		engine      string
		fingerprint string
	}{
		{name: "stdlib", engine: "stdlib", fingerprint: ""},
		{name: "utls-chrome", engine: "utls", fingerprint: "chrome"},
		{name: "utls-firefox", engine: "utls", fingerprint: "firefox"},
		{name: "utls-safari", engine: "utls", fingerprint: "safari"},
		{name: "utls-randomized", engine: "utls", fingerprint: "randomized"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resCh := make(chan serverResult, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					resCh <- serverResult{err: err}
					return
				}
				defer func() { _ = raw.Close() }()

				srvConn := tls.Server(raw, srvTLSConfig)
				if err := srvConn.Handshake(); err != nil {
					resCh <- serverResult{err: err}
					return
				}
				cs := srvConn.ConnectionState()
				role, _, err := ServerHandshake(srvConn, &cs, ServerAuthConfig{
					Secret:       secret,
					MaxClockSkew: 30 * time.Second,
					AuthTimeout:  5 * time.Second,
					NonceCache:   nonceCache,
				})
				resCh <- serverResult{
					serverName:  cs.ServerName,
					echAccepted: cs.ECHAccepted,
					role:        role,
					err:         err,
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := DialTLS(ctx, ln.Addr().String(), DialConfig{
				Engine:             tc.engine,
				Fingerprint:        tc.fingerprint,
				InnerSNI:           "tunnel.internal",
				OuterSNI:           "www.example-decoy.com",
				ECHConfigList:      kp.ECHConfigList,
				InsecureSkipVerify: true,
				DialTimeout:        5 * time.Second,
			})
			if err != nil {
				t.Fatalf("DialTLS(%s) failed: %v", tc.name, err)
			}
			defer func() { _ = conn.Close() }()

			info := conn.ConnectionStateInfo()
			if !info.ECHAccepted {
				t.Fatalf("client %s expected ECHAccepted=true", tc.name)
			}
			if info.ServerName != "tunnel.internal" {
				t.Fatalf("client %s expected ServerName=tunnel.internal, got %q", tc.name, info.ServerName)
			}

			if err := ClientHandshake(conn, conn, ClientAuthConfig{
				Secret:       secret,
				Role:         RoleData,
				MaxClockSkew: 30 * time.Second,
				AuthTimeout:  5 * time.Second,
			}); err != nil {
				t.Fatalf("ClientHandshake(%s) failed: %v", tc.name, err)
			}

			srvRes := <-resCh
			if srvRes.err != nil {
				t.Fatalf("server(%s) failed: %v", tc.name, srvRes.err)
			}
			if !srvRes.echAccepted {
				t.Fatalf("server(%s) expected ECHAccepted=true", tc.name)
			}
			if srvRes.serverName != "tunnel.internal" {
				t.Fatalf("server(%s) expected inner SNI tunnel.internal, got %q", tc.name, srvRes.serverName)
			}
			if srvRes.role != RoleData {
				t.Fatalf("server(%s) got role %d, want %d", tc.name, srvRes.role, RoleData)
			}
		})
	}
}

func TestUTLSRandomizedConsistentPerProcess(t *testing.T) {
	first := processRandomizedHelloID()
	for i := 0; i < 10; i++ {
		if got := processRandomizedHelloID(); got != first {
			t.Fatalf("randomized profile changed across calls: got %v, want %v", got, first)
		}
	}
}
