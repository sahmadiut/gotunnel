package crypto

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateECHKeyPair_AndBuildServerECHKeys(t *testing.T) {
	kp, err := GenerateECHKeyPair("www.example-decoy.com")
	if err != nil {
		t.Fatalf("GenerateECHKeyPair failed: %v", err)
	}
	if len(kp.PrivateKey) != 32 {
		t.Fatalf("expected 32-byte X25519 private key, got %d", len(kp.PrivateKey))
	}

	keys, err := BuildServerECHKeys(kp.ConfigListBase64(), kp.PrivateKeyBase64())
	if err != nil {
		t.Fatalf("BuildServerECHKeys failed: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 ECH key, got %d", len(keys))
	}

	innerCert, _, _, err := GenerateSelfSignedCertInMemory("tunnel.internal")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCertInMemory inner failed: %v", err)
	}
	outerCert, _, _, err := GenerateSelfSignedCertInMemory("www.example-decoy.com")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCertInMemory outer failed: %v", err)
	}

	srvCfg := &tls.Config{
		MinVersion:               tls.VersionTLS13,
		Certificates:             []tls.Certificate{innerCert, outerCert},
		EncryptedClientHelloKeys: keys,
	}

	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	errCh := make(chan error, 1)
	go func() {
		srv := tls.Server(c1, srvCfg)
		errCh <- srv.Handshake()
	}()

	cli := tls.Client(c2, &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "tunnel.internal",
		EncryptedClientHelloConfigList: kp.ECHConfigList,
		InsecureSkipVerify:             true,
	})
	if err := cli.Handshake(); err != nil {
		t.Fatalf("client ECH handshake failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server ECH handshake failed: %v", err)
	}

	cs := cli.ConnectionState()
	if !cs.ECHAccepted {
		t.Fatalf("expected ECHAccepted=true")
	}
	if cs.ServerName != "tunnel.internal" {
		t.Fatalf("expected inner ServerName=tunnel.internal, got %q", cs.ServerName)
	}
}

func TestGenerateSelfSignedCert_FilesAndPermissions(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "inner.crt")
	keyPath := filepath.Join(dir, "inner.key")

	if err := GenerateSelfSignedCert("tunnel.internal", certPath, keyPath); err != nil {
		t.Fatalf("GenerateSelfSignedCert failed: %v", err)
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat keyPath: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("keyPath permissions = %o, want 0600", perm)
	}

	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("tls.LoadX509KeyPair failed: %v", err)
	}
}
