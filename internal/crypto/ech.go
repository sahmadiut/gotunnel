package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
)

const (
	// echConfigVersion is the TLS ECH config version supported by Go 1.24+ crypto/tls (RFC 9180 / draft-ietf-tls-esni).
	echConfigVersion uint16 = 0xfe0d

	// HPKE identifiers (RFC 9180).
	hpkeKEMX25519HKDFSHA256 uint16 = 0x0020
	hpkeKDFHKDFSHA256       uint16 = 0x0001
	hpkeAEADAES128GCM       uint16 = 0x0001
	hpkeAEADChaCha20Poly    uint16 = 0x0003
)

// ECHKeyPair holds the generated ECHConfigList, single ECHConfig, and raw X25519 private key.
type ECHKeyPair struct {
	ConfigID      uint8
	OuterSNI      string
	ECHConfig     []byte
	ECHConfigList []byte
	PrivateKey    []byte
}

// ConfigListBase64 returns the Base64-encoded wire-format ECHConfigList.
func (k *ECHKeyPair) ConfigListBase64() string {
	return base64.StdEncoding.EncodeToString(k.ECHConfigList)
}

// PrivateKeyBase64 returns the Base64-encoded raw X25519 HPKE private key.
func (k *ECHKeyPair) PrivateKeyBase64() string {
	return base64.StdEncoding.EncodeToString(k.PrivateKey)
}

// GenerateECHKeyPair generates a fresh X25519 HPKE keypair and RFC-compliant ECHConfigList
// embedding outerSNI as public_name (with HKDF-SHA256 + AES-128-GCM and ChaCha20-Poly1305).
func GenerateECHKeyPair(outerSNI string) (*ECHKeyPair, error) {
	outerSNI = strings.TrimSpace(outerSNI)
	if outerSNI == "" {
		return nil, errors.New("outer SNI must not be empty")
	}
	if len(outerSNI) > 255 {
		return nil, fmt.Errorf("outer SNI length %d exceeds 255 bytes", len(outerSNI))
	}

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	pubBytes := privKey.PublicKey().Bytes()
	privBytes := privKey.Bytes()

	var configIDBuf [1]byte
	if _, err := rand.Read(configIDBuf[:]); err != nil {
		return nil, fmt.Errorf("generate ECH config_id: %w", err)
	}
	configID := configIDBuf[0]

	echConfig := marshalECHConfig(configID, pubBytes, outerSNI)
	echConfigList := make([]byte, 2+len(echConfig))
	binary.BigEndian.PutUint16(echConfigList[:2], uint16(len(echConfig)))
	copy(echConfigList[2:], echConfig)

	return &ECHKeyPair{
		ConfigID:      configID,
		OuterSNI:      outerSNI,
		ECHConfig:     echConfig,
		ECHConfigList: echConfigList,
		PrivateKey:    privBytes,
	}, nil
}

func marshalECHConfig(configID uint8, pubKey []byte, publicName string) []byte {
	// ECHConfigContents:
	// - config_id: 1 byte
	// - kem_id: 2 bytes (0x0020)
	// - public_key: 2-byte length + 32 bytes
	// - cipher_suites: 2-byte length (8) + 2 * (kdf_id 2B + aead_id 2B)
	// - maximum_name_length: 1 byte (64)
	// - public_name: 1-byte length + len(publicName)
	// - extensions: 2-byte length (0)
	contentsLen := 1 + 2 + 2 + len(pubKey) + 2 + 8 + 1 + 1 + len(publicName) + 2
	buf := make([]byte, 4+contentsLen)

	// ECHConfig header
	binary.BigEndian.PutUint16(buf[0:2], echConfigVersion)
	binary.BigEndian.PutUint16(buf[2:4], uint16(contentsLen))

	off := 4
	buf[off] = configID
	off++

	binary.BigEndian.PutUint16(buf[off:off+2], hpkeKEMX25519HKDFSHA256)
	off += 2

	binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(pubKey)))
	off += 2
	copy(buf[off:off+len(pubKey)], pubKey)
	off += len(pubKey)

	// Two cipher suites: (HKDF-SHA256, AES-128-GCM) and (HKDF-SHA256, ChaCha20-Poly1305)
	binary.BigEndian.PutUint16(buf[off:off+2], 8)
	off += 2
	binary.BigEndian.PutUint16(buf[off:off+2], hpkeKDFHKDFSHA256)
	binary.BigEndian.PutUint16(buf[off+2:off+4], hpkeAEADAES128GCM)
	off += 4
	binary.BigEndian.PutUint16(buf[off:off+2], hpkeKDFHKDFSHA256)
	binary.BigEndian.PutUint16(buf[off+2:off+4], hpkeAEADChaCha20Poly)
	off += 4

	// maximum_name_length
	buf[off] = 64
	off++

	// public_name
	buf[off] = uint8(len(publicName))
	off++
	copy(buf[off:off+len(publicName)], publicName)
	off += len(publicName)

	// extensions (empty)
	binary.BigEndian.PutUint16(buf[off:off+2], 0)

	return buf
}

// BuildServerECHKeys decodes Base64 ECHConfigList and ECHPrivateKey into Go 1.24+
// []tls.EncryptedClientHelloKey ready for tls.Config.EncryptedClientHelloKeys.
func BuildServerECHKeys(configListB64, privKeyB64 string) ([]tls.EncryptedClientHelloKey, error) {
	configList, err := base64.StdEncoding.DecodeString(strings.TrimSpace(configListB64))
	if err != nil {
		return nil, fmt.Errorf("decode ech_config_list base64: %w", err)
	}
	privKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privKeyB64))
	if err != nil {
		return nil, fmt.Errorf("decode ech_private_key base64: %w", err)
	}
	if len(privKey) == 0 {
		return nil, errors.New("ech_private_key is empty")
	}

	echConfig, err := ExtractFirstECHConfig(configList)
	if err != nil {
		return nil, err
	}

	return []tls.EncryptedClientHelloKey{
		{
			Config:      echConfig,
			PrivateKey:  privKey,
			SendAsRetry: false,
		},
	}, nil
}

// ExtractFirstECHConfig validates an ECHConfigList wire encoding and extracts its first ECHConfig entry.
func ExtractFirstECHConfig(configList []byte) ([]byte, error) {
	if len(configList) < 6 {
		return nil, errors.New("ech_config_list is too short")
	}
	listLen := int(binary.BigEndian.Uint16(configList[:2]))
	if listLen != len(configList)-2 {
		return nil, fmt.Errorf("ech_config_list length prefix (%d) does not match payload (%d)", listLen, len(configList)-2)
	}
	body := configList[2:]
	if len(body) < 4 {
		return nil, errors.New("ech_config entry is too short")
	}
	version := binary.BigEndian.Uint16(body[0:2])
	if version != echConfigVersion {
		return nil, fmt.Errorf("unsupported ECHConfig version 0x%04x", version)
	}
	entryLen := int(binary.BigEndian.Uint16(body[2:4]))
	if 4+entryLen > len(body) {
		return nil, fmt.Errorf("ech_config entry length (%d) exceeds list body (%d)", entryLen, len(body)-4)
	}
	entry := make([]byte, 4+entryLen)
	copy(entry, body[:4+entryLen])
	return entry, nil
}

// RealECHGenerator implements config.ECHKeyGenerator using real X25519 HPKE/ECH keygen.
type RealECHGenerator struct{}

// Generate produces real ECHConfigList and ECHPrivateKey Base64 strings.
func (RealECHGenerator) Generate(outerSNI string) (config.ECHMaterial, error) {
	kp, err := GenerateECHKeyPair(outerSNI)
	if err != nil {
		return config.ECHMaterial{}, err
	}
	return config.ECHMaterial{
		ConfigList: kp.ConfigListBase64(),
		PrivateKey: kp.PrivateKeyBase64(),
	}, nil
}

// GenerateSelfSignedCertInMemory generates a self-signed ECDSA P-256 certificate for sni valid for 10 years.
func GenerateSelfSignedCertInMemory(sni string) (tls.Certificate, []byte, []byte, error) {
	sni = strings.TrimSpace(sni)
	if sni == "" {
		return tls.Certificate{}, nil, nil, errors.New("SNI must not be empty")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate ECDSA P-256 key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("generate certificate serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: sni,
		},
		DNSNames:              []string{sni},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("create self-signed certificate: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("marshal EC private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("parse generated X509 key pair: %w", err)
	}
	return tlsCert, certPEM, keyPEM, nil
}

// GenerateSelfSignedCert creates an ECDSA P-256 self-signed certificate for sni and writes
// certPath (0644) and keyPath (0600).
func GenerateSelfSignedCert(sni, certPath, keyPath string) error {
	_, certPEM, keyPEM, err := GenerateSelfSignedCertInMemory(sni)
	if err != nil {
		return err
	}

	for _, p := range []string{certPath, keyPath} {
		if dir := filepath.Dir(p); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create directory for %q: %w", p, err)
			}
		}
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("write certificate %q: %w", certPath, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write private key %q: %w", keyPath, err)
	}
	return nil
}
