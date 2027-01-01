package crypto

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// TLSStateInfo provides engine-agnostic negotiated TLS connection metadata.
type TLSStateInfo struct {
	Version     uint16
	ServerName  string
	ECHAccepted bool
}

// TLSConn is a unified interface implemented by both stdlib crypto/tls and utls connections.
type TLSConn interface {
	net.Conn
	EKMExporter
	ConnectionStateInfo() TLSStateInfo
}

// DialConfig configures the Exit TLS 1.3 + ECH dialer.
type DialConfig struct {
	Engine             string // "utls" or "stdlib"
	Fingerprint        string // "chrome", "firefox", "safari", "randomized"
	InnerSNI           string
	OuterSNI           string
	ECHConfigList      []byte
	InsecureSkipVerify bool
	DialTimeout        time.Duration
}

// DialTLS dials addr over TCP and performs a TLS 1.3 + ECH handshake using either
// Go's stdlib crypto/tls or refraction-networking/utls.
func DialTLS(ctx context.Context, addr string, cfg DialConfig) (TLSConn, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("dial address must not be empty")
	}
	if strings.TrimSpace(cfg.InnerSNI) == "" {
		return nil, errors.New("inner SNI must not be empty")
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", addr, err)
	}

	conn, err := HandshakeTLS(ctx, rawConn, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return conn, nil
}

// HandshakeTLS performs a TLS 1.3 + ECH client handshake over an already-connected stream.
func HandshakeTLS(ctx context.Context, rawConn net.Conn, cfg DialConfig) (TLSConn, error) {
	if rawConn == nil {
		return nil, errors.New("raw connection must not be nil")
	}
	if strings.TrimSpace(cfg.InnerSNI) == "" {
		return nil, errors.New("inner SNI must not be empty")
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	engine := strings.ToLower(strings.TrimSpace(cfg.Engine))
	if engine == "" {
		engine = "utls"
	}

	switch engine {
	case "stdlib":
		return handshakeStdlib(handshakeCtx, rawConn, cfg)
	case "utls":
		return handshakeUTLS(handshakeCtx, rawConn, cfg)
	default:
		return nil, fmt.Errorf("unsupported TLS engine %q (must be utls or stdlib)", cfg.Engine)
	}
}

type stdlibTLSConn struct {
	*tls.Conn
}

func (c *stdlibTLSConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	cs := c.ConnectionState()
	return cs.ExportKeyingMaterial(label, context, length)
}

func (c *stdlibTLSConn) ConnectionStateInfo() TLSStateInfo {
	cs := c.ConnectionState()
	return TLSStateInfo{
		Version:     cs.Version,
		ServerName:  cs.ServerName,
		ECHAccepted: cs.ECHAccepted,
	}
}

func handshakeStdlib(ctx context.Context, rawConn net.Conn, cfg DialConfig) (TLSConn, error) {
	tlsCfg := &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     cfg.InnerSNI,
		EncryptedClientHelloConfigList: cfg.ECHConfigList,
		InsecureSkipVerify:             cfg.InsecureSkipVerify,
	}
	conn := tls.Client(rawConn, tlsCfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("stdlib TLS handshake: %w", err)
	}
	return &stdlibTLSConn{Conn: conn}, nil
}

type utlsTLSConn struct {
	*utls.UConn
}

func (c *utlsTLSConn) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	cs := c.ConnectionState()
	return cs.ExportKeyingMaterial(label, context, length)
}

func (c *utlsTLSConn) ConnectionStateInfo() TLSStateInfo {
	cs := c.ConnectionState()
	return TLSStateInfo{
		Version:     cs.Version,
		ServerName:  cs.ServerName,
		ECHAccepted: cs.ECHAccepted,
	}
}

func handshakeUTLS(ctx context.Context, rawConn net.Conn, cfg DialConfig) (TLSConn, error) {
	spec, err := buildUTLSSpec(cfg.Fingerprint, len(cfg.ECHConfigList) > 0)
	if err != nil {
		return nil, err
	}

	uCfg := &utls.Config{
		MinVersion:                     utls.VersionTLS13,
		ServerName:                     cfg.InnerSNI,
		EncryptedClientHelloConfigList: cfg.ECHConfigList,
		InsecureSkipVerify:             cfg.InsecureSkipVerify,
		Renegotiation:                  utls.RenegotiateNever,
	}

	uConn := utls.UClient(rawConn, uCfg, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, fmt.Errorf("utls (%s) apply preset: %w", cfg.Fingerprint, err)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("utls (%s) handshake: %w", cfg.Fingerprint, err)
	}
	return &utlsTLSConn{UConn: uConn}, nil
}

func buildUTLSSpec(fp string, wantECH bool) (utls.ClientHelloSpec, error) {
	var helloID utls.ClientHelloID
	randomize := false

	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome":
		helloID = utls.HelloChrome_Auto
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	case "safari":
		helloID = utls.HelloSafari_Auto
	case "randomized":
		helloID = processRandomizedHelloID()
		randomize = false
	default:
		return utls.ClientHelloSpec{}, fmt.Errorf("unsupported uTLS fingerprint %q (must be chrome, firefox, safari, or randomized)", fp)
	}

	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		return utls.ClientHelloSpec{}, fmt.Errorf("load uTLS spec for %q: %w", fp, err)
	}

	hasECHExt := false
	for _, ext := range spec.Extensions {
		// Keep the renegotiation_info wire extension for fingerprint fidelity while keeping
		// TLS 1.3 ExportKeyingMaterial enabled (utls disables EKM if Renegotiation != RenegotiateNever).
		if ri, ok := ext.(*utls.RenegotiationInfoExtension); ok {
			ri.Renegotiation = utls.RenegotiateNever
		}
		if _, ok := ext.(utls.EncryptedClientHelloExtension); ok {
			hasECHExt = true
		}
	}

	// Ensure presets that lack a GREASE ECH placeholder (e.g. Safari) can carry real ECH.
	if wantECH && !hasECHExt {
		echExt := utls.BoringGREASEECH()
		inserted := false
		for i, ext := range spec.Extensions {
			if _, isPad := ext.(*utls.UtlsPaddingExtension); isPad {
				spec.Extensions = append(spec.Extensions[:i], append([]utls.TLSExtension{echExt}, spec.Extensions[i:]...)...)
				inserted = true
				break
			}
		}
		if !inserted {
			spec.Extensions = append(spec.Extensions, echExt)
		}
	}

	if randomize {
		spec.Extensions = utls.ShuffleChromeTLSExtensions(spec.Extensions)
	}

	return spec, nil
}

var (
	processRandOnce    sync.Once
	processRandHelloID utls.ClientHelloID
)

// processRandomizedHelloID selects one browser profile once per process startup and reuses it
// across all dials so the node presents a consistent TLS fingerprint rather than switching every connection.
func processRandomizedHelloID() utls.ClientHelloID {
	processRandOnce.Do(func() {
		candidates := []utls.ClientHelloID{
			utls.HelloChrome_Auto,
			utls.HelloFirefox_Auto,
			utls.HelloSafari_Auto,
		}
		idx := 0
		if n, err := rand.Int(rand.Reader, big.NewInt(int64(len(candidates)))); err == nil {
			idx = int(n.Int64())
		}
		processRandHelloID = candidates[idx]
	})
	return processRandHelloID
}
