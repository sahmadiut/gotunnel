package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	AuthVersion byte = 0x01

	RoleControl byte = 0x01
	RoleData    byte = 0x02

	StatusOK byte = 0x00

	EKMLabel  = "gotunnel-auth-v1"
	EKMLength = 32

	ClientAuthMsgLen = 1 + 1 + 8 + 16 + 32 // 58 bytes
	ServerAuthMsgLen = 1 + 8 + 16 + 32     // 57 bytes
)

// EKMExporter abstracts tls.ConnectionState.ExportKeyingMaterial for both stdlib tls and utls.
type EKMExporter interface {
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
}

// ServerAuthConfig configures Edge-side 1-RTT EKM-HMAC verification.
type ServerAuthConfig struct {
	Secret       []byte
	MaxClockSkew time.Duration
	AuthTimeout  time.Duration
	NonceCache   *NonceCache
	Now          func() time.Time
}

// ClientAuthConfig configures Exit-side 1-RTT EKM-HMAC authentication.
type ClientAuthConfig struct {
	Secret       []byte
	Role         byte
	MaxClockSkew time.Duration
	AuthTimeout  time.Duration
	Now          func() time.Time
}

// ServerHandshake performs the Edge side of the 1-RTT EKM-HMAC mutual auth handshake.
// On any verification failure, it writes NOTHING to conn and returns all raw bytes read
// so the caller can hand them seamlessly to the Stage 2 HTTP decoy fallback.
func ServerHandshake(conn net.Conn, exporter EKMExporter, cfg ServerAuthConfig) (byte, []byte, error) {
	if len(cfg.Secret) == 0 {
		return 0, nil, errors.New("server auth secret must not be empty")
	}
	if exporter == nil {
		return 0, nil, errors.New("EKM exporter must not be nil")
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 3 * time.Second
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = 30 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	if err := conn.SetDeadline(time.Now().Add(cfg.AuthTimeout)); err != nil {
		return 0, nil, fmt.Errorf("set auth deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	var buf [ClientAuthMsgLen]byte
	totalRead := 0

	for totalRead < ClientAuthMsgLen {
		n, err := conn.Read(buf[totalRead:])
		if n > 0 {
			totalRead += n
			// Fast-fail on clearly non-GoTunnel traffic (e.g., HTTP "GET /...") without waiting for timeout,
			// preserving the exact bytes read for Stage 2 decoy replay.
			if buf[0] != AuthVersion {
				return 0, append([]byte(nil), buf[:totalRead]...), fmt.Errorf("invalid auth version 0x%02x", buf[0])
			}
			if totalRead >= 2 && buf[1] != RoleControl && buf[1] != RoleData {
				return 0, append([]byte(nil), buf[:totalRead]...), fmt.Errorf("invalid auth role 0x%02x", buf[1])
			}
		}
		if err != nil {
			return 0, append([]byte(nil), buf[:totalRead]...), fmt.Errorf("read client auth frame (%d/%d bytes): %w", totalRead, ClientAuthMsgLen, err)
		}
	}

	raw := append([]byte(nil), buf[:totalRead]...)
	version := buf[0]
	role := buf[1]
	clientUnixMs := int64(binary.BigEndian.Uint64(buf[2:10]))
	var clientNonce [16]byte
	copy(clientNonce[:], buf[10:26])
	clientMAC := buf[26:58]

	now := nowFn()
	skew := now.Sub(time.UnixMilli(clientUnixMs))
	if skew < 0 {
		skew = -skew
	}
	if skew > cfg.MaxClockSkew {
		return 0, raw, fmt.Errorf("client timestamp skew %v exceeds max %v", skew, cfg.MaxClockSkew)
	}

	ekm, err := exporter.ExportKeyingMaterial(EKMLabel, nil, EKMLength)
	if err != nil {
		return 0, raw, fmt.Errorf("export keying material: %w", err)
	}

	expectedMAC := computeClientMAC(cfg.Secret, version, role, buf[2:10], clientNonce[:], ekm)
	if !hmac.Equal(clientMAC, expectedMAC) {
		return 0, raw, errors.New("client HMAC verification failed")
	}

	if cfg.NonceCache != nil && cfg.NonceCache.CheckAndInsert(clientNonce, now) {
		return 0, raw, errors.New("replayed client nonce detected")
	}

	// Build and send 57-byte server response: [1B status][8B unix_ms BE][16B echo_client_nonce][32B HMAC]
	var resp [ServerAuthMsgLen]byte
	resp[0] = StatusOK
	binary.BigEndian.PutUint64(resp[1:9], uint64(now.UnixMilli()))
	copy(resp[9:25], clientNonce[:])
	serverMAC := computeServerMAC(cfg.Secret, StatusOK, resp[1:9], clientNonce[:], ekm)
	copy(resp[25:57], serverMAC)

	if _, err := writeAll(conn, resp[:]); err != nil {
		return 0, nil, fmt.Errorf("write server auth response: %w", err)
	}

	return role, nil, nil
}

// ClientHandshake performs the Exit side of the 1-RTT EKM-HMAC mutual auth handshake.
func ClientHandshake(conn net.Conn, exporter EKMExporter, cfg ClientAuthConfig) error {
	if len(cfg.Secret) == 0 {
		return errors.New("client auth secret must not be empty")
	}
	if exporter == nil {
		return errors.New("EKM exporter must not be nil")
	}
	if cfg.Role != RoleControl && cfg.Role != RoleData {
		return fmt.Errorf("invalid client role 0x%02x", cfg.Role)
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = 5 * time.Second
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = 30 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	if err := conn.SetDeadline(time.Now().Add(cfg.AuthTimeout)); err != nil {
		return fmt.Errorf("set auth deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	ekm, err := exporter.ExportKeyingMaterial(EKMLabel, nil, EKMLength)
	if err != nil {
		return fmt.Errorf("export keying material: %w", err)
	}

	var clientNonce [16]byte
	if _, err := rand.Read(clientNonce[:]); err != nil {
		return fmt.Errorf("generate client nonce: %w", err)
	}

	var req [ClientAuthMsgLen]byte
	req[0] = AuthVersion
	req[1] = cfg.Role
	binary.BigEndian.PutUint64(req[2:10], uint64(nowFn().UnixMilli()))
	copy(req[10:26], clientNonce[:])
	mac := computeClientMAC(cfg.Secret, AuthVersion, cfg.Role, req[2:10], clientNonce[:], ekm)
	copy(req[26:58], mac)

	if _, err := writeAll(conn, req[:]); err != nil {
		return fmt.Errorf("write client auth frame: %w", err)
	}

	var resp [ServerAuthMsgLen]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("read server auth response: %w", err)
	}

	if resp[0] != StatusOK {
		return fmt.Errorf("server returned non-OK auth status 0x%02x", resp[0])
	}

	serverUnixMs := int64(binary.BigEndian.Uint64(resp[1:9]))
	skew := nowFn().Sub(time.UnixMilli(serverUnixMs))
	if skew < 0 {
		skew = -skew
	}
	if skew > cfg.MaxClockSkew {
		return fmt.Errorf("server timestamp skew %v exceeds max %v", skew, cfg.MaxClockSkew)
	}

	if !bytes.Equal(resp[9:25], clientNonce[:]) {
		return errors.New("server echoed nonce mismatch")
	}

	expectedServerMAC := computeServerMAC(cfg.Secret, resp[0], resp[1:9], resp[9:25], ekm)
	if !hmac.Equal(resp[25:57], expectedServerMAC) {
		return errors.New("server HMAC verification failed")
	}

	return nil
}

func computeClientMAC(secret []byte, version, role byte, unixMsBE, nonce, ekm []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte{version, role})
	mac.Write(unixMsBE)
	mac.Write(nonce)
	mac.Write(ekm)
	return mac.Sum(nil)
}

func computeServerMAC(secret []byte, status byte, unixMsBE, echoNonce, ekm []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte{status})
	mac.Write(unixMsBE)
	mac.Write(echoNonce)
	mac.Write(ekm)
	return mac.Sum(nil)
}

func writeAll(w io.Writer, data []byte) (int, error) {
	total := 0
	for total < len(data) {
		n, err := w.Write(data[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
