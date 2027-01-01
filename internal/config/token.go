package config

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
)

const (
	// TokenPrefix is the versioned prefix for GoTunnel v1 Join Tokens.
	TokenPrefix = "GTK1."
	// TokenVersion is the supported Join Token schema version.
	TokenVersion = 1
)

// TokenPayload contains the Exit bootstrap parameters carried in a Join Token.
// Note: ech_private_key and forwards are intentionally excluded from this payload.
type TokenPayload struct {
	Version       int    `json:"v"`
	Addr          string `json:"addr"`
	Secret        string `json:"s"`
	InnerSNI      string `json:"isni"`
	OuterSNI      string `json:"osni"`
	ECHConfigList string `json:"ech"`
	Topology      string `json:"topo,omitempty"`
	Transport     string `json:"tr,omitempty"`
	ECHPrivateKey string `json:"echk,omitempty"`
}

// EncodeToken serializes TokenPayload to JSON, appends a 4-byte big-endian IEEE CRC32 checksum,
// encodes with base64.RawURLEncoding, and prefixes with "GTK1.".
func EncodeToken(p TokenPayload) (string, error) {
	if p.Version == 0 {
		p.Version = TokenVersion
	}
	if err := validateTokenPayload(p); err != nil {
		return "", err
	}

	jsonBytes, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal token payload: %w", err)
	}

	checksum := crc32.ChecksumIEEE(jsonBytes)
	buf := make([]byte, len(jsonBytes)+4)
	copy(buf, jsonBytes)
	binary.BigEndian.PutUint32(buf[len(jsonBytes):], checksum)

	return TokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// DecodeToken verifies the "GTK1." prefix, base64 encoding, IEEE CRC32 checksum,
// schema version, and required fields.
func DecodeToken(token string) (TokenPayload, error) {
	trimmed := strings.TrimSpace(token)
	if !strings.HasPrefix(trimmed, TokenPrefix) {
		return TokenPayload{}, fmt.Errorf("invalid token prefix: expected %q", TokenPrefix)
	}

	encoded := strings.TrimPrefix(trimmed, TokenPrefix)
	if encoded == "" {
		return TokenPayload{}, errors.New("empty token body")
	}

	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return TokenPayload{}, fmt.Errorf("decode token base64: %w", err)
	}
	if len(raw) < 5 {
		return TokenPayload{}, errors.New("token payload is truncated")
	}

	jsonBytes := raw[:len(raw)-4]
	expectedCRC := binary.BigEndian.Uint32(raw[len(raw)-4:])
	actualCRC := crc32.ChecksumIEEE(jsonBytes)
	if actualCRC != expectedCRC {
		return TokenPayload{}, fmt.Errorf("token checksum mismatch (expected 0x%08x, got 0x%08x)", expectedCRC, actualCRC)
	}

	var payload TokenPayload
	if err := json.Unmarshal(jsonBytes, &payload); err != nil {
		return TokenPayload{}, fmt.Errorf("unmarshal token JSON: %w", err)
	}
	if err := validateTokenPayload(payload); err != nil {
		return TokenPayload{}, err
	}

	return payload, nil
}

func validateTokenPayload(p TokenPayload) error {
	if p.Version != TokenVersion {
		return fmt.Errorf("unsupported token version %d (expected %d)", p.Version, TokenVersion)
	}
	if strings.TrimSpace(p.Addr) == "" {
		return errors.New("token missing required field: addr")
	}
	if strings.TrimSpace(p.Secret) == "" {
		return errors.New("token missing required field: s (secret)")
	}
	if strings.TrimSpace(p.InnerSNI) == "" {
		return errors.New("token missing required field: isni (inner_sni)")
	}
	if strings.TrimSpace(p.OuterSNI) == "" {
		return errors.New("token missing required field: osni (outer_sni)")
	}
	if strings.TrimSpace(p.ECHConfigList) == "" {
		return errors.New("token missing required field: ech (ech_config_list)")
	}
	if p.Topology != "" {
		switch strings.ToLower(strings.TrimSpace(p.Topology)) {
		case TopologyReverse, TopologyDirect:
		default:
			return fmt.Errorf("token has invalid topology %q", p.Topology)
		}
	}
	if p.Transport != "" {
		switch strings.ToLower(strings.TrimSpace(p.Transport)) {
		case TransportTLS, TransportICMP, TransportHTTPS:
		default:
			return fmt.Errorf("token has invalid transport %q", p.Transport)
		}
	}
	if IsDirect(p.Topology) && strings.TrimSpace(p.ECHPrivateKey) == "" {
		return errors.New("token missing required field: echk (ech_private_key) for direct topology")
	}
	return nil
}

// MaskSecret redacts a secret string for safe display in CLI output.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) == 0 {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}
