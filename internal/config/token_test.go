package config

import (
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"
)

func TestToken_RoundTrip(t *testing.T) {
	orig := TokenPayload{
		Version:       1,
		Addr:          "edge.example.com:443",
		Secret:        "dGVzdC1zZWNyZXQtMzItYnl0ZXMtbG9uZy1rZXkhISE=",
		InnerSNI:      "tunnel.internal",
		OuterSNI:      "cdn.example.com",
		ECHConfigList: "AEf+DQBD...",
	}

	encoded, err := EncodeToken(orig)
	if err != nil {
		t.Fatalf("EncodeToken failed: %v", err)
	}
	if !strings.HasPrefix(encoded, TokenPrefix) {
		t.Fatalf("expected token to start with %q, got %q", TokenPrefix, encoded)
	}

	decoded, err := DecodeToken(encoded)
	if err != nil {
		t.Fatalf("DecodeToken failed: %v", err)
	}
	if decoded != orig {
		t.Fatalf("decoded payload mismatch:\ngot:  %+v\nwant: %+v", decoded, orig)
	}
}

func TestToken_Rejections(t *testing.T) {
	validToken, err := EncodeToken(TokenPayload{
		Version:       1,
		Addr:          "1.2.3.4:443",
		Secret:        "super-secret-value",
		InnerSNI:      "inner.example",
		OuterSNI:      "outer.example",
		ECHConfigList: "ech-b64-data",
	})
	if err != nil {
		t.Fatalf("EncodeToken failed: %v", err)
	}

	t.Run("missing prefix", func(t *testing.T) {
		if _, err := DecodeToken(strings.TrimPrefix(validToken, TokenPrefix)); err == nil {
			t.Fatal("expected error for missing prefix")
		}
	})

	t.Run("wrong prefix GTK2", func(t *testing.T) {
		bad := "GTK2." + strings.TrimPrefix(validToken, TokenPrefix)
		if _, err := DecodeToken(bad); err == nil {
			t.Fatal("expected error for wrong prefix GTK2.")
		}
	})

	t.Run("truncated token", func(t *testing.T) {
		if _, err := DecodeToken("GTK1.AAAA"); err == nil {
			t.Fatal("expected error for truncated token")
		}
	})

	t.Run("single bit-flip CRC32 mismatch", func(t *testing.T) {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(validToken, TokenPrefix))
		if err != nil {
			t.Fatalf("base64 decode failed: %v", err)
		}
		// Flip 1 bit in the JSON payload.
		raw[5] ^= 0x01
		corrupted := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
		_, err = DecodeToken(corrupted)
		if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("expected checksum mismatch error, got: %v", err)
		}
	})

	t.Run("invalid JSON with valid CRC32", func(t *testing.T) {
		badJSON := []byte("{not-valid-json")
		buf := make([]byte, len(badJSON)+4)
		copy(buf, badJSON)
		binary.BigEndian.PutUint32(buf[len(badJSON):], crc32.ChecksumIEEE(badJSON))
		tok := TokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
		if _, err := DecodeToken(tok); err == nil {
			t.Fatal("expected error for invalid JSON")
		}
	})

	t.Run("missing required field", func(t *testing.T) {
		incompleteJSON := []byte(`{"v":1,"addr":"1.2.3.4:443","s":"","isni":"a","osni":"b","ech":"c"}`)
		buf := make([]byte, len(incompleteJSON)+4)
		copy(buf, incompleteJSON)
		binary.BigEndian.PutUint32(buf[len(incompleteJSON):], crc32.ChecksumIEEE(incompleteJSON))
		tok := TokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
		if _, err := DecodeToken(tok); err == nil {
			t.Fatal("expected error for missing secret field")
		}
	})
}

func TestMaskSecret(t *testing.T) {
	secret := "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefgh"
	masked := MaskSecret(secret)
	if masked == secret {
		t.Fatal("masked secret must not equal raw secret")
	}
	if strings.Contains(masked, "EFGHIJKL") {
		t.Fatalf("masked secret leaked middle characters: %q", masked)
	}
	if !strings.HasPrefix(masked, "ABCD") || !strings.HasSuffix(masked, "efgh") {
		t.Fatalf("unexpected masked format: %q", masked)
	}
	if MaskSecret("short") != "****" {
		t.Fatalf("expected short secret to mask to ****, got %q", MaskSecret("short"))
	}
}
