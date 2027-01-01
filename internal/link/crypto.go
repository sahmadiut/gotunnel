package link

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	aeadOverhead = chacha20poly1305.Overhead
	nonceSize    = chacha20poly1305.NonceSize
	linkInfo     = "gotunnel-link-v1"
)

func deriveKey(secret []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("link secret must not be empty")
	}
	key, err := hkdf.Key(sha256.New, secret, nil, linkInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive link key: %w", err)
	}
	return key, nil
}

func seal(key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, nonceSize+len(plaintext)+aeadOverhead)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plaintext, nil), nil
}

func open(key, packet []byte) ([]byte, error) {
	if len(packet) < nonceSize+aeadOverhead {
		return nil, errors.New("sealed packet too short")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := packet[:nonceSize]
	plain, err := aead.Open(nil, nonce, packet[nonceSize:], nil)
	if err != nil {
		return nil, errors.New("link packet authentication failed")
	}
	return plain, nil
}

func randomSessionID() ([8]byte, error) {
	var id [8]byte
	_, err := io.ReadFull(rand.Reader, id[:])
	return id, err
}

func randomUint16() (uint16, error) {
	var b [2]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint16(b[:])
	if v == 0 {
		v = 1
	}
	return v, nil
}
