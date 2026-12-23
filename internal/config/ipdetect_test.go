package config

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDetectPublicIPWith_LocalPublicFirst(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("100.64.1.2"), Mask: net.CIDRMask(10, 32)},
		&net.IPNet{IP: net.ParseIP("198.51.100.77"), Mask: net.CIDRMask(24, 32)},
	}
	ip, err := detectPublicIPWith(context.Background(), func() ([]net.Addr, error) {
		return addrs, nil
	}, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip != "198.51.100.77" {
		t.Fatalf("ip = %q, want 198.51.100.77", ip)
	}
}

func TestDetectPublicIPWith_HTTPFallbackWhenBehindNAT(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.99\n"))
	}))
	t.Cleanup(srv.Close)

	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("192.168.1.50"), Mask: net.CIDRMask(24, 32)},
	}
	ip, err := detectPublicIPWith(context.Background(), func() ([]net.Addr, error) {
		return addrs, nil
	}, []string{srv.URL}, srv.Client())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip != "203.0.113.99" {
		t.Fatalf("ip = %q, want 203.0.113.99", ip)
	}
}

func TestDetectPublicIPWith_OfflineFallbackToPrivateOrError(t *testing.T) {
	// When offline with a private IPv4, falls back to private IPv4.
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("192.168.10.20"), Mask: net.CIDRMask(24, 32)},
	}
	ip, err := detectPublicIPWith(context.Background(), func() ([]net.Addr, error) {
		return addrs, nil
	}, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip != "192.168.10.20" {
		t.Fatalf("ip = %q, want 192.168.10.20", ip)
	}

	// When no interfaces and no HTTP endpoints succeed, returns clear error advising --public-host.
	_, err = detectPublicIPWith(context.Background(), func() ([]net.Addr, error) {
		return nil, errors.New("no interfaces")
	}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "--public-host") {
		t.Fatalf("expected error advising --public-host, got: %v", err)
	}
}
