package config

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultOuterSNI is the default outer ECH SNI used by 'gotunnel init edge'.
	DefaultOuterSNI = "www.cloudflare.com"
	// DefaultDecoyTLS is the default Stage 1 L4 TLS decoy used by 'gotunnel init edge'.
	DefaultDecoyTLS = "www.cloudflare.com:443"
	// DefaultEdgeConfigPath is the default output path for 'gotunnel init edge'.
	DefaultEdgeConfigPath = "/etc/gotunnel/edge.yaml"
	// DefaultExitConfigPath is the default output path for 'gotunnel init exit'.
	DefaultExitConfigPath = "/etc/gotunnel/exit.yaml"

	ipLookupTimeout = 2 * time.Second
)

// PublicIPDetector resolves the Edge server's public IPv4 address when --public-host is omitted.
type PublicIPDetector func(ctx context.Context) (string, error)

var defaultPublicIPEndpoints = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
}

// DetectPublicIP determines the server's public IPv4 address using a fast local-first strategy:
//  1. Inspect local network interfaces for a globally routable IPv4 address (zero network calls).
//  2. Fall back to short-timeout (2s) HTTPS lookup endpoints when behind NAT.
//  3. Fall back to the first non-loopback local IPv4 if offline, or return an error advising --public-host.
func DetectPublicIP(ctx context.Context) (string, error) {
	return detectPublicIPWith(ctx, net.InterfaceAddrs, defaultPublicIPEndpoints, nil)
}

func detectPublicIPWith(
	ctx context.Context,
	addrsFn func() ([]net.Addr, error),
	endpoints []string,
	httpClient *http.Client,
) (string, error) {
	var fallbackPrivate string
	if addrsFn != nil {
		if addrs, err := addrsFn(); err == nil {
			for _, addr := range addrs {
				ip := extractIP(addr)
				if ip == nil {
					continue
				}
				ip4 := ip.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsMulticast() {
					continue
				}
				if isPublicIPv4(ip4) {
					return ip4.String(), nil
				}
				if fallbackPrivate == "" {
					fallbackPrivate = ip4.String()
				}
			}
		}
	}

	if httpClient == nil {
		httpClient = &http.Client{Timeout: ipLookupTimeout}
	}
	for _, endpoint := range endpoints {
		reqCtx, cancel := context.WithTimeout(ctx, ipLookupTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		candidate := strings.TrimSpace(string(body))
		if parsed := net.ParseIP(candidate); parsed != nil && parsed.To4() != nil {
			return parsed.To4().String(), nil
		}
	}

	if fallbackPrivate != "" {
		return fallbackPrivate, nil
	}
	return "", errors.New("unable to auto-detect public IP; specify --public-host explicitly")
}

func extractIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

func isPublicIPv4(ip4 net.IP) bool {
	if ip4 == nil || len(ip4) != net.IPv4len {
		return false
	}
	if ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsUnspecified() ||
		ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsMulticast() {
		return false
	}
	// Exclude RFC 6598 Carrier-Grade NAT (100.64.0.0/10).
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return false
	}
	return true
}
