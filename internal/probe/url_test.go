package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in, defPort, host, port, path string
		isURL                         bool
	}{
		{"edge.example.com", "2087", "edge.example.com", "2087", "/", false},
		{"edge.example.com:443", "2087", "edge.example.com", "443", "/", false},
		{"https://cdn.example.com", "2087", "cdn.example.com", "443", "/", true},
		{"https://cdn.example.com:8443/health", "2087", "cdn.example.com", "8443", "/health", true},
		{"http://cdn.example.com/x", "2087", "cdn.example.com", "80", "/x", true},
	}
	for _, tc := range cases {
		got, err := ParseTarget(tc.in, tc.defPort)
		if err != nil {
			t.Fatalf("ParseTarget(%q): %v", tc.in, err)
		}
		if got.Host != tc.host || got.Port != tc.port || got.Path != tc.path || got.IsURL != tc.isURL {
			t.Fatalf("ParseTarget(%q)=%+v", tc.in, got)
		}
	}
}

func TestProbeHTTPSURLAndHeavyPOST(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()

	srv, err := Listen(net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	base := "https://127.0.0.1:" + port
	res := ProbeHTTPSURL(base+"/probe/health", 5*time.Second)
	if !res.OK {
		t.Fatalf("ProbeHTTPSURL failed: %+v", res)
	}
	heavy := probeHTTPSHeavyURL(base, "127.0.0.1", time.Second)
	if !heavy.OK {
		t.Fatalf("HTTPS heavy failed: %+v", heavy)
	}

	// CDN-style request: HTTPS with an explicit Host/SNI and the probe path.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: "cdn.example.com", MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2: false,
		},
	}
	resp, err := client.Get(base + "/probe/health")
	if err != nil {
		t.Fatalf("cdn-style health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cdn-style status %d", resp.StatusCode)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep, err := RunClientHTTPS(ctx, "edge", "127.0.0.1", port, port, base, 3*time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !resultOK(rep.Light, "HTTPS") {
		t.Fatalf("HTTPS light failed: %+v", rep.Light)
	}
	if !resultOK(rep.Heavy, "HTTPS-heavy") && len(rep.Heavy) > 0 {
		for _, r := range rep.Heavy {
			if r.Name == "HTTPS-heavy" && !r.OK {
				t.Fatalf("HTTPS-heavy failed: %+v", r)
			}
		}
	}
}
