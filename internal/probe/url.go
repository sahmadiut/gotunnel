package probe

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Target is a parsed probe destination. It accepts a hostname, host:port, or full HTTP(S) URL.
type Target struct {
	Raw     string
	Host    string
	Port    string
	Path    string
	Scheme  string
	IsURL   bool
	BaseURL string
}

// ParseTarget accepts "example.com", "example.com:443", or "https://cdn.example.com/path".
func ParseTarget(input, defaultPort string) (Target, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return Target{}, fmt.Errorf("empty probe target")
	}
	if defaultPort == "" {
		defaultPort = "443"
	}
	if strings.Contains(input, "://") {
		u, err := url.Parse(input)
		if err != nil {
			return Target{}, fmt.Errorf("invalid probe URL: %w", err)
		}
		if u.Host == "" {
			return Target{}, fmt.Errorf("probe URL is missing a host")
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "https" && scheme != "http" {
			return Target{}, fmt.Errorf("probe URL must use http or https")
		}
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			if scheme == "http" {
				port = "80"
			} else {
				port = "443"
			}
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
		return Target{
			Raw:     input,
			Host:    host,
			Port:    port,
			Path:    path,
			Scheme:  scheme,
			IsURL:   true,
			BaseURL: scheme + "://" + net.JoinHostPort(host, port),
		}, nil
	}
	host, port, err := net.SplitHostPort(input)
	if err != nil {
		host = input
		port = defaultPort
	}
	if host == "" {
		return Target{}, fmt.Errorf("probe target is missing a host")
	}
	return Target{
		Raw:     input,
		Host:    host,
		Port:    port,
		Path:    "/",
		Scheme:  "https",
		BaseURL: "https://" + net.JoinHostPort(host, port),
	}, nil
}

// ProbeHTTPSURL fetches a normal HTTPS or CDN URL and reports status, certificate, and timing.
func ProbeHTTPSURL(raw string, timeout time.Duration) Result {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	target, err := ParseTarget(raw, "443")
	if err != nil {
		return Result{Name: "HTTPS", Detail: err.Error()}
	}
	fetchURL := target.Raw
	if !target.IsURL {
		fetchURL = target.BaseURL + "/"
	} else if target.Scheme == "http" {
		fetchURL = target.Raw
	}
	start := time.Now()
	client := httpsURLClient(target.Host, timeout, true)
	resp, err := client.Get(fetchURL)
	verified := true
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "certificate") {
		verified = false
		client = httpsURLClient(target.Host, timeout, false)
		resp, err = client.Get(fetchURL)
	}
	if err != nil {
		return Result{Name: "HTTPS", Detail: err.Error()}
	}
	defer resp.Body.Close()
	certName := ""
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certName = resp.TLS.PeerCertificates[0].Subject.CommonName
		if certName == "" && len(resp.TLS.PeerCertificates[0].DNSNames) > 0 {
			certName = resp.TLS.PeerCertificates[0].DNSNames[0]
		}
	}
	detail := fmt.Sprintf("status %d", resp.StatusCode)
	if certName != "" {
		detail += " cert=" + certName
	}
	if verified {
		detail += " verified"
	} else {
		detail += " reachable-untrusted-cert"
	}
	detail += fmt.Sprintf(" (%s)", time.Since(start).Truncate(time.Millisecond))
	ok := resp.StatusCode > 0 && resp.StatusCode < 500
	return Result{Name: "HTTPS", OK: ok, Detail: detail}
}

func httpsURLClient(serverName string, timeout time.Duration, verify bool) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				ServerName:         serverName,
				InsecureSkipVerify: !verify,
			},
			ForceAttemptHTTP2:   true,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: timeout,
		},
	}
}

func probeHTTPSBase(httpsURL, host, port string) string {
	if strings.TrimSpace(httpsURL) != "" {
		target, err := ParseTarget(httpsURL, port)
		if err == nil {
			return target.BaseURL
		}
	}
	return "https://" + net.JoinHostPort(host, port)
}
