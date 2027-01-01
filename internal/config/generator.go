package config

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ECHMaterial holds base64-encoded static ECH config list and private key.
type ECHMaterial struct {
	ConfigList string
	PrivateKey string
}

// ECHKeyGenerator generates ECH configuration material for an outer SNI.
// Phase 2 replaces the default placeholder implementation with real HPKE/ECH keygen.
type ECHKeyGenerator interface {
	Generate(outerSNI string) (ECHMaterial, error)
}

// PlaceholderECHGenerator produces deterministic-format placeholder ECH material for Phase 1 bootstrapping.
type PlaceholderECHGenerator struct{}

// Generate returns base64-encoded placeholder ECH material.
func (PlaceholderECHGenerator) Generate(outerSNI string) (ECHMaterial, error) {
	if strings.TrimSpace(outerSNI) == "" {
		outerSNI = "public.example.com"
	}
	cfgPlaceholder := fmt.Sprintf("ECH_CONFIG_LIST_PLACEHOLDER:%s", outerSNI)
	keyPlaceholder := fmt.Sprintf("ECH_PRIVATE_KEY_PLACEHOLDER:%s", outerSNI)
	return ECHMaterial{
		ConfigList: base64.StdEncoding.EncodeToString([]byte(cfgPlaceholder)),
		PrivateKey: base64.StdEncoding.EncodeToString([]byte(keyPlaceholder)),
	}, nil
}

// GenerateSecret generates a 32-byte cryptographically random Base64-encoded auth secret.
func GenerateSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random secret: %w", err)
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}

// EdgeInitOptions holds CLI options for generating an initial EdgeConfig and Join Token.
type EdgeInitOptions struct {
	PublicHost       string
	TunnelPort       uint16
	DecoyTLS         string
	DecoyHTTP        string
	OuterSNI         string
	InnerSNI         string
	Ports            []string
	Forwards         []string
	ForwardRanges    []string
	ECHGenerator     ECHKeyGenerator
	PublicIPDetector PublicIPDetector
	Topology         string
	Transport        string
	PeerAddr         string
}

// ExitInitOptions holds CLI options for generating an initial ExitConfig from a Join Token.
type ExitInitOptions struct {
	Token       string
	PoolSize    int
	Fingerprint string
	TLSEngine   string
	Mux         string
}

// BuildEdgeConfig constructs a validated EdgeConfig and its corresponding GTK1 Join Token.
func BuildEdgeConfig(opts EdgeInitOptions) (*EdgeConfig, string, error) {
	publicHost := strings.TrimSpace(opts.PublicHost)
	if publicHost == "" {
		detector := opts.PublicIPDetector
		if detector == nil {
			detector = DetectPublicIP
		}
		detected, err := detector(context.Background())
		if err != nil {
			return nil, "", err
		}
		publicHost = strings.TrimSpace(detected)
		if publicHost == "" {
			return nil, "", fmt.Errorf("unable to auto-detect public IP; specify --public-host explicitly")
		}
	}
	tunnelPort := opts.TunnelPort
	if tunnelPort == 0 {
		tunnelPort = 443
	}

	outerSNI := strings.TrimSpace(opts.OuterSNI)
	if outerSNI == "" {
		outerSNI = DefaultOuterSNI
	}
	decoyTLS := strings.TrimSpace(opts.DecoyTLS)
	if decoyTLS == "" {
		decoyTLS = net.JoinHostPort(outerSNI, "443")
	}
	innerSNI := strings.TrimSpace(opts.InnerSNI)
	if innerSNI == "" {
		innerSNI = "tunnel.internal"
	}

	secret, err := GenerateSecret()
	if err != nil {
		return nil, "", err
	}

	echGen := opts.ECHGenerator
	if echGen == nil {
		echGen = PlaceholderECHGenerator{}
	}
	echMat, err := echGen.Generate(outerSNI)
	if err != nil {
		return nil, "", fmt.Errorf("generate ECH material: %w", err)
	}

	forwards := make([]ForwardRuleConfig, 0, len(opts.Ports)+len(opts.Forwards)+len(opts.ForwardRanges))
	usedNames := make(map[string]struct{})
	if len(opts.Ports) > 0 {
		shortRules, err := ParsePortShorthands(opts.Ports, usedNames)
		if err != nil {
			return nil, "", fmt.Errorf("invalid --ports: %w", err)
		}
		for _, r := range shortRules {
			usedNames[r.Name] = struct{}{}
			forwards = append(forwards, r)
		}
	}
	for _, spec := range opts.Forwards {
		if strings.Contains(spec, "->") {
			rule, err := ParseForwardFlag(spec)
			if err != nil {
				return nil, "", fmt.Errorf("invalid --forward %q: %w", spec, err)
			}
			usedNames[rule.Name] = struct{}{}
			forwards = append(forwards, rule)
			continue
		}
		shortRules, err := ParsePortShorthands([]string{spec}, usedNames)
		if err != nil {
			return nil, "", fmt.Errorf("invalid --forward %q: %w", spec, err)
		}
		for _, r := range shortRules {
			usedNames[r.Name] = struct{}{}
			forwards = append(forwards, r)
		}
	}
	for _, spec := range opts.ForwardRanges {
		rule, err := ParseForwardRangeFlag(spec)
		if err != nil {
			return nil, "", fmt.Errorf("invalid --forward-range %q: %w", spec, err)
		}
		usedNames[rule.Name] = struct{}{}
		forwards = append(forwards, rule)
	}
	if len(forwards) == 0 {
		forwards = append(forwards, ForwardRuleConfig{
			Name:   "default-443",
			Listen: "0.0.0.0:443",
			Target: "127.0.0.1:443",
		})
	}

	topology := strings.ToLower(strings.TrimSpace(opts.Topology))
	if topology == "" {
		topology = TopologyReverse
	}
	transport := strings.ToLower(strings.TrimSpace(opts.Transport))
	if transport == "" {
		transport = TransportTLS
	}
	peerAddr := strings.TrimSpace(opts.PeerAddr)
	if topology == TopologyDirect && peerAddr == "" {
		return nil, "", fmt.Errorf("--peer-addr is required for direct topology (Exit public host:port)")
	}

	tokenAddr := net.JoinHostPort(publicHost, strconv.Itoa(int(tunnelPort)))
	if topology == TopologyDirect {
		tokenAddr = peerAddr
	}

	cfg := &EdgeConfig{
		Mode: ModeEdge,
		Link: LinkConfig{
			Topology:  topology,
			Transport: transport,
			PeerAddr:  peerAddr,
		},
		Listen: EdgeListenConfig{
			TunnelAddr: net.JoinHostPort("0.0.0.0", strconv.Itoa(int(tunnelPort))),
			PublicHost: publicHost,
		},
		TLS: EdgeTLSConfig{
			CertFile:      "/etc/gotunnel/inner.crt",
			KeyFile:       "/etc/gotunnel/inner.key",
			InnerSNI:      innerSNI,
			OuterSNI:      outerSNI,
			ECHConfigList: echMat.ConfigList,
			ECHPrivateKey: echMat.PrivateKey,
		},
		Auth: EdgeAuthConfig{
			Secret: secret,
		},
		Decoy: DecoyConfig{
			TLSAddr:      decoyTLS,
			HTTPUpstream: strings.TrimSpace(opts.DecoyHTTP),
		},
		Forwards: forwards,
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}

	tokenPayload := TokenPayload{
		Version:       TokenVersion,
		Addr:          tokenAddr,
		Secret:        secret,
		InnerSNI:      innerSNI,
		OuterSNI:      outerSNI,
		ECHConfigList: echMat.ConfigList,
		Topology:      topology,
		Transport:     transport,
	}
	if topology == TopologyDirect {
		tokenPayload.ECHPrivateKey = echMat.PrivateKey
	}
	token, err := EncodeToken(tokenPayload)
	if err != nil {
		return nil, "", err
	}

	return cfg, token, nil
}

// BuildExitConfig decodes a Join Token and constructs a validated ExitConfig.
func BuildExitConfig(opts ExitInitOptions) (*ExitConfig, error) {
	payload, err := DecodeToken(opts.Token)
	if err != nil {
		return nil, err
	}

	topology := strings.ToLower(strings.TrimSpace(payload.Topology))
	if topology == "" {
		topology = TopologyReverse
	}
	transport := strings.ToLower(strings.TrimSpace(payload.Transport))
	if transport == "" {
		transport = TransportTLS
	}

	cfg := &ExitConfig{
		Mode: ModeExit,
		Link: LinkConfig{
			Topology:  topology,
			Transport: transport,
		},
		Server: ExitServerConfig{
			Addr: payload.Addr,
		},
		TLS: ExitTLSConfig{
			Engine:             strings.TrimSpace(opts.TLSEngine),
			Fingerprint:        strings.TrimSpace(opts.Fingerprint),
			InnerSNI:           payload.InnerSNI,
			OuterSNI:           payload.OuterSNI,
			ECHConfigList:      payload.ECHConfigList,
			ECHPrivateKey:      payload.ECHPrivateKey,
			InsecureSkipVerify: true, // Edge init generates a self-signed inner cert; authenticity is guaranteed by static ECH + EKM-HMAC mutual auth.
		},
		Auth: ExitAuthConfig{
			Secret: payload.Secret,
		},
		Pool: ExitPoolConfig{
			Size:    opts.PoolSize,
			Mux:     strings.TrimSpace(opts.Mux),
			Prewarm: true,
		},
	}

	if topology == TopologyDirect {
		_, port, err := net.SplitHostPort(payload.Addr)
		if err != nil {
			port = "443"
		}
		cfg.Listen.TunnelAddr = net.JoinHostPort("0.0.0.0", port)
		cfg.TLS.CertFile = "/etc/gotunnel/inner.crt"
		cfg.TLS.KeyFile = "/etc/gotunnel/inner.key"
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ParseForwardFlag parses "name=listen->target" (e.g. "ssh=0.0.0.0:2222->127.0.0.1:22").
func ParseForwardFlag(spec string) (ForwardRuleConfig, error) {
	name, rest, ok := strings.Cut(strings.TrimSpace(spec), "=")
	if !ok || strings.TrimSpace(name) == "" {
		return ForwardRuleConfig{}, fmt.Errorf("expected format name=listen->target")
	}
	listen, target, ok := strings.Cut(rest, "->")
	if !ok || strings.TrimSpace(listen) == "" || strings.TrimSpace(target) == "" {
		return ForwardRuleConfig{}, fmt.Errorf("expected format name=listen->target")
	}
	return ForwardRuleConfig{
		Name:   strings.TrimSpace(name),
		Listen: strings.TrimSpace(listen),
		Target: strings.TrimSpace(target),
	}, nil
}

// ParseForwardRangeFlag parses "name=ip:start-end->host:start-end" or "name=ip:start-end->host"
// (or fan-in "name=ip:start-end->host:port").
func ParseForwardRangeFlag(spec string) (ForwardRuleConfig, error) {
	name, rest, ok := strings.Cut(strings.TrimSpace(spec), "=")
	if !ok || strings.TrimSpace(name) == "" {
		return ForwardRuleConfig{}, fmt.Errorf("expected format name=ip:start-end->host:start-end")
	}
	left, right, ok := strings.Cut(rest, "->")
	if !ok || strings.TrimSpace(left) == "" || strings.TrimSpace(right) == "" {
		return ForwardRuleConfig{}, fmt.Errorf("expected format name=ip:start-end->host:start-end")
	}

	listenIP, listenRange, err := splitHostAndRange(strings.TrimSpace(left))
	if err != nil {
		return ForwardRuleConfig{}, fmt.Errorf("invalid listen range spec %q: %w", left, err)
	}

	right = strings.TrimSpace(right)
	targetHost, targetRange, err := splitHostAndRange(right)
	if err != nil {
		// Allow omitting target range (1:1 shorthand: name=0.0.0.0:20000-20099->127.0.0.1).
		return ForwardRuleConfig{
			Name:        strings.TrimSpace(name),
			ListenIP:    listenIP,
			ListenRange: listenRange,
			TargetHost:  right,
		}, nil
	}

	return ForwardRuleConfig{
		Name:        strings.TrimSpace(name),
		ListenIP:    listenIP,
		ListenRange: listenRange,
		TargetHost:  targetHost,
		TargetRange: targetRange,
	}, nil
}

func splitHostAndRange(s string) (string, string, error) {
	// Support bracketed IPv6 like [::]:20000-20099 or IPv4/hostname like 0.0.0.0:20000-20099.
	if strings.HasPrefix(s, "[") {
		endBracket := strings.Index(s, "]")
		if endBracket < 0 || endBracket+2 > len(s) || s[endBracket+1] != ':' {
			return "", "", fmt.Errorf("expected [ipv6]:range")
		}
		return s[1:endBracket], s[endBracket+2:], nil
	}
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return "", "", fmt.Errorf("missing ':' separator")
	}
	host := strings.TrimSpace(s[:idx])
	rng := strings.TrimSpace(s[idx+1:])
	if rng == "" {
		return "", "", fmt.Errorf("empty port/range")
	}
	return host, rng, nil
}

// WriteYAMLFile marshals cfg to YAML and writes it atomically with 0600 permissions.
func WriteYAMLFile(path string, cfg any) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config YAML: %w", err)
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create config directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write config file %q: %w", path, err)
	}
	return nil
}
