package config

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// DefaultConfigDir is the standard directory for GoTunnel YAML configs and inner TLS material.
	DefaultConfigDir = "/etc/gotunnel"
	// DefaultRunDir is the standard runtime directory for GoTunnel admin Unix sockets.
	DefaultRunDir = "/run/gotunnel"
	// DefaultLogDir is the standard log directory for GoTunnel rotating log files.
	DefaultLogDir = "/var/log/gotunnel"
)

var instanceNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// ValidateInstanceName validates a GoTunnel instance/service name against ^[a-zA-Z0-9_-]+$
// and rejects the reserved name "all".
func ValidateInstanceName(name string) error {
	if name == "" {
		return fmt.Errorf("instance name cannot be empty")
	}
	if strings.EqualFold(name, "all") {
		return fmt.Errorf("instance name %q is reserved and cannot be used", name)
	}
	if !instanceNameRegex.MatchString(name) {
		return fmt.Errorf("invalid instance name %q: must match ^[a-zA-Z0-9_-]+$", name)
	}
	return nil
}

// DefaultEdgeInstanceName returns the collision-free default instance name for an Edge server
// (e.g., "edge-2087").
func DefaultEdgeInstanceName(tunnelPort uint16) string {
	if tunnelPort == 0 {
		tunnelPort = 443
	}
	return fmt.Sprintf("edge-%d", tunnelPort)
}

// DefaultEdgeInstanceNameFromAddr parses the port from an Edge tunnel_addr (e.g. "0.0.0.0:2087" or "[::]:2087")
// and returns the default instance name (e.g. "edge-2087").
func DefaultEdgeInstanceNameFromAddr(tunnelAddr string) string {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(tunnelAddr))
	if err != nil {
		return DefaultEdgeInstanceName(443)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return DefaultEdgeInstanceName(443)
	}
	return DefaultEdgeInstanceName(uint16(p))
}

// DefaultExitInstanceName returns the collision-free default instance name for an Exit node
// targeting serverAddr, stripping IPv6 brackets and replacing dots/colons with '-'.
// Examples:
//   - "37.32.22.45:2087"   -> "exit-37-32-22-45-2087"
//   - "iruk.k4m.me:2087"   -> "exit-iruk-k4m-me-2087"
//   - "[2001:db8::1]:2087" -> "exit-2001-db8--1-2087"
func DefaultExitInstanceName(serverAddr string) string {
	trimmed := strings.TrimSpace(serverAddr)
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		host = trimmed
		port = "443"
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	var b strings.Builder
	for _, r := range host {
		switch {
		case r == '.' || r == ':':
			b.WriteByte('-')
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	sanitized := strings.Trim(b.String(), "-")
	if sanitized == "" {
		sanitized = "edge"
	}
	if port == "" {
		port = "443"
	}
	return fmt.Sprintf("exit-%s-%s", sanitized, port)
}

// InstanceConfigPath returns the default YAML config path for instance name.
func InstanceConfigPath(configDir, name string) string {
	if configDir == "" {
		configDir = DefaultConfigDir
	}
	return filepath.Join(configDir, name+".yaml")
}

// InstanceAdminSocketPath returns the default admin Unix socket path for instance name.
func InstanceAdminSocketPath(runDir, name string) string {
	if runDir == "" {
		runDir = DefaultRunDir
	}
	return filepath.Join(runDir, name+".sock")
}

// InstanceLogPath returns the default rotating log file path for instance name.
func InstanceLogPath(logDir, name string) string {
	if logDir == "" {
		logDir = DefaultLogDir
	}
	return filepath.Join(logDir, name+".log")
}

// InstanceCertPath returns the default Edge inner TLS certificate path for instance name.
func InstanceCertPath(dir, name string) string {
	if dir == "" {
		dir = DefaultConfigDir
	}
	return filepath.Join(dir, name+"-inner.crt")
}

// InstanceKeyPath returns the default Edge inner TLS private key path for instance name.
func InstanceKeyPath(dir, name string) string {
	if dir == "" {
		dir = DefaultConfigDir
	}
	return filepath.Join(dir, name+"-inner.key")
}
