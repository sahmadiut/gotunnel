package mux

import (
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	EngineSmux = "smux"
	EngineH2   = "h2"

	DefaultKeepAliveInterval = 10 * time.Second
	DefaultKeepAliveTimeout  = 30 * time.Second
	DefaultMaxReceiveBuffer  = 4 * 1024 * 1024
	DefaultMaxStreamBuffer   = 2 * 1024 * 1024
)

// MuxStream represents a single multiplexed bidirectional byte stream.
type MuxStream interface {
	net.Conn
}

// CloseWriter is an optional interface implemented by streams supporting TCP-style half-close.
type CloseWriter interface {
	CloseWrite() error
}

// MuxSession represents a transport-agnostic multiplexed session over a single TLS connection.
type MuxSession interface {
	OpenStream() (MuxStream, error)
	AcceptStream() (MuxStream, error)
	NumStreams() int
	IsClosed() bool
	Close() error
}

// Config configures a multiplexer session (smux or h2).
type Config struct {
	Engine            string
	KeepAliveInterval time.Duration
	KeepAliveTimeout  time.Duration
	MaxReceiveBuffer  int
	MaxStreamBuffer   int
}

func (c Config) withDefaults() Config {
	if strings.TrimSpace(c.Engine) == "" {
		c.Engine = EngineSmux
	}
	if c.KeepAliveInterval <= 0 {
		c.KeepAliveInterval = DefaultKeepAliveInterval
	}
	if c.KeepAliveTimeout <= 0 {
		c.KeepAliveTimeout = DefaultKeepAliveTimeout
	}
	if c.MaxReceiveBuffer <= 0 {
		c.MaxReceiveBuffer = DefaultMaxReceiveBuffer
	}
	if c.MaxStreamBuffer <= 0 {
		c.MaxStreamBuffer = DefaultMaxStreamBuffer
	}
	return c
}

// NewClient wraps conn in a client-side MuxSession using the configured engine ("smux" or "h2").
func NewClient(conn net.Conn, cfg Config) (MuxSession, error) {
	cfg = cfg.withDefaults()
	switch strings.ToLower(strings.TrimSpace(cfg.Engine)) {
	case EngineSmux:
		return newSmuxClient(conn, cfg)
	case EngineH2:
		return newH2Client(conn, cfg)
	default:
		return nil, fmt.Errorf("unsupported mux engine %q (must be smux or h2)", cfg.Engine)
	}
}

// NewServer wraps conn in a server-side MuxSession using the configured engine ("smux" or "h2").
func NewServer(conn net.Conn, cfg Config) (MuxSession, error) {
	cfg = cfg.withDefaults()
	switch strings.ToLower(strings.TrimSpace(cfg.Engine)) {
	case EngineSmux:
		return newSmuxServer(conn, cfg)
	case EngineH2:
		return newH2Server(conn, cfg)
	default:
		return nil, fmt.Errorf("unsupported mux engine %q (must be smux or h2)", cfg.Engine)
	}
}
