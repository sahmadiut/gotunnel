package mux

import (
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	EngineSmux = "smux"

	DefaultKeepAliveInterval = 10 * time.Second
	DefaultKeepAliveTimeout  = 30 * time.Second
	DefaultMaxReceiveBuffer  = 8 * 1024 * 1024 // 8 MiB
	DefaultMaxStreamBuffer   = 1 * 1024 * 1024 // 1 MiB
	DefaultMaxFrameSize      = 32768           // 32 KiB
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

// Config configures a smux v2 multiplexer session.
type Config struct {
	Engine            string
	KeepAliveInterval time.Duration
	KeepAliveTimeout  time.Duration
	MaxReceiveBuffer  int
	MaxStreamBuffer   int
	MaxFrameSize      int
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
	if c.MaxFrameSize <= 0 {
		c.MaxFrameSize = DefaultMaxFrameSize
	}
	return c
}

// NewClient wraps conn in a client-side smux v2 MuxSession.
func NewClient(conn net.Conn, cfg Config) (MuxSession, error) {
	cfg = cfg.withDefaults()
	switch strings.ToLower(strings.TrimSpace(cfg.Engine)) {
	case EngineSmux:
		return newSmuxClient(conn, cfg)
	default:
		return nil, fmt.Errorf("unsupported mux engine %q (must be smux)", cfg.Engine)
	}
}

// NewServer wraps conn in a server-side smux v2 MuxSession.
func NewServer(conn net.Conn, cfg Config) (MuxSession, error) {
	cfg = cfg.withDefaults()
	switch strings.ToLower(strings.TrimSpace(cfg.Engine)) {
	case EngineSmux:
		return newSmuxServer(conn, cfg)
	default:
		return nil, fmt.Errorf("unsupported mux engine %q (must be smux)", cfg.Engine)
	}
}
