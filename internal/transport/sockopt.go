package transport

import (
	"net"
	"time"
)

// SocketOptions configures TCP keepalive and Linux TCP_USER_TIMEOUT parameters.
type SocketOptions struct {
	TCPUserTimeout    time.Duration
	KeepAliveIdle     time.Duration
	KeepAliveInterval time.Duration
	KeepAliveCount    int
}

func (o SocketOptions) withDefaults() SocketOptions {
	if o.TCPUserTimeout <= 0 {
		o.TCPUserTimeout = 30 * time.Second
	}
	if o.KeepAliveIdle <= 0 {
		o.KeepAliveIdle = 15 * time.Second
	}
	if o.KeepAliveInterval <= 0 {
		o.KeepAliveInterval = 5 * time.Second
	}
	if o.KeepAliveCount <= 0 {
		o.KeepAliveCount = 3
	}
	return o
}

func (o SocketOptions) keepAliveConfig() net.KeepAliveConfig {
	o = o.withDefaults()
	return net.KeepAliveConfig{
		Enable:   true,
		Idle:     o.KeepAliveIdle,
		Interval: o.KeepAliveInterval,
		Count:    o.KeepAliveCount,
	}
}

// NewDialer returns a *net.Dialer configured with keepalives, TCP_NODELAY, and platform socket options.
func NewDialer(timeout time.Duration, opts SocketOptions) *net.Dialer {
	opts = opts.withDefaults()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &net.Dialer{
		Timeout:         timeout,
		KeepAliveConfig: opts.keepAliveConfig(),
		Control:         socketControlFunc(opts),
	}
}

// NewListenConfig returns a *net.ListenConfig configured with keepalives, TCP_NODELAY, and platform socket options.
func NewListenConfig(opts SocketOptions) *net.ListenConfig {
	opts = opts.withDefaults()
	return &net.ListenConfig{
		KeepAliveConfig: opts.keepAliveConfig(),
		Control:         socketControlFunc(opts),
	}
}
