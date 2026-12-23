//go:build !linux

package transport

import "syscall"

func socketControlFunc(_ SocketOptions) func(network, address string, c syscall.RawConn) error {
	// TCP_USER_TIMEOUT is Linux-specific; net.KeepAliveConfig handles keepalives on non-Linux platforms.
	return nil
}
