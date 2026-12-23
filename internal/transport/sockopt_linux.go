//go:build linux

package transport

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func socketControlFunc(opts SocketOptions) func(network, address string, c syscall.RawConn) error {
	userTimeoutMs := int(opts.TCPUserTimeout.Milliseconds())
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NODELAY, 1); err != nil {
				sockErr = err
				return
			}
			if userTimeoutMs > 0 {
				if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, userTimeoutMs); err != nil {
					sockErr = err
					return
				}
			}
		}); err != nil {
			return err
		}
		return sockErr
	}
}
