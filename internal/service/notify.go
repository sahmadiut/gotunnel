package service

import (
	"fmt"
	"net"
	"os"
)

// NotifyReady sends "READY=1" to systemd's NOTIFY_SOCKET if running under a Type=notify service.
// It is a pure-Go implementation (no CGO required) and a no-op when NOTIFY_SOCKET is unset.
func NotifyReady() error {
	return Notify("READY=1")
}

// Notify sends a raw sd_notify state payload (for example, "READY=1" or "STOPPING=1")
// to the Unix datagram socket specified by NOTIFY_SOCKET.
func Notify(state string) error {
	socketAddr := os.Getenv("NOTIFY_SOCKET")
	if socketAddr == "" {
		return nil
	}
	conn, err := net.Dial("unixgram", socketAddr)
	if err != nil {
		return fmt.Errorf("dial NOTIFY_SOCKET %q: %w", socketAddr, err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write([]byte(state)); err != nil {
		return fmt.Errorf("write sd_notify %q: %w", state, err)
	}
	return nil
}
