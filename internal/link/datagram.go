package link

import (
	"net"
	"time"
)

// DatagramIO is an unreliable packet pipe used by the reliable stream.
type DatagramIO interface {
	Send([]byte) error
	Recv() ([]byte, error)
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetReadDeadline(time.Time) error
}
