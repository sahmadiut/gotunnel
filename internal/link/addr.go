package link

import "net"

type staticAddr struct {
	network string
	addr    string
}

func (a staticAddr) Network() string { return a.network }
func (a staticAddr) String() string  { return a.addr }

func icmpAddr(host string) net.Addr {
	return staticAddr{network: "icmp", addr: host}
}
