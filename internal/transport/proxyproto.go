package transport

import (
	"bufio"
	"fmt"
	"io"
	"net"

	proxyproto "github.com/pires/go-proxyproto"
)

// WriteProxyProtocolV2 writes a binary PROXY protocol v2 header for src -> dst onto w.
func WriteProxyProtocolV2(w io.Writer, src, dst net.Addr) error {
	hdr := proxyproto.HeaderProxyFromAddrs(2, src, dst)
	if hdr == nil {
		return fmt.Errorf("build PROXY protocol v2 header for %v -> %v: unsupported address family", src, dst)
	}
	if _, err := hdr.WriteTo(w); err != nil {
		return fmt.Errorf("write PROXY protocol v2 header: %w", err)
	}
	return nil
}

// ReadProxyProtocol parses a PROXY protocol header from r.
func ReadProxyProtocol(r *bufio.Reader) (*proxyproto.Header, error) {
	return proxyproto.Read(r)
}
