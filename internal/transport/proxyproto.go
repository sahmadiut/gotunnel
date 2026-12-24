package transport

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	proxyproto "github.com/pires/go-proxyproto"
)

const (
	// MaxProxyProtocolV2Payload caps the variable-length address+TLV payload in PROXY protocol v2
	// headers to prevent oversized header memory abuse.
	MaxProxyProtocolV2Payload = 512
)

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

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

// ReadProxyProtocol parses a PROXY protocol header from r while enforcing MaxProxyProtocolV2Payload.
func ReadProxyProtocol(r *bufio.Reader) (*proxyproto.Header, error) {
	if peek, err := r.Peek(16); err == nil && bytes.Equal(peek[:12], proxyV2Sig) {
		payloadLen := int(binary.BigEndian.Uint16(peek[14:16]))
		if payloadLen > MaxProxyProtocolV2Payload {
			return nil, fmt.Errorf("proxy protocol v2 payload length %d exceeds max %d", payloadLen, MaxProxyProtocolV2Payload)
		}
	}
	return proxyproto.Read(r)
}
