package transport

import (
	"bufio"
	"bytes"
	"net"
	"testing"
)

func TestProxyProtocolV2_IPv4AndIPv6RoundTrip(t *testing.T) {
	cases := []struct {
		name string
		src  *net.TCPAddr
		dst  *net.TCPAddr
	}{
		{
			name: "IPv4",
			src:  &net.TCPAddr{IP: net.ParseIP("203.0.113.42"), Port: 54321},
			dst:  &net.TCPAddr{IP: net.ParseIP("198.51.100.10"), Port: 443},
		},
		{
			name: "IPv6",
			src:  &net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 49152},
			dst:  &net.TCPAddr{IP: net.ParseIP("2001:db8::20"), Port: 8443},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteProxyProtocolV2(&buf, tc.src, tc.dst); err != nil {
				t.Fatalf("WriteProxyProtocolV2(%s) failed: %v", tc.name, err)
			}

			hdr, err := ReadProxyProtocol(bufio.NewReader(&buf))
			if err != nil {
				t.Fatalf("ReadProxyProtocol(%s) failed: %v", tc.name, err)
			}
			if hdr.Version != 2 {
				t.Fatalf("expected PROXY protocol v2, got v%d", hdr.Version)
			}
			if hdr.SourceAddr.String() != tc.src.String() {
				t.Errorf("source addr = %s, want %s", hdr.SourceAddr, tc.src)
			}
			if hdr.DestinationAddr.String() != tc.dst.String() {
				t.Errorf("dest addr = %s, want %s", hdr.DestinationAddr, tc.dst)
			}
		})
	}
}
