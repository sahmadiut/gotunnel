package transport

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

const (
	tlsRecordTypeHandshake  byte   = 0x16
	tlsHandshakeClientHello byte   = 0x01
	tlsExtServerName        uint16 = 0x0000
	tlsExtSupportedVersions uint16 = 0x002B
	tlsExtECH               uint16 = 0xFE0D
	tlsVersion13            uint16 = 0x0304

	maxTLSRecordBody = 16384
)

// ClientHelloInfo summarizes L4 ClientHello inspection results without terminating TLS.
type ClientHelloInfo struct {
	IsTLS    bool
	IsTLS13  bool
	HasECH   bool
	OuterSNI string
}

// PeekedConn wraps a net.Conn and replays pre-read prefix bytes before reading from the underlying conn.
type PeekedConn struct {
	net.Conn
	prefix []byte
	offset int
}

// NewPeekedConn wraps conn so that prefix is read first before subsequent reads from conn.
func NewPeekedConn(conn net.Conn, prefix []byte) *PeekedConn {
	var copied []byte
	if len(prefix) > 0 {
		copied = make([]byte, len(prefix))
		copy(copied, prefix)
	}
	return &PeekedConn{
		Conn:   conn,
		prefix: copied,
	}
}

// Read serves any remaining peeked bytes first, then reads directly from the underlying net.Conn.
func (p *PeekedConn) Read(b []byte) (int, error) {
	if p.offset < len(p.prefix) {
		n := copy(b, p.prefix[p.offset:])
		p.offset += n
		if p.offset >= len(p.prefix) {
			p.prefix = nil
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

// CloseWrite forwards half-close to the underlying net.Conn when supported (e.g. *net.TCPConn).
func (p *PeekedConn) CloseWrite() error {
	if cw, ok := p.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// InspectClientHello peeks at the initial bytes of conn within timeout to classify whether
// the connection begins with a TLS 1.3 ClientHello carrying an ECH extension (0xFE0D).
// All read bytes are preserved in the returned *PeekedConn so callers can replay them
// seamlessly to either tls.Server or a Stage 1 L4 decoy splice.
func InspectClientHello(conn net.Conn, timeout time.Duration) (*PeekedConn, ClientHelloInfo, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return NewPeekedConn(conn, nil), ClientHelloInfo{}, err
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var hdr [5]byte
	nHdr, err := readAtMostFull(conn, hdr[:])
	if nHdr == 0 && err != nil {
		return NewPeekedConn(conn, nil), ClientHelloInfo{}, err
	}
	if nHdr < 5 {
		return NewPeekedConn(conn, hdr[:nHdr]), ClientHelloInfo{IsTLS: false}, nil
	}

	// Check TLS record header: ContentType=0x16 (Handshake), MajorVersion=0x03.
	if hdr[0] != tlsRecordTypeHandshake || hdr[1] != 0x03 {
		return NewPeekedConn(conn, hdr[:]), ClientHelloInfo{IsTLS: false}, nil
	}

	recordLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recordLen <= 0 || recordLen > maxTLSRecordBody {
		return NewPeekedConn(conn, hdr[:]), ClientHelloInfo{IsTLS: false}, nil
	}

	buf := make([]byte, 5+recordLen)
	copy(buf[:5], hdr[:])

	nBody, _ := readAtMostFull(conn, buf[5:])
	peeked := buf[:5+nBody]
	if nBody < recordLen {
		// Truncated record: preserve all bytes, treat as non-valid/incomplete TLS.
		return NewPeekedConn(conn, peeked), ClientHelloInfo{IsTLS: false}, nil
	}

	info := parseClientHelloRecord(buf[5:])
	return NewPeekedConn(conn, peeked), info, nil
}

// readAtMostFull reads into dst until dst is full or an error/EOF occurs, returning all bytes read.
func readAtMostFull(r io.Reader, dst []byte) (int, error) {
	total := 0
	for total < len(dst) {
		n, err := r.Read(dst[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func parseClientHelloRecord(record []byte) ClientHelloInfo {
	// Handshake header: 1B type + 3B length
	if len(record) < 4 || record[0] != tlsHandshakeClientHello {
		return ClientHelloInfo{IsTLS: false}
	}
	hsLen := int(record[1])<<16 | int(record[2])<<8 | int(record[3])
	if hsLen <= 0 || 4+hsLen > len(record) {
		return ClientHelloInfo{IsTLS: false}
	}

	body := record[4 : 4+hsLen]
	info := ClientHelloInfo{IsTLS: true}

	// ClientHello body:
	// - legacy_version (2B) + random (32B) = 34B
	if len(body) < 34 {
		return info
	}
	off := 34

	// session_id: 1B len + bytes
	if off+1 > len(body) {
		return info
	}
	sidLen := int(body[off])
	off++
	if off+sidLen > len(body) {
		return info
	}
	off += sidLen

	// cipher_suites: 2B len + bytes
	if off+2 > len(body) {
		return info
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen > len(body) {
		return info
	}
	off += csLen

	// compression_methods: 1B len + bytes
	if off+1 > len(body) {
		return info
	}
	compLen := int(body[off])
	off++
	if off+compLen > len(body) {
		return info
	}
	off += compLen

	// extensions: optional 2B len + extension list
	if off+2 > len(body) {
		return info
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotalLen > len(body) {
		return info
	}

	exts := body[off : off+extTotalLen]
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			break
		}
		extData := exts[:extLen]
		exts = exts[extLen:]

		switch extType {
		case tlsExtServerName:
			if sni := parseSNIExtension(extData); sni != "" {
				info.OuterSNI = sni
			}
		case tlsExtSupportedVersions:
			if hasTLS13SupportedVersion(extData) {
				info.IsTLS13 = true
			}
		case tlsExtECH:
			info.HasECH = true
		}
	}

	return info
}

func parseSNIExtension(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return ""
	}
	list := data[2 : 2+listLen]
	for len(list) >= 3 {
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen > len(list) {
			return ""
		}
		if nameType == 0x00 { // host_name
			return string(list[:nameLen])
		}
		list = list[nameLen:]
	}
	return ""
}

func hasTLS13SupportedVersion(data []byte) bool {
	if len(data) < 1 {
		return false
	}
	listLen := int(data[0])
	if listLen%2 != 0 || 1+listLen > len(data) {
		return false
	}
	versions := data[1 : 1+listLen]
	for i := 0; i+1 < len(versions); i += 2 {
		if binary.BigEndian.Uint16(versions[i:i+2]) == tlsVersion13 {
			return true
		}
	}
	return false
}
