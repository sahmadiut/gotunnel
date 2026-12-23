package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// StreamHeaderVersion is the wire version for GoTunnel's 6-byte Data Stream Open Header.
	StreamHeaderVersion byte = 0x01
	// StreamHeaderLen is the exact wire size of StreamHeader.
	StreamHeaderLen = 6

	// FlagProxyProtocolV2 indicates a PROXY protocol v2 header immediately follows the 6-byte StreamHeader.
	FlagProxyProtocolV2 byte = 1 << 0
)

// StreamHeader is the 6-byte binary header sent at the start of every Edge->Exit data stream:
//
//	[1B header_version (0x01)][2B rule_id BE][2B port_offset BE][1B flags]
type StreamHeader struct {
	Version    byte
	RuleID     uint16
	PortOffset uint16
	Flags      byte
}

// HasProxyProtocolV2 reports whether FlagProxyProtocolV2 is set.
func (h StreamHeader) HasProxyProtocolV2() bool {
	return h.Flags&FlagProxyProtocolV2 != 0
}

// WriteStreamHeader encodes h into exactly 6 bytes and writes it to w.
func WriteStreamHeader(w io.Writer, h StreamHeader) error {
	if h.Version == 0 {
		h.Version = StreamHeaderVersion
	}
	if h.Version != StreamHeaderVersion {
		return fmt.Errorf("unsupported stream header version 0x%02x", h.Version)
	}
	var buf [StreamHeaderLen]byte
	buf[0] = h.Version
	binary.BigEndian.PutUint16(buf[1:3], h.RuleID)
	binary.BigEndian.PutUint16(buf[3:5], h.PortOffset)
	buf[5] = h.Flags

	total := 0
	for total < StreamHeaderLen {
		n, err := w.Write(buf[total:])
		total += n
		if err != nil {
			return fmt.Errorf("write stream header: %w", err)
		}
	}
	return nil
}

// ReadStreamHeader reads and validates an exact 6-byte StreamHeader from r.
func ReadStreamHeader(r io.Reader) (StreamHeader, error) {
	var buf [StreamHeaderLen]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return StreamHeader{}, fmt.Errorf("read stream header: %w", err)
	}
	if buf[0] != StreamHeaderVersion {
		return StreamHeader{}, fmt.Errorf("unsupported stream header version 0x%02x", buf[0])
	}
	return StreamHeader{
		Version:    buf[0],
		RuleID:     binary.BigEndian.Uint16(buf[1:3]),
		PortOffset: binary.BigEndian.Uint16(buf[3:5]),
		Flags:      buf[5],
	}, nil
}
