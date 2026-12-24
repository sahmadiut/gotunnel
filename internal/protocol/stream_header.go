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
	// FlagEchoProbe marks a lightweight data-path echo probe stream carrying an 8-byte probe_id.
	FlagEchoProbe byte = 1 << 1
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

// IsEchoProbe reports whether FlagEchoProbe is set.
func (h StreamHeader) IsEchoProbe() bool {
	return h.Flags&FlagEchoProbe != 0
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

// WriteEchoProbe writes a FlagEchoProbe StreamHeader followed by an 8-byte big-endian probeID.
func WriteEchoProbe(w io.Writer, probeID uint64) error {
	var buf [StreamHeaderLen + 8]byte
	buf[0] = StreamHeaderVersion
	buf[5] = FlagEchoProbe
	binary.BigEndian.PutUint64(buf[StreamHeaderLen:], probeID)

	total := 0
	for total < len(buf) {
		n, err := w.Write(buf[total:])
		total += n
		if err != nil {
			return fmt.Errorf("write echo probe: %w", err)
		}
	}
	return nil
}

// ReadEchoID reads an 8-byte big-endian probe ID.
func ReadEchoID(r io.Reader) (uint64, error) {
	var buf [8]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, fmt.Errorf("read echo probe id: %w", err)
	}
	return binary.BigEndian.Uint64(buf[:]), nil
}

// WriteEchoID writes an 8-byte big-endian probe ID.
func WriteEchoID(w io.Writer, probeID uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], probeID)
	total := 0
	for total < len(buf) {
		n, err := w.Write(buf[total:])
		total += n
		if err != nil {
			return fmt.Errorf("write echo probe id: %w", err)
		}
	}
	return nil
}
