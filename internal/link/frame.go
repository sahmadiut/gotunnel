package link

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	frameMagic0    = 'G'
	frameMagic1    = 'T'
	frameMagic2    = 'L'
	frameMagic3    = '1'
	frameVersion   = 1
	frameHeaderLen = 24

	frameSYN    byte = 1
	frameSYNACK byte = 2
	frameDATA   byte = 3
	frameACK    byte = 4
	frameFIN    byte = 5
	framePOLL   byte = 6
)

type frame struct {
	Type    byte
	Session [8]byte
	Seq     uint32
	Ack     uint32
	Payload []byte
}

func marshalFrame(f frame) []byte {
	buf := make([]byte, frameHeaderLen+len(f.Payload))
	buf[0] = frameMagic0
	buf[1] = frameMagic1
	buf[2] = frameMagic2
	buf[3] = frameMagic3
	buf[4] = frameVersion
	buf[5] = f.Type
	copy(buf[6:14], f.Session[:])
	binary.BigEndian.PutUint32(buf[14:18], f.Seq)
	binary.BigEndian.PutUint32(buf[18:22], f.Ack)
	binary.BigEndian.PutUint16(buf[22:24], uint16(len(f.Payload)))
	copy(buf[24:], f.Payload)
	return buf
}

func parseFrame(b []byte) (frame, error) {
	if len(b) < frameHeaderLen {
		return frame{}, errors.New("frame too short")
	}
	if b[0] != frameMagic0 || b[1] != frameMagic1 || b[2] != frameMagic2 || b[3] != frameMagic3 {
		return frame{}, errors.New("invalid frame magic")
	}
	if b[4] != frameVersion {
		return frame{}, fmt.Errorf("unsupported frame version %d", b[4])
	}
	plen := int(binary.BigEndian.Uint16(b[22:24]))
	if frameHeaderLen+plen != len(b) {
		return frame{}, errors.New("frame length mismatch")
	}
	var sess [8]byte
	copy(sess[:], b[6:14])
	payload := make([]byte, plen)
	copy(payload, b[24:])
	return frame{
		Type:    b[5],
		Session: sess,
		Seq:     binary.BigEndian.Uint32(b[14:18]),
		Ack:     binary.BigEndian.Uint32(b[18:22]),
		Payload: payload,
	}, nil
}
