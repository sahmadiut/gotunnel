package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func TestStreamHeader_Exact6ByteRoundTrip(t *testing.T) {
	orig := StreamHeader{
		Version:    StreamHeaderVersion,
		RuleID:     42,
		PortOffset: 99,
		Flags:      FlagProxyProtocolV2,
	}

	var buf bytes.Buffer
	if err := WriteStreamHeader(&buf, orig); err != nil {
		t.Fatalf("WriteStreamHeader failed: %v", err)
	}
	if buf.Len() != StreamHeaderLen {
		t.Fatalf("expected exact %d-byte wire length, got %d", StreamHeaderLen, buf.Len())
	}

	decoded, err := ReadStreamHeader(&buf)
	if err != nil {
		t.Fatalf("ReadStreamHeader failed: %v", err)
	}
	if decoded != orig {
		t.Fatalf("decoded StreamHeader mismatch: got %+v, want %+v", decoded, orig)
	}
	if !decoded.HasProxyProtocolV2() {
		t.Fatal("expected HasProxyProtocolV2() == true")
	}
}

func TestControlFrames_RoundTripAndMaxSizeRejection(t *testing.T) {
	var buf bytes.Buffer

	syncMsg := PortSyncPayload{
		Version: 3,
		Rules: []RuleDescriptor{
			{
				RuleID:          1,
				Name:            "range-100",
				ListenStart:     20000,
				ListenEnd:       20099,
				TargetHost:      "127.0.0.1",
				TargetStart:     10000,
				TargetEnd:       10099,
				ProxyProtocolV2: true,
			},
		},
	}

	frames := []struct {
		msgType byte
		payload any
	}{
		{MsgPortSync, syncMsg},
		{MsgPortSyncAck, PortSyncAckPayload{Version: 3, RuleCount: 1}},
		{MsgHeartbeat, HeartbeatPayload{Seq: 7, SentAt: 123456789}},
		{MsgHeartbeatAck, HeartbeatAckPayload{Seq: 7, SentAt: 123456789, RepliedAt: 123456999}},
		{MsgPoolStats, PoolStatsPayload{TargetSize: 4, HealthySessions: 4, ActiveStreams: 12, SmoothedRTTMs: 14.2}},
		{MsgDrain, DrainPayload{GraceMs: 5000, Reason: "redeploy"}},
	}

	for _, f := range frames {
		if err := WriteControlFrame(&buf, f.msgType, f.payload); err != nil {
			t.Fatalf("WriteControlFrame(0x%02x) failed: %v", f.msgType, err)
		}
	}

	for _, want := range frames {
		gotType, raw, err := ReadControlFrame(&buf)
		if err != nil {
			t.Fatalf("ReadControlFrame failed: %v", err)
		}
		if gotType != want.msgType {
			t.Fatalf("msgType = 0x%02x, want 0x%02x", gotType, want.msgType)
		}
		wantJSON, _ := json.Marshal(want.payload)
		if !bytes.Equal(raw, wantJSON) {
			t.Fatalf("payload mismatch for 0x%02x:\ngot:  %s\nwant: %s", gotType, raw, wantJSON)
		}
	}

	// Oversized frame rejection on ReadControlFrame.
	var badHdr [5]byte
	badHdr[0] = MsgPortSync
	binary.BigEndian.PutUint32(badHdr[1:5], MaxControlPayloadSize+1)
	if _, _, err := ReadControlFrame(bytes.NewReader(badHdr[:])); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("expected max payload size error, got: %v", err)
	}
}
