package link

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestReliablePipe_RoundTripAndLoss(t *testing.T) {
	secret := []byte("link-test-secret-32-bytes-long!!")
	a, b := Pipe()
	errCh := make(chan error, 1)
	var server *Conn
	go func() {
		_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
		pkt, err := b.Recv()
		if err != nil {
			errCh <- err
			return
		}
		server, err = AcceptHandshake(b, secret, pkt, 1200)
		errCh <- err
	}()

	client, err := ClientHandshake(a, secret, 1200, 3*time.Second)
	if err != nil {
		t.Fatalf("ClientHandshake: %v", err)
	}
	defer func() { _ = client.Close() }()
	if err := <-errCh; err != nil {
		t.Fatalf("AcceptHandshake: %v", err)
	}
	defer func() { _ = server.Close() }()

	payload := bytes.Repeat([]byte("gotunnel-icmp-payload-"), 200)
	go func() {
		_, _ = client.Write(payload)
	}()

	got := make([]byte, len(payload))
	_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %d bytes", len(got))
	}

	reply := []byte("pong-from-listener")
	go func() { _, _ = server.Write(reply) }()
	buf := make([]byte, len(reply))
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(buf, reply) {
		t.Fatalf("reply mismatch: %q", buf)
	}
}

func TestPeekSYN_RejectsWrongSecret(t *testing.T) {
	secret := []byte("correct-secret-value-32-bytes!!")
	key, err := deriveKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := randomSessionID()
	sealed, err := seal(key, marshalFrame(frame{Type: frameSYN, Session: sess}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := PeekSYN(secret, sealed); !ok {
		t.Fatal("expected SYN with matching secret")
	}
	if _, ok := PeekSYN([]byte("wrong-secret-value-32-bytes-long"), sealed); ok {
		t.Fatal("expected reject with wrong secret")
	}
}
