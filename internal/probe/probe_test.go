package probe

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestTwoSidedProbe_LightAndHeavy(t *testing.T) {
	edgeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, edgePort, _ := net.SplitHostPort(edgeLn.Addr().String())
	_, exitPort, _ := net.SplitHostPort(exitLn.Addr().String())
	_ = edgeLn.Close()
	_ = exitLn.Close()

	edge, err := Listen(net.JoinHostPort("127.0.0.1", edgePort))
	if err != nil {
		t.Fatalf("edge listen: %v", err)
	}
	t.Cleanup(func() { _ = edge.Close() })
	exit, err := Listen(net.JoinHostPort("127.0.0.1", exitPort))
	if err != nil {
		t.Fatalf("exit listen: %v", err)
	}
	t.Cleanup(func() { _ = exit.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	edgeRep, err := RunClient(ctx, "edge", "127.0.0.1", edgePort, exitPort, 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("edge client: %v", err)
	}
	exitRep, err := RunClient(ctx, "exit", "127.0.0.1", exitPort, edgePort, 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("exit client: %v", err)
	}

	for _, rep := range []Report{edgeRep, exitRep} {
		for _, name := range []string{"TCP", "TLS", "HTTPS"} {
			if !resultOK(rep.Light, name) {
				t.Fatalf("%s light %s failed: %+v", rep.Role, name, rep.Light)
			}
		}
		if len(rep.Heavy) == 0 {
			t.Fatalf("%s expected heavy results", rep.Role)
		}
		if !resultOK(rep.Heavy, "HTTPS-heavy") {
			t.Fatalf("%s HTTPS-heavy failed: %+v", rep.Role, rep.Heavy)
		}
	}
	if edge.Inbound() == 0 || exit.Inbound() == 0 {
		t.Fatalf("expected inbound probe sessions, edge=%d exit=%d", edge.Inbound(), exit.Inbound())
	}
	if edgeRep.Best != "tls" || exitRep.Best != "tls" {
		t.Fatalf("best path edge=%s exit=%s", edgeRep.Best, exitRep.Best)
	}
	_ = fmt.Sprintf("%s", FormatReport(edgeRep, edge.Inbound(), edge.ICMPReady()))
}
