package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sahmadiut/gotunnel/internal/config"
	"github.com/sahmadiut/gotunnel/internal/edge"
	"github.com/sahmadiut/gotunnel/internal/exit"
	"github.com/sahmadiut/gotunnel/internal/mux"
	"github.com/sahmadiut/gotunnel/internal/protocol"
)

func startMonitorCluster(t *testing.T, forwards []config.ForwardRuleConfig, poolSize int) (*edge.Server, *exit.Client, string) {
	t.Helper()
	outerSNI := "public.example.test"
	innerSNI := "inner.tunnel.test"
	kp, edgeTLSCfg := buildTestTLSBundle(t, outerSNI, innerSNI)

	secret := "monitor-e2e-secret-key-0123456789abcdef"

	tmp := t.TempDir()
	edgeCfg := &config.EdgeConfig{
		Mode: config.ModeEdge,
		Listen: config.EdgeListenConfig{
			TunnelAddr:  "127.0.0.1:0",
			PublicHost:  "127.0.0.1",
			AdminSocket: filepath.Join(tmp, "edge-mon.sock"),
		},
		TLS: config.EdgeTLSConfig{
			CertFile:      "in-memory",
			KeyFile:       "in-memory",
			OuterSNI:      outerSNI,
			InnerSNI:      innerSNI,
			ECHConfigList: kp.ConfigListBase64(),
			ECHPrivateKey: kp.PrivateKeyBase64(),
		},
		Auth:     config.EdgeAuthConfig{Secret: secret},
		Pool:     config.EdgePoolConfig{Mux: mux.EngineSmux},
		Forwards: forwards,
	}
	edgeCfg.ApplyDefaults()
	edgeCfg.Resilience.HeartbeatInterval = config.Duration(100 * time.Millisecond)
	edgeCfg.Resilience.HeartbeatMinInterval = config.Duration(80 * time.Millisecond)
	edgeCfg.Resilience.HeartbeatMaxInterval = config.Duration(120 * time.Millisecond)
	edgeCfg.Resilience.HeartbeatTimeout = config.Duration(3 * time.Second)

	edgeSrv, err := edge.NewServer(edgeCfg, edgeTLSCfg, nil)
	if err != nil {
		t.Fatalf("edge.NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	actualTunnelAddr, err := edgeSrv.StartListeners(ctx)
	if err != nil {
		cancel()
		t.Fatalf("edgeSrv.StartListeners: %v", err)
	}
	tunnelAddr := actualTunnelAddr.String()
	edgeDone := make(chan struct{})
	go func() {
		defer close(edgeDone)
		_ = edgeSrv.Run(ctx)
	}()

	exitCfg := &config.ExitConfig{
		Mode: config.ModeExit,
		Server: config.ExitServerConfig{
			Addr:        tunnelAddr,
			AdminSocket: filepath.Join(tmp, "exit-mon.sock"),
		},
		TLS: config.ExitTLSConfig{
			Engine:             config.TLSEngineStdlib,
			OuterSNI:           outerSNI,
			InnerSNI:           innerSNI,
			ECHConfigList:      kp.ConfigListBase64(),
			InsecureSkipVerify: true,
		},
		Auth: config.ExitAuthConfig{Secret: secret},
		Pool: config.ExitPoolConfig{
			Size:    poolSize,
			Prewarm: true,
			Mux:     config.MuxSmux,
		},
	}
	exitCfg.ApplyDefaults()
	exitCfg.Resilience.HeartbeatInterval = config.Duration(100 * time.Millisecond)
	exitCfg.Resilience.HeartbeatMinInterval = config.Duration(80 * time.Millisecond)
	exitCfg.Resilience.HeartbeatMaxInterval = config.Duration(120 * time.Millisecond)
	exitCfg.Resilience.HeartbeatTimeout = config.Duration(3 * time.Second)

	exitCli, err := exit.NewClient(exitCfg, nil)
	if err != nil {
		edgeSrv.Shutdown()
		cancel()
		t.Fatalf("exit.NewClient: %v", err)
	}
	if err := exitCli.Start(ctx); err != nil {
		edgeSrv.Shutdown()
		cancel()
		t.Fatalf("exitCli.Start: %v", err)
	}

	t.Cleanup(func() {
		exitCli.Shutdown()
		cancel()
		edgeSrv.Shutdown()
		<-edgeDone
	})

	syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
	defer syncCancel()
	if err := exitCli.Control().WaitSynced(syncCtx); err != nil {
		t.Fatalf("WaitSynced: %v", err)
	}
	// Wait until all pool sessions are up.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if edgeSrv.Status(false).Pool.Healthy >= poolSize && exitCli.Pool().Stats().HealthyCount >= poolSize {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if edgeSrv.Status(false).Pool.Healthy < poolSize {
		t.Fatalf("expected %d healthy sessions on Edge, got %d", poolSize, edgeSrv.Status(false).Pool.Healthy)
	}
	return edgeSrv, exitCli, tmp
}

func TestE2E_Monitor_PingAllSessionsAndTargets(t *testing.T) {
	// 1. Listening backend
	okBackendAddr := startEchoBackend(t, "127.0.0.1:0")

	// 2. Closed port (guaranteed connection refused)
	closedPort := findFreeContiguousPorts(t, "127.0.0.1", 25000, 1)
	closedAddr := fmt.Sprintf("127.0.0.1:%d", closedPort)

	// 3. Range rule (first port listening)
	rangeTargetBase := findFreeContiguousPorts(t, "127.0.0.1", 25200, 3)
	startEchoBackend(t, fmt.Sprintf("127.0.0.1:%d", rangeTargetBase))

	listenBase := findFreeContiguousPorts(t, "127.0.0.1", 25400, 5)
	forwards := []config.ForwardRuleConfig{
		{
			Name:   "echo-ok",
			Listen: fmt.Sprintf("127.0.0.1:%d", listenBase),
			Target: okBackendAddr,
		},
		{
			Name:   "closed-svc",
			Listen: fmt.Sprintf("127.0.0.1:%d", listenBase+1),
			Target: closedAddr,
		},
		{
			Name:        "app-range",
			ListenIP:    "127.0.0.1",
			ListenRange: fmt.Sprintf("%d-%d", listenBase+2, listenBase+4),
			TargetHost:  "127.0.0.1",
			TargetRange: fmt.Sprintf("%d-%d", rangeTargetBase, rangeTargetBase+2),
		},
	}

	edgeSrv, exitCli, _ := startMonitorCluster(t, forwards, 2)

	// Data-path ping from Edge (single session chosen by balancer)
	p1 := edgeSrv.Ping(context.Background(), 2*time.Second, false)
	if !p1.OK || p1.SessionID == "" || p1.RTTMs < 0 {
		t.Fatalf("Edge single Ping failed: %+v", p1)
	}

	// Data-path ping from Edge (--all-sessions)
	pAll := edgeSrv.Ping(context.Background(), 2*time.Second, true)
	if !pAll.OK || len(pAll.Sessions) != 2 {
		t.Fatalf("Edge --all-sessions Ping failed: %+v", pAll)
	}
	for _, s := range pAll.Sessions {
		if !s.OK || s.SessionID == "" {
			t.Fatalf("expected all sessions OK, got %+v", s)
		}
	}

	// Data-path ping from Exit (single + --all-sessions)
	ep1 := exitCli.Ping(context.Background(), 2*time.Second, false)
	if !ep1.OK || ep1.SessionID == "" {
		t.Fatalf("Exit single Ping failed: %+v", ep1)
	}
	epAll := exitCli.Ping(context.Background(), 2*time.Second, true)
	if !epAll.OK || len(epAll.Sessions) != 2 {
		t.Fatalf("Exit --all-sessions Ping failed: %+v", epAll)
	}

	// Target reachability check via Edge -> Exit
	tc := edgeSrv.CheckTargets(context.Background(), 2*time.Second)
	if tc.Unsupported || tc.Error != "" || len(tc.Targets) != 3 {
		t.Fatalf("unexpected CheckTargets response: %+v", tc)
	}
	byRule := make(map[string]protocol.TargetCheckResult, len(tc.Targets))
	for _, r := range tc.Targets {
		byRule[r.Rule] = r
	}
	if !byRule["echo-ok"].OK || byRule["echo-ok"].Status != "ok" {
		t.Fatalf("expected echo-ok reachable, got %+v", byRule["echo-ok"])
	}
	if byRule["closed-svc"].OK || byRule["closed-svc"].Status != "error" {
		t.Fatalf("expected closed-svc refused, got %+v", byRule["closed-svc"])
	}
	if !byRule["app-range"].OK || !byRule["app-range"].RangeFirstPortOnly {
		t.Fatalf("expected app-range ok with RangeFirstPortOnly=true, got %+v", byRule["app-range"])
	}

	// Shut down Exit and verify Edge ping fails cleanly and state is DOWN.
	exitCli.Shutdown()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if edgeSrv.Status(false).Pool.Healthy == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	pDown := edgeSrv.Ping(context.Background(), 500*time.Millisecond, false)
	if pDown.OK {
		t.Fatalf("expected Edge Ping to fail when tunnel is down, got %+v", pDown)
	}
	stDown := edgeSrv.Status(false)
	if stDown.State != "DOWN" {
		t.Fatalf("expected immediate DOWN state, got %q", stDown.State)
	}
}

func TestE2E_Monitor_LiveRatesDuringLongLivedConnection(t *testing.T) {
	okBackendAddr := startEchoBackend(t, "127.0.0.1:0")
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 26000, 1)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", listenPort)

	edgeSrv, exitCli, _ := startMonitorCluster(t, []config.ForwardRuleConfig{
		{Name: "stream-live", Listen: listenAddr, Target: okBackendAddr},
	}, 2)

	// Open a long-lived connection and keep it OPEN while checking live throughput rates.
	conn, err := net.DialTimeout("tcp", listenAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer func() { _ = conn.Close() }()

	t0 := time.Now()
	edgeSrv.RateSampler().SampleAt(t0)
	exitCli.RateSampler().SampleAt(t0)

	chunk := make([]byte, 64*1024)
	for i := range chunk {
		chunk[i] = byte(i % 251)
	}
	if _, err := conn.Write(chunk); err != nil {
		t.Fatalf("write chunk: %v", err)
	}
	reply := make([]byte, len(chunk))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read echoed chunk: %v", err)
	}

	// Sample while connection is STILL OPEN (never closed yet!).
	t1 := t0.Add(time.Second)
	edgeSrv.RateSampler().SampleAt(t1)
	exitCli.RateSampler().SampleAt(t1)

	edgeSt := edgeSrv.Status(false)
	exitSt := exitCli.Status(false)
	if edgeSt.Traffic.RXBytesPerSec <= 0 || edgeSt.Traffic.TXBytesPerSec <= 0 {
		t.Fatalf("expected non-zero live Edge rates during open connection, got %+v", edgeSt.Traffic)
	}
	if exitSt.Traffic.RXBytesPerSec <= 0 || exitSt.Traffic.TXBytesPerSec <= 0 {
		t.Fatalf("expected non-zero live Exit rates during open connection, got %+v", exitSt.Traffic)
	}
	if edgeSt.Rules[0].RXBytesPerSec <= 0 || edgeSt.Rules[0].TXBytesPerSec <= 0 {
		t.Fatalf("expected non-zero live per-rule Edge rates, got %+v", edgeSt.Rules[0])
	}
}

func TestE2E_Monitor_HangingTargetCheckDoesNotBlockHeartbeats(t *testing.T) {
	// Point a rule at TEST-NET-2 (198.51.100.1) or an unreachable slow target;
	// on loopback/sandbox, even if it returns quickly or times out, we verify
	// that launching CheckTargets with a 2s timeout does not stall heartbeats (100ms interval).
	listenPort := findFreeContiguousPorts(t, "127.0.0.1", 26200, 1)
	edgeSrv, exitCli, _ := startMonitorCluster(t, []config.ForwardRuleConfig{
		{
			Name:   "slow-target",
			Listen: fmt.Sprintf("127.0.0.1:%d", listenPort),
			Target: "198.51.100.1:443", // RFC 5737 TEST-NET-2 (blackhole/non-routable)
		},
	}, 2)

	beforeHB := exitCli.Control().HeartbeatCount()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = edgeSrv.CheckTargets(context.Background(), 1500*time.Millisecond)
	}()

	// Wait 600ms while CheckTargets is in flight; heartbeats run every ~100ms so count must advance.
	time.Sleep(600 * time.Millisecond)
	midHB := exitCli.Control().HeartbeatCount()
	if midHB <= beforeHB+1 {
		t.Fatalf("heartbeats stalled during target check: before=%d mid=%d", beforeHB, midHB)
	}
	<-done
}

func TestE2E_Monitor_OldPeerCapabilityNegotiation(t *testing.T) {
	// Spin up an Edge ControlServer connected via an in-memory smux pair to a simulated OLD Exit
	// that sends PortSyncAck WITHOUT Capabilities.
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	srvSess, err := mux.NewServer(c1, mux.Config{Engine: "smux"})
	if err != nil {
		t.Fatalf("mux.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srvSess.Close() })

	cliSess, err := mux.NewClient(c2, mux.Config{Engine: "smux"})
	if err != nil {
		t.Fatalf("mux.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cliSess.Close() })

	ctrl := edge.NewControlServer([]config.ResolvedForwardRule{
		{RuleID: 1, Name: "web", ListenIP: "127.0.0.1", ListenStart: 8080, ListenEnd: 8080, TargetHost: "127.0.0.1", TargetStart: 80, TargetEnd: 80},
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Accept control stream on Edge side
	go func() {
		st, err := srvSess.AcceptStream()
		if err != nil {
			return
		}
		ctrl.ServeStream(ctx, st)
	}()

	// Simulated old Exit opens control stream, reads PortSync, replies with PortSyncAck (no capabilities)
	cliStream, err := cliSess.OpenStream()
	if err != nil {
		t.Fatalf("cliSess.OpenStream: %v", err)
	}
	defer func() { _ = cliStream.Close() }()

	msgType, raw, err := protocol.ReadControlFrame(cliStream)
	if err != nil || msgType != protocol.MsgPortSync {
		t.Fatalf("expected MsgPortSync, got type=0x%02x err=%v", msgType, err)
	}
	var ps protocol.PortSyncPayload
	if err := json.Unmarshal(raw, &ps); err != nil {
		t.Fatalf("unmarshal PortSync: %v", err)
	}
	if err := protocol.WriteControlFrame(cliStream, protocol.MsgPortSyncAck, protocol.PortSyncAckPayload{
		Version:   ps.Version,
		RuleCount: len(ps.Rules),
		// Capabilities intentionally omitted (old peer)
	}); err != nil {
		t.Fatalf("write old PortSyncAck: %v", err)
	}

	// Wait for Edge to process PortSyncAck
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.IsSynced() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ctrl.IsSynced() {
		t.Fatalf("expected Edge ControlServer to be synced with old peer")
	}
	if !ctrl.HasActiveControl() {
		t.Fatalf("expected control stream to remain connected with old peer")
	}
	if ctrl.PeerSupports(protocol.CapDataEcho) || ctrl.PeerSupports(protocol.CapTargetCheck) {
		t.Fatalf("old peer should not report data_echo or target_check support")
	}

	// CheckTargets must report unsupported immediately without dropping the connection
	res := ctrl.CheckTargets(ctx, nil, time.Second)
	if !res.Unsupported || !strings.Contains(strings.ToLower(res.Error), "not support") {
		t.Fatalf("expected unsupported target check response, got %+v", res)
	}
	if !ctrl.HasActiveControl() {
		t.Fatalf("control stream should remain alive after unsupported check")
	}
}
