package cli

import (
	"path/filepath"
	"testing"

	"github.com/sahmadiut/gotunnel/internal/config"
)

func TestCLI_InitEdge_PortsShorthandAndForwardShorthand(t *testing.T) {
	tmp := t.TempDir()

	// 1. Comma-separated -p shorthand (no default-443 added)
	out1 := filepath.Join(tmp, "edge1.yaml")
	_, err := runCLI(t,
		"init", "edge",
		"--public-host", "203.0.113.10",
		"--tunnel-port", "2087",
		"-p", "2053,2082,2086,2096,5201,8443,20228",
		"--out", out1,
	)
	if err != nil {
		t.Fatalf("init edge -p failed: %v", err)
	}
	cfg1, err := config.LoadEdgeConfig(out1)
	if err != nil {
		t.Fatalf("LoadEdgeConfig(out1): %v", err)
	}
	if len(cfg1.Forwards) != 7 {
		t.Fatalf("expected 7 forwards, got %d: %+v", len(cfg1.Forwards), cfg1.Forwards)
	}
	for _, f := range cfg1.Forwards {
		if f.Name == "default-443" {
			t.Fatalf("default-443 should not be added when -p is provided")
		}
	}

	// 2. Repeatable -p flags combining single ports and ranges
	out2 := filepath.Join(tmp, "edge2.yaml")
	_, err = runCLI(t,
		"init", "edge",
		"--public-host", "203.0.113.10",
		"--tunnel-port", "2088",
		"-p", "443,8443",
		"-p", "20000-20099",
		"--out", out2,
	)
	if err != nil {
		t.Fatalf("init edge repeatable -p failed: %v", err)
	}
	cfg2, err := config.LoadEdgeConfig(out2)
	if err != nil {
		t.Fatalf("LoadEdgeConfig(out2): %v", err)
	}
	if len(cfg2.Forwards) != 3 {
		t.Fatalf("expected 3 forwards, got %d: %+v", len(cfg2.Forwards), cfg2.Forwards)
	}
	if cfg2.Forwards[2].Name != "r20000-20099" || cfg2.Forwards[2].ListenRange != "20000-20099" {
		t.Fatalf("unexpected range rule: %+v", cfg2.Forwards[2])
	}

	// 3. --forward accepts both shorthand (no ->) and legacy name=listen->target
	out3 := filepath.Join(tmp, "edge3.yaml")
	_, err = runCLI(t,
		"init", "edge",
		"--public-host", "203.0.113.10",
		"--tunnel-port", "2089",
		"--forward", "8443,443",
		"--forward", "ssh=0.0.0.0:2222->127.0.0.1:22",
		"--out", out3,
	)
	if err != nil {
		t.Fatalf("init edge mixed --forward failed: %v", err)
	}
	cfg3, err := config.LoadEdgeConfig(out3)
	if err != nil {
		t.Fatalf("LoadEdgeConfig(out3): %v", err)
	}
	if len(cfg3.Forwards) != 3 {
		t.Fatalf("expected 3 forwards, got %d: %+v", len(cfg3.Forwards), cfg3.Forwards)
	}
	if cfg3.Forwards[0].Name != "p8443" || cfg3.Forwards[1].Name != "p443" || cfg3.Forwards[2].Name != "ssh" {
		t.Fatalf("unexpected forward rules: %+v", cfg3.Forwards)
	}
}
