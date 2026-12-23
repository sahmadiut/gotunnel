package config

import (
	"strings"
	"testing"
)

func TestParseAndValidateForwards_AllFourModes(t *testing.T) {
	rules := []ForwardRuleConfig{
		{
			Name:   "ssh-single",
			Listen: "0.0.0.0:2222",
			Target: "127.0.0.1:22",
		},
		{
			Name:        "range-1to1",
			ListenIP:    "0.0.0.0",
			ListenRange: "20000-20099",
			TargetHost:  "127.0.0.1",
		},
		{
			Name:        "range-shifted",
			ListenIP:    "0.0.0.0",
			ListenRange: "30000-30099",
			TargetHost:  "10.0.0.5",
			TargetRange: "10000-10099",
		},
		{
			Name:        "fan-in",
			ListenIP:    "127.0.0.1",
			ListenRange: "40000-40099",
			Target:      "127.0.0.1:8080",
		},
	}

	resolved, err := ParseAndValidateForwards(rules, DefaultMaxTotalListeners)
	if err != nil {
		t.Fatalf("ParseAndValidateForwards failed: %v", err)
	}
	if len(resolved) != 4 {
		t.Fatalf("expected 4 resolved rules, got %d", len(resolved))
	}

	// Deterministic 1-indexed RuleIDs
	for i, r := range resolved {
		if r.RuleID != uint16(i+1) {
			t.Errorf("rule[%d] expected RuleID %d, got %d", i, i+1, r.RuleID)
		}
	}

	// 1. Single port
	if resolved[0].Mode != MappingSingle || len(resolved[0].ActivePorts) != 1 || resolved[0].ActivePorts[0] != 2222 {
		t.Errorf("unexpected single rule: %+v", resolved[0])
	}
	if tp, err := resolved[0].ResolveTargetPort(2222); err != nil || tp != 22 {
		t.Errorf("single ResolveTargetPort(2222) = %d, %v; want 22", tp, err)
	}

	// 2. 1:1 range (100 active ports)
	if resolved[1].Mode != MappingOneToOne || len(resolved[1].ActivePorts) != 100 {
		t.Errorf("unexpected 1:1 rule: mode=%s count=%d", resolved[1].Mode, len(resolved[1].ActivePorts))
	}
	if tp, err := resolved[1].ResolveTargetPort(20055); err != nil || tp != 20055 {
		t.Errorf("1:1 ResolveTargetPort(20055) = %d, %v; want 20055", tp, err)
	}

	// 3. Shifted range (offset check)
	if resolved[2].Mode != MappingShifted || len(resolved[2].ActivePorts) != 100 {
		t.Errorf("unexpected shifted rule: mode=%s count=%d", resolved[2].Mode, len(resolved[2].ActivePorts))
	}
	if tp, err := resolved[2].ResolveTargetPort(30000); err != nil || tp != 10000 {
		t.Errorf("shifted ResolveTargetPort(30000) = %d, %v; want 10000", tp, err)
	}
	if tp, err := resolved[2].ResolveTargetPort(30042); err != nil || tp != 10042 {
		t.Errorf("shifted ResolveTargetPort(30042) = %d, %v; want 10042", tp, err)
	}
	if tp, err := resolved[2].ResolveTargetPort(30099); err != nil || tp != 10099 {
		t.Errorf("shifted ResolveTargetPort(30099) = %d, %v; want 10099", tp, err)
	}

	// 4. Many-to-one fan-in
	if resolved[3].Mode != MappingManyToOne || len(resolved[3].ActivePorts) != 100 {
		t.Errorf("unexpected fan-in rule: mode=%s count=%d", resolved[3].Mode, len(resolved[3].ActivePorts))
	}
	for _, p := range []uint16{40000, 40050, 40099} {
		if tp, err := resolved[3].ResolveTargetPort(p); err != nil || tp != 8080 {
			t.Errorf("fan-in ResolveTargetPort(%d) = %d, %v; want 8080", p, tp, err)
		}
	}
}

func TestParseAndValidateForwards_ExcludePortsAndListenerCount(t *testing.T) {
	rules := []ForwardRuleConfig{
		{
			Name:         "with-exclusions",
			ListenIP:     "0.0.0.0",
			ListenRange:  "5000-5009",
			TargetHost:   "127.0.0.1",
			ExcludePorts: []uint16{5002, 5005, 5009},
		},
	}

	// 10 ports minus 3 excluded = 7 active ports, which fits maxTotalListeners = 7.
	resolved, err := ParseAndValidateForwards(rules, 7)
	if err != nil {
		t.Fatalf("expected 7 active ports to fit maxTotalListeners=7, got error: %v", err)
	}
	if len(resolved[0].ActivePorts) != 7 {
		t.Fatalf("expected 7 active ports, got %d", len(resolved[0].ActivePorts))
	}
	for _, excluded := range []uint16{5002, 5005, 5009} {
		if _, err := resolved[0].ResolveTargetPort(excluded); err == nil {
			t.Errorf("expected excluded port %d to fail ResolveTargetPort", excluded)
		}
	}
	// Another rule can bind an excluded port without overlap!
	rulesWithReuse := append(rules, ForwardRuleConfig{
		Name:   "reuse-excluded",
		Listen: "0.0.0.0:5005",
		Target: "127.0.0.1:9000",
	})
	if _, err := ParseAndValidateForwards(rulesWithReuse, 8); err != nil {
		t.Fatalf("expected reusing excluded port 5005 to succeed, got error: %v", err)
	}
}

func TestParseAndValidateForwards_BoundaryPortsAndDistinctIPs(t *testing.T) {
	rules := []ForwardRuleConfig{
		{Name: "min-port", Listen: "127.0.0.1:1", Target: "127.0.0.1:1"},
		{Name: "max-port", Listen: "127.0.0.1:65535", Target: "127.0.0.1:65535"},
		// Same port on two different specific IPs is allowed.
		{Name: "distinct-ip", Listen: "127.0.0.2:1", Target: "127.0.0.1:1"},
	}
	if _, err := ParseAndValidateForwards(rules, DefaultMaxTotalListeners); err != nil {
		t.Fatalf("expected valid boundary/distinct-IP rules, got error: %v", err)
	}
}

func TestParseAndValidateForwards_Rejections(t *testing.T) {
	cases := []struct {
		name              string
		rules             []ForwardRuleConfig
		maxTotalListeners int
		wantErrContains   string
	}{
		{
			name: "port zero",
			rules: []ForwardRuleConfig{
				{Name: "zero", Listen: "0.0.0.0:0", Target: "127.0.0.1:22"},
			},
			wantErrContains: "out of valid range",
		},
		{
			name: "port 65536",
			rules: []ForwardRuleConfig{
				{Name: "overflow", Listen: "0.0.0.0:65536", Target: "127.0.0.1:22"},
			},
			wantErrContains: "out of valid range",
		},
		{
			name: "start greater than end",
			rules: []ForwardRuleConfig{
				{Name: "inverted", ListenIP: "0.0.0.0", ListenRange: "20010-20000", TargetHost: "127.0.0.1"},
			},
			wantErrContains: "greater than end",
		},
		{
			name: "mismatched shifted range lengths",
			rules: []ForwardRuleConfig{
				{Name: "mismatch", ListenIP: "0.0.0.0", ListenRange: "30000-30099", TargetHost: "127.0.0.1", TargetRange: "10000-10050"},
			},
			wantErrContains: "does not match",
		},
		{
			name: "duplicate rule names",
			rules: []ForwardRuleConfig{
				{Name: "dup", Listen: "0.0.0.0:2222", Target: "127.0.0.1:22"},
				{Name: "dup", Listen: "0.0.0.0:2223", Target: "127.0.0.1:23"},
			},
			wantErrContains: "duplicate rule name",
		},
		{
			name: "exact port overlap",
			rules: []ForwardRuleConfig{
				{Name: "r1", ListenIP: "127.0.0.1", ListenRange: "8000-8010", TargetHost: "127.0.0.1"},
				{Name: "r2", Listen: "127.0.0.1:8005", Target: "127.0.0.1:9005"},
			},
			wantErrContains: "overlaps",
		},
		{
			name: "wildcard 0.0.0.0 overlap with specific IP",
			rules: []ForwardRuleConfig{
				{Name: "wild", Listen: "0.0.0.0:9090", Target: "127.0.0.1:80"},
				{Name: "spec", Listen: "127.0.0.1:9090", Target: "127.0.0.1:81"},
			},
			wantErrContains: "overlaps",
		},
		{
			name: "wildcard :: overlap with specific IP",
			rules: []ForwardRuleConfig{
				{Name: "wild6", Listen: "[::]:9091", Target: "127.0.0.1:80"},
				{Name: "spec4", Listen: "127.0.0.1:9091", Target: "127.0.0.1:81"},
			},
			wantErrContains: "overlaps",
		},
		{
			name: "exceeds max_total_listeners",
			rules: []ForwardRuleConfig{
				{Name: "big", ListenIP: "0.0.0.0", ListenRange: "20000-20099", TargetHost: "127.0.0.1"},
			},
			maxTotalListeners: 50,
			wantErrContains:   "exceeds max_total_listeners",
		},
		{
			name: "exclude port outside range",
			rules: []ForwardRuleConfig{
				{Name: "bad-exclude", ListenIP: "0.0.0.0", ListenRange: "20000-20010", TargetHost: "127.0.0.1", ExcludePorts: []uint16{20011}},
			},
			wantErrContains: "outside listen range",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limit := tc.maxTotalListeners
			if limit == 0 {
				limit = DefaultMaxTotalListeners
			}
			_, err := ParseAndValidateForwards(tc.rules, limit)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrContains)
			}
			if !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErrContains, err.Error())
			}
		})
	}
}
