package config

import (
	"strings"
	"testing"
)

func TestParsePortShorthand_AllForms(t *testing.T) {
	tests := []struct {
		name      string
		spec      string
		wantCount int
		check     func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule)
	}{
		{
			name:      "1:1 single port",
			spec:      "8443",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "p8443" || rules[0].Listen != "0.0.0.0:8443" || rules[0].Target != "127.0.0.1:8443" {
					t.Fatalf("unexpected rule: %+v", rules[0])
				}
				if resolved[0].Mode != MappingSingle || resolved[0].ListenStart != 8443 || resolved[0].TargetStart != 8443 {
					t.Fatalf("unexpected resolved: %+v", resolved[0])
				}
			},
		},
		{
			name:      "mapped single port colon",
			spec:      "2222:22",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "p2222" || rules[0].Listen != "0.0.0.0:2222" || rules[0].Target != "127.0.0.1:22" {
					t.Fatalf("unexpected rule: %+v", rules[0])
				}
			},
		},
		{
			name:      "mapped single port equals",
			spec:      "2222=22",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "p2222" || rules[0].Listen != "0.0.0.0:2222" || rules[0].Target != "127.0.0.1:22" {
					t.Fatalf("unexpected rule: %+v", rules[0])
				}
			},
		},
		{
			name:      "custom target host",
			spec:      "8443=10.0.0.5:443",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "p8443" || rules[0].Listen != "0.0.0.0:8443" || rules[0].Target != "10.0.0.5:443" {
					t.Fatalf("unexpected rule: %+v", rules[0])
				}
			},
		},
		{
			name:      "custom listen IP and target",
			spec:      "127.0.0.2:8443=10.0.0.5:443",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "p8443" || rules[0].Listen != "127.0.0.2:8443" || rules[0].Target != "10.0.0.5:443" {
					t.Fatalf("unexpected rule: %+v", rules[0])
				}
			},
		},
		{
			name:      "1:1 contiguous port range",
			spec:      "20000-20099",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "r20000-20099" || rules[0].ListenIP != "0.0.0.0" || rules[0].ListenRange != "20000-20099" || rules[0].TargetHost != "127.0.0.1" || rules[0].TargetRange != "20000-20099" {
					t.Fatalf("unexpected rule: %+v", rules[0])
				}
				if resolved[0].Mode != MappingOneToOne || len(resolved[0].ActivePorts) != 100 {
					t.Fatalf("unexpected resolved: %+v", resolved[0])
				}
			},
		},
		{
			name:      "shifted port range colon",
			spec:      "30000-30099:10000-10099",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "r30000-30099" || rules[0].TargetRange != "10000-10099" || resolved[0].Mode != MappingShifted {
					t.Fatalf("unexpected rule/resolved: %+v / %+v", rules[0], resolved[0])
				}
			},
		},
		{
			name:      "shifted port range equals",
			spec:      "30000-30099=10000-10099",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "r30000-30099" || rules[0].TargetRange != "10000-10099" || resolved[0].Mode != MappingShifted {
					t.Fatalf("unexpected rule/resolved: %+v / %+v", rules[0], resolved[0])
				}
			},
		},
		{
			name:      "many-to-one fan-in colon",
			spec:      "40000-40099:8080",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "r40000-40099" || rules[0].Target != "127.0.0.1:8080" || resolved[0].Mode != MappingManyToOne {
					t.Fatalf("unexpected rule/resolved: %+v / %+v", rules[0], resolved[0])
				}
			},
		},
		{
			name:      "many-to-one fan-in custom host",
			spec:      "40000-40099=10.0.0.5:8080",
			wantCount: 1,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "r40000-40099" || rules[0].Target != "10.0.0.5:8080" || resolved[0].Mode != MappingManyToOne {
					t.Fatalf("unexpected rule/resolved: %+v / %+v", rules[0], resolved[0])
				}
			},
		},
		{
			name:      "combined comma list with whitespace and empty entries",
			spec:      " 2053 , , 2086, 2222:22, 20000-20099 ",
			wantCount: 4,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				wantNames := []string{"p2053", "p2086", "p2222", "r20000-20099"}
				for i, wn := range wantNames {
					if rules[i].Name != wn {
						t.Fatalf("rules[%d].Name = %q, want %q", i, rules[i].Name, wn)
					}
				}
			},
		},
		{
			name:      "deterministic unique auto-names on distinct listen IPs",
			spec:      "127.0.0.2:8443=10.0.0.5:443,127.0.0.3:8443=10.0.0.6:443",
			wantCount: 2,
			check: func(t *testing.T, rules []ForwardRuleConfig, resolved []ResolvedForwardRule) {
				if rules[0].Name != "p8443" || rules[1].Name != "p8443-2" {
					t.Fatalf("unexpected deduplicated names: %q, %q", rules[0].Name, rules[1].Name)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := ParsePortShorthand(tc.spec)
			if err != nil {
				t.Fatalf("ParsePortShorthand(%q): %v", tc.spec, err)
			}
			if len(rules) != tc.wantCount {
				t.Fatalf("got %d rules, want %d: %+v", len(rules), tc.wantCount, rules)
			}
			resolved, err := ParseAndValidateForwards(rules, DefaultMaxTotalListeners)
			if err != nil {
				t.Fatalf("ParseAndValidateForwards failed: %v", err)
			}
			tc.check(t, rules, resolved)
		})
	}
}

func TestParsePortShorthand_ValidationErrors(t *testing.T) {
	// Parse-time invalid syntax / bounds
	badSyntax := []string{
		"0",
		"70000",
		"200-100",
		"80=8000-8010",
		"8443=",
		"=8443",
		"notaport",
	}
	for _, spec := range badSyntax {
		if _, err := ParsePortShorthand(spec); err == nil {
			t.Fatalf("expected error for invalid shorthand %q", spec)
		}
	}

	// Range validator checks (overlap, shifted length mismatch, max_total_listeners)
	overlapRules, err := ParsePortShorthand("8443,8443")
	if err != nil {
		t.Fatalf("ParsePortShorthand overlap: %v", err)
	}
	if _, err := ParseAndValidateForwards(overlapRules, DefaultMaxTotalListeners); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("expected overlap error, got %v", err)
	}

	mismatchRules, err := ParsePortShorthand("30000-30005:10000-10002")
	if err != nil {
		t.Fatalf("ParsePortShorthand mismatch: %v", err)
	}
	if _, err := ParseAndValidateForwards(mismatchRules, DefaultMaxTotalListeners); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected range length mismatch error, got %v", err)
	}

	capRules, err := ParsePortShorthand("20000-20099")
	if err != nil {
		t.Fatalf("ParsePortShorthand cap: %v", err)
	}
	if _, err := ParseAndValidateForwards(capRules, 50); err == nil || !strings.Contains(err.Error(), "exceeds max_total_listeners") {
		t.Fatalf("expected max_total_listeners error, got %v", err)
	}
}

func TestParseEdgeConfig_YAMLPortsShorthand(t *testing.T) {
	yamlCfg := `
mode: edge
listen:
  tunnel_addr: "0.0.0.0:2087"
auth:
  secret: "test-secret"
ports:
  - "2053"
  - "2086"
  - "2222:22"
  - "20000-20099"
forwards:
  - name: "custom-https"
    listen: "0.0.0.0:8443"
    target: "127.0.0.1:443"
`
	cfg, err := ParseEdgeConfig([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseEdgeConfig with ports: %v", err)
	}
	if len(cfg.Forwards) != 5 {
		t.Fatalf("expected 5 total forwards (1 explicit + 4 shorthand), got %d: %+v", len(cfg.Forwards), cfg.Forwards)
	}
	// Validate must be idempotent (calling Validate again must not duplicate rules).
	if err := cfg.Validate(); err != nil {
		t.Fatalf("second Validate failed: %v", err)
	}
	if len(cfg.Forwards) != 5 {
		t.Fatalf("expected 5 forwards after second Validate, got %d", len(cfg.Forwards))
	}
}
