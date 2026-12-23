package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// MappingMode describes how listen ports map to target ports.
type MappingMode string

const (
	MappingSingle    MappingMode = "single"
	MappingOneToOne  MappingMode = "one_to_one"
	MappingShifted   MappingMode = "shifted"
	MappingManyToOne MappingMode = "many_to_one"
)

// ResolvedForwardRule is a validated, normalized forwarding rule with deterministic RuleID and active ports.
type ResolvedForwardRule struct {
	RuleID        uint16
	Name          string
	Mode          MappingMode
	ListenIP      string
	ListenStart   uint16
	ListenEnd     uint16
	TargetHost    string
	TargetStart   uint16
	TargetEnd     uint16
	ExcludePorts  map[uint16]struct{}
	ActivePorts   []uint16
	ProxyProtocol bool
}

// ResolveTargetPort computes the target port for a given listen port on this rule.
func (r *ResolvedForwardRule) ResolveTargetPort(listenPort uint16) (uint16, error) {
	if listenPort < r.ListenStart || listenPort > r.ListenEnd {
		return 0, fmt.Errorf("rule %q: port %d outside listen range %d-%d", r.Name, listenPort, r.ListenStart, r.ListenEnd)
	}
	if _, excluded := r.ExcludePorts[listenPort]; excluded {
		return 0, fmt.Errorf("rule %q: port %d is excluded", r.Name, listenPort)
	}
	if r.TargetStart == r.TargetEnd {
		return r.TargetStart, nil
	}
	offset := listenPort - r.ListenStart
	return r.TargetStart + offset, nil
}

// ParseAndValidateForwards parses and validates all forwarding rules, checking bounds,
// exclusions, cross-rule (listen_ip, port) overlaps (including wildcard overlaps), and
// maxTotalListeners limits.
func ParseAndValidateForwards(rules []ForwardRuleConfig, maxTotalListeners int) ([]ResolvedForwardRule, error) {
	if maxTotalListeners <= 0 {
		maxTotalListeners = DefaultMaxTotalListeners
	}

	resolved := make([]ResolvedForwardRule, 0, len(rules))
	seenNames := make(map[string]struct{}, len(rules))

	type binding struct {
		ip       netip.Addr
		ruleName string
	}
	portBindings := make(map[uint16][]binding)
	totalListeners := 0

	for idx, raw := range rules {
		rule, err := parseSingleForwardRule(raw, uint16(idx+1))
		if err != nil {
			return nil, fmt.Errorf("forwards[%d] (%q): %w", idx, raw.Name, err)
		}

		if _, exists := seenNames[rule.Name]; exists {
			return nil, fmt.Errorf("forwards[%d]: duplicate rule name %q", idx, rule.Name)
		}
		seenNames[rule.Name] = struct{}{}

		addr, err := parseListenAddr(rule.ListenIP)
		if err != nil {
			return nil, fmt.Errorf("forwards[%d] (%q): %w", idx, rule.Name, err)
		}
		rule.ListenIP = addr.String()

		for _, port := range rule.ActivePorts {
			for _, existing := range portBindings[port] {
				if ipsOverlap(addr, existing.ip) {
					return nil, fmt.Errorf("forwards[%d] (%q): listen address %s:%d overlaps with rule %q (%s:%d)",
						idx, rule.Name, addr, port, existing.ruleName, existing.ip, port)
				}
			}
			portBindings[port] = append(portBindings[port], binding{ip: addr, ruleName: rule.Name})
		}

		totalListeners += len(rule.ActivePorts)
		if totalListeners > maxTotalListeners {
			return nil, fmt.Errorf("total active listeners (%d) exceeds max_total_listeners (%d)", totalListeners, maxTotalListeners)
		}

		resolved = append(resolved, rule)
	}

	return resolved, nil
}

func parseSingleForwardRule(raw ForwardRuleConfig, ruleID uint16) (ResolvedForwardRule, error) {
	name := strings.TrimSpace(raw.Name)
	if name == "" {
		return ResolvedForwardRule{}, fmt.Errorf("rule name must not be empty")
	}

	hasSingleListen := strings.TrimSpace(raw.Listen) != ""
	hasRangeListen := strings.TrimSpace(raw.ListenRange) != ""

	if hasSingleListen && hasRangeListen {
		return ResolvedForwardRule{}, fmt.Errorf("cannot specify both listen and listen_range")
	}
	if !hasSingleListen && !hasRangeListen {
		return ResolvedForwardRule{}, fmt.Errorf("must specify either listen or listen_range")
	}

	var (
		listenIP    string
		listenStart uint16
		listenEnd   uint16
		targetHost  string
		targetStart uint16
		targetEnd   uint16
		mode        MappingMode
	)

	if hasSingleListen {
		host, port, err := parseHostPort(raw.Listen)
		if err != nil {
			return ResolvedForwardRule{}, fmt.Errorf("invalid listen %q: %w", raw.Listen, err)
		}
		if host == "" {
			host = "0.0.0.0"
		}
		listenIP = host
		listenStart, listenEnd = port, port

		if strings.TrimSpace(raw.Target) == "" {
			return ResolvedForwardRule{}, fmt.Errorf("single-port rule requires target (host:port)")
		}
		tHost, tPort, err := parseHostPort(raw.Target)
		if err != nil {
			return ResolvedForwardRule{}, fmt.Errorf("invalid target %q: %w", raw.Target, err)
		}
		if tHost == "" {
			return ResolvedForwardRule{}, fmt.Errorf("target host must not be empty")
		}
		targetHost = tHost
		targetStart, targetEnd = tPort, tPort
		mode = MappingSingle
	} else {
		lStart, lEnd, err := ParsePortRange(raw.ListenRange)
		if err != nil {
			return ResolvedForwardRule{}, fmt.Errorf("invalid listen_range %q: %w", raw.ListenRange, err)
		}
		listenIP = strings.TrimSpace(raw.ListenIP)
		if listenIP == "" {
			listenIP = "0.0.0.0"
		}
		listenStart, listenEnd = lStart, lEnd

		hasTarget := strings.TrimSpace(raw.Target) != ""
		hasTargetHost := strings.TrimSpace(raw.TargetHost) != ""
		hasTargetRange := strings.TrimSpace(raw.TargetRange) != ""

		switch {
		case hasTarget && (hasTargetHost || hasTargetRange):
			return ResolvedForwardRule{}, fmt.Errorf("cannot combine target with target_host/target_range")
		case hasTarget:
			// Many-to-one fan-in: listen_range -> single target host:port.
			tHost, tPort, err := parseHostPort(raw.Target)
			if err != nil {
				return ResolvedForwardRule{}, fmt.Errorf("invalid target %q: %w", raw.Target, err)
			}
			if tHost == "" {
				return ResolvedForwardRule{}, fmt.Errorf("target host must not be empty")
			}
			targetHost = tHost
			targetStart, targetEnd = tPort, tPort
			if listenStart == listenEnd {
				mode = MappingSingle
			} else {
				mode = MappingManyToOne
			}
		case hasTargetHost:
			targetHost = strings.TrimSpace(raw.TargetHost)
			if !hasTargetRange {
				// 1:1 range mapping (target_range defaults to listen_range).
				targetStart, targetEnd = listenStart, listenEnd
				mode = MappingOneToOne
			} else {
				tStart, tEnd, err := ParsePortRange(raw.TargetRange)
				if err != nil {
					return ResolvedForwardRule{}, fmt.Errorf("invalid target_range %q: %w", raw.TargetRange, err)
				}
				listenLen := int(listenEnd) - int(listenStart) + 1
				targetLen := int(tEnd) - int(tStart) + 1

				if targetLen == 1 && listenLen > 1 {
					// Many-to-one fan-in via target_start == target_end.
					targetStart, targetEnd = tStart, tEnd
					mode = MappingManyToOne
				} else if targetLen != listenLen {
					return ResolvedForwardRule{}, fmt.Errorf("target_range %d-%d length (%d) does not match listen_range %d-%d length (%d)",
						tStart, tEnd, targetLen, listenStart, listenEnd, listenLen)
				} else {
					targetStart, targetEnd = tStart, tEnd
					if targetStart == listenStart {
						mode = MappingOneToOne
					} else {
						mode = MappingShifted
					}
				}
			}
		default:
			return ResolvedForwardRule{}, fmt.Errorf("range rule requires either target (fan-in) or target_host")
		}
	}

	excludeSet := make(map[uint16]struct{}, len(raw.ExcludePorts))
	for _, ep := range raw.ExcludePorts {
		if ep < listenStart || ep > listenEnd {
			return ResolvedForwardRule{}, fmt.Errorf("exclude_ports contains %d which is outside listen range %d-%d", ep, listenStart, listenEnd)
		}
		excludeSet[ep] = struct{}{}
	}

	activePorts := make([]uint16, 0, int(listenEnd)-int(listenStart)+1-len(excludeSet))
	for p := int(listenStart); p <= int(listenEnd); p++ {
		port := uint16(p)
		if _, excluded := excludeSet[port]; excluded {
			continue
		}
		activePorts = append(activePorts, port)
	}
	if len(activePorts) == 0 {
		return ResolvedForwardRule{}, fmt.Errorf("all ports in listen range %d-%d are excluded", listenStart, listenEnd)
	}

	return ResolvedForwardRule{
		RuleID:        ruleID,
		Name:          name,
		Mode:          mode,
		ListenIP:      listenIP,
		ListenStart:   listenStart,
		ListenEnd:     listenEnd,
		TargetHost:    targetHost,
		TargetStart:   targetStart,
		TargetEnd:     targetEnd,
		ExcludePorts:  excludeSet,
		ActivePorts:   activePorts,
		ProxyProtocol: raw.ProxyProtocol,
	}, nil
}

// ParsePort parses a TCP port string strictly within 1..65535.
func ParsePort(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q: %w", s, err)
	}
	if v < 1 || v > 65535 {
		return 0, fmt.Errorf("port %d out of valid range 1..65535", v)
	}
	return uint16(v), nil
}

// ParsePortRange parses either a single port ("8080") or an inclusive range ("20000-20099").
func ParsePortRange(s string) (uint16, uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, fmt.Errorf("empty port range")
	}
	if !strings.Contains(s, "-") {
		p, err := ParsePort(s)
		if err != nil {
			return 0, 0, err
		}
		return p, p, nil
	}
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("expected start-end format, got %q", s)
	}
	start, err := ParsePort(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range start: %w", err)
	}
	end, err := ParsePort(parts[1])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range end: %w", err)
	}
	if start > end {
		return 0, 0, fmt.Errorf("range start %d is greater than end %d", start, end)
	}
	return start, end, nil
}

func parseHostPort(addr string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, err
	}
	port, err := ParsePort(portStr)
	if err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(host), port, nil
}

func parseListenAddr(ipStr string) (netip.Addr, error) {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" {
		return netip.MustParseAddr("0.0.0.0"), nil
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid listen_ip %q: %w", ipStr, err)
	}
	return addr.Unmap(), nil
}

func ipsOverlap(a, b netip.Addr) bool {
	if a == b {
		return true
	}
	// Wildcard 0.0.0.0 or :: overlaps with specific IPs on the same port.
	if a.IsUnspecified() || b.IsUnspecified() {
		return true
	}
	return false
}
