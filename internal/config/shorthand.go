package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	defaultShorthandListenIP   = "0.0.0.0"
	defaultShorthandTargetHost = "127.0.0.1"
)

// ParsePortShorthand parses a comma-separated port shorthand string into ForwardRuleConfig entries.
// Whitespace around entries is trimmed and empty entries are ignored.
//
// Supported forms:
//   - 8443                        -> 0.0.0.0:8443 -> 127.0.0.1:8443 (name: p8443)
//   - 2222:22 or 2222=22          -> 0.0.0.0:2222 -> 127.0.0.1:22 (name: p2222)
//   - 8443=10.0.0.5:443           -> 0.0.0.0:8443 -> 10.0.0.5:443 (name: p8443)
//   - 127.0.0.2:8443=10.0.0.5:443 -> 127.0.0.2:8443 -> 10.0.0.5:443 (name: p8443)
//   - 20000-20099                 -> 0.0.0.0:20000-20099 -> 127.0.0.1:20000-20099 (name: r20000-20099)
//   - 30000-30099:10000-10099     -> 0.0.0.0:30000-30099 -> 127.0.0.1:10000-10099 (name: r30000-30099)
//   - 30000-30099=10000-10099     -> 0.0.0.0:30000-30099 -> 127.0.0.1:10000-10099 (name: r30000-30099)
//   - 40000-40099:8080            -> 0.0.0.0:40000-40099 -> 127.0.0.1:8080 (name: r40000-40099)
//   - 40000-40099=10.0.0.5:8080   -> 0.0.0.0:40000-40099 -> 10.0.0.5:8080 (name: r40000-40099)
func ParsePortShorthand(spec string) ([]ForwardRuleConfig, error) {
	return parsePortShorthandsWithNames([]string{spec}, nil)
}

// ParsePortShorthands parses a slice of port shorthand strings (each optionally comma-separated)
// into ForwardRuleConfig entries, guaranteeing deterministic unique auto-generated names that do
// not collide with existingNames or each other.
func ParsePortShorthands(specs []string, existingNames map[string]struct{}) ([]ForwardRuleConfig, error) {
	return parsePortShorthandsWithNames(specs, existingNames)
}

func parsePortShorthandsWithNames(specs []string, existingNames map[string]struct{}) ([]ForwardRuleConfig, error) {
	used := make(map[string]int, len(existingNames)+len(specs))
	for name := range existingNames {
		used[name] = 1
	}

	var out []ForwardRuleConfig
	for _, rawSpec := range specs {
		for _, part := range strings.Split(rawSpec, ",") {
			item := strings.TrimSpace(part)
			if item == "" {
				continue
			}
			rule, err := parseSinglePortShorthand(item)
			if err != nil {
				return nil, fmt.Errorf("invalid port shorthand %q: %w", item, err)
			}
			rule.Name = nextUniqueRuleName(rule.Name, used)
			out = append(out, rule)
		}
	}
	return out, nil
}

func nextUniqueRuleName(base string, used map[string]int) string {
	if _, exists := used[base]; !exists {
		used[base] = 1
		return base
	}
	for n := used[base] + 1; ; n++ {
		candidate := fmt.Sprintf("%s-%d", base, n)
		if _, exists := used[candidate]; !exists {
			used[base] = n
			used[candidate] = 1
			return candidate
		}
	}
}

func parseSinglePortShorthand(item string) (ForwardRuleConfig, error) {
	var listenPart, targetPart string
	var hasTarget bool

	if lhs, rhs, ok := strings.Cut(item, "="); ok {
		listenPart = strings.TrimSpace(lhs)
		targetPart = strings.TrimSpace(rhs)
		if listenPart == "" || targetPart == "" {
			return ForwardRuleConfig{}, fmt.Errorf("both listen and target sides must be non-empty around '='")
		}
		hasTarget = true
	} else if lhs, rhs, ok := strings.Cut(item, ":"); ok {
		lhsTrim := strings.TrimSpace(lhs)
		rhsTrim := strings.TrimSpace(rhs)
		if lhsTrim == "" || rhsTrim == "" {
			return ForwardRuleConfig{}, fmt.Errorf("both sides around ':' must be non-empty")
		}
		// Disambiguate "2222:22" / "30000-30099:10000-10099" / "40000-40099:8080"
		// from "127.0.0.2:8443" / "[::1]:8443" (custom listen IP, 1:1).
		if _, _, err := ParsePortRange(lhsTrim); err == nil {
			listenPart = lhsTrim
			targetPart = rhsTrim
			hasTarget = true
		} else {
			listenPart = item
			hasTarget = false
		}
	} else {
		listenPart = item
		hasTarget = false
	}

	lHost, lStart, lEnd, lIsRange, err := parseShorthandEndpoint(listenPart, defaultShorthandListenIP, true)
	if err != nil {
		return ForwardRuleConfig{}, fmt.Errorf("listen %q: %w", listenPart, err)
	}

	var (
		tHost    string
		tStart   uint16
		tEnd     uint16
		tIsRange bool
	)
	if !hasTarget {
		tHost = defaultShorthandTargetHost
		tStart, tEnd, tIsRange = lStart, lEnd, lIsRange
	} else {
		tHost, tStart, tEnd, tIsRange, err = parseShorthandEndpoint(targetPart, defaultShorthandTargetHost, false)
		if err != nil {
			return ForwardRuleConfig{}, fmt.Errorf("target %q: %w", targetPart, err)
		}
	}

	// Single-port listen rule.
	if !lIsRange {
		if tIsRange && tStart != tEnd {
			return ForwardRuleConfig{}, fmt.Errorf("cannot map single listen port %d to target range %d-%d", lStart, tStart, tEnd)
		}
		return ForwardRuleConfig{
			Name:   fmt.Sprintf("p%d", lStart),
			Listen: net.JoinHostPort(lHost, strconv.Itoa(int(lStart))),
			Target: net.JoinHostPort(tHost, strconv.Itoa(int(tStart))),
		}, nil
	}

	// Range listen rule.
	name := fmt.Sprintf("r%d-%d", lStart, lEnd)
	listenRange := fmt.Sprintf("%d-%d", lStart, lEnd)

	// Many-to-one fan-in (e.g. 40000-40099:8080 or 40000-40099=10.0.0.5:8080).
	if !tIsRange && tStart == tEnd {
		return ForwardRuleConfig{
			Name:        name,
			ListenIP:    lHost,
			ListenRange: listenRange,
			Target:      net.JoinHostPort(tHost, strconv.Itoa(int(tStart))),
		}, nil
	}

	// 1:1 or shifted port range.
	return ForwardRuleConfig{
		Name:        name,
		ListenIP:    lHost,
		ListenRange: listenRange,
		TargetHost:  tHost,
		TargetRange: fmt.Sprintf("%d-%d", tStart, tEnd),
	}, nil
}

// parseShorthandEndpoint parses one side of a shorthand rule:
//   - "8443" or "20000-20099" -> (defaultHost, start, end, isRange)
//   - "10.0.0.5:443" or "10.0.0.5:10000-10099" -> ("10.0.0.5", start, end, isRange)
//   - "[::1]:8443" or "[::1]:20000-20099" -> ("::1", start, end, isRange)
func parseShorthandEndpoint(s, defaultHost string, mustBeIP bool) (host string, start, end uint16, isRange bool, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, 0, false, fmt.Errorf("empty endpoint")
	}

	var portSpec string
	switch {
	case strings.HasPrefix(s, "["):
		closeIdx := strings.Index(s, "]")
		if closeIdx < 0 || closeIdx+1 >= len(s) || s[closeIdx+1] != ':' {
			return "", 0, 0, false, fmt.Errorf("expected [ipv6]:port format")
		}
		host = strings.TrimSpace(s[1:closeIdx])
		portSpec = strings.TrimSpace(s[closeIdx+2:])
		if host == "" {
			return "", 0, 0, false, fmt.Errorf("empty IPv6 host")
		}
	case strings.Contains(s, ":"):
		idx := strings.LastIndex(s, ":")
		host = strings.TrimSpace(s[:idx])
		portSpec = strings.TrimSpace(s[idx+1:])
		if host == "" {
			host = defaultHost
		}
	default:
		host = defaultHost
		portSpec = s
	}

	if mustBeIP {
		if _, ipErr := netip.ParseAddr(host); ipErr != nil {
			return "", 0, 0, false, fmt.Errorf("invalid listen IP %q: %w", host, ipErr)
		}
	}

	start, end, err = ParsePortRange(portSpec)
	if err != nil {
		return "", 0, 0, false, err
	}
	isRange = strings.Contains(portSpec, "-")
	return host, start, end, isRange, nil
}
