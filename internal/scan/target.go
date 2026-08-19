package scan

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func ParseTargets(inputs []string, defaultPort, sni string) ([]Target, error) {
	if err := validatePort(defaultPort); err != nil {
		return nil, fmt.Errorf("invalid default port: %w", err)
	}

	seen := make(map[string]struct{})
	targets := make([]Target, 0, len(inputs))
	for _, input := range inputs {
		target, err := parseTarget(input, defaultPort, sni)
		if err != nil {
			return nil, fmt.Errorf("invalid target %q: %w", input, err)
		}
		key := net.JoinHostPort(target.Host, target.Port) + "|" + target.SNI
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, target)
	}
	return targets, nil
}

func parseTarget(input, defaultPort, sni string) (Target, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return Target{}, fmt.Errorf("empty input")
	}
	if strings.IndexFunc(input, unicode.IsControl) >= 0 || strings.IndexFunc(input, unicode.IsSpace) >= 0 {
		return Target{}, fmt.Errorf("target contains whitespace or control characters")
	}

	if strings.Contains(input, "://") {
		parsed, err := url.Parse(input)
		if err != nil {
			return Target{}, err
		}
		if parsed.Scheme != "https" {
			return Target{}, fmt.Errorf("only https URLs are supported")
		}
		if parsed.Hostname() == "" {
			return Target{}, fmt.Errorf("URL has no hostname")
		}
		port := parsed.Port()
		if port == "" {
			port = defaultPort
		}
		if err := validatePort(port); err != nil {
			return Target{}, err
		}
		return Target{Host: parsed.Hostname(), Port: port, SNI: chooseSNI(sni, parsed.Hostname())}, nil
	}
	if strings.ContainsAny(input, "/?#@") {
		return Target{}, fmt.Errorf("bare targets cannot contain URL components; use an https URL")
	}

	if ip := net.ParseIP(strings.Trim(input, "[]")); ip != nil {
		host := strings.Trim(input, "[]")
		return Target{Host: host, Port: defaultPort, SNI: sni}, nil
	}

	host, port, err := net.SplitHostPort(input)
	if err != nil {
		if strings.Contains(input, ":") {
			return Target{}, fmt.Errorf("expected host:port or bracketed IPv6 address")
		}
		host, port = input, defaultPort
	}
	if host == "" {
		return Target{}, fmt.Errorf("missing hostname")
	}
	if err := validatePort(port); err != nil {
		return Target{}, err
	}
	return Target{Host: host, Port: port, SNI: chooseSNI(sni, host)}, nil
}

func chooseSNI(override, host string) string {
	if override != "" {
		return override
	}
	if net.ParseIP(host) == nil {
		return host
	}
	return ""
}

func validatePort(port string) error {
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	return nil
}
