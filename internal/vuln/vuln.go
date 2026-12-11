package vuln

import (
	"net"
	"time"
)

// Target identifies a TLS endpoint for raw probes. IP is the dial address;
// Host and SNI are used only to decide the TLS server name.
type Target struct {
	Host    string
	IP      string
	Port    string
	SNI     string
	Timeout time.Duration
}

// Evidence is the protocol and cipher evidence Derive consumes.
type Evidence struct {
	Versions []string
	Ciphers  map[string][]string
}

// Finding is a single vulnerability check result.
type Finding struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Severity string   `json:"severity"`
	Detail   string   `json:"detail,omitempty"`
	Ciphers  []string `json:"ciphers,omitempty"`
	CVE      string   `json:"cve,omitempty"`
}

const (
	statusVulnerable    = "vulnerable"
	statusNotVulnerable = "not_vulnerable"
	statusNotTested     = "not_tested"
)

const defaultTimeout = 5 * time.Second

func newFinding(id, name, status, severity, detail, cve string) Finding {
	return Finding{
		ID:       id,
		Name:     name,
		Status:   status,
		Severity: severity,
		Detail:   detail,
		CVE:      cve,
	}
}

func (t Target) timeout() time.Duration {
	if t.Timeout <= 0 {
		return defaultTimeout
	}
	return t.Timeout
}

func (t Target) dialAddress() string {
	host := t.IP
	if host == "" {
		host = t.Host
	}
	port := t.Port
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(host, port)
}

// serverName returns the SNI to offer: an explicit SNI wins, then a
// non-IP Host. Empty means no SNI extension should be sent.
func (t Target) serverName() string {
	name := t.SNI
	if name == "" {
		name = t.Host
	}
	if name == "" || net.ParseIP(name) != nil {
		return ""
	}
	return name
}
