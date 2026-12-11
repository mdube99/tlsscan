package scan

import (
	"time"

	"tls-scan/internal/vuln"
)

type Target struct {
	Host string `json:"host"`
	Port string `json:"port"`
	SNI  string `json:"sni,omitempty"`
}

type Protocol struct {
	Name                  string `json:"name"`
	Detected              bool   `json:"detected"`
	Legacy                bool   `json:"legacy"`
	VersionProbeAttempted bool   `json:"version_probe_attempted"`
	CipherCoverage        string `json:"cipher_coverage"`
}

type CipherClass string

const (
	CipherSecure   CipherClass = "secure"
	CipherWeak     CipherClass = "weak"
	CipherInsecure CipherClass = "insecure"
	CipherUnknown  CipherClass = "unknown"
)

type Cipher struct {
	Protocol       string      `json:"protocol"`
	Name           string      `json:"name"`
	Classification CipherClass `json:"classification"`
	CBC            bool        `json:"cbc"`
}

type Certificate struct {
	Subject          string    `json:"subject"`
	Issuer           string    `json:"issuer"`
	NotBefore        time.Time `json:"not_before"`
	NotAfter         time.Time `json:"not_after"`
	Expired          bool      `json:"expired"`
	NotYetValid      bool      `json:"not_yet_valid"`
	SelfSigned       bool      `json:"self_signed"`
	HostnameMismatch bool      `json:"hostname_mismatch"`
	Trusted          bool      `json:"trusted"`
	TrustError       string    `json:"trust_error,omitempty"`
}

type Summary struct {
	LegacyProtocols     int `json:"legacy_protocols"`
	WeakCiphers         int `json:"weak_ciphers"`
	InsecureCiphers     int `json:"insecure_ciphers"`
	UnknownCiphers      int `json:"unknown_ciphers"`
	CBCCiphers          int `json:"cbc_ciphers"`
	CertificateFailures int `json:"certificate_failures"`
}

type Result struct {
	SchemaVersion     string         `json:"schema_version"`
	Target            Target         `json:"target"`
	IP                string         `json:"ip,omitempty"`
	TLSConnection     string         `json:"tls_connection,omitempty"`
	NegotiatedVersion string         `json:"negotiated_version,omitempty"`
	NegotiatedCipher  string         `json:"negotiated_cipher,omitempty"`
	Protocols         []Protocol     `json:"protocols,omitempty"`
	Ciphers           []Cipher       `json:"ciphers,omitempty"`
	Certificate       *Certificate   `json:"certificate,omitempty"`
	Vulnerabilities   []vuln.Finding `json:"vulnerabilities,omitempty"`
	Summary           Summary        `json:"summary"`
	Limitations       []string       `json:"limitations,omitempty"`
	Duration          time.Duration  `json:"-"`
	DurationMS        int64          `json:"duration_ms"`
	Error             string         `json:"error,omitempty"`
}
