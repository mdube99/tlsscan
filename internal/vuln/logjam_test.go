package vuln

import (
	"slices"
	"testing"
	"time"
)

func TestLogjamFindingThresholds(t *testing.T) {
	const suite = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"
	tests := []struct {
		name         string
		bits         int
		wantStatus   string
		wantSeverity string
		wantDetail   string
		wantCiphers  []string
	}{
		{"512 bits", 512, statusVulnerable, "high", "DH modulus 512 bits", []string{suite}},
		{"1023 bits", 1023, statusVulnerable, "high", "DH modulus 1023 bits", []string{suite}},
		{"1024 bits", 1024, statusVulnerable, "medium", "DH modulus 1024 bits (below 2048)", []string{suite}},
		{"2047 bits", 2047, statusVulnerable, "medium", "DH modulus 2047 bits (below 2048)", []string{suite}},
		{"2048 bits", 2048, statusNotVulnerable, "medium", "DH modulus 2048 bits", nil},
		{"3072 bits", 3072, statusNotVulnerable, "medium", "DH modulus 3072 bits", nil},
		{"no DH params", 0, statusNotTested, "medium", "no DH parameters received", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := logjamFinding(tc.bits, suite)
			if f.ID != "logjam" || f.Name != "LOGJAM" || f.CVE != "CVE-2015-4000" {
				t.Errorf("finding = %+v, want logjam/LOGJAM/CVE-2015-4000", f)
			}
			if f.Status != tc.wantStatus || f.Severity != tc.wantSeverity || f.Detail != tc.wantDetail {
				t.Errorf("status/severity/detail = %q/%q/%q, want %q/%q/%q",
					f.Status, f.Severity, f.Detail, tc.wantStatus, tc.wantSeverity, tc.wantDetail)
			}
			if !slices.Equal(f.Ciphers, tc.wantCiphers) {
				t.Errorf("ciphers = %v, want %v", f.Ciphers, tc.wantCiphers)
			}
		})
	}
}

func TestLogjamProbeUnknownSuiteAndVersion(t *testing.T) {
	target := Target{Host: "example.test", IP: "127.0.0.1", Port: "1", Timeout: time.Second}

	f := LogjamProbe(target, "TLS_NOPE_WITH_AES_128_GCM_SHA256", "tls12")
	if f.ID != "logjam" || f.Status != statusNotTested {
		t.Errorf("unknown suite: finding = %+v, want logjam/not_tested", f)
	}
	if len(f.Ciphers) != 0 {
		t.Errorf("unknown suite: ciphers = %v, want none", f.Ciphers)
	}

	f = LogjamProbe(target, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "tls13")
	if f.ID != "logjam" || f.Status != statusNotTested {
		t.Errorf("unsupported version: finding = %+v, want logjam/not_tested", f)
	}
	if len(f.Ciphers) != 0 {
		t.Errorf("unsupported version: ciphers = %v, want none", f.Ciphers)
	}
}
