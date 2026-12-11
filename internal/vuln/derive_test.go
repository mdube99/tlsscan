package vuln

import (
	"slices"
	"strings"
	"testing"
)

var derivedIDs = []string{
	"beast", "poodle_ssl", "sweet32", "rc4", "freak", "logjam", "winshock",
	"null_ciphers", "anonymous", "3des_idea", "lucky13",
	"robot", "ticketbleed", "client_renego", "breach",
}

func secureEvidence() Evidence {
	return Evidence{
		Versions: []string{"tls12", "tls13"},
		Ciphers: map[string][]string{
			"tls12": {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
			"tls13": {"TLS_AES_128_GCM_SHA256"},
		},
	}
}

func findingByID(t *testing.T, findings []Finding, id string) Finding {
	t.Helper()
	for _, f := range findings {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("finding %q not present in %+v", id, findings)
	return Finding{}
}

func TestDeriveAlwaysReturnsAllChecksInOrder(t *testing.T) {
	for _, ev := range []Evidence{{}, secureEvidence()} {
		findings := Derive(ev)
		if len(findings) != len(derivedIDs) {
			t.Fatalf("Derive(%+v) = %d findings, want %d", ev, len(findings), len(derivedIDs))
		}
		for i, id := range derivedIDs {
			if findings[i].ID != id {
				t.Errorf("findings[%d].ID = %q, want %q", i, findings[i].ID, id)
			}
		}
	}
}

func TestDeriveNotTestedChecks(t *testing.T) {
	for _, id := range []string{"robot", "ticketbleed", "client_renego", "breach"} {
		f := findingByID(t, Derive(secureEvidence()), id)
		if f.Status != statusNotTested {
			t.Errorf("%s status = %q, want not_tested", id, f.Status)
		}
		if !strings.Contains(f.Detail, "not implemented yet") {
			t.Errorf("%s detail = %q, want it to explain the check is not implemented yet", id, f.Detail)
		}
	}
}

func TestDeriveSecureBaseline(t *testing.T) {
	for _, f := range Derive(secureEvidence()) {
		if f.Status == statusNotTested {
			continue
		}
		if f.Status != statusNotVulnerable {
			t.Errorf("%s status = %q on secure evidence, want not_vulnerable", f.ID, f.Status)
		}
		if len(f.Ciphers) != 0 {
			t.Errorf("%s ciphers = %v on secure evidence, want none", f.ID, f.Ciphers)
		}
	}
}

func TestDeriveVulnerableFixtureCarriesCiphers(t *testing.T) {
	ev := Evidence{
		Versions: []string{"tls10", "tls12"},
		Ciphers: map[string][]string{
			"tls10": {"TLS_RSA_WITH_AES_128_CBC_SHA"},
			"tls12": {
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_RSA_WITH_RC4_128_SHA",
				"TLS_RSA_WITH_3DES_EDE_CBC_SHA",
			},
		},
	}
	findings := Derive(ev)
	want := map[string]struct {
		detail  string
		ciphers []string
	}{
		"beast":     {"CBC ciphers accepted at TLS 1.0", []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}},
		"rc4":       {"RC4 ciphers accepted", []string{"TLS_RSA_WITH_RC4_128_SHA"}},
		"sweet32":   {"64-bit block ciphers accepted", []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
		"3des_idea": {"3DES/IDEA ciphers accepted", []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
		"lucky13":   {"CBC ciphers accepted with TLS 1.0/1.1; statistical oracle not executed", []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}},
	}
	for id, w := range want {
		f := findingByID(t, findings, id)
		if f.Status != statusVulnerable {
			t.Errorf("%s status = %q, want vulnerable", id, f.Status)
		}
		if f.Detail != w.detail {
			t.Errorf("%s detail = %q, want %q", id, f.Detail, w.detail)
		}
		if !slices.Equal(f.Ciphers, w.ciphers) {
			t.Errorf("%s ciphers = %v, want %v", id, f.Ciphers, w.ciphers)
		}
	}
	for _, id := range []string{"poodle_ssl", "freak", "logjam", "winshock", "null_ciphers", "anonymous"} {
		f := findingByID(t, findings, id)
		if f.Status != statusNotVulnerable {
			t.Errorf("%s status = %q, want not_vulnerable", id, f.Status)
		}
		if len(f.Ciphers) != 0 {
			t.Errorf("%s ciphers = %v, want none for a not-vulnerable finding", id, f.Ciphers)
		}
		if f.Detail != "" {
			t.Errorf("%s detail = %q, want empty for a not-vulnerable finding", id, f.Detail)
		}
	}
}

func TestDeriveRules(t *testing.T) {
	cbcTLS12 := "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"

	tests := []struct {
		name         string
		mutate       func(*Evidence)
		wantStatus   map[string]string
		wantDetail   map[string]string // id -> exact detail, when set
		wantCiphers  map[string][]string
		wantCVE      map[string]string
		wantSeverity map[string]string
	}{
		{
			name: "beast positive and lucky13 positive",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "tls10")
				ev.Ciphers["tls10"] = []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}
			},
			wantStatus: map[string]string{"beast": statusVulnerable, "lucky13": statusVulnerable, "poodle_ssl": statusNotVulnerable},
			wantCiphers: map[string][]string{
				"beast":   {"TLS_RSA_WITH_AES_128_CBC_SHA"},
				"lucky13": {"TLS_RSA_WITH_AES_128_CBC_SHA"},
			},
			wantDetail: map[string]string{"beast": "CBC ciphers accepted at TLS 1.0", "lucky13": "CBC ciphers accepted with TLS 1.0/1.1; statistical oracle not executed"},
			wantCVE:    map[string]string{"beast": "CVE-2011-3389", "lucky13": "CVE-2013-0169"},
			wantSeverity: map[string]string{
				"beast": "medium", "lucky13": "low",
			},
		},
		{
			name: "beast negative when tls10 has only GCM",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "tls10")
				ev.Ciphers["tls10"] = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
			},
			wantStatus: map[string]string{"beast": statusNotVulnerable, "lucky13": statusNotVulnerable},
		},
		{
			name: "beast negative CBC only at tls12",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "tls10")
				ev.Ciphers["tls10"] = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], cbcTLS12)
			},
			wantStatus: map[string]string{"beast": statusNotVulnerable, "lucky13": statusNotVulnerable, "poodle_ssl": statusNotVulnerable},
		},
		{
			name: "beast requires tls10 detected but lucky13 follows cipher evidence",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls10"] = []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}
			},
			wantStatus: map[string]string{"beast": statusNotVulnerable, "lucky13": statusVulnerable},
		},
		{
			name: "poodle positive",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "ssl30")
				ev.Ciphers["ssl30"] = []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}
			},
			wantStatus:   map[string]string{"poodle_ssl": statusVulnerable, "sweet32": statusVulnerable, "3des_idea": statusVulnerable},
			wantCiphers:  map[string][]string{"poodle_ssl": {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}, "sweet32": {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}, "3des_idea": {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
			wantDetail:   map[string]string{"poodle_ssl": "CBC ciphers accepted with SSLv3", "sweet32": "64-bit block ciphers accepted", "3des_idea": "3DES/IDEA ciphers accepted"},
			wantCVE:      map[string]string{"poodle_ssl": "CVE-2014-3566", "sweet32": "CVE-2016-2183"},
			wantSeverity: map[string]string{"poodle_ssl": "high"},
		},
		{
			name: "poodle negative ssl30 without CBC",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "ssl30")
				ev.Ciphers["ssl30"] = []string{"TLS_RSA_WITH_RC4_128_SHA"}
			},
			wantStatus: map[string]string{"poodle_ssl": statusNotVulnerable, "rc4": statusVulnerable},
		},
		{
			name: "poodle requires ssl30 detected",
			mutate: func(ev *Evidence) {
				ev.Ciphers["ssl30"] = []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}
			},
			wantStatus: map[string]string{"poodle_ssl": statusNotVulnerable},
		},
		{
			name: "sweet32 64-bit cipher names",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"],
					"TLS_RSA_WITH_DES_CBC_SHA",
					"TLS_RSA_WITH_IDEA_CBC_SHA",
					"TLS_RSA_WITH_RC2_CBC_40_MD5",
					"TLS_RSA_WITH_AES_128_CBC_SHA",
					"TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
				)
			},
			wantStatus:  map[string]string{"sweet32": statusVulnerable, "3des_idea": statusVulnerable},
			wantCiphers: map[string][]string{"sweet32": {"TLS_RSA_WITH_DES_CBC_SHA", "TLS_RSA_WITH_IDEA_CBC_SHA", "TLS_RSA_WITH_RC2_CBC_40_MD5"}, "3des_idea": {"TLS_RSA_WITH_IDEA_CBC_SHA"}},
			wantDetail:  map[string]string{"sweet32": "64-bit block ciphers accepted", "3des_idea": "3DES/IDEA ciphers accepted"},
		},
		{
			name: "sweet32 negative for AES and CAMELLIA CBC",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"],
					"TLS_RSA_WITH_AES_128_CBC_SHA",
					"TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
					"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
				)
			},
			wantStatus: map[string]string{"sweet32": statusNotVulnerable, "3des_idea": statusNotVulnerable},
		},
		{
			name: "rc4 positive",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], "TLS_RSA_WITH_RC4_128_SHA")
			},
			wantStatus:   map[string]string{"rc4": statusVulnerable, "sweet32": statusNotVulnerable},
			wantCiphers:  map[string][]string{"rc4": {"TLS_RSA_WITH_RC4_128_SHA"}},
			wantDetail:   map[string]string{"rc4": "RC4 ciphers accepted"},
			wantCVE:      map[string]string{"rc4": "CVE-2013-2566"},
			wantSeverity: map[string]string{"rc4": "high"},
		},
		{
			name: "freak positive RSA export",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], "TLS_RSA_EXPORT_WITH_RC4_40_MD5")
			},
			wantStatus: map[string]string{"freak": statusVulnerable, "logjam": statusNotVulnerable, "winshock": statusNotVulnerable},
			wantCVE:    map[string]string{"freak": "CVE-2015-0204"},
		},
		{
			name: "freak excludes DHE export but logjam fires",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA")
			},
			wantStatus:   map[string]string{"freak": statusNotVulnerable, "logjam": statusVulnerable},
			wantCVE:      map[string]string{"logjam": "CVE-2015-4000"},
			wantSeverity: map[string]string{"logjam": "medium"},
		},
		{
			name: "winshock positive at tls10",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "tls10")
				ev.Ciphers["tls10"] = []string{"TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"}
			},
			wantStatus:   map[string]string{"winshock": statusVulnerable, "freak": statusVulnerable, "beast": statusVulnerable},
			wantCVE:      map[string]string{"winshock": "CVE-2014-6321"},
			wantSeverity: map[string]string{"winshock": "high"},
		},
		{
			name: "winshock negative RSA export only at tls12",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "tls10")
				ev.Ciphers["tls10"] = []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], "TLS_RSA_EXPORT_WITH_RC4_40_MD5")
			},
			wantStatus: map[string]string{"winshock": statusNotVulnerable, "freak": statusVulnerable},
		},
		{
			name: "null ciphers positive",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], "TLS_RSA_WITH_NULL_MD5")
			},
			wantStatus:   map[string]string{"null_ciphers": statusVulnerable},
			wantSeverity: map[string]string{"null_ciphers": "medium"},
		},
		{
			name: "anonymous ciphers positive variants",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"],
					"TLS_DH_anon_WITH_AES_128_CBC_SHA",
					"TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
				)
			},
			wantStatus:   map[string]string{"anonymous": statusVulnerable},
			wantSeverity: map[string]string{"anonymous": "high"},
			wantCiphers:  map[string][]string{"anonymous": {"TLS_DH_anon_WITH_AES_128_CBC_SHA", "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"}},
			wantDetail:   map[string]string{"anonymous": "anonymous ciphers accepted"},
		},
		{
			name: "anonymous negative for DH RSA",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256")
			},
			wantStatus: map[string]string{"anonymous": statusNotVulnerable},
		},
		{
			name: "lucky13 positive at tls11",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "tls11")
				ev.Ciphers["tls11"] = []string{cbcTLS12}
			},
			wantStatus:  map[string]string{"lucky13": statusVulnerable, "beast": statusNotVulnerable},
			wantCiphers: map[string][]string{"lucky13": {cbcTLS12}},
			wantDetail:  map[string]string{"lucky13": "CBC ciphers accepted with TLS 1.0/1.1; statistical oracle not executed"},
		},
		{
			name: "lucky13 negative CBC only at tls12",
			mutate: func(ev *Evidence) {
				ev.Ciphers["tls12"] = append(ev.Ciphers["tls12"], cbcTLS12)
			},
			wantStatus: map[string]string{"lucky13": statusNotVulnerable},
		},
		{
			name: "case-insensitive versions and ciphers",
			mutate: func(ev *Evidence) {
				ev.Versions = append(ev.Versions, "TLS10")
				ev.Ciphers["TLS10"] = []string{"tls_rsa_with_aes_128_cbc_sha"}
			},
			wantStatus: map[string]string{"beast": statusVulnerable, "lucky13": statusVulnerable},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev := secureEvidence()
			tc.mutate(&ev)
			findings := Derive(ev)
			for id, want := range tc.wantStatus {
				f := findingByID(t, findings, id)
				if f.Status != want {
					t.Errorf("%s status = %q, want %q (evidence %+v)", id, f.Status, want, ev)
				}
				if want == statusNotVulnerable && len(f.Ciphers) != 0 {
					t.Errorf("%s ciphers = %v, want none for a not-vulnerable finding", id, f.Ciphers)
				}
			}
			for id, want := range tc.wantDetail {
				f := findingByID(t, findings, id)
				if f.Detail != want {
					t.Errorf("%s detail = %q, want %q", id, f.Detail, want)
				}
			}
			for id, want := range tc.wantCiphers {
				f := findingByID(t, findings, id)
				if !slices.Equal(f.Ciphers, want) {
					t.Errorf("%s ciphers = %v, want %v", id, f.Ciphers, want)
				}
			}
			for id, want := range tc.wantCVE {
				f := findingByID(t, findings, id)
				if f.CVE != want {
					t.Errorf("%s CVE = %q, want %q", id, f.CVE, want)
				}
			}
			for id, want := range tc.wantSeverity {
				f := findingByID(t, findings, id)
				if f.Severity != want {
					t.Errorf("%s severity = %q, want %q", id, f.Severity, want)
				}
			}
		})
	}
}
