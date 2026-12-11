package vuln

import (
	"sort"
	"strings"
)

var canonicalVersionOrder = []string{"ssl30", "tls10", "tls11", "tls12", "tls13"}

// Derive returns findings computable from the scan evidence (no network),
// in a deterministic order, one per derived check.
func Derive(ev Evidence) []Finding {
	versions, ciphers := normalizeEvidence(ev)

	cipherSummaries := map[string]string{
		"beast":        "CBC ciphers accepted at TLS 1.0",
		"poodle_ssl":   "CBC ciphers accepted with SSLv3",
		"sweet32":      "64-bit block ciphers accepted",
		"rc4":          "RC4 ciphers accepted",
		"freak":        "RSA export ciphers accepted",
		"logjam":       "DHE export ciphers accepted",
		"winshock":     "RSA export ciphers accepted at TLS 1.0",
		"null_ciphers": "NULL ciphers accepted",
		"anonymous":    "anonymous ciphers accepted",
		"3des_idea":    "3DES/IDEA ciphers accepted",
	}
	cipherFinding := func(id, name, severity, cve string, matched []string) Finding {
		if len(matched) > 0 {
			finding := newFinding(id, name, statusVulnerable, severity, cipherSummaries[id], cve)
			finding.Ciphers = append([]string(nil), matched...)
			return finding
		}
		return newFinding(id, name, statusNotVulnerable, severity, "", cve)
	}
	atVersion := func(version string, pred func(string) bool) []string {
		if !versions[version] {
			return nil
		}
		return matchedSuites(ciphers[version], pred)
	}
	allVersions := func(pred func(string) bool) []string {
		var matched []string
		seen := make(map[string]bool)
		for _, version := range orderedVersions(ciphers) {
			for _, name := range matchedSuites(ciphers[version], pred) {
				if !seen[name] {
					seen[name] = true
					matched = append(matched, name)
				}
			}
		}
		return matched
	}

	findings := []Finding{
		cipherFinding("beast", "BEAST", "medium", "CVE-2011-3389", atVersion("tls10", isCBC)),
		cipherFinding("poodle_ssl", "POODLE (SSLv3)", "high", "CVE-2014-3566", atVersion("ssl30", isCBC)),
		cipherFinding("sweet32", "SWEET32", "high", "CVE-2016-2183", allVersions(is64BitBlockCipher)),
		cipherFinding("rc4", "RC4", "high", "CVE-2013-2566", allVersions(func(name string) bool {
			return strings.Contains(strings.ToUpper(name), "RC4")
		})),
		cipherFinding("freak", "FREAK", "high", "CVE-2015-0204", allVersions(isRSAExport)),
		cipherFinding("logjam", "LOGJAM", "medium", "CVE-2015-4000", allVersions(func(name string) bool {
			upper := strings.ToUpper(name)
			return strings.Contains(upper, "EXPORT") && strings.Contains(upper, "DHE")
		})),
		cipherFinding("winshock", "Winshock (Schannel)", "high", "CVE-2014-6321", atVersion("tls10", isRSAExport)),
		cipherFinding("null_ciphers", "NULL ciphers", "medium", "", allVersions(func(name string) bool {
			return strings.Contains(strings.ToUpper(name), "NULL")
		})),
		cipherFinding("anonymous", "Anonymous ciphers", "high", "", allVersions(func(name string) bool {
			upper := strings.ToUpper(name)
			return strings.Contains(upper, "ANON") || strings.Contains(upper, "ADH") || strings.Contains(upper, "AECDH")
		})),
		cipherFinding("3des_idea", "3DES/IDEA ciphers", "medium", "", allVersions(func(name string) bool {
			upper := strings.ToUpper(name)
			return strings.Contains(upper, "3DES") || strings.Contains(upper, "IDEA")
		})),
	}

	if matched := lucky13Ciphers(ciphers); len(matched) > 0 {
		finding := newFinding("lucky13", "LUCKY13", statusVulnerable, "low",
			"CBC ciphers accepted with TLS 1.0/1.1; statistical oracle not executed", "CVE-2013-0169")
		finding.Ciphers = matched
		findings = append(findings, finding)
	} else {
		findings = append(findings, newFinding("lucky13", "LUCKY13", statusNotVulnerable, "low", "", "CVE-2013-0169"))
	}

	findings = append(findings,
		newFinding("robot", "ROBOT", statusNotTested, "high",
			"not implemented yet: RSA PKCS#1 v1.5 oracle probe not executed", "CVE-2017-13099"),
		newFinding("ticketbleed", "Ticketbleed", statusNotTested, "medium",
			"not implemented yet: session ticket length probe not executed", "CVE-2016-9244"),
		newFinding("client_renego", "Client-initiated renegotiation", statusNotTested, "medium",
			"not implemented yet: client-initiated renegotiation probe not executed", "CVE-2009-3555"),
		newFinding("breach", "BREACH", statusNotTested, "medium",
			"not implemented yet: HTTP compression probe not executed", "CVE-2013-3587"),
	)
	return findings
}

func normalizeEvidence(ev Evidence) (map[string]bool, map[string][]string) {
	versions := make(map[string]bool, len(ev.Versions))
	for _, v := range ev.Versions {
		versions[strings.ToLower(strings.TrimSpace(v))] = true
	}
	ciphers := make(map[string][]string, len(ev.Ciphers))
	for version, names := range ev.Ciphers {
		key := strings.ToLower(strings.TrimSpace(version))
		ciphers[key] = append(ciphers[key], names...)
	}
	return versions, ciphers
}

func orderedVersions(ciphers map[string][]string) []string {
	ordered := make([]string, 0, len(ciphers))
	seen := make(map[string]bool)
	for _, v := range canonicalVersionOrder {
		if _, ok := ciphers[v]; ok {
			ordered = append(ordered, v)
			seen[v] = true
		}
	}
	var extra []string
	for v := range ciphers {
		if !seen[v] {
			extra = append(extra, v)
		}
	}
	sort.Strings(extra)
	return append(ordered, extra...)
}

func matchedSuites(names []string, pred func(string) bool) []string {
	var matched []string
	seen := make(map[string]bool)
	for _, name := range names {
		if pred(name) && !seen[name] {
			seen[name] = true
			matched = append(matched, name)
		}
	}
	return matched
}

// lucky13Ciphers returns CBC ciphers accepted at TLS 1.0 or TLS 1.1,
// deduplicated and ordered by version (tls10 before tls11) then name.
func lucky13Ciphers(ciphers map[string][]string) []string {
	var matched []string
	seen := make(map[string]bool)
	for _, version := range []string{"tls10", "tls11"} {
		names := matchedSuites(ciphers[version], isCBC)
		sort.Strings(names)
		for _, name := range names {
			if !seen[name] {
				seen[name] = true
				matched = append(matched, name)
			}
		}
	}
	return matched
}

// isCBC reports whether an IANA suite name uses CBC-mode encryption.
func isCBC(name string) bool {
	upper := strings.ToUpper(name)
	if strings.Contains(upper, "CBC") {
		return true
	}
	if strings.Contains(upper, "GCM") || strings.Contains(upper, "CCM") || strings.Contains(upper, "CHACHA20") {
		return false
	}
	for _, marker := range []string{"AES128-SHA", "AES256-SHA", "CAMELLIA", "SEED-SHA", "IDEA-", "DES-"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

// is64BitBlockCipher reports suites using a 64-bit block cipher.
func is64BitBlockCipher(name string) bool {
	upper := strings.ToUpper(name)
	if strings.Contains(upper, "3DES") || strings.Contains(upper, "IDEA") || strings.Contains(upper, "RC2") {
		return true
	}
	if strings.Contains(upper, "DES_CBC") &&
		!strings.Contains(upper, "AES") && !strings.Contains(upper, "ARIA") && !strings.Contains(upper, "CAMELLIA") {
		return true
	}
	return false
}

func isRSAExport(name string) bool {
	upper := strings.ToUpper(name)
	if !strings.Contains(upper, "EXPORT") || !strings.Contains(upper, "RSA") {
		return false
	}
	for _, excluded := range []string{"DHE", "DSS", "PSK", "KRB5"} {
		if strings.Contains(upper, excluded) {
			return false
		}
	}
	return true
}
