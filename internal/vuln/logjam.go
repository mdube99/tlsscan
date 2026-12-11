package vuln

import (
	"fmt"
	"strings"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	zcrypto "github.com/zmap/zcrypto/tls"
)

// LogjamProbe probes a DHE cipher suite and reports the DH modulus size
// from the server key exchange. It returns a not_tested finding when the
// suite or version is unknown, the handshake fails, or no DH parameters
// are received.
func LogjamProbe(t Target, suite string, version string) (finding Finding) {
	const id, name, cve = "logjam", "LOGJAM", "CVE-2015-4000"
	defer func() {
		if rec := recover(); rec != nil {
			finding = newFinding(id, name, statusNotTested, "medium",
				fmt.Sprintf("internal error: %v", rec), cve)
		}
	}()

	suiteID, ok := cipherSuiteID(suite)
	if !ok {
		return newFinding(id, name, statusNotTested, "medium",
			fmt.Sprintf("unknown cipher suite %q", suite), cve)
	}

	var zversion uint16
	switch strings.ToLower(strings.TrimSpace(version)) {
	case "tls10":
		zversion = zcrypto.VersionTLS10
	case "tls11":
		zversion = zcrypto.VersionTLS11
	case "tls12":
		zversion = zcrypto.VersionTLS12
	default:
		return newFinding(id, name, statusNotTested, "medium",
			fmt.Sprintf("unsupported version %q", version), cve)
	}

	conn, _, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotTested, "medium",
			fmt.Sprintf("dial failed: %v", err), cve)
	}
	defer conn.Close()

	cfg := &zcrypto.Config{
		ServerName:         t.serverName(),
		InsecureSkipVerify: true,
		MinVersion:         zversion,
		MaxVersion:         zversion,
		CipherSuites:       []uint16{suiteID},
		CertsOnly:          false,
	}
	tlsConn := zcrypto.Client(conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return newFinding(id, name, statusNotTested, "medium",
			fmt.Sprintf("handshake failed: %v", err), cve)
	}

	log := tlsConn.GetHandshakeLog()
	if log == nil || log.ServerKeyExchange == nil ||
		log.ServerKeyExchange.DHParams == nil ||
		log.ServerKeyExchange.DHParams.Prime == nil {
		return logjamFinding(0, suite)
	}
	return logjamFinding(log.ServerKeyExchange.DHParams.Prime.BitLen(), suite)
}

// cipherSuiteID maps an IANA suite name to its numeric ID using the ztls
// suite tables, where AllCiphersNames[i] names AllCiphers[i].
func cipherSuiteID(suite string) (uint16, bool) {
	for i, name := range ztls.AllCiphersNames {
		if i >= len(ztls.AllCiphers) {
			break
		}
		if name == suite {
			return ztls.AllCiphers[i], true
		}
	}
	return 0, false
}

// logjamFinding classifies a DH modulus size. A non-positive size means
// no DH parameters were received. Vulnerable findings carry the probed
// suite in Ciphers.
func logjamFinding(bits int, suite string) Finding {
	const id, name, cve = "logjam", "LOGJAM", "CVE-2015-4000"
	switch {
	case bits <= 0:
		return newFinding(id, name, statusNotTested, "medium",
			"no DH parameters received", cve)
	case bits < 1024:
		finding := newFinding(id, name, statusVulnerable, "high",
			fmt.Sprintf("DH modulus %d bits", bits), cve)
		if suite != "" {
			finding.Ciphers = []string{suite}
		}
		return finding
	case bits < 2048:
		finding := newFinding(id, name, statusVulnerable, "medium",
			fmt.Sprintf("DH modulus %d bits (below 2048)", bits), cve)
		if suite != "" {
			finding.Ciphers = []string{suite}
		}
		return finding
	default:
		return newFinding(id, name, statusNotVulnerable, "medium",
			fmt.Sprintf("DH modulus %d bits", bits), cve)
	}
}
