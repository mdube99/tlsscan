package scan

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

var protocolOrder = []struct {
	raw     string
	display string
	legacy  bool
}{
	{"ssl30", "SSL 3.0", true},
	{"tls10", "TLS 1.0", true},
	{"tls11", "TLS 1.1", true},
	{"tls12", "TLS 1.2", false},
	{"tls13", "TLS 1.3", false},
}

func analyze(target Target, response *clients.Response, caFile string, duration time.Duration) Result {
	var certificate *Certificate
	var certificateErr error
	if response.CertificateResponse != nil {
		certificate, certificateErr = analyzeCertificate(target, response, caFile, time.Now())
	}
	return assemble(target, response, certificate, certificateErr, duration)
}

func assemble(target Target, response *clients.Response, certificate *Certificate, certificateErr error, duration time.Duration) Result {
	result := Result{
		SchemaVersion:     "1.0",
		Target:            target,
		IP:                response.IP,
		TLSConnection:     response.TLSConnection,
		NegotiatedVersion: displayProtocol(response.Version),
		NegotiatedCipher:  response.Cipher,
		Duration:          duration,
		DurationMS:        duration.Milliseconds(),
		Limitations: []string{
			"The tlsx API does not expose individual enumeration failures; absent protocols and ciphers are reported as not detected.",
		},
	}

	supported := make(map[string]bool, len(response.VersionEnum))
	for _, version := range response.VersionEnum {
		supported[strings.ToLower(version)] = true
	}
	if response.Version != "" {
		supported[strings.ToLower(response.Version)] = true
	}
	for _, version := range protocolOrder {
		isSupported := supported[version.raw]
		result.Protocols = append(result.Protocols, Protocol{
			Name:                  version.display,
			Detected:              isSupported,
			Legacy:                isSupported && version.legacy,
			VersionProbeAttempted: true,
		})
		if isSupported && version.legacy {
			result.Summary.LegacyProtocols++
		}
	}

	seen := make(map[string]struct{})
	cipherEvidence := make(map[string]bool)
	for _, group := range response.TlsCiphers {
		if len(group.Ciphers.Secure)+len(group.Ciphers.Weak)+len(group.Ciphers.Insecure)+len(group.Ciphers.Unknown) > 0 {
			cipherEvidence[displayProtocol(group.Version)] = true
		}
		appendCiphers := func(names []string, class CipherClass) {
			for _, name := range names {
				key := strings.ToLower(group.Version + "|" + name)
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				cipher := Cipher{
					Protocol:       displayProtocol(group.Version),
					Name:           name,
					Classification: class,
					CBC:            isCBC(name),
				}
				result.Ciphers = append(result.Ciphers, cipher)
				switch class {
				case CipherWeak:
					result.Summary.WeakCiphers++
				case CipherInsecure:
					result.Summary.InsecureCiphers++
				case CipherUnknown:
					result.Summary.UnknownCiphers++
				}
				if cipher.CBC {
					result.Summary.CBCCiphers++
				}
			}
		}
		appendCiphers(group.Ciphers.Secure, CipherSecure)
		appendCiphers(group.Ciphers.Weak, CipherWeak)
		appendCiphers(group.Ciphers.Insecure, CipherInsecure)
		appendCiphers(group.Ciphers.Unknown, CipherUnknown)
	}
	sort.Slice(result.Ciphers, func(i, j int) bool {
		if result.Ciphers[i].Protocol == result.Ciphers[j].Protocol {
			return result.Ciphers[i].Name < result.Ciphers[j].Name
		}
		return protocolRank(result.Ciphers[i].Protocol) < protocolRank(result.Ciphers[j].Protocol)
	})
	for index := range result.Protocols {
		protocol := &result.Protocols[index]
		switch {
		case !protocol.Detected:
			protocol.CipherCoverage = "not_applicable"
		case !cipherEvidence[protocol.Name]:
			protocol.CipherCoverage = "unavailable"
		case protocol.Name == "TLS 1.3":
			protocol.CipherCoverage = "limited_to_supported_client_suites"
		default:
			protocol.CipherCoverage = "observed"
		}
	}
	if supported["tls13"] {
		result.Limitations = append(result.Limitations,
			"TLS 1.3 cipher checks cover the three AES-GCM and ChaCha20 suites implemented by uTLS; CCM suites are not tested.",
		)
	}

	if response.CertificateResponse != nil {
		if certificateErr != nil {
			result.Error = "certificate analysis failed: " + certificateErr.Error()
		} else {
			result.Certificate = certificate
			if certificate.Expired || certificate.NotYetValid || certificate.SelfSigned || certificate.HostnameMismatch || !certificate.Trusted {
				result.Summary.CertificateFailures++
			}
		}
	}
	return result
}

func isCBC(name string) bool {
	upper := strings.ToUpper(name)
	if strings.Contains(upper, "CBC") {
		return true
	}
	if strings.Contains(upper, "GCM") || strings.Contains(upper, "CCM") || strings.Contains(upper, "CHACHA20") {
		return false
	}
	legacyCBC := []string{"AES128-SHA", "AES256-SHA", "CAMELLIA", "SEED-SHA", "IDEA-", "DES-"}
	for _, marker := range legacyCBC {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func analyzeCertificate(target Target, response *clients.Response, caFile string, now time.Time) (*Certificate, error) {
	leaf, err := parseCertificate(response.Certificate)
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}

	intermediates := x509.NewCertPool()
	for _, item := range response.Chain {
		cert, err := parseCertificate(item.Certificate)
		if err != nil {
			return nil, fmt.Errorf("parse certificate chain: %w", err)
		}
		intermediates.AddCert(cert)
	}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if caFile != "" {
		contents, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		if !roots.AppendCertsFromPEM(contents) {
			return nil, fmt.Errorf("CA file contains no certificates")
		}
	}

	trustTime := now
	if now.Before(leaf.NotBefore) {
		trustTime = leaf.NotBefore.Add(time.Second)
	} else if now.After(leaf.NotAfter) {
		trustTime = leaf.NotAfter.Add(-time.Second)
	}
	_, trustErr := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   trustTime,
	})

	verificationName := target.Host
	if target.SNI != "" {
		verificationName = target.SNI
	}
	hostnameErr := leaf.VerifyHostname(verificationName)
	selfSigned := bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	certificate := &Certificate{
		Subject:          leaf.Subject.String(),
		Issuer:           leaf.Issuer.String(),
		NotBefore:        leaf.NotBefore,
		NotAfter:         leaf.NotAfter,
		Expired:          now.After(leaf.NotAfter),
		NotYetValid:      now.Before(leaf.NotBefore),
		SelfSigned:       selfSigned,
		HostnameMismatch: hostnameErr != nil,
		Trusted:          trustErr == nil,
	}
	if trustErr != nil {
		certificate.TrustError = trustErr.Error()
	}
	return certificate, nil
}

func parseCertificate(value string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(value))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("missing PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func displayProtocol(version string) string {
	version = strings.ToLower(version)
	for _, candidate := range protocolOrder {
		if candidate.raw == version {
			return candidate.display
		}
	}
	return strings.ToUpper(version)
}

func protocolRank(version string) int {
	for index, candidate := range protocolOrder {
		if candidate.display == version {
			return index
		}
	}
	return len(protocolOrder)
}
