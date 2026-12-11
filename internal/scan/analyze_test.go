package scan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

func TestIsCBC(t *testing.T) {
	tests := []struct {
		cipher string
		want   bool
	}{
		{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", true},
		{"ECDHE-RSA-AES128-SHA", true},
		{"AES256-SHA", true},
		{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", true},
		{"TLS_AES_128_GCM_SHA256", false},
		{"TLS_CHACHA20_POLY1305_SHA256", false},
		{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", false},
	}
	for _, test := range tests {
		t.Run(test.cipher, func(t *testing.T) {
			if got := isCBC(test.cipher); got != test.want {
				t.Fatalf("isCBC(%q) = %v, want %v", test.cipher, got, test.want)
			}
		})
	}
}

func TestDisplayProtocol(t *testing.T) {
	if got := displayProtocol("tls12"); got != "TLS 1.2" {
		t.Fatalf("got %q", got)
	}
}

func TestAnalyzeDeduplicatesCanonicalCipherNames(t *testing.T) {
	response := &clients.Response{
		VersionEnum: []string{"tls12"},
		TlsCiphers: []clients.TlsCiphers{
			{Version: "tls12", Ciphers: clients.CipherTypes{Weak: []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}}},
			{Version: "tls12", Ciphers: clients.CipherTypes{Weak: []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}}},
		},
	}
	result := analyze(Target{Host: "example.test", Port: "443"}, response, "", time.Second)
	if len(result.Ciphers) != 1 || result.Summary.WeakCiphers != 1 || result.Summary.CBCCiphers != 1 {
		t.Fatalf("cipher counts were not deduplicated: %#v", result)
	}
}

func TestAnalyzeCertificate(t *testing.T) {
	now := time.Date(2026, time.August, 15, 12, 0, 0, 0, time.UTC)
	rootPEM, root, rootKey := makeCertificate(t, nil, nil, certificateTemplate{
		commonName: "Test Root",
		notBefore:  now.Add(-365 * 24 * time.Hour),
		notAfter:   now.Add(365 * 24 * time.Hour),
		isCA:       true,
	})
	leafPEM, _, _ := makeCertificate(t, root, rootKey, certificateTemplate{
		commonName: "example.test",
		dnsNames:   []string{"example.test"},
		notBefore:  now.Add(-24 * time.Hour),
		notAfter:   now.Add(24 * time.Hour),
	})
	caFile := t.TempDir() + "/root.pem"
	if err := os.WriteFile(caFile, []byte(rootPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	certificate, err := analyzeCertificate(
		Target{Host: "192.0.2.1", Port: "443", SNI: "example.test"},
		&clients.Response{CertificateResponse: &clients.CertificateResponse{Certificate: leafPEM}},
		caFile,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !certificate.Trusted || certificate.HostnameMismatch || certificate.Expired || certificate.SelfSigned {
		t.Fatalf("unexpected certificate result: %#v", certificate)
	}
}

func TestAnalyzeExpiredCertificateSeparatesTrust(t *testing.T) {
	now := time.Date(2026, time.August, 15, 12, 0, 0, 0, time.UTC)
	rootPEM, root, rootKey := makeCertificate(t, nil, nil, certificateTemplate{
		commonName: "Test Root",
		notBefore:  now.Add(-365 * 24 * time.Hour),
		notAfter:   now.Add(365 * 24 * time.Hour),
		isCA:       true,
	})
	leafPEM, _, _ := makeCertificate(t, root, rootKey, certificateTemplate{
		commonName: "expired.test",
		dnsNames:   []string{"expired.test"},
		notBefore:  now.Add(-48 * time.Hour),
		notAfter:   now.Add(-24 * time.Hour),
	})
	caFile := t.TempDir() + "/root.pem"
	if err := os.WriteFile(caFile, []byte(rootPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	certificate, err := analyzeCertificate(
		Target{Host: "expired.test", Port: "443", SNI: "expired.test"},
		&clients.Response{CertificateResponse: &clients.CertificateResponse{Certificate: leafPEM}},
		caFile,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !certificate.Expired || !certificate.Trusted {
		t.Fatalf("expected expired but otherwise trusted certificate: %#v", certificate)
	}
}

func TestAnalyzeSelfSignedCertificate(t *testing.T) {
	now := time.Date(2026, time.August, 15, 12, 0, 0, 0, time.UTC)
	leafPEM, _, _ := makeCertificate(t, nil, nil, certificateTemplate{
		commonName: "self.test",
		dnsNames:   []string{"self.test"},
		notBefore:  now.Add(-24 * time.Hour),
		notAfter:   now.Add(24 * time.Hour),
	})
	certificate, err := analyzeCertificate(
		Target{Host: "self.test", Port: "443", SNI: "self.test"},
		&clients.Response{CertificateResponse: &clients.CertificateResponse{Certificate: leafPEM}},
		"",
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !certificate.SelfSigned || certificate.Trusted {
		t.Fatalf("expected untrusted self-signed certificate: %#v", certificate)
	}
}

func TestAssembleUsesPrecomputedCertificate(t *testing.T) {
	response := &clients.Response{
		VersionEnum:         []string{"tls12"},
		CertificateResponse: &clients.CertificateResponse{Certificate: "not a PEM certificate"},
	}
	precomputed := &Certificate{Subject: "CN=precomputed", SelfSigned: true}
	result := assemble(Target{Host: "example.test", Port: "443"}, response, precomputed, nil, time.Second)
	if result.Error != "" {
		t.Fatalf("assemble reported error %q, want none (certificate analysis must not re-run)", result.Error)
	}
	if result.Certificate != precomputed {
		t.Fatalf("assemble did not use precomputed certificate: %#v", result.Certificate)
	}
	if result.Summary.CertificateFailures != 1 {
		t.Fatalf("CertificateFailures = %d, want 1 for self-signed precomputed certificate", result.Summary.CertificateFailures)
	}

	result = assemble(Target{Host: "example.test", Port: "443"}, response, nil, errors.New("boom"), time.Second)
	if result.Error != "certificate analysis failed: boom" {
		t.Fatalf("assemble Error = %q, want precomputed certificate error", result.Error)
	}
	if result.Certificate != nil {
		t.Fatalf("assemble set certificate on error path: %#v", result.Certificate)
	}

	noCertResponse := &clients.Response{VersionEnum: []string{"tls12"}}
	result = assemble(Target{Host: "example.test", Port: "443"}, noCertResponse, precomputed, errors.New("boom"), time.Second)
	if result.Certificate != nil || result.Error != "" {
		t.Fatalf("assemble must ignore certificate data when CertificateResponse is nil: %#v", result)
	}
}

type certificateTemplate struct {
	commonName string
	dnsNames   []string
	notBefore  time.Time
	notAfter   time.Time
	isCA       bool
}

func makeCertificate(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, input certificateTemplate) (string, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: input.commonName},
		DNSNames:              input.dnsNames,
		NotBefore:             input.notBefore,
		NotAfter:              input.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  input.isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if input.isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
		template.ExtKeyUsage = nil
	}
	if parent == nil {
		parent = template
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), parsed, key
}
