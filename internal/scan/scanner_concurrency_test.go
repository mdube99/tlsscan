package scan

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestRunConcurrentReturnsResultsInInputOrder(t *testing.T) {
	now := time.Now().UTC()
	certPEM, _, key := makeCertificate(t, nil, nil, certificateTemplate{
		commonName: "localhost",
		dnsNames:   []string{"localhost"},
		notBefore:  now.Add(-time.Hour),
		notAfter:   now.Add(time.Hour),
	})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	serverCertificate, err := tls.X509KeyPair([]byte(certPEM), keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	targets := make([]Target, 0, 3)
	for range 3 {
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{serverCertificate},
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go acceptTLSConnections(listener)

		port := listener.Addr().(*net.TCPAddr).Port
		targets = append(targets, Target{Host: "127.0.0.1", Port: strconv.Itoa(port), SNI: "localhost"})
	}

	results := Run(targets, Options{
		Timeout:           5 * time.Second,
		Concurrency:       3,
		CipherConcurrency: 4,
	})
	if len(results) != len(targets) {
		t.Fatalf("got %d results, want %d", len(results), len(targets))
	}
	for i, want := range targets {
		result := results[i]
		if result.Target != want {
			t.Fatalf("results[%d].Target = %#v, want %#v (input order not preserved)", i, result.Target, want)
		}
		if result.Error != "" {
			t.Fatalf("results[%d] scan failed: %s", i, result.Error)
		}
		if result.NegotiatedVersion != "TLS 1.2" {
			t.Fatalf("results[%d].NegotiatedVersion = %q, want TLS 1.2", i, result.NegotiatedVersion)
		}
		if len(result.Ciphers) == 0 {
			t.Fatalf("results[%d] detected no ciphers: %#v", i, result)
		}
	}
}

func TestRunSpeculativeEnumerationDoesNotLeakUndetectedVersions(t *testing.T) {
	now := time.Now().UTC()
	certPEM, _, key := makeCertificate(t, nil, nil, certificateTemplate{
		commonName: "localhost",
		dnsNames:   []string{"localhost"},
		notBefore:  now.Add(-time.Hour),
		notAfter:   now.Add(time.Hour),
	})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	serverCertificate, err := tls.X509KeyPair([]byte(certPEM), keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go acceptTLSConnections(listener)

	port := listener.Addr().(*net.TCPAddr).Port
	results := Run([]Target{{Host: "127.0.0.1", Port: strconv.Itoa(port), SNI: "localhost"}}, Options{
		Timeout:           5 * time.Second,
		Concurrency:       1,
		CipherConcurrency: 4,
	})
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	result := results[0]
	if result.Error != "" {
		t.Fatalf("scan failed: %s", result.Error)
	}
	if result.NegotiatedVersion != "TLS 1.2" {
		t.Fatalf("negotiated version = %q, want TLS 1.2", result.NegotiatedVersion)
	}
	detected := make(map[string]bool, len(result.Protocols))
	for _, protocol := range result.Protocols {
		detected[protocol.Name] = protocol.Detected
	}
	if !detected["TLS 1.2"] {
		t.Fatalf("TLS 1.2 was not detected: %#v", result.Protocols)
	}
	if detected["TLS 1.0"] || detected["TLS 1.1"] {
		t.Fatalf("TLS 1.0/TLS 1.1 were detected for a TLS 1.2-only server: %#v", result.Protocols)
	}
	for name, isDetected := range detected {
		if isDetected && name != "TLS 1.2" {
			t.Fatalf("protocol %s was detected for a TLS 1.2-only server: %#v", name, result.Protocols)
		}
	}
	tls12Ciphers := 0
	for _, cipher := range result.Ciphers {
		if cipher.Protocol == "TLS 1.0" || cipher.Protocol == "TLS 1.1" {
			t.Fatalf("cipher for undetected %s leaked into report: %#v", cipher.Protocol, result.Ciphers)
		}
		if cipher.Protocol == "TLS 1.2" {
			tls12Ciphers++
		}
	}
	if tls12Ciphers == 0 {
		t.Fatalf("no TLS 1.2 ciphers were detected: %#v", result.Ciphers)
	}
}
