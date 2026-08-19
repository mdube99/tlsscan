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

func TestRunAgainstLocalCBCServer(t *testing.T) {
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
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go acceptTLSConnections(listener)

	port := listener.Addr().(*net.TCPAddr).Port
	results := Run([]Target{{Host: "127.0.0.1", Port: strconv.Itoa(port), SNI: "localhost"}}, Options{
		Timeout:           2 * time.Second,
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
	if result.Summary.CBCCiphers == 0 {
		t.Fatalf("CBC cipher was not detected: %#v", result.Ciphers)
	}
	if result.Certificate == nil || !result.Certificate.SelfSigned {
		t.Fatalf("self-signed certificate was not detected: %#v", result.Certificate)
	}
}

func TestRunEnumeratesTLS13Ciphers(t *testing.T) {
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
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go acceptTLSConnections(listener)

	port := listener.Addr().(*net.TCPAddr).Port
	results := Run([]Target{{Host: "127.0.0.1", Port: strconv.Itoa(port), SNI: "localhost"}}, Options{
		Timeout:           2 * time.Second,
		Concurrency:       1,
		CipherConcurrency: 4,
	})
	if len(results) != 1 || results[0].Error != "" {
		t.Fatalf("scan failed: %#v", results)
	}
	var tls13Ciphers int
	for _, cipher := range results[0].Ciphers {
		if cipher.Protocol == "TLS 1.3" {
			tls13Ciphers++
		}
	}
	if tls13Ciphers != len(tls13CipherSuites) {
		t.Fatalf("got %d TLS 1.3 ciphers, want %d: %#v", tls13Ciphers, len(tls13CipherSuites), results[0].Ciphers)
	}
}

func TestRunRejectsProbeStatusFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	results := Run([]Target{{Host: "127.0.0.1", Port: strconv.Itoa(port)}}, Options{
		Timeout:           time.Second,
		Concurrency:       1,
		CipherConcurrency: 1,
	})
	if len(results) != 1 || results[0].Error == "" {
		t.Fatalf("expected failed scan result, got %#v", results)
	}
}

func acceptTLSConnections(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func(connection net.Conn) {
			defer connection.Close()
			if tlsConnection, ok := connection.(*tls.Conn); ok {
				_ = tlsConnection.Handshake()
			}
		}(connection)
	}
}
