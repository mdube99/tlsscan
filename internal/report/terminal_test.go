package report

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"tls-scan/internal/scan"
)

func TestTerminalReportWithoutColor(t *testing.T) {
	var output bytes.Buffer
	reporter := NewTerminal(&output, true, false)
	if err := reporter.Write([]scan.Result{{
		SchemaVersion:     "1.0",
		Target:            scan.Target{Host: "example.test", Port: "443", SNI: "example.test"},
		IP:                "192.0.2.1",
		NegotiatedVersion: "TLS 1.2",
		NegotiatedCipher:  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		Protocols: []scan.Protocol{
			{Name: "SSL 3.0", Detected: false, CipherCoverage: "not_applicable"},
			{Name: "TLS 1.0", Detected: true, Legacy: true, CipherCoverage: "observed"},
			{Name: "TLS 1.2", Detected: true, CipherCoverage: "observed"},
		},
		Ciphers: []scan.Cipher{
			{Protocol: "TLS 1.2", Name: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Classification: scan.CipherWeak, CBC: true},
			{Protocol: "TLS 1.2", Name: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", Classification: scan.CipherWeak, CBC: true},
		},
		Certificate: &scan.Certificate{
			Subject: "CN=example.test", Issuer: "CN=Test Root", NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), Trusted: true,
		},
		Summary: scan.Summary{WeakCiphers: 1, CBCCiphers: 1},
	}}); err != nil {
		t.Fatal(err)
	}

	got := output.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatal("no-color output contains ANSI escapes")
	}
	for _, want := range []string{"PROTOCOLS", "UNSUPPORTED  SSL 3.0", "SUPPORTED    TLS 1.0", "LEGACY", "CBC CIPHERS", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "Trust chain"} {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q:\n%s", want, got)
		}
	}
	lines := strings.Split(got, "\n")
	classificationColumn := -1
	for _, line := range lines {
		if strings.Contains(line, "[weak]") {
			column := strings.Index(line, "[weak]")
			if classificationColumn == -1 {
				classificationColumn = column
			} else if column != classificationColumn {
				t.Fatalf("cipher classifications are not aligned: %q", got)
			}
		}
	}
	if strings.Contains(got, progressMessage) {
		t.Fatalf("redirected output contains transient progress text:\n%s", got)
	}
}

func TestInteractiveReportShowsAndClearsProgress(t *testing.T) {
	var output bytes.Buffer
	reporter := NewTerminal(&output, true, false)
	reporter.interactive = true
	if err := reporter.Begin(scan.Target{Host: "example.test", Port: "443"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), progressMessage) {
		t.Fatalf("interactive output missing progress message: %q", output.String())
	}
	if err := reporter.WriteResult(scan.Result{Target: scan.Target{Host: "example.test", Port: "443"}, Error: "test failure"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "\x1b[2K") {
		t.Fatalf("progress clearing introduced ANSI erase sequence: %q", output.String())
	}
}

func TestCharacterDeviceIsNotAssumedToBeTerminal(t *testing.T) {
	device, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	if isTerminal(device) {
		t.Fatal("null device was incorrectly detected as an interactive terminal")
	}
}

func TestTerminalSerializesTargets(t *testing.T) {
	var output bytes.Buffer
	reporter := NewTerminal(&output, true, false)
	results := []scan.Result{
		{Target: scan.Target{Host: "one.test", Port: "443"}, Error: "first"},
		{Target: scan.Target{Host: "two.test", Port: "8443"}, Error: "second"},
	}
	if err := reporter.Write(results); err != nil {
		t.Fatal(err)
	}
	got := output.String()
	firstHeader := strings.Index(got, "TLS SCAN  one.test:443")
	firstResult := strings.Index(got, "first")
	secondHeader := strings.Index(got, "TLS SCAN  two.test:8443")
	secondResult := strings.Index(got, "second")
	if !(firstHeader < firstResult && firstResult < secondHeader && secondHeader < secondResult) {
		t.Fatalf("target reports are not serialized:\n%s", got)
	}
}

func TestTerminalReportPropagatesWriteFailure(t *testing.T) {
	reporter := NewTerminal(failingWriter{}, true, false)
	if err := reporter.Write([]scan.Result{{Target: scan.Target{Host: "example.test", Port: "443"}}}); err == nil {
		t.Fatal("expected write failure")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}
