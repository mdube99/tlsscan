package report

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"tls-scan/internal/scan"
	"tls-scan/internal/vuln"
)

func TestTerminalReportWithoutColor(t *testing.T) {
	var output bytes.Buffer
	reporter := NewTerminal(&output, true, false, false)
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

func TestTerminalReportVulnerabilities(t *testing.T) {
	var output bytes.Buffer
	reporter := NewTerminal(&output, true, false, false)
	if err := reporter.Write([]scan.Result{{
		SchemaVersion:     "1.0",
		Target:            scan.Target{Host: "example.test", Port: "443", SNI: "example.test"},
		IP:                "192.0.2.1",
		NegotiatedVersion: "TLS 1.2",
		NegotiatedCipher:  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		Protocols: []scan.Protocol{
			{Name: "TLS 1.2", Detected: true, CipherCoverage: "observed"},
		},
		Certificate: &scan.Certificate{
			Subject: "CN=example.test", Issuer: "CN=Test Root", NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), Trusted: true,
		},
		Vulnerabilities: []vuln.Finding{
			{ID: "heartbleed", Name: "Heartbleed", Status: "vulnerable", Severity: "critical", Detail: "heartbeat response received", CVE: "CVE-2014-0160"},
			{ID: "beast", Name: "BEAST", Status: "not_vulnerable", Severity: "medium", CVE: "CVE-2011-3389"},
			{ID: "robot", Name: "ROBOT", Status: "not_tested", Severity: "high", Detail: "not implemented yet", CVE: "CVE-2017-13099"},
		},
	}}); err != nil {
		t.Fatal(err)
	}

	got := output.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatal("no-color output contains ANSI escapes")
	}
	for _, want := range []string{
		"VULNERABILITIES",
		"VULN",
		"Heartbleed",
		"heartbeat response received",
		"OK",
		"BEAST",
		"N/A",
		"ROBOT",
		"not implemented yet",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q:\n%s", want, got)
		}
	}
	certIndex := strings.Index(got, "CERTIFICATE")
	vulnIndex := strings.Index(got, "VULNERABILITIES")
	summaryIndex := strings.Index(got, "SUMMARY")
	if !(certIndex < vulnIndex && vulnIndex < summaryIndex) {
		t.Fatalf("VULNERABILITIES section is not between CERTIFICATE and SUMMARY:\n%s", got)
	}
}

func TestTerminalReportVulnCiphersToggle(t *testing.T) {
	render := func(t *testing.T, showVulnCiphers bool) string {
		t.Helper()
		var output bytes.Buffer
		reporter := NewTerminal(&output, true, false, showVulnCiphers)
		if err := reporter.Write([]scan.Result{{
			SchemaVersion:     "1.0",
			Target:            scan.Target{Host: "example.test", Port: "443", SNI: "example.test"},
			IP:                "192.0.2.1",
			NegotiatedVersion: "TLS 1.2",
			NegotiatedCipher:  "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			Protocols: []scan.Protocol{
				{Name: "TLS 1.2", Detected: true, CipherCoverage: "observed"},
			},
			Certificate: &scan.Certificate{
				Subject: "CN=example.test", Issuer: "CN=Test Root", NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), Trusted: true,
			},
			Vulnerabilities: []vuln.Finding{
				{ID: "beast", Name: "BEAST", Status: "vulnerable", Severity: "medium", Detail: "CBC ciphers accepted at TLS 1.0", CVE: "CVE-2011-3389", Ciphers: []string{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}},
				{ID: "rc4", Name: "RC4", Status: "not_vulnerable", Severity: "high", CVE: "CVE-2013-2566"},
			},
		}}); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}

	got := render(t, true)
	for _, want := range []string{
		"         - TLS_RSA_WITH_AES_128_CBC_SHA",
		"         - TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("show-vuln-ciphers output missing %q:\n%s", want, got)
		}
	}
	beastIndex := strings.Index(got, "BEAST")
	cipherIndex := strings.Index(got, "         - TLS_RSA_WITH_AES_128_CBC_SHA")
	rc4Index := strings.Index(got, "RC4")
	if !(beastIndex < cipherIndex && cipherIndex < rc4Index) {
		t.Fatalf("vuln ciphers are not listed under the BEAST finding:\n%s", got)
	}

	got = render(t, false)
	for _, unwanted := range []string{"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("output without show-vuln-ciphers contains %q:\n%s", unwanted, got)
		}
	}
	if !strings.Contains(got, "BEAST") || !strings.Contains(got, "CBC ciphers accepted at TLS 1.0") {
		t.Fatalf("output without show-vuln-ciphers is missing the BEAST finding:\n%s", got)
	}
}

func TestInteractiveReportShowsAndClearsProgress(t *testing.T) {
	var output bytes.Buffer
	reporter := NewTerminal(&output, true, false, false)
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
	reporter := NewTerminal(&output, true, false, false)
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
	reporter := NewTerminal(failingWriter{}, true, false, false)
	if err := reporter.Write([]scan.Result{{Target: scan.Target{Host: "example.test", Port: "443"}}}); err == nil {
		t.Fatal("expected write failure")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}
