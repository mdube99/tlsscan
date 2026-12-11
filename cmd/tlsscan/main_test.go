package main

import "testing"

func TestHelpAndVersionExitSuccessfully(t *testing.T) {
	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("help exit code = %d, want 0", code)
	}
	if code := run([]string{"--version"}); code != 0 {
		t.Fatalf("version exit code = %d, want 0", code)
	}
}

func TestInvalidPortFails(t *testing.T) {
	if code := run([]string{"--port", "70000", "example.test"}); code != 3 {
		t.Fatalf("invalid port exit code = %d, want 3", code)
	}
}

func TestConcurrencyDefaultsAndValidation(t *testing.T) {
	if code := run([]string{"--concurrency", "0", "example.test"}); code != 3 {
		t.Fatalf("invalid concurrency exit code = %d, want 3", code)
	}
	cfg, _, err := parseFlags([]string{"example.test"})
	if err != nil {
		t.Fatalf("parseFlags error = %v, want nil", err)
	}
	if cfg.concurrency != 16 {
		t.Fatalf("concurrency = %d, want 16", cfg.concurrency)
	}
	if cfg.cipherConcurrency != 200 {
		t.Fatalf("cipher concurrency = %d, want 200", cfg.cipherConcurrency)
	}
	if !cfg.vulns {
		t.Fatalf("vulns default = false, want true")
	}
	if cfg.showVulnCiphers {
		t.Fatalf("showVulnCiphers default = true, want false")
	}
	cfg, _, err = parseFlags([]string{"--show-vuln-ciphers", "example.test"})
	if err != nil {
		t.Fatalf("parseFlags with --show-vuln-ciphers error = %v, want nil", err)
	}
	if !cfg.showVulnCiphers {
		t.Fatalf("showVulnCiphers with --show-vuln-ciphers = false, want true")
	}
}
