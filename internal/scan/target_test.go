package scan

import "testing"

func TestParseTargets(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  Target
	}{
		{"hostname", "example.com", Target{Host: "example.com", Port: "443", SNI: "example.com"}},
		{"hostname and port", "example.com:8443", Target{Host: "example.com", Port: "8443", SNI: "example.com"}},
		{"URL", "https://example.com:9443/path", Target{Host: "example.com", Port: "9443", SNI: "example.com"}},
		{"IPv4", "192.0.2.1", Target{Host: "192.0.2.1", Port: "443"}},
		{"IPv6", "2001:db8::1", Target{Host: "2001:db8::1", Port: "443"}},
		{"IPv6 with port", "[2001:db8::1]:443", Target{Host: "2001:db8::1", Port: "443"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseTargets([]string{test.input}, "443", "")
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != test.want {
				t.Fatalf("got %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestParseTargetsRejectsUnsupportedURL(t *testing.T) {
	if _, err := ParseTargets([]string{"http://example.com"}, "443", ""); err == nil {
		t.Fatal("expected HTTP URL to be rejected")
	}
}

func TestParseTargetsRejectsMalformedBareTarget(t *testing.T) {
	for _, input := range []string{"example.com/path", "example.com query", "user@example.com"} {
		if _, err := ParseTargets([]string{input}, "443", ""); err == nil {
			t.Fatalf("expected %q to be rejected", input)
		}
	}
}

func TestParseTargetsDeduplicates(t *testing.T) {
	targets, err := ParseTargets([]string{"example.com", "example.com:443"}, "443", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 {
		t.Fatalf("got %d targets, want 1", len(targets))
	}
}
