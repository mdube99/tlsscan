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
