package scan

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func TestShouldSpeculate(t *testing.T) {
	tests := []struct {
		name        string
		latency     time.Duration
		connected   bool
		wantSpecula bool
	}{
		{name: "zero latency", latency: 0, connected: true, wantSpecula: true},
		{name: "fast CDN-like latency", latency: 20 * time.Millisecond, connected: true, wantSpecula: true},
		{name: "github-like latency", latency: 56 * time.Millisecond, connected: true, wantSpecula: true},
		{name: "at limit", latency: speculativeConnectLimit, connected: true, wantSpecula: true},
		{name: "just over limit", latency: speculativeConnectLimit + time.Millisecond, connected: true, wantSpecula: false},
		{name: "slow host latency", latency: 144 * time.Millisecond, connected: true, wantSpecula: false},
		{name: "failed dial fast", latency: 0, connected: false, wantSpecula: false},
		{name: "failed dial slow", latency: time.Second, connected: false, wantSpecula: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldSpeculate(tt.latency, tt.connected); got != tt.wantSpecula {
				t.Fatalf("shouldSpeculate(%v, %v) = %v, want %v", tt.latency, tt.connected, got, tt.wantSpecula)
			}
		})
	}
	if speculativeConnectLimit != 80*time.Millisecond {
		t.Fatalf("speculativeConnectLimit = %v, want 80ms", speculativeConnectLimit)
	}
}

func TestMeasureTCPConnectLatency(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)

	latency, connected := measureTCPConnectLatency("127.0.0.1", port, time.Second)
	if !connected {
		t.Fatalf("measureTCPConnectLatency to open port: connected = false, want true (latency %v)", latency)
	}
	if latency < 0 || latency > time.Second {
		t.Fatalf("measureTCPConnectLatency latency = %v, want within [0, 1s]", latency)
	}
	if !shouldSpeculate(latency, connected) {
		t.Fatalf("localhost connect (%v) should speculate", latency)
	}

	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	_, connected = measureTCPConnectLatency("127.0.0.1", port, time.Second)
	if connected {
		t.Fatal("measureTCPConnectLatency to closed port: connected = true, want false")
	}
}
