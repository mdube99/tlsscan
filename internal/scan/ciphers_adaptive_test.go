package scan

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	ctls "github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	ztls "github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
)

func TestEnumerateCiphersAdaptiveHybrid(t *testing.T) {
	supported := map[uint16]string{
		0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
		0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	}

	var mu sync.Mutex
	var offered [][]uint16
	original := cipherHandshake
	defer func() { cipherHandshake = original }()
	cipherHandshake = func(serverName, ip, port string, version uint16, ids []uint16, timeout time.Duration) (uint16, bool, string, error) {
		mu.Lock()
		offered = append(offered, append([]uint16(nil), ids...))
		mu.Unlock()
		for _, id := range ids {
			if name, ok := supported[id]; ok {
				return id, true, name, nil
			}
		}
		return 0, false, "", errors.New("no overlapping cipher suite")
	}

	eng := &engine{options: Options{Timeout: time.Second}, sem: make(chan struct{}, 64)}
	got := eng.enumerateCiphers(Target{Host: "example.test", Port: "443"}, "127.0.0.1", "tls12")

	want := []string{"TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_AES_128_CBC_SHA"}
	if !slices.Equal(got, want) {
		t.Fatalf("enumerateCiphers = %v, want %v", got, want)
	}

	curatedSet := make(map[uint16]struct{}, len(ctls.AllCiphers))
	for _, id := range ctls.AllCiphers {
		curatedSet[id] = struct{}{}
	}
	curatedCount := 0
	for i, id := range ztls.AllCiphers {
		if id == scsvRenegotiation || id == scsvFallback {
			continue
		}
		if _, ok := curatedSet[id]; ok {
			curatedCount++
			continue
		}
		if i < len(ztls.AllCiphersNames) {
			if _, ok := extraCuratedCipherNames[ztls.AllCiphersNames[i]]; ok {
				curatedCount++
			}
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, ids := range offered {
		for _, id := range ids {
			if id == scsvRenegotiation || id == scsvFallback {
				t.Fatalf("offered set contains SCSV %#04x: %v", id, ids)
			}
		}
	}
	if len(offered) > curatedCount+3 {
		t.Fatalf("cipherHandshake called %d times, want at most %d (curated %d + 3)", len(offered), curatedCount+3, curatedCount)
	}
}
