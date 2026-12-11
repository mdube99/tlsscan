package scan

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	ctls "github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	ztls "github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	zcrypto "github.com/zmap/zcrypto/tls"
)

func TestEnumerateCiphersCertsOnly(t *testing.T) {
	original := cipherHandshake
	defer func() { cipherHandshake = original }()

	const (
		suiteID   = 0xc02f
		suiteName = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	)

	t.Run("records suite on ErrCertsOnly with ServerHello", func(t *testing.T) {
		cipherHandshake = func(serverName, ip, port string, version uint16, ids []uint16, timeout time.Duration) (uint16, bool, string, error) {
			if len(ids) == 1 && ids[0] == suiteID {
				return suiteID, true, suiteName, zcrypto.ErrCertsOnly
			}
			return 0, false, "", errors.New("no overlapping cipher suite")
		}

		eng := &engine{options: Options{Timeout: time.Second}, sem: make(chan struct{}, 64)}
		got := eng.enumerateCiphers(Target{Host: "example.test", Port: "443"}, "127.0.0.1", "tls12")
		if !slices.Contains(got, suiteName) {
			t.Fatalf("enumerateCiphers = %v, want it to contain %q", got, suiteName)
		}
	})

	t.Run("records nothing on ErrCertsOnly without ServerHello", func(t *testing.T) {
		var calls atomic.Int32
		cipherHandshake = func(serverName, ip, port string, version uint16, ids []uint16, timeout time.Duration) (uint16, bool, string, error) {
			calls.Add(1)
			return 0, false, "", zcrypto.ErrCertsOnly
		}

		eng := &engine{options: Options{Timeout: time.Second}, sem: make(chan struct{}, 64)}
		got := eng.enumerateCiphers(Target{Host: "example.test", Port: "443"}, "127.0.0.1", "tls12")
		if len(got) != 0 {
			t.Fatalf("enumerateCiphers = %v, want empty", got)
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
		if want := int32(curatedCount + 1); calls.Load() != want {
			t.Fatalf("cipherHandshake called %d times, want %d (curated %d + 1 adaptive, no retries)", calls.Load(), want, curatedCount)
		}
	})

	if isTransientCipherError(zcrypto.ErrCertsOnly) {
		t.Fatal("isTransientCipherError(ErrCertsOnly) = true, want false")
	}
}
