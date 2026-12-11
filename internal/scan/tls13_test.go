package scan

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func TestProbeTLS13CiphersRetriesTransientError(t *testing.T) {
	target := Target{Host: "example.test", Port: "443", SNI: "example.test"}
	suite := tls13CipherSuites[0]
	suiteName := utls.CipherSuiteName(suite)
	transientErr := errors.New("connection reset by peer")
	alertErr := errors.New("remote error: tls: handshake failure")

	permanentForOthers := func(gotSuite uint16) (bool, error, bool) {
		if gotSuite != suite {
			return false, alertErr, true
		}
		return false, nil, false
	}

	run := func(t *testing.T, behavior func(suite uint16, call int) (bool, error)) ([]string, map[uint16]int) {
		t.Helper()
		original := tls13CipherProbe
		defer func() { tls13CipherProbe = original }()

		var mu sync.Mutex
		calls := make(map[uint16]int)
		tls13CipherProbe = func(_ Target, _ string, gotSuite uint16, _ time.Duration) (bool, error) {
			mu.Lock()
			calls[gotSuite]++
			call := calls[gotSuite]
			mu.Unlock()
			return behavior(gotSuite, call)
		}

		got := probeTLS13Ciphers(target, "127.0.0.1", time.Second)

		mu.Lock()
		defer mu.Unlock()
		copied := make(map[uint16]int, len(calls))
		for k, v := range calls {
			copied[k] = v
		}
		return got, copied
	}

	t.Run("retries transient failure once then succeeds", func(t *testing.T) {
		got, calls := run(t, func(gotSuite uint16, call int) (bool, error) {
			if result, err, other := permanentForOthers(gotSuite); other {
				return result, err
			}
			if call == 1 {
				return false, transientErr
			}
			return true, nil
		})
		if !slices.Contains(got, suiteName) {
			t.Fatalf("probeTLS13Ciphers = %v, want it to contain %q", got, suiteName)
		}
		if calls[suite] != 2 {
			t.Fatalf("target suite probed %d times, want 2 (initial + one retry)", calls[suite])
		}
	})

	t.Run("does not retry permanent alert error", func(t *testing.T) {
		got, calls := run(t, func(gotSuite uint16, call int) (bool, error) {
			return false, alertErr
		})
		if slices.Contains(got, suiteName) {
			t.Fatalf("probeTLS13Ciphers = %v, want it not to contain %q", got, suiteName)
		}
		if calls[suite] != 1 {
			t.Fatalf("target suite probed %d times, want 1 (no retry on alert)", calls[suite])
		}
	})

	t.Run("retries transient failure at most once", func(t *testing.T) {
		got, calls := run(t, func(gotSuite uint16, call int) (bool, error) {
			if result, err, other := permanentForOthers(gotSuite); other {
				return result, err
			}
			return false, transientErr
		})
		if slices.Contains(got, suiteName) {
			t.Fatalf("probeTLS13Ciphers = %v, want it not to contain %q", got, suiteName)
		}
		if calls[suite] != 2 {
			t.Fatalf("target suite probed %d times, want 2 (initial + one retry)", calls[suite])
		}
	})
}
