package scan

import (
	"context"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

var tls13CipherSuites = []uint16{
	utls.TLS_AES_128_GCM_SHA256,
	utls.TLS_AES_256_GCM_SHA384,
	utls.TLS_CHACHA20_POLY1305_SHA256,
}

var tls13CipherProbe = probeTLS13Cipher

func probeTLS13Ciphers(target Target, ip string, timeout time.Duration) []string {
	var (
		mutex     sync.Mutex
		waitGroup sync.WaitGroup
		accepted  []string
	)
	for _, suite := range tls13CipherSuites {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			acceptedSuite, err := tls13CipherProbe(target, ip, suite, timeout)
			if !acceptedSuite && err != nil && isTransientCipherError(err) {
				acceptedSuite, err = tls13CipherProbe(target, ip, suite, timeout)
			}
			if acceptedSuite {
				mutex.Lock()
				accepted = append(accepted, utls.CipherSuiteName(suite))
				mutex.Unlock()
			}
		}()
	}
	waitGroup.Wait()
	return accepted
}

func probeTLS13Cipher(target Target, ip string, suite uint16, timeout time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialer := net.Dialer{Timeout: timeout}
	connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, target.Port))
	if err != nil {
		return false, err
	}
	defer connection.Close()

	config := &utls.Config{
		ServerName:         target.SNI,
		InsecureSkipVerify: true,
		MinVersion:         utls.VersionTLS13,
		MaxVersion:         utls.VersionTLS13,
	}
	client := utls.UClient(connection, config, utls.HelloCustom)
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return false, err
	}
	spec.CipherSuites = []uint16{suite}
	for _, extension := range spec.Extensions {
		if versions, ok := extension.(*utls.SupportedVersionsExtension); ok {
			versions.Versions = []uint16{utls.VersionTLS13}
		}
	}
	if err := client.ApplyPreset(&spec); err != nil {
		return false, err
	}
	if err := client.HandshakeContext(ctx); err != nil {
		return false, err
	}
	return client.ConnectionState().CipherSuite == suite, nil
}
