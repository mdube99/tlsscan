package scan

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	ctls "github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	ztls "github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
)

type Options struct {
	Timeout           time.Duration
	Concurrency       int
	CipherConcurrency int
	CAFile            string
	VulnScan          bool
}

type resolvedAddress struct {
	ip  string
	err error
}

type engine struct {
	options     Options
	ctls        clients.Implementation
	ztls        clients.Implementation
	ztlsVersion clients.Implementation
	ctlsErr     error
	ztlsErr     error
	sem         chan struct{}
	resolved    map[string]resolvedAddress
}

func Run(targets []Target, options Options) []Result {
	if len(targets) == 0 {
		return make([]Result, 0)
	}

	workerCount := options.Concurrency
	if workerCount < 1 {
		workerCount = 1
	}
	if workerCount > len(targets) {
		workerCount = len(targets)
	}

	eng := &engine{
		options: options,
		sem:     make(chan struct{}, connectionLimit(options, len(targets))),
	}

	dialer, dialerErr := fastdialer.NewDialer(fastdialer.DefaultOptions)
	if dialerErr != nil {
		eng.ctlsErr = dialerErr
		eng.ztlsErr = dialerErr
	} else {
		defer dialer.Close()
		eng.ctls, eng.ctlsErr = newBackendClient("ctls", dialer, options, false)
		eng.ztls, eng.ztlsErr = newBackendClient("ztls", dialer, options, false)
		eng.ztlsVersion, _ = newBackendClient("ztls", dialer, options, true)
	}

	eng.resolved = preResolve(targets, options.Timeout)

	results := make([]Result, len(targets))
	jobs := make(chan int)
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for index := range jobs {
				results[index] = eng.scanTarget(targets[index])
			}
		}()
	}
	for index := range targets {
		jobs <- index
	}
	close(jobs)
	workers.Wait()
	return results
}

func connectionLimit(options Options, targetCount int) int {
	conc := options.Concurrency
	if conc < 0 {
		conc = 0
	}
	if conc > targetCount {
		conc = targetCount
	}
	limit := options.CipherConcurrency * conc
	if limit < 256 {
		return 256
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

func newBackendClient(mode string, dialer *fastdialer.Dialer, options Options, certsOnly bool) (clients.Implementation, error) {
	timeoutSeconds := int(options.Timeout.Seconds())
	if timeoutSeconds < 1 {
		timeoutSeconds = 1
	}
	clientOptions := &clients.Options{
		Fastdialer:        dialer,
		ScanMode:          mode,
		Retries:           1,
		Timeout:           timeoutSeconds,
		CipherConcurrency: 1,
		ProbeStatus:       true,
		Cert:              true,
		TLSChain:          true,
		ScanAllIPs:        true,
		CertsOnly:         certsOnly,
	}
	if mode == "ctls" {
		client, err := ctls.New(clientOptions)
		if err != nil {
			return nil, err
		}
		return client, nil
	}
	client, err := ztls.New(clientOptions)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func preResolve(targets []Target, timeout time.Duration) map[string]resolvedAddress {
	seen := make(map[string]struct{}, len(targets))
	hosts := make([]string, 0, len(targets))
	for _, target := range targets {
		if _, exists := seen[target.Host]; exists {
			continue
		}
		seen[target.Host] = struct{}{}
		hosts = append(hosts, target.Host)
	}

	resolved := make(map[string]resolvedAddress, len(hosts))
	if len(hosts) == 0 {
		return resolved
	}

	workerCount := min(64, len(hosts))
	jobs := make(chan string)
	var workers sync.WaitGroup
	var mu sync.Mutex
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for host := range jobs {
				ip, err := resolveTarget(Target{Host: host}, timeout)
				mu.Lock()
				resolved[host] = resolvedAddress{ip: ip, err: err}
				mu.Unlock()
			}
		}()
	}
	for _, host := range hosts {
		jobs <- host
	}
	close(jobs)
	workers.Wait()
	return resolved
}

func resolveTarget(target Target, timeout time.Duration) (string, error) {
	if ip := net.ParseIP(target.Host); ip != nil {
		return ip.String(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, target.Host)
	if err != nil {
		return "", fmt.Errorf("resolve target: %w", err)
	}
	for _, address := range addresses {
		if ipv4 := address.IP.To4(); ipv4 != nil {
			return ipv4.String(), nil
		}
	}
	if len(addresses) > 0 {
		return addresses[0].IP.String(), nil
	}
	return "", fmt.Errorf("resolve target: no addresses returned")
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func failedResult(target Target, err error, duration time.Duration) Result {
	return Result{
		SchemaVersion: "1.0",
		Target:        target,
		Duration:      duration,
		DurationMS:    duration.Milliseconds(),
		Error:         err.Error(),
	}
}
