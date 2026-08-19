package scan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
)

type Options struct {
	Timeout           time.Duration
	Concurrency       int
	CipherConcurrency int
	CAFile            string
}

type job struct {
	index  int
	target Target
}

type completed struct {
	index  int
	result Result
}

func Run(targets []Target, options Options) []Result {
	workerCount := min(options.Concurrency, len(targets))
	jobs := make(chan job)
	results := make(chan completed, len(targets))

	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			runWorker(jobs, results, options)
		}()
	}

	go func() {
		for index, target := range targets {
			jobs <- job{index: index, target: target}
		}
		close(jobs)
		workers.Wait()
		close(results)
	}()

	ordered := make([]Result, len(targets))
	for item := range results {
		ordered[item.index] = item.result
	}
	return ordered
}

func runWorker(jobs <-chan job, results chan<- completed, options Options) {
	ctlsOptions, ctlsService, ctlsServiceErr := newService("ctls", options)
	ztlsOptions, ztlsService, ztlsServiceErr := newService("ztls", options)
	defer closeDialer(ctlsOptions)
	defer closeDialer(ztlsOptions)

	for item := range jobs {
		if ctlsServiceErr != nil && ztlsServiceErr != nil {
			results <- completed{index: item.index, result: failedResult(item.target, errors.Join(ctlsServiceErr, ztlsServiceErr), 0)}
			continue
		}
		started := time.Now()
		resolvedIP, err := resolveTarget(item.target, options.Timeout)
		if err != nil {
			results <- completed{index: item.index, result: failedResult(item.target, err, time.Since(started))}
			continue
		}
		connectOptions := clients.ConnectOptions{SNI: item.target.SNI}
		var ctlsResponse, ztlsResponse *clients.Response
		var ctlsErr, ztlsErr error
		if ctlsService != nil {
			ctlsResponse, ctlsErr = ctlsService.ConnectWithOptions(item.target.Host, resolvedIP, item.target.Port, connectOptions)
			if ctlsErr != nil || ctlsResponse == nil || !ctlsResponse.ProbeStatus {
				ctlsResponse = nil
			}
		}
		if ztlsService != nil {
			ztlsResponse, ztlsErr = ztlsService.ConnectWithOptions(item.target.Host, resolvedIP, item.target.Port, connectOptions)
			if ztlsErr != nil || ztlsResponse == nil || !ztlsResponse.ProbeStatus {
				ztlsResponse = nil
			}
		}
		response := mergeResponses(ctlsResponse, ztlsResponse)
		if response == nil {
			duration := time.Since(started)
			err := errors.Join(ctlsErr, ztlsErr)
			if err == nil {
				err = fmt.Errorf("tlsx returned no response")
			}
			results <- completed{index: item.index, result: failedResult(item.target, err, duration)}
			continue
		}
		if containsString(response.VersionEnum, "tls13") {
			if ciphers := probeTLS13Ciphers(item.target, resolvedIP, options.Timeout); len(ciphers) > 0 {
				response.TlsCiphers = append(response.TlsCiphers, clients.TlsCiphers{
					Version: "tls13",
					Ciphers: clients.CipherTypes{Secure: ciphers},
				})
			}
		}
		duration := time.Since(started)
		results <- completed{index: item.index, result: analyze(item.target, response, options.CAFile, duration)}
	}
}

func newService(mode string, options Options) (*clients.Options, *tlsx.Service, error) {
	clientOptions := &clients.Options{
		ScanMode:          mode,
		Retries:           1,
		Timeout:           int(options.Timeout.Seconds()),
		CipherConcurrency: options.CipherConcurrency,
		ProbeStatus:       true,
		TlsVersionsEnum:   true,
		TlsCiphersEnum:    true,
		TLsCipherLevel:    []string{"all"},
		Cert:              true,
		TLSChain:          true,
		ScanAllIPs:        true,
	}
	service, err := tlsx.New(clientOptions)
	return clientOptions, service, err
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

func closeDialer(options *clients.Options) {
	if options != nil && options.Fastdialer != nil {
		options.Fastdialer.Close()
	}
}

func mergeResponses(primary, legacy *clients.Response) *clients.Response {
	if primary == nil {
		return legacy
	}
	if legacy == nil {
		return primary
	}
	primary.VersionEnum = appendUnique(primary.VersionEnum, legacy.VersionEnum...)
	primary.TlsCiphers = append(primary.TlsCiphers, legacy.TlsCiphers...)
	return primary
}

func appendUnique(values []string, additions ...string) []string {
	seen := make(map[string]struct{}, len(values)+len(additions))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	for _, value := range additions {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	return values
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
