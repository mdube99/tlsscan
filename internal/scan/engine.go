package scan

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"
	ctls "github.com/projectdiscovery/tlsx/pkg/tlsx/tls"
	ztls "github.com/projectdiscovery/tlsx/pkg/tlsx/ztls"
	zcrypto "github.com/zmap/zcrypto/tls"

	"tls-scan/internal/vuln"
)

const (
	scsvRenegotiation = 0x00ff
	scsvFallback      = 0x5600
	maxAdaptiveRounds = 64
	// speculativeConnectLimit gates speculative cipher enumeration: hosts
	// that connect within this limit can absorb the extra parallel waves,
	// while slower hosts tend to drop probes under the added load, causing
	// false negatives. Fast hosts measured ~20-56ms; slow ones ~144ms.
	speculativeConnectLimit = 80 * time.Millisecond
)

var cipherHandshake = handshakeCipherSet

const (
	speculativeLogjamSuite   = "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"
	speculativeLogjamVersion = "tls12"
)

// cipherAllowedAtVersion reports whether a suite can be negotiated at the
// given protocol version. TLS 1.2-only constructions (SHA-256/384 PRFs,
// AEAD modes, ChaCha20) and TLS 1.3 suites are not offered as individual
// curated probes at older versions; they remain in the adaptive set.
func cipherAllowedAtVersion(name, version string) bool {
	switch version {
	case "ssl30", "tls10", "tls11":
	default:
		return true
	}
	upper := strings.ToUpper(name)
	if strings.HasPrefix(upper, "TLS_AES_") || strings.HasPrefix(upper, "TLS_CHACHA20_") {
		return false
	}
	for _, marker := range []string{"GCM", "CCM", "CHACHA20", "SHA256", "SHA384"} {
		if strings.Contains(upper, marker) {
			return false
		}
	}
	return true
}

var extraCuratedCipherNames = map[string]struct{}{
	"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384":   {},
	"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384":     {},
	"TLS_RSA_WITH_AES_256_CBC_SHA256":           {},
	"TLS_DHE_RSA_WITH_AES_128_CBC_SHA":          {},
	"TLS_DHE_RSA_WITH_AES_256_CBC_SHA":          {},
	"TLS_DHE_RSA_WITH_AES_128_CBC_SHA256":       {},
	"TLS_DHE_RSA_WITH_AES_256_CBC_SHA256":       {},
	"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256":       {},
	"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384":       {},
	"TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256": {},
	"TLS_RSA_WITH_3DES_EDE_CBC_SHA":             {},
	"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA":       {},
	"TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA":     {},
	"TLS_RSA_WITH_RC4_128_MD5":                  {},
	"TLS_RSA_WITH_RC4_128_SHA":                  {},
	"TLS_ECDHE_RSA_WITH_RC4_128_SHA":            {},
	"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA":          {},
}

var zcryptoVersionByName = map[string]uint16{
	"ssl30": zcrypto.VersionSSL30,
	"tls10": zcrypto.VersionTLS10,
	"tls11": zcrypto.VersionTLS11,
	"tls12": zcrypto.VersionTLS12,
}

type baseOutcome struct {
	resp *clients.Response
	err  error
}

type backendVersion struct {
	backend, version string
}

func (e *engine) scanTarget(target Target) Result {
	started := time.Now()

	resolved, ok := e.resolved[target.Host]
	if !ok {
		ip, err := resolveTarget(target, e.options.Timeout)
		if err != nil {
			return failedResult(target, err, time.Since(started))
		}
		resolved = resolvedAddress{ip: ip}
	}
	if resolved.err != nil {
		return failedResult(target, resolved.err, time.Since(started))
	}
	ip := resolved.ip

	// Vulnerability probes share no state with the engine (which scans
	// targets concurrently), so the target is passed through locally.
	var raw *vuln.RawScan
	var vulnTarget vuln.Target
	var logjamSpecCh chan vuln.Finding
	if e.options.VulnScan {
		vulnTarget = vuln.Target{Host: target.Host, IP: ip, Port: target.Port, SNI: target.SNI, Timeout: e.options.Timeout}
		raw = vuln.StartRaw(vulnTarget)
		// Probe a common DHE suite now so the (slow) DH-parameter check
		// overlaps the TLS scan instead of running after it.
		logjamSpecCh = make(chan vuln.Finding, 1)
		go func() {
			logjamSpecCh <- vuln.LogjamProbe(vulnTarget, speculativeLogjamSuite, speculativeLogjamVersion)
		}()
	}

	ctlsCh := make(chan baseOutcome, 1)
	ztlsCh := make(chan baseOutcome, 1)
	tls13Ch := make(chan []string, 1)
	versionsCh := make(chan backendVersion, 16)
	var versionsWG sync.WaitGroup

	ciphersByVersion := make(map[string][]string)
	enumerated := make(map[string]struct{})
	var ciphersMu sync.Mutex
	var ciphersWG sync.WaitGroup
	startEnumeration := func(version string) {
		version = strings.ToLower(version)
		if version == "" || version == "tls13" {
			return
		}
		if _, ok := zcryptoVersionByName[version]; !ok {
			return
		}
		ciphersMu.Lock()
		if _, exists := enumerated[version]; exists {
			ciphersMu.Unlock()
			return
		}
		enumerated[version] = struct{}{}
		ciphersWG.Add(1)
		ciphersMu.Unlock()
		go func(version string) {
			defer ciphersWG.Done()
			ciphers := e.enumerateCiphers(target, ip, version)
			ciphersMu.Lock()
			ciphersByVersion[version] = ciphers
			ciphersMu.Unlock()
		}(version)
	}

	if e.ctls != nil {
		go func() {
			resp, err := e.ctls.ConnectWithOptions(target.Host, ip, target.Port, clients.ConnectOptions{SNI: target.SNI})
			if err != nil && isTransientCipherError(err) {
				resp, err = e.ctls.ConnectWithOptions(target.Host, ip, target.Port, clients.ConnectOptions{SNI: target.SNI})
			}
			ctlsCh <- baseOutcome{resp: resp, err: err}
		}()
		versionsWG.Add(1)
		go func() {
			defer versionsWG.Done()
			e.probeBackendVersions(e.ctls, "ctls", target, ip, versionsCh)
		}()
	} else {
		ctlsCh <- baseOutcome{err: e.ctlsErr}
	}

	if e.ztls != nil {
		go func() {
			resp, err := e.ztls.ConnectWithOptions(target.Host, ip, target.Port, clients.ConnectOptions{SNI: target.SNI})
			if err != nil && isTransientCipherError(err) {
				resp, err = e.ztls.ConnectWithOptions(target.Host, ip, target.Port, clients.ConnectOptions{SNI: target.SNI})
			}
			ztlsCh <- baseOutcome{resp: resp, err: err}
		}()
		versionsWG.Add(1)
		go func() {
			defer versionsWG.Done()
			e.probeBackendVersions(e.ztls, "ztls", target, ip, versionsCh)
		}()
	} else {
		ztlsCh <- baseOutcome{err: e.ztlsErr}
	}

	go func() {
		tls13Ch <- probeTLS13Ciphers(target, ip, e.options.Timeout)
	}()

	// Gate speculative enumeration on raw TCP connect latency, measured
	// concurrently with the probes above so it does not serialize the
	// scan. The goroutine holds a ciphersWG count until it has started
	// any speculative enumeration, so those Add calls cannot race the
	// existing ciphersWG.Wait below; nothing else waits on this probe.
	ciphersWG.Add(1)
	go func() {
		defer ciphersWG.Done()
		latency, connected := measureTCPConnectLatency(ip, target.Port, e.options.Timeout)
		if shouldSpeculate(latency, connected) {
			startEnumeration("tls10")
			startEnumeration("tls11")
			startEnumeration("tls12")
		}
	}()

	go func() {
		versionsWG.Wait()
		close(versionsCh)
	}()

	ctlsOutcome := <-ctlsCh
	ztlsOutcome := <-ztlsCh
	tls13Suites := <-tls13Ch

	ctlsUsable := e.ctls != nil && ctlsOutcome.err == nil && ctlsOutcome.resp != nil
	ztlsUsable := e.ztls != nil && ztlsOutcome.err == nil && ztlsOutcome.resp != nil

	if !ctlsUsable && !ztlsUsable {
		for range versionsCh {
		}
		ciphersWG.Wait()
		err := errors.Join(ctlsOutcome.err, ztlsOutcome.err)
		if err == nil {
			err = fmt.Errorf("tlsx returned no response")
		}
		return failedResult(target, err, time.Since(started))
	}

	primary := ctlsOutcome.resp
	if !ctlsUsable {
		primary = ztlsOutcome.resp
	}

	var fallbackCh chan vuln.Finding
	if raw != nil {
		fallbackCh = make(chan vuln.Finding, 1)
		maxVersion := strings.ToLower(primary.Version)
		go func(version string) {
			fallbackCh <- vuln.FallbackProbe(vulnTarget, version)
		}(maxVersion)
	}

	type certificateResult struct {
		cert *Certificate
		err  error
	}
	var certCh chan certificateResult
	if primary.CertificateResponse != nil {
		certCh = make(chan certificateResult, 1)
		go func() {
			cert, err := analyzeCertificate(target, primary, e.options.CAFile, time.Now())
			certCh <- certificateResult{cert: cert, err: err}
		}()
	}

	if ctlsUsable && ctlsOutcome.resp != nil {
		startEnumeration(ctlsOutcome.resp.Version)
	}
	if ztlsUsable && ztlsOutcome.resp != nil {
		startEnumeration(ztlsOutcome.resp.Version)
	}

	versionsByBackend := map[string][]string{
		"ctls": nil,
		"ztls": nil,
	}
	for detectedVersion := range versionsCh {
		usable := (detectedVersion.backend == "ctls" && ctlsUsable) || (detectedVersion.backend == "ztls" && ztlsUsable)
		if !usable {
			continue
		}
		version := strings.ToLower(detectedVersion.version)
		if version == "" {
			continue
		}
		versionsByBackend[detectedVersion.backend] = append(versionsByBackend[detectedVersion.backend], version)
		startEnumeration(version)
	}
	ciphersWG.Wait()

	detected := mergeDetectedVersions(ctlsUsable, ctlsOutcome.resp, ztlsUsable, ztlsOutcome.resp, versionsByBackend)

	var vulnerabilities []vuln.Finding
	if raw != nil {
		evidence := vuln.Evidence{Versions: detected, Ciphers: ciphersByVersion}

		derived := vuln.Derive(evidence)
		rawFindings := raw.Wait()

		var fallback vuln.Finding
		hasFallback := false
		if fallbackCh != nil {
			fallback = <-fallbackCh
			hasFallback = true
		}

		logjam := <-logjamSpecCh
		gotLogjam := logjam.Status != "not_tested"
		if !gotLogjam {
			if suite, version, ok := strongestDHESuite(ciphersByVersion); ok &&
				(suite != speculativeLogjamSuite || version != speculativeLogjamVersion) {
				logjam = vuln.LogjamProbe(vulnTarget, suite, version)
				gotLogjam = logjam.Status != "not_tested"
			}
		}
		if !gotLogjam {
			logjam = vuln.Finding{
				ID:       "logjam",
				Name:     "LOGJAM",
				Status:   "not_vulnerable",
				Severity: "medium",
				Detail:   "no DHE suites",
				CVE:      "CVE-2015-4000",
			}
		}

		vulnerabilities = mergeVulnFindings(rawFindings, fallback, hasFallback, derived, logjam)
	}

	groups := make([]clients.TlsCiphers, 0, len(detected)+1)
	for _, version := range detected {
		groups = append(groups, clients.TlsCiphers{
			Version: version,
			Ciphers: clients.IdentifyCiphers(ciphersByVersion[version]),
		})
	}
	if containsString(detected, "tls13") && len(tls13Suites) > 0 {
		groups = append(groups, clients.TlsCiphers{
			Version: "tls13",
			Ciphers: clients.CipherTypes{Secure: tls13Suites},
		})
	}

	primary.VersionEnum = detected
	primary.TlsCiphers = groups

	var certificate *Certificate
	var certificateErr error
	if certCh != nil {
		certResult := <-certCh
		certificate = certResult.cert
		certificateErr = certResult.err
	}
	result := assemble(target, primary, certificate, certificateErr, time.Since(started))
	result.Vulnerabilities = vulnerabilities
	return result
}

// strongestDHESuite returns the first accepted non-EXPORT DHE suite,
// preferring tls12, then tls11, then tls10. PSK, ANON, and DSS suites are
// excluded.
func strongestDHESuite(ciphersByVersion map[string][]string) (string, string, bool) {
	for _, version := range []string{"tls12", "tls11", "tls10"} {
		for _, name := range ciphersByVersion[version] {
			upper := strings.ToUpper(name)
			if !strings.Contains(upper, "DHE") {
				continue
			}
			excluded := false
			for _, marker := range []string{"EXPORT", "PSK", "ANON", "DSS"} {
				if strings.Contains(upper, marker) {
					excluded = true
					break
				}
			}
			if !excluded {
				return name, version, true
			}
		}
	}
	return "", "", false
}

// mergeVulnFindings merges findings without duplicate IDs in the order:
// raw findings, fallback finding, then derived findings. A vulnerable
// LOGJAM probe result replaces the derived logjam entry; otherwise the
// derived entry is kept.
func mergeVulnFindings(rawFindings []vuln.Finding, fallback vuln.Finding, hasFallback bool, derived []vuln.Finding, logjam vuln.Finding) []vuln.Finding {
	seen := make(map[string]struct{})
	var merged []vuln.Finding
	add := func(finding vuln.Finding) {
		if _, exists := seen[finding.ID]; exists {
			return
		}
		seen[finding.ID] = struct{}{}
		merged = append(merged, finding)
	}
	for _, finding := range rawFindings {
		add(finding)
	}
	if hasFallback {
		add(fallback)
	}
	for _, finding := range derived {
		if finding.ID == "logjam" && logjam.Status == "vulnerable" {
			add(logjam)
			continue
		}
		add(finding)
	}
	if logjam.Status == "vulnerable" {
		add(logjam)
	}
	return merged
}

// shouldSpeculate reports whether speculative cipher enumeration is safe
// for a host with the given raw TCP connect latency. Only hosts that
// connected quickly enough qualify; slow or unreachable hosts use
// version-gated enumeration only.
func shouldSpeculate(connectLatency time.Duration, connected bool) bool {
	return connected && connectLatency <= speculativeConnectLimit
}

// measureTCPConnectLatency opens a raw TCP connection to the target, records
// how long the connect took, and closes it immediately. No TLS handshake is
// attempted and nothing is recorded from it; it only times the connect. A
// failed dial reports connected=false.
func measureTCPConnectLatency(ip, port string, timeout time.Duration) (time.Duration, bool) {
	dialTimeout := min(timeout, time.Second)
	if dialTimeout <= 0 {
		dialTimeout = time.Second
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	started := time.Now()
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ip, port))
	elapsed := time.Since(started)
	if err != nil {
		return elapsed, false
	}
	_ = conn.Close()
	return elapsed, true
}

func (e *engine) probeBackendVersions(client clients.Implementation, backend string, target Target, ip string, out chan<- backendVersion) {
	if backend == "ztls" && e.ztlsVersion != nil {
		client = e.ztlsVersion
	}
	if client == nil {
		return
	}
	supported, err := client.SupportedTLSVersions()
	if err != nil {
		return
	}

	var wg sync.WaitGroup
	for _, version := range supported {
		wg.Add(1)
		go func(version string) {
			defer wg.Done()
			if e.sem != nil {
				e.sem <- struct{}{}
				defer func() { <-e.sem }()
			}
			resp, err := client.ConnectWithOptions(target.Host, ip, target.Port, clients.ConnectOptions{
				SNI:        target.SNI,
				EnumMode:   clients.Version,
				VersionTLS: version,
			})
			if err != nil && isTransientCipherError(err) {
				resp, err = client.ConnectWithOptions(target.Host, ip, target.Port, clients.ConnectOptions{
					SNI:        target.SNI,
					EnumMode:   clients.Version,
					VersionTLS: version,
				})
			}
			if err == nil && resp != nil && resp.Version == version {
				out <- backendVersion{backend: backend, version: strings.ToLower(version)}
			}
		}(version)
	}
	wg.Wait()
}

func mergeDetectedVersions(ctlsUsable bool, ctlsResp *clients.Response, ztlsUsable bool, ztlsResp *clients.Response, versionsByBackend map[string][]string) []string {
	detected := make(map[string]struct{})
	if ctlsUsable {
		if ctlsResp != nil && ctlsResp.Version != "" {
			detected[strings.ToLower(ctlsResp.Version)] = struct{}{}
		}
		for _, version := range versionsByBackend["ctls"] {
			detected[strings.ToLower(version)] = struct{}{}
		}
	}
	if ztlsUsable {
		if ztlsResp != nil && ztlsResp.Version != "" {
			detected[strings.ToLower(ztlsResp.Version)] = struct{}{}
		}
		for _, version := range versionsByBackend["ztls"] {
			detected[strings.ToLower(version)] = struct{}{}
		}
	}

	versions := make([]string, 0, len(detected))
	for version := range detected {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	return versions
}

func (e *engine) enumerateCiphers(target Target, ip, version string) []string {
	zversion, ok := zcryptoVersionByName[version]
	if !ok {
		return nil
	}

	serverName := target.SNI
	if serverName == "" {
		serverName = target.Host
	}

	nameByID := make(map[uint16]string, len(ztls.AllCiphers))
	idByName := make(map[string]uint16, len(ztls.AllCiphersNames))
	for i, id := range ztls.AllCiphers {
		if i >= len(ztls.AllCiphersNames) {
			break
		}
		nameByID[id] = ztls.AllCiphersNames[i]
		idByName[ztls.AllCiphersNames[i]] = id
	}

	curatedSet := make(map[uint16]struct{}, len(ctls.AllCiphers))
	for _, id := range ctls.AllCiphers {
		curatedSet[id] = struct{}{}
	}
	for name := range extraCuratedCipherNames {
		if id, ok := idByName[name]; ok {
			curatedSet[id] = struct{}{}
		}
	}

	var curatedIDs []uint16
	var remainingIDs []uint16
	for _, id := range ztls.AllCiphers {
		if id == scsvRenegotiation || id == scsvFallback {
			continue
		}
		if _, curated := curatedSet[id]; curated && cipherAllowedAtVersion(nameByID[id], version) {
			curatedIDs = append(curatedIDs, id)
		} else {
			// Suites that cannot be negotiated at this protocol version stay
			// in the adaptive set: one extra ClientHello proves them absent,
			// and they are still found if a non-compliant server accepts one.
			remainingIDs = append(remainingIDs, id)
		}
	}

	var mu sync.Mutex
	seen := make(map[string]struct{})
	var names []string
	record := func(name string) {
		if name == "" {
			return
		}
		mu.Lock()
		if _, exists := seen[name]; !exists {
			seen[name] = struct{}{}
			names = append(names, name)
		}
		mu.Unlock()
	}

	acquire := func() {
		if e.sem != nil {
			e.sem <- struct{}{}
		}
	}
	release := func() {
		if e.sem != nil {
			<-e.sem
		}
	}
	probe := func(ids []uint16) (uint16, bool, string, error) {
		acquire()
		selected, haveHello, name, err := cipherHandshake(serverName, ip, target.Port, zversion, ids, e.options.Timeout)
		release()
		if haveHello && errors.Is(err, zcrypto.ErrCertsOnly) {
			err = nil
		}
		if !haveHello && isTransientCipherError(err) {
			// Servers under load drop some handshakes; a single retry keeps
			// detections reliable without retrying politely rejected suites.
			acquire()
			selected, haveHello, name, err = cipherHandshake(serverName, ip, target.Port, zversion, ids, e.options.Timeout)
			release()
			if haveHello && errors.Is(err, zcrypto.ErrCertsOnly) {
				err = nil
			}
		}
		return selected, haveHello, name, err
	}

	remaining := remainingIDs
	recordAdaptiveResult := func(selected uint16, name string, err error) bool {
		if err == nil {
			if name == "" {
				name = nameByID[selected]
			}
			record(name)
		}
		next := remaining[:0]
		removed := false
		for _, id := range remaining {
			if id == selected {
				removed = true
				continue
			}
			next = append(next, id)
		}
		remaining = next
		return removed
	}

	type adaptiveResult struct {
		selected  uint16
		haveHello bool
		name      string
		err       error
	}

	var firstAdaptiveCh chan adaptiveResult
	if len(remainingIDs) > 0 {
		firstOffered := append([]uint16(nil), remainingIDs...)
		firstAdaptiveCh = make(chan adaptiveResult, 1)
		go func(ids []uint16, ch chan adaptiveResult) {
			selected, haveHello, name, err := probe(ids)
			ch <- adaptiveResult{selected: selected, haveHello: haveHello, name: name, err: err}
		}(firstOffered, firstAdaptiveCh)
	}

	var wg sync.WaitGroup
	for _, id := range curatedIDs {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			selected, haveHello, name, err := probe([]uint16{id})
			if err == nil && haveHello && selected == id {
				if name == "" {
					name = nameByID[selected]
				}
				record(name)
			}
		}(id)
	}
	wg.Wait()

	round := 0
	adaptiveDone := false
	if firstAdaptiveCh != nil {
		result := <-firstAdaptiveCh
		selected, haveHello, name, err := result.selected, result.haveHello, result.name, result.err
		if !haveHello {
			adaptiveDone = true
		} else if !recordAdaptiveResult(selected, name, err) {
			adaptiveDone = true
		}
		round = 1
	}
	for ; !adaptiveDone && round < maxAdaptiveRounds && len(remaining) > 0; round++ {
		selected, haveHello, name, err := probe(remaining)
		if !haveHello {
			break
		}
		if !recordAdaptiveResult(selected, name, err) {
			break
		}
	}

	sort.Strings(names)
	return names
}

// isTransientCipherError reports whether a probe failed in a way that may
// succeed on retry (server overload, reset, timeout) rather than because the
// server politely rejected the offered suites with a TLS alert.
func isTransientCipherError(err error) bool {
	if err == nil || errors.Is(err, zcrypto.ErrCertsOnly) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{
		"connection reset",
		"reset by peer",
		"connection refused",
		"i/o timeout",
		"broken pipe",
		"unexpected eof",
		"eof",
	} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func handshakeCipherSet(serverName, ip, port string, version uint16, ids []uint16, timeout time.Duration) (uint16, bool, string, error) {
	dialer := net.Dialer{Timeout: timeout}
	raw, err := dialer.Dial("tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return 0, false, "", err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(timeout))

	cfg := &zcrypto.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       append([]uint16(nil), ids...),
		CertsOnly:          true,
	}
	conn := zcrypto.Client(raw, cfg)
	handshakeErr := conn.Handshake()
	log := conn.GetHandshakeLog()
	if log != nil && log.ServerHello != nil {
		if errors.Is(handshakeErr, zcrypto.ErrCertsOnly) {
			handshakeErr = nil
		}
		return uint16(log.ServerHello.CipherSuite), true, log.ServerHello.CipherSuite.String(), handshakeErr
	}
	if handshakeErr == nil {
		handshakeErr = errors.New("tls handshake completed without a server hello")
	}
	return 0, false, "", handshakeErr
}
