package vuln

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// RawScan tracks the concurrently running raw probes.
type RawScan struct {
	wg       sync.WaitGroup
	findings []Finding
}

type rawProbeDef struct {
	index    int
	id       string
	name     string
	severity string
	cve      string
	fn       func(Target) Finding
}

// StartRaw launches the raw-socket probes concurrently and returns immediately.
func StartRaw(t Target) *RawScan {
	probes := []rawProbeDef{
		{0, "heartbleed", "Heartbleed", "critical", "CVE-2014-0160", heartbleedProbe},
		{1, "ccs", "CCS injection", "critical", "CVE-2014-0224", ccsProbe},
		{2, "crime", "CRIME (TLS compression)", "medium", "CVE-2012-4929", crimeProbe},
		{3, "drown", "DROWN (SSLv2)", "critical", "CVE-2016-0800", drownProbe},
		{4, "secure_renego", "Secure renegotiation", "medium", "CVE-2009-3555", secureRenegoProbe},
	}
	r := &RawScan{findings: make([]Finding, len(probes))}
	for _, p := range probes {
		r.wg.Add(1)
		go func(p rawProbeDef) {
			defer r.wg.Done()
			r.findings[p.index] = runRawProbe(p, t)
		}(p)
	}
	return r
}

func runRawProbe(p rawProbeDef, t Target) (finding Finding) {
	defer func() {
		if rec := recover(); rec != nil {
			finding = newFinding(p.id, p.name, statusNotTested, p.severity,
				fmt.Sprintf("internal error: %v", rec), p.cve)
		}
	}()
	return p.fn(t)
}

// Wait blocks until the raw probes finish and returns their findings
// in deterministic order, one per raw check.
func (r *RawScan) Wait() []Finding {
	if r == nil {
		return nil
	}
	r.wg.Wait()
	out := make([]Finding, len(r.findings))
	copy(out, r.findings)
	return out
}

func dialTarget(t Target) (net.Conn, time.Time, error) {
	timeout := t.timeout()
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", t.dialAddress())
	if err != nil {
		return nil, time.Time{}, err
	}
	deadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, time.Time{}, err
	}
	return conn, deadline, nil
}

func heartbleedProbe(t Target) Finding {
	const id, name, severity, cve = "heartbleed", "Heartbleed", "critical", "CVE-2014-0160"
	conn, _, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, fmt.Sprintf("dial failed: %v", err), cve)
	}
	defer conn.Close()

	hello := buildClientHello(helloOptions{
		version:    0x0303,
		serverName: t.serverName(),
		ciphers:    defaultCipherSuites,
		heartbeat:  true,
	})
	if _, err := conn.Write(hello); err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, fmt.Sprintf("failed to send ClientHello: %v", err), cve)
	}
	if flight := readFlight(conn); flight.err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, fmt.Sprintf("handshake flight failed: %v", flight.err), cve)
	}
	// HeartbeatRequest: payload type 1 (request), length 0x4000, no payload.
	request := []byte{recordHeartbeat, 0x03, 0x03, 0x00, 0x03, 0x01, 0x40, 0x00}
	if _, err := conn.Write(request); err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, fmt.Sprintf("failed to send heartbeat request: %v", err), cve)
	}
	typ, payload, err := readRecord(conn)
	if err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, "no heartbeat reply", cve)
	}
	if typ == recordHeartbeat {
		return newFinding(id, name, statusVulnerable, severity,
			fmt.Sprintf("heartbeat response received (%d-byte payload)", len(payload)), cve)
	}
	return newFinding(id, name, statusNotVulnerable, severity,
		fmt.Sprintf("unexpected record type 0x%02x instead of heartbeat response", typ), cve)
}

func classifyCCSAlert(description int) Finding {
	switch description {
	case 15, 14:
		alertName := "decryption_failed"
		if description == 14 {
			alertName = "bad_record_mac"
		}
		return newFinding("ccs", "CCS injection", statusVulnerable, "critical",
			fmt.Sprintf("alert 0x%02x (%s) after early ChangeCipherSpec", description, alertName), "CVE-2014-0224")
	case 10, 40:
		return newFinding("ccs", "CCS injection", statusNotVulnerable, "critical", "0x0a/0x28 alert", "CVE-2014-0224")
	default:
		return newFinding("ccs", "CCS injection", statusVulnerable, "high",
			fmt.Sprintf("suspicious alert 0x%02x", description), "CVE-2014-0224")
	}
}

func ccsProbe(t Target) Finding {
	const id, name, severity, cve = "ccs", "CCS injection", "critical", "CVE-2014-0224"
	conn, deadline, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("dial failed: %v", err), cve)
	}
	defer conn.Close()

	hello := buildClientHello(helloOptions{
		version:    0x0303,
		serverName: t.serverName(),
		ciphers:    defaultCipherSuites,
	})
	if _, err := conn.Write(hello); err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("failed to send ClientHello: %v", err), cve)
	}
	flight := readFlight(conn)
	if flight.err != nil || flight.serverHello == nil {
		detail := "failure to speak TLS: no ServerHello received"
		if flight.err != nil {
			detail = fmt.Sprintf("failure to speak TLS: %v", flight.err)
		}
		return newFinding(id, name, statusNotTested, severity, detail, cve)
	}

	ccsRecord := []byte{recordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01}
	if _, err := conn.Write(ccsRecord); err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, "no reply after ChangeCipherSpec", cve)
	}
	// First ChangeCipherSpec: brief read, result ignored except that a
	// fatal alert already determines the outcome if the peer then closes.
	_ = conn.SetDeadline(time.Now().Add(t.timeout() / 5))
	firstDesc, hasFirstAlert := 0, false
	if typ, payload, err := readRecord(conn); err == nil && typ == recordAlert && len(payload) >= 2 {
		firstDesc, hasFirstAlert = int(payload[1]), true
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(ccsRecord); err != nil {
		if hasFirstAlert {
			return classifyCCSAlert(firstDesc)
		}
		return newFinding(id, name, statusNotVulnerable, severity, "no reply after ChangeCipherSpec", cve)
	}
	typ, payload, err := readRecord(conn)
	if err != nil {
		if hasFirstAlert {
			return classifyCCSAlert(firstDesc)
		}
		return newFinding(id, name, statusNotVulnerable, severity, "no reply after ChangeCipherSpec", cve)
	}
	if typ == recordAlert && len(payload) >= 2 {
		return classifyCCSAlert(int(payload[1]))
	}
	return newFinding(id, name, statusNotVulnerable, severity,
		fmt.Sprintf("unexpected record type 0x%02x after ChangeCipherSpec", typ), cve)
}

func crimeProbe(t Target) Finding {
	const id, name, severity, cve = "crime", "CRIME (TLS compression)", "medium", "CVE-2012-4929"
	conn, _, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("dial failed: %v", err), cve)
	}
	defer conn.Close()

	hello := buildClientHello(helloOptions{
		version:      0x0303,
		serverName:   t.serverName(),
		ciphers:      defaultCipherSuites,
		compressions: []byte{0, 1},
	})
	if _, err := conn.Write(hello); err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("failed to send ClientHello: %v", err), cve)
	}
	flight := readFlight(conn)
	if flight.serverHello != nil && flight.serverHello.hasCompression {
		if flight.serverHello.compression == 1 {
			return newFinding(id, name, statusVulnerable, severity, "server selected compression method 1 (DEFLATE)", cve)
		}
		return newFinding(id, name, statusNotVulnerable, severity,
			fmt.Sprintf("server selected compression method %d", flight.serverHello.compression), cve)
	}
	return newFinding(id, name, statusNotVulnerable, severity, "no ServerHello received", cve)
}

// sslv2ClientHello builds an SSLv2 CLIENT-HELLO record (2-byte header).
func sslv2ClientHello() []byte {
	challenge := make([]byte, 16)
	_, _ = rand.Read(challenge)
	cipherSpecs := []byte{0x01, 0x00, 0x80} // SSL_CK_RC4_128_WITH_MD5

	var body bytes.Buffer
	body.WriteByte(0x01) // CLIENT-HELLO
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0002))
	_ = binary.Write(&body, binary.BigEndian, uint16(len(cipherSpecs)))
	_ = binary.Write(&body, binary.BigEndian, uint16(0)) // session id length
	_ = binary.Write(&body, binary.BigEndian, uint16(len(challenge)))
	body.Write(challenge)
	body.Write(cipherSpecs)

	var pkt bytes.Buffer
	if body.Len() <= 127 {
		pkt.WriteByte(0x80 | byte(body.Len()>>8))
		pkt.WriteByte(byte(body.Len()))
	} else {
		pkt.WriteByte(0x80 | byte(body.Len()>>8))
		pkt.WriteByte(byte(body.Len()))
		pkt.WriteByte(0) // padding length
	}
	pkt.Write(body.Bytes())
	return pkt.Bytes()
}

func drownProbe(t Target) Finding {
	const id, name, severity, cve = "drown", "DROWN (SSLv2)", "critical", "CVE-2016-0800"
	conn, _, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, fmt.Sprintf("no SSLv2 reply (dial failed: %v)", err), cve)
	}
	defer conn.Close()
	if _, err := conn.Write(sslv2ClientHello()); err != nil {
		return newFinding(id, name, statusNotVulnerable, severity, "no SSLv2 reply", cve)
	}
	buf := make([]byte, 4)
	n, _ := io.ReadFull(conn, buf)
	if n == 0 {
		return newFinding(id, name, statusNotVulnerable, severity, "no SSLv2 reply", cve)
	}
	if buf[0] == 0x80 || (n >= 3 && buf[2] == 0x04) || (n >= 4 && buf[3] == 0x04) {
		return newFinding(id, name, statusVulnerable, severity, "SSLv2 offered", cve)
	}
	return newFinding(id, name, statusNotVulnerable, severity,
		fmt.Sprintf("no SSLv2 SERVER-HELLO received (%d bytes read)", n), cve)
}

func secureRenegoProbe(t Target) Finding {
	const id, name, severity, cve = "secure_renego", "Secure renegotiation", "medium", "CVE-2009-3555"
	conn, _, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("dial failed: %v", err), cve)
	}
	defer conn.Close()

	hello := buildClientHello(helloOptions{
		version:    0x0303,
		serverName: t.serverName(),
		ciphers:    defaultCipherSuites,
	})
	if _, err := conn.Write(hello); err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("failed to send ClientHello: %v", err), cve)
	}
	flight := readFlight(conn)
	if flight.err != nil || flight.serverHello == nil {
		detail := "no ServerHello received"
		if flight.err != nil {
			detail = fmt.Sprintf("failure to speak TLS: %v", flight.err)
		}
		return newFinding(id, name, statusNotTested, severity, detail, cve)
	}
	if _, ok := flight.serverHello.extensions[extensionRenegotiationInfo]; ok {
		return newFinding(id, name, statusNotVulnerable, severity, "renegotiation_info present", cve)
	}
	return newFinding(id, name, statusVulnerable, severity, "renegotiation_info not present", cve)
}

// FallbackProbe sends a ClientHello at one version below maxVersion with
// TLS_FALLBACK_SCSV (0x5600) and reports whether the server enforces the
// downgrade sentinel. maxVersion is one of tls13/tls12/tls11; if the
// server has nothing higher, it returns a not_vulnerable finding with
// detail "no higher protocol to downgrade from".
func FallbackProbe(t Target, maxVersion string) Finding {
	const id, name, severity = "fallback_scsv", "Fallback SCSV", "medium"
	var probeVersion uint16
	switch strings.ToLower(strings.TrimSpace(maxVersion)) {
	case "tls13":
		probeVersion = 0x0303
	case "tls12":
		probeVersion = 0x0302
	case "tls11":
		probeVersion = 0x0301
	default:
		return newFinding(id, name, statusNotVulnerable, severity, "no higher protocol to downgrade from", "")
	}

	conn, _, err := dialTarget(t)
	if err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("dial failed: %v", err), "")
	}
	defer conn.Close()

	hello := buildClientHello(helloOptions{
		version:      probeVersion,
		serverName:   t.serverName(),
		ciphers:      defaultCipherSuites,
		fallbackSCSV: true,
	})
	if _, err := conn.Write(hello); err != nil {
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("failed to send ClientHello: %v", err), "")
	}
	typ, payload, err := readRecord(conn)
	if err != nil {
		return newFinding(id, name, statusNotTested, severity, "no reply received", "")
	}
	if typ == recordAlert && len(payload) >= 2 {
		if payload[1] == 86 {
			return newFinding(id, name, statusNotVulnerable, severity,
				"inappropriate_fallback alert (86) received; downgrade sentinel enforced", "")
		}
		return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("unexpected alert 0x%02x", payload[1]), "")
	}
	if typ == recordHandshake {
		return newFinding(id, name, statusVulnerable, severity,
			"server accepted downgraded ClientHello with TLS_FALLBACK_SCSV", "")
	}
	return newFinding(id, name, statusNotTested, severity, fmt.Sprintf("unexpected record type 0x%02x", typ), "")
}
