package vuln

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeConfig struct {
	heartbeatReply   bool
	ccsAlert         byte
	crimeCompression byte
	renegoPresent    bool
	drownReply       bool
	drownAlert       bool
	fallbackAlert    bool
}

func (c fakeConfig) serverHelloExts() []uint16 {
	if c.renegoPresent {
		return []uint16{extensionRenegotiationInfo}
	}
	return []uint16{0x0017}
}

func makeTestRecord(typ byte, payload []byte) []byte {
	out := []byte{typ, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))}
	return append(out, payload...)
}

func makeTestHandshake(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func testServerHelloBody(compression byte, extTypes []uint16) []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)          // session id length
	body = append(body, 0x00, 0x2f) // cipher
	body = append(body, compression)
	var exts []byte
	for _, typ := range extTypes {
		data := []byte{}
		if typ == extensionRenegotiationInfo {
			data = []byte{0}
		}
		exts = append(exts, byte(typ>>8), byte(typ), byte(len(data)>>8), byte(len(data)))
		exts = append(exts, data...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	return body
}

func testFlight(compression byte, extTypes []uint16) []byte {
	out := makeTestRecord(recordHandshake, makeTestHandshake(handshakeServerHello, testServerHelloBody(compression, extTypes)))
	out = append(out, makeTestRecord(recordHandshake, makeTestHandshake(handshakeServerHelloDone, nil))...)
	return out
}

func testAlertRecord(description byte) []byte {
	return makeTestRecord(recordAlert, []byte{2, description})
}

func readTestRecord(r io.Reader) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

type fakeHelloInfo struct {
	heartbeat   bool
	compression bool
	fallback    bool
}

func parseFakeClientHello(payload []byte) fakeHelloInfo {
	var info fakeHelloInfo
	if len(payload) < 4 || payload[0] != handshakeClientHello {
		return info
	}
	body := payload[4:]
	if len(body) < 35 {
		return info
	}
	off := 35 + int(body[34])
	if off+2 > len(body) {
		return info
	}
	cipherLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+cipherLen > len(body) {
		return info
	}
	for i := off; i+1 < off+cipherLen; i += 2 {
		if binary.BigEndian.Uint16(body[i:i+2]) == cipherFallbackSCSV {
			info.fallback = true
		}
	}
	off += cipherLen
	if off >= len(body) {
		return info
	}
	compLen := int(body[off])
	off++
	if off+compLen > len(body) {
		return info
	}
	for _, m := range body[off : off+compLen] {
		if m == 1 {
			info.compression = true
		}
	}
	off += compLen
	if off+2 > len(body) {
		return info
	}
	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := off + extLen
	if end > len(body) {
		end = len(body)
	}
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(body[off : off+2])
		l := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if typ == extensionHeartbeat {
			info.heartbeat = true
		}
		if off+l > end {
			break
		}
		off += l
	}
	return info
}

func handleFake(conn net.Conn, cfg fakeConfig) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x80 { // SSLv2 CLIENT-HELLO from the DROWN probe
		buf := make([]byte, 1024)
		_, _ = br.Read(buf)
		switch {
		case cfg.drownReply:
			_, _ = conn.Write([]byte{0x80, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00})
		case cfg.drownAlert:
			_, _ = conn.Write(testAlertRecord(70))
		}
		return
	}
	typ, payload, err := readTestRecord(br)
	if err != nil || typ != recordHandshake {
		return
	}
	info := parseFakeClientHello(payload)
	switch {
	case info.fallback:
		if cfg.fallbackAlert {
			_, _ = conn.Write(testAlertRecord(86))
		} else {
			_, _ = conn.Write(makeTestRecord(recordHandshake,
				makeTestHandshake(handshakeServerHello, testServerHelloBody(0, cfg.serverHelloExts()))))
		}
	case info.heartbeat:
		if _, err := conn.Write(testFlight(0, cfg.serverHelloExts())); err != nil {
			return
		}
		if _, _, err := readTestRecord(br); err != nil {
			return
		}
		if cfg.heartbeatReply {
			_, _ = conn.Write(makeTestRecord(recordHeartbeat, []byte{0x02, 0x00, 0x03, 'A', 'B', 'C'}))
		} else {
			_, _ = conn.Write(testAlertRecord(10))
		}
	case info.compression:
		_, _ = conn.Write(testFlight(cfg.crimeCompression, cfg.serverHelloExts()))
	default:
		// Generic flight used by the CCS and secure-renegotiation probes.
		if _, err := conn.Write(testFlight(0, cfg.serverHelloExts())); err != nil {
			return
		}
		ccsCount := 0
		for {
			recordType, _, err := readTestRecord(br)
			if err != nil {
				return
			}
			if recordType == recordChangeCipherSpec {
				ccsCount++
				if ccsCount >= 2 {
					_, _ = conn.Write(testAlertRecord(cfg.ccsAlert))
					return
				}
			}
		}
	}
}

func startFakeServer(t *testing.T, cfg fakeConfig) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handleFake(conn, cfg)
		}
	}()
	return tcpPort(listener.Addr())
}

func tcpPort(addr net.Addr) string {
	return strconv.Itoa(addr.(*net.TCPAddr).Port)
}

func testTarget(port string, timeout time.Duration) Target {
	return Target{
		Host:    "example.test",
		IP:      "127.0.0.1",
		Port:    port,
		SNI:     "example.test",
		Timeout: timeout,
	}
}

func TestServerNameSelection(t *testing.T) {
	tests := []struct {
		target Target
		want   string
	}{
		{Target{SNI: "sni.example", Host: "host.example"}, "sni.example"},
		{Target{Host: "host.example"}, "host.example"},
		{Target{Host: "192.0.2.1"}, ""},
		{Target{Host: "192.0.2.1", SNI: "sni.example"}, "sni.example"},
		{Target{}, ""},
	}
	for _, tc := range tests {
		if got := tc.target.serverName(); got != tc.want {
			t.Errorf("serverName(%+v) = %q, want %q", tc.target, got, tc.want)
		}
	}
}

func TestHeartbleedProbe(t *testing.T) {
	tests := []struct {
		name         string
		heartbeat    bool
		wantStatus   string
		wantSeverity string
	}{
		{"vulnerable heartbeat record", true, statusVulnerable, "critical"},
		{"not vulnerable alert reply", false, statusNotVulnerable, "critical"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := startFakeServer(t, fakeConfig{heartbeatReply: tc.heartbeat, ccsAlert: 10})
			f := heartbleedProbe(testTarget(port, 2*time.Second))
			if f.ID != "heartbleed" || f.CVE != "CVE-2014-0160" {
				t.Errorf("finding = %+v, want heartbleed/CVE-2014-0160", f)
			}
			if f.Status != tc.wantStatus || f.Severity != tc.wantSeverity {
				t.Errorf("status/severity = %q/%q, want %q/%q (detail %q)",
					f.Status, f.Severity, tc.wantStatus, tc.wantSeverity, f.Detail)
			}
		})
	}
}

func TestCCSProbeAlerts(t *testing.T) {
	tests := []struct {
		name         string
		alert        byte
		wantStatus   string
		wantSeverity string
		wantDetail   string
	}{
		{"decryption_failed vulnerable", 15, statusVulnerable, "critical", ""},
		{"bad_record_mac vulnerable", 14, statusVulnerable, "critical", ""},
		{"unexpected_message not vulnerable", 10, statusNotVulnerable, "critical", "0x0a/0x28 alert"},
		{"handshake_failure not vulnerable", 40, statusNotVulnerable, "critical", "0x0a/0x28 alert"},
		{"other alert suspicious", 42, statusVulnerable, "high", "suspicious alert 0x2a"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := startFakeServer(t, fakeConfig{ccsAlert: tc.alert})
			f := ccsProbe(testTarget(port, 2*time.Second))
			if f.ID != "ccs" || f.CVE != "CVE-2014-0224" {
				t.Errorf("finding = %+v, want ccs/CVE-2014-0224", f)
			}
			if f.Status != tc.wantStatus || f.Severity != tc.wantSeverity {
				t.Errorf("status/severity = %q/%q, want %q/%q (detail %q)",
					f.Status, f.Severity, tc.wantStatus, tc.wantSeverity, f.Detail)
			}
			if tc.wantDetail != "" && f.Detail != tc.wantDetail {
				t.Errorf("detail = %q, want %q", f.Detail, tc.wantDetail)
			}
		})
	}
}

func TestCRIMEProbe(t *testing.T) {
	tests := []struct {
		name        string
		compression byte
		wantStatus  string
	}{
		{"compression selected vulnerable", 1, statusVulnerable},
		{"null compression not vulnerable", 0, statusNotVulnerable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := startFakeServer(t, fakeConfig{crimeCompression: tc.compression, ccsAlert: 10})
			f := crimeProbe(testTarget(port, 2*time.Second))
			if f.ID != "crime" || f.CVE != "CVE-2012-4929" || f.Status != tc.wantStatus {
				t.Errorf("finding = %+v, want crime/%q", f, tc.wantStatus)
			}
		})
	}
}

func TestSecureRenegoProbe(t *testing.T) {
	tests := []struct {
		name          string
		renegoPresent bool
		wantStatus    string
		wantDetail    string
	}{
		{"renegotiation_info present", true, statusNotVulnerable, "renegotiation_info present"},
		{"renegotiation_info absent", false, statusVulnerable, "renegotiation_info not present"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := startFakeServer(t, fakeConfig{renegoPresent: tc.renegoPresent, ccsAlert: 10})
			f := secureRenegoProbe(testTarget(port, 2*time.Second))
			if f.ID != "secure_renego" || f.CVE != "CVE-2009-3555" {
				t.Errorf("finding = %+v, want secure_renego/CVE-2009-3555", f)
			}
			if f.Status != tc.wantStatus || f.Detail != tc.wantDetail {
				t.Errorf("status/detail = %q/%q, want %q/%q", f.Status, f.Detail, tc.wantStatus, tc.wantDetail)
			}
		})
	}
}

func TestDrownProbe(t *testing.T) {
	tests := []struct {
		name       string
		cfg        fakeConfig
		wantStatus string
	}{
		{"SSLv2 reply vulnerable", fakeConfig{drownReply: true}, statusVulnerable},
		{"no reply not vulnerable", fakeConfig{}, statusNotVulnerable},
		{"TLS alert reply not vulnerable", fakeConfig{drownAlert: true}, statusNotVulnerable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := startFakeServer(t, tc.cfg)
			f := drownProbe(testTarget(port, 2*time.Second))
			if f.ID != "drown" || f.CVE != "CVE-2016-0800" || f.Status != tc.wantStatus {
				t.Errorf("finding = %+v, want drown/%q", f, tc.wantStatus)
			}
			if tc.wantStatus == statusVulnerable && f.Detail != "SSLv2 offered" {
				t.Errorf("detail = %q, want %q", f.Detail, "SSLv2 offered")
			}
		})
	}
}

func TestFallbackProbe(t *testing.T) {
	tests := []struct {
		name          string
		maxVersion    string
		fallbackAlert bool
		wantStatus    string
	}{
		{"alert 86 enforces sentinel", "tls12", true, statusNotVulnerable},
		{"server hello accepts downgrade", "tls12", false, statusVulnerable},
		{"alert 86 for tls13 max", "tls13", true, statusNotVulnerable},
		{"server hello for tls11 max", "tls11", false, statusVulnerable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := startFakeServer(t, fakeConfig{fallbackAlert: tc.fallbackAlert, ccsAlert: 10})
			f := FallbackProbe(testTarget(port, 2*time.Second), tc.maxVersion)
			if f.ID != "fallback_scsv" {
				t.Errorf("finding ID = %q, want fallback_scsv (%+v)", f.ID, f)
			}
			if f.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q (detail %q)", f.Status, tc.wantStatus, f.Detail)
			}
			if tc.fallbackAlert && !strings.Contains(f.Detail, "86") {
				t.Errorf("detail = %q, want it to mention alert 86", f.Detail)
			}
		})
	}
}

func TestFallbackProbeNoHigherProtocol(t *testing.T) {
	target := Target{Host: "example.test", IP: "127.0.0.1", Port: "1", Timeout: time.Second}
	for _, maxVersion := range []string{"", "ssl30", "tls10", "bogus"} {
		f := FallbackProbe(target, maxVersion)
		if f.Status != statusNotVulnerable || f.Detail != "no higher protocol to downgrade from" {
			t.Errorf("FallbackProbe(max=%q) = %+v, want not_vulnerable with no-higher-protocol detail", maxVersion, f)
		}
	}
}

var rawFindingIDs = []string{"heartbleed", "ccs", "crime", "drown", "secure_renego"}

func assertRawFindings(t *testing.T, findings []Finding, wantStatus string) {
	t.Helper()
	if len(findings) != len(rawFindingIDs) {
		t.Fatalf("got %d findings, want %d: %+v", len(findings), len(rawFindingIDs), findings)
	}
	for i, id := range rawFindingIDs {
		if findings[i].ID != id {
			t.Errorf("findings[%d].ID = %q, want %q", i, findings[i].ID, id)
		}
		if findings[i].Status != wantStatus {
			t.Errorf("%s status = %q, want %q (detail %q)", id, findings[i].Status, wantStatus, findings[i].Detail)
		}
	}
}

func TestStartRawAllVulnerable(t *testing.T) {
	port := startFakeServer(t, fakeConfig{
		heartbeatReply:   true,
		ccsAlert:         15,
		crimeCompression: 1,
		renegoPresent:    false,
		drownReply:       true,
	})
	findings := StartRaw(testTarget(port, 2*time.Second)).Wait()
	assertRawFindings(t, findings, statusVulnerable)
}

func TestStartRawAllNotVulnerable(t *testing.T) {
	port := startFakeServer(t, fakeConfig{
		heartbeatReply:   false,
		ccsAlert:         10,
		crimeCompression: 0,
		renegoPresent:    true,
		drownReply:       false,
	})
	findings := StartRaw(testTarget(port, 2*time.Second)).Wait()
	assertRawFindings(t, findings, statusNotVulnerable)
}

func TestStartRawSilentServerRespectsTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = io.Copy(io.Discard, conn)
			}(conn)
		}
	}()
	port := tcpPort(listener.Addr())

	start := time.Now()
	findings := StartRaw(testTarget(port, 300*time.Millisecond)).Wait()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("Wait took %v against silent server, want it bounded by the 300ms probe timeout", elapsed)
	}
	if len(findings) != len(rawFindingIDs) {
		t.Fatalf("got %d findings, want %d: %+v", len(findings), len(rawFindingIDs), findings)
	}
	wantByID := map[string]string{
		"heartbleed":    statusNotVulnerable,
		"ccs":           statusNotTested,
		"crime":         statusNotVulnerable,
		"drown":         statusNotVulnerable,
		"secure_renego": statusNotTested,
	}
	for i, id := range rawFindingIDs {
		if findings[i].ID != id {
			t.Errorf("findings[%d].ID = %q, want %q", i, findings[i].ID, id)
		}
		if findings[i].Status != wantByID[id] {
			t.Errorf("%s status = %q, want %q (detail %q)", id, findings[i].Status, wantByID[id], findings[i].Detail)
		}
	}
}

func TestStartRawClosedPortAlwaysReturnsFindings(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := tcpPort(listener.Addr())
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	findings := StartRaw(testTarget(port, time.Second)).Wait()
	if len(findings) != len(rawFindingIDs) {
		t.Fatalf("got %d findings, want %d: %+v", len(findings), len(rawFindingIDs), findings)
	}
	for i, id := range rawFindingIDs {
		if findings[i].ID != id {
			t.Errorf("findings[%d].ID = %q, want %q", i, findings[i].ID, id)
		}
		switch findings[i].Status {
		case statusVulnerable, statusNotVulnerable, statusNotTested:
		default:
			t.Errorf("%s status = %q, want a recognised status", id, findings[i].Status)
		}
	}
}
