package vuln

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	recordChangeCipherSpec = 0x14
	recordAlert            = 0x15
	recordHandshake        = 0x16
	recordHeartbeat        = 0x18

	handshakeClientHello     = 1
	handshakeServerHello     = 2
	handshakeServerHelloDone = 14

	extensionServerName        = 0x0000
	extensionSupportedGroups   = 0x000a
	extensionECPointFormats    = 0x000b
	extensionSignatureAlgos    = 0x000d
	extensionHeartbeat         = 0x000f
	extensionRenegotiationInfo = 0xff01

	cipherFallbackSCSV = 0x5600
)

// defaultCipherSuites is the cipher list offered by the raw probes.
var defaultCipherSuites = []uint16{
	0xc02f, 0xc02b, 0xc030, 0xc02c, 0xc013, 0xc009,
	0x009c, 0x009d, 0x002f, 0x0035, 0x000a,
}

type helloOptions struct {
	version      uint16
	serverName   string
	ciphers      []uint16
	compressions []byte
	fallbackSCSV bool
	heartbeat    bool
}

func appendExtension(ext *bytes.Buffer, typ uint16, data []byte) {
	_ = binary.Write(ext, binary.BigEndian, typ)
	_ = binary.Write(ext, binary.BigEndian, uint16(len(data)))
	ext.Write(data)
}

// buildClientHello builds a single TLS record holding a ClientHello.
func buildClientHello(o helloOptions) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, o.version)
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body.Write(random)
	body.WriteByte(0) // session id length

	ciphers := o.ciphers
	if len(ciphers) == 0 {
		ciphers = defaultCipherSuites
	}
	if o.fallbackSCSV {
		ciphers = append(append([]uint16(nil), ciphers...), cipherFallbackSCSV)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		_ = binary.Write(&body, binary.BigEndian, c)
	}

	compressions := o.compressions
	if len(compressions) == 0 {
		compressions = []byte{0}
	}
	body.WriteByte(byte(len(compressions)))
	body.Write(compressions)

	var ext bytes.Buffer
	if o.serverName != "" {
		var sni bytes.Buffer
		_ = binary.Write(&sni, binary.BigEndian, uint16(len(o.serverName)+3))
		sni.WriteByte(0) // host_name
		_ = binary.Write(&sni, binary.BigEndian, uint16(len(o.serverName)))
		sni.WriteString(o.serverName)
		appendExtension(&ext, extensionServerName, sni.Bytes())
	}
	if o.heartbeat {
		appendExtension(&ext, extensionHeartbeat, []byte{1}) // peer_allowed_to_send
	}
	// supported_groups: x25519, secp256r1, secp384r1
	var groups bytes.Buffer
	_ = binary.Write(&groups, binary.BigEndian, uint16(6))
	for _, g := range []uint16{29, 23, 24} {
		_ = binary.Write(&groups, binary.BigEndian, g)
	}
	appendExtension(&ext, extensionSupportedGroups, groups.Bytes())
	// ec_point_formats: uncompressed
	appendExtension(&ext, extensionECPointFormats, []byte{1, 0})
	// signature_algorithms
	sigalgs := []uint16{0x0403, 0x0401, 0x0804, 0x0503, 0x0805, 0x0201, 0x0203}
	var sig bytes.Buffer
	_ = binary.Write(&sig, binary.BigEndian, uint16(len(sigalgs)*2))
	for _, sa := range sigalgs {
		_ = binary.Write(&sig, binary.BigEndian, sa)
	}
	appendExtension(&ext, extensionSignatureAlgos, sig.Bytes())
	// renegotiation_info, empty
	appendExtension(&ext, extensionRenegotiationInfo, []byte{0})

	if ext.Len() > 0 {
		_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
		body.Write(ext.Bytes())
	}

	var hs bytes.Buffer
	hs.WriteByte(handshakeClientHello)
	hs.Write([]byte{byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(recordHandshake)
	_ = binary.Write(&rec, binary.BigEndian, uint16(0x0301))
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func readRecord(conn net.Conn) (byte, []byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	payload := make([]byte, n)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

type alertError struct {
	description int
}

func (e *alertError) Error() string {
	return fmt.Sprintf("tls alert %d (0x%02x)", e.description, e.description)
}

type serverHello struct {
	version        uint16
	cipher         uint16
	compression    byte
	hasCompression bool
	extensions     map[uint16][]byte
}

// parseServerHello parses a ServerHello handshake body. Truncated
// extensions are ignored rather than failing the whole parse.
func parseServerHello(msg []byte) *serverHello {
	// version(2) random(32) session_id_len(1)
	if len(msg) < 35 {
		return nil
	}
	hello := &serverHello{
		version:    binary.BigEndian.Uint16(msg[0:2]),
		extensions: make(map[uint16][]byte),
	}
	sidLen := int(msg[34])
	off := 35 + sidLen
	if off+3 > len(msg) {
		return nil
	}
	hello.cipher = binary.BigEndian.Uint16(msg[off : off+2])
	hello.compression = msg[off+2]
	hello.hasCompression = true
	off += 3
	if off+2 > len(msg) {
		return hello
	}
	extLen := int(binary.BigEndian.Uint16(msg[off : off+2]))
	off += 2
	end := off + extLen
	if end > len(msg) {
		end = len(msg)
	}
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		l := int(binary.BigEndian.Uint16(msg[off+2 : off+4]))
		off += 4
		if off+l > end {
			break
		}
		hello.extensions[typ] = append([]byte(nil), msg[off:off+l]...)
		off += l
	}
	return hello
}

type flightResult struct {
	handshakeTypes []byte
	serverHello    *serverHello
	err            error
}

// readFlight reads handshake records until ServerHelloDone, reassembling
// handshake messages that span record boundaries.
func readFlight(conn net.Conn) flightResult {
	var result flightResult
	var pending []byte
	for {
		typ, payload, err := readRecord(conn)
		if err != nil {
			result.err = err
			return result
		}
		if typ == recordAlert {
			if len(payload) >= 2 {
				result.err = &alertError{description: int(payload[1])}
			} else {
				result.err = fmt.Errorf("short alert record")
			}
			return result
		}
		if typ != recordHandshake {
			result.err = fmt.Errorf("unexpected record type 0x%02x", typ)
			return result
		}
		pending = append(pending, payload...)
		for len(pending) >= 4 {
			ht := pending[0]
			l := int(pending[1])<<16 | int(pending[2])<<8 | int(pending[3])
			if len(pending) < 4+l {
				break
			}
			if ht == handshakeServerHello && result.serverHello == nil {
				result.serverHello = parseServerHello(pending[4 : 4+l])
			}
			result.handshakeTypes = append(result.handshakeTypes, ht)
			pending = pending[4+l:]
		}
		for _, ht := range result.handshakeTypes {
			if ht == handshakeServerHelloDone {
				return result
			}
		}
	}
}
