package edge

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

// The shared port routes a TLS connection by the name its ClientHello asks
// for (SNI), before any TLS is done: the listener it goes to terminates TLS
// itself, with its own certificate. What is read here is bytes off the
// network from someone who has proved nothing, so it is bounded and parsed
// without trusting a length.

// maxHello bounds the handshake bytes read for a ClientHello. A post-quantum
// key share makes one a couple of kilobytes; 16 KiB is one full record.
const maxHello = 16 << 10

var errNotTLS = errors.New("edge: not a TLS ClientHello")

// readClientHello reads TLS records from r until it holds the whole
// ClientHello, and returns the server name it asks for ("" when none, or an
// IP address, which SNI doesn't carry) and every byte it read, which the
// listener the connection goes to must see as if nothing had.
func readClientHello(r io.Reader) (sni string, read []byte, err error) {
	var hs []byte // the handshake message, across records
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "", read, err
		}
		read = append(read, hdr[:]...)
		if hdr[0] != 22 || hdr[1] != 3 { // handshake, TLS 1.x
			return "", read, errNotTLS
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n == 0 || len(hs)+n > maxHello {
			return "", read, errNotTLS
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			return "", read, err
		}
		read = append(read, body...)
		hs = append(hs, body...)
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 1 { // ClientHello
			return "", read, errNotTLS
		}
		need := 4 + (int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3]))
		if need > maxHello {
			return "", read, errNotTLS
		}
		if len(hs) >= need {
			return serverName(hs[4:need]), read, nil
		}
	}
}

// serverName finds the host_name in a ClientHello body's server_name
// extension, lower-cased, or "".
func serverName(b []byte) string {
	// version (2), random (32)
	if len(b) < 34 {
		return ""
	}
	b = b[34:]
	skip := func(lenBytes int) bool {
		if len(b) < lenBytes {
			return false
		}
		n := 0
		for i := range lenBytes {
			n = n<<8 | int(b[i])
		}
		if len(b) < lenBytes+n {
			return false
		}
		b = b[lenBytes+n:]
		return true
	}
	// session id, cipher suites, compression methods
	if !skip(1) || !skip(2) || !skip(1) {
		return ""
	}
	if len(b) < 2 {
		return ""
	}
	ext := b[2:]
	if n := int(binary.BigEndian.Uint16(b)); n < len(ext) {
		ext = ext[:n]
	}
	for len(ext) >= 4 {
		typ, n := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		if len(ext) < 4+n {
			return ""
		}
		data := ext[4 : 4+n]
		ext = ext[4+n:]
		if typ != 0 { // server_name
			continue
		}
		if len(data) < 2 {
			return ""
		}
		list := data[2:]
		if l := int(binary.BigEndian.Uint16(data)); l < len(list) {
			list = list[:l]
		}
		for len(list) >= 3 {
			kind, l := list[0], int(binary.BigEndian.Uint16(list[1:]))
			if len(list) < 3+l {
				return ""
			}
			name := list[3 : 3+l]
			list = list[3+l:]
			if kind == 0 && validHostname(name) {
				return strings.ToLower(string(name))
			}
		}
		return ""
	}
	return ""
}

// validHostname is a DNS name's alphabet, bounded.
func validHostname(b []byte) bool {
	if len(b) == 0 || len(b) > 253 {
		return false
	}
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}
