package edge

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// hello is the bytes a real Go client sends first, for name.
func hello(t testing.TB, name string) []byte {
	t.Helper()
	c, s := net.Pipe()
	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() //nolint:gosec // only its ClientHello is wanted
	}()
	_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, read, err := readClientHello(s)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.Close()
	return read
}

// The name a client asks for comes out of its ClientHello, lower-cased, and
// every byte read is handed on, so the listener sees the connection whole.
func TestReadClientHello(t *testing.T) {
	for _, name := range []string{"vpn.example.com", "SSTP.Example.com", ""} {
		raw := hello(t, name)
		sni, read, err := readClientHello(bytes.NewReader(append(raw, "after"...)))
		want := name
		if want != "" {
			want = "sstp.example.com"
			if name == "vpn.example.com" {
				want = name
			}
		}
		if err != nil || sni != want || !bytes.Equal(read, raw) {
			t.Errorf("%q: %q, %d of %d bytes, %v", name, sni, len(read), len(raw), err)
		}
	}
	// A ClientHello split across records is still read whole.
	raw := hello(t, "split.example.com")
	body := raw[5:]
	split := append([]byte{22, 3, 1, 0, 10}, body[:10]...)
	rest := body[10:]
	split = append(split, 22, 3, 1, byte(len(rest)>>8), byte(len(rest)))
	split = append(split, rest...)
	if sni, _, err := readClientHello(bytes.NewReader(split)); err != nil || sni != "split.example.com" {
		t.Errorf("split: %q %v", sni, err)
	}
	for _, bad := range [][]byte{
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		{22, 3, 1, 0, 0},
		{22, 3, 1, 0xff, 0xff},
		{23, 3, 3, 0, 1, 0},
	} {
		if _, _, err := readClientHello(bytes.NewReader(bad)); err == nil {
			t.Errorf("% x read as a ClientHello", bad)
		}
	}
}

func FuzzReadClientHello(f *testing.F) {
	f.Add(hello(f, "vpn.example.com"))
	f.Add([]byte{22, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		sni, read, _ := readClientHello(bytes.NewReader(b))
		if len(read) > len(b) || !bytes.Equal(read, b[:len(read)]) {
			t.Fatalf("read %d bytes that aren't the input's", len(read))
		}
		if sni != "" && !validHostname([]byte(sni)) {
			t.Fatalf("a name that isn't one: %q", sni)
		}
	})
}
