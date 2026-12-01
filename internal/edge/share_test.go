package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

func selfSigned(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// A shared port hands each TLS connection, untouched, to the listener whose
// name it asks for, or the port's default; the listener sees the client's own
// address, and still takes connections on its own port.
func TestSharedPortRoutesByName(t *testing.T) {
	s := newShares(slog.Default())
	var shared net.Listener
	s.listen = func(int) (net.Listener, error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		shared = ln
		return ln, err
	}
	t.Cleanup(s.close)
	own := map[string]net.Listener{}
	var ls []edgeconf.Listener
	for _, n := range []string{"a", "b"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		own[n] = ln
		ls = append(ls, edgeconf.Listener{Name: n, Protocol: "anyconnect",
			Options: map[string]string{"port": strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)},
			Share:   &edgeconf.Share{Port: 7000, Names: []string{n + ".example.com"}, Default: n == "a"}})
	}
	if err := s.set(ls); err != nil {
		t.Fatal(err)
	}
	remote := make(chan string, 8)
	for n, ln := range own {
		tl := tls.NewListener(s.hook(ln.Addr().String(), ln), &tls.Config{Certificates: []tls.Certificate{selfSigned(t, n)}})
		t.Cleanup(func() { tl.Close() })
		go func() {
			for {
				c, err := tl.Accept()
				if err != nil {
					return
				}
				remote <- c.RemoteAddr().String()
				go func() { _ = c.(*tls.Conn).Handshake(); time.Sleep(100 * time.Millisecond); c.Close() }()
			}
		}()
	}
	dial := func(addr, name string) string {
		t.Helper()
		c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: name, InsecureSkipVerify: true}) //nolint:gosec // which server answered is what's tested
		if err != nil {
			t.Fatalf("%s %s: %v", addr, name, err)
		}
		defer c.Close()
		if got := <-remote; got != c.LocalAddr().String() {
			t.Errorf("the listener saw %s, not the client's %s", got, c.LocalAddr())
		}
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	for name, want := range map[string]string{"a.example.com": "a", "b.example.com": "b", "B.Example.com": "b", "other.example.com": "a", "": "a"} {
		if got := dial(shared.Addr().String(), name); got != want {
			t.Errorf("%q went to %s, want %s", name, got, want)
		}
	}
	if got := dial(own["b"].Addr().String(), "a.example.com"); got != "b" {
		t.Errorf("b's own port answered as %s", got)
	}

	// Without a default, a name nobody shares is refused.
	ls[0].Share.Default = false
	if err := s.set(ls); err != nil {
		t.Fatal(err)
	}
	if c, err := tls.Dial("tcp", shared.Addr().String(), &tls.Config{ServerName: "other.example.com", InsecureSkipVerify: true}); err == nil { //nolint:gosec // only whether it connects
		c.Close()
		t.Error("a name nobody shares was taken")
	}
	// Plain HTTP on a shared port is closed, not passed on.
	c, err := net.Dial("tcp", shared.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(make([]byte, 1)); n != 0 {
		t.Error("plain HTTP got an answer")
	}
	c.Close()
	select {
	case r := <-remote:
		t.Errorf("a listener was handed %s", r)
	default:
	}
}
