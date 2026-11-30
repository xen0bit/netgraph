package edge

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

// shares runs the ports TLS listeners share (edgeconf.Share). Each listener
// still binds its own port; the hook (client.SetListenHook) adds to that
// listener the connections routed to it from a shared port, so the server
// sees each with its real remote address, as if it had come to its own.
type shares struct {
	log *slog.Logger
	// listen binds a shared port; net.Listen in production.
	listen func(port int) (net.Listener, error)

	waiting chan struct{} // a slot per connection reading its ClientHello

	mu      sync.Mutex
	ports   map[int]net.Listener // the shared ports bound
	routes  map[int]portRoutes   // what each routes where
	ownPort map[string]int       // a shared listener's name -> its own port
	feeds   map[int]*feed        // a TLS listener's own port -> its listener
}

type portRoutes struct {
	names    map[string]string // server name -> listener
	fallback string
}

// helloWait is how long a connection on a shared port has to send its
// ClientHello, and maxWaiting how many may be waiting to at once: past that,
// a new one is closed, so a slow sender can't hold the port.
const (
	helloWait  = 10 * time.Second
	maxWaiting = 256
)

func newShares(log *slog.Logger) *shares {
	return &shares{
		log:     log,
		waiting: make(chan struct{}, maxWaiting),
		listen:  func(port int) (net.Listener, error) { return net.Listen("tcp", ":"+strconv.Itoa(port)) },
		ports:   map[int]net.Listener{}, routes: map[int]portRoutes{}, ownPort: map[string]int{}, feeds: map[int]*feed{},
	}
}

// set makes the shared ports what listeners say, binding new ones and closing
// ones no listener shares any more. It runs before the listeners do.
func (s *shares) set(listeners []edgeconf.Listener) error {
	routes := map[int]portRoutes{}
	own := map[string]int{}
	for _, l := range listeners {
		if l.Share == nil {
			continue
		}
		r, ok := routes[l.Share.Port]
		if !ok {
			r = portRoutes{names: map[string]string{}}
		}
		for _, n := range l.Share.Names {
			r.names[n] = l.Name
		}
		if l.Share.Default {
			r.fallback = l.Name
		}
		routes[l.Share.Port] = r
		if p, err := strconv.Atoi(l.Options["port"]); err == nil {
			own[l.Name] = p
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes, s.ownPort = routes, own
	var errs []error
	for port, ln := range s.ports {
		if _, keep := routes[port]; !keep {
			_ = ln.Close()
			delete(s.ports, port)
		}
	}
	for port := range routes {
		if s.ports[port] != nil {
			continue
		}
		ln, err := s.listen(port)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.ports[port] = ln
		go s.serve(port, ln)
	}
	return errors.Join(errs...)
}

// close closes every shared port.
func (s *shares) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for port, ln := range s.ports {
		_ = ln.Close()
		delete(s.ports, port)
	}
}

// hook is the client.ListenHook: every TLS listener gets a feed, by its own
// port, so a share added later reaches it without restarting it.
func (s *shares) hook(addr string, ln net.Listener) net.Listener {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return ln
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		return ln
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f := newFeed(ln, func(f *feed) {
		s.mu.Lock()
		if s.feeds[port] == f {
			delete(s.feeds, port)
		}
		s.mu.Unlock()
	})
	s.feeds[port] = f
	return f
}

func (s *shares) serve(port int, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case s.waiting <- struct{}{}:
			go func() {
				s.route(port, c)
			}()
		default:
			_ = c.Close()
		}
	}
}

// route reads a connection's ClientHello and hands it, with what was read,
// to the listener it names, or the port's default.
func (s *shares) route(port int, c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(helloWait))
	name, read, err := readClientHello(c)
	_ = c.SetReadDeadline(time.Time{})
	<-s.waiting
	if err != nil {
		_ = c.Close()
		return
	}
	s.mu.Lock()
	r := s.routes[port]
	to, ok := r.names[name]
	if !ok {
		to = r.fallback
	}
	var f *feed
	if p, ok := s.ownPort[to]; ok {
		f = s.feeds[p]
	}
	s.mu.Unlock()
	if f == nil || !f.push(&replayConn{Conn: c, r: bytes.NewReader(read)}) {
		_ = c.Close()
	}
}

// feed is a listener's own net.Listener, with connections from a shared port
// added to what it accepts.
type feed struct {
	net.Listener
	conns  chan net.Conn
	done   chan struct{}
	once   sync.Once
	closed func(*feed)
}

func newFeed(ln net.Listener, closed func(*feed)) *feed {
	f := &feed{Listener: ln, conns: make(chan net.Conn), done: make(chan struct{}), closed: closed}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				_ = f.Close()
				return
			}
			if !f.push(c) {
				_ = c.Close()
				return
			}
		}
	}()
	return f
}

// push hands c to Accept, unless the listener has closed.
func (f *feed) push(c net.Conn) bool {
	select {
	case f.conns <- c:
		return true
	case <-f.done:
		return false
	}
}

func (f *feed) Accept() (net.Conn, error) {
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.done:
		return nil, net.ErrClosed
	}
}

func (f *feed) Close() error {
	var err error
	f.once.Do(func() {
		close(f.done)
		err = f.Listener.Close()
		f.closed(f)
	})
	return err
}

// replayConn reads what readClientHello took before the connection's own
// bytes, so the listener's TLS sees the connection from its start.
type replayConn struct {
	net.Conn
	r *bytes.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	if c.r.Len() > 0 {
		return c.r.Read(p)
	}
	return c.Conn.Read(p)
}
