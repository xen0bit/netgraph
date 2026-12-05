package local

import (
	"context"
	"net"
	"sync"
)

// Loopback is an in-memory listener: the server serves its own handler on it,
// and the roles it runs in-process dial it. There is no port to reach and no
// TLS to skip; a request over it is checked as one from the network is, by
// the credential it carries.
type Loopback struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

// NewLoopback returns an open Loopback.
func NewLoopback() *Loopback {
	return &Loopback{conns: make(chan net.Conn), done: make(chan struct{})}
}

// Accept waits for the next connection a role dials.
func (l *Loopback) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept and Dial.
func (l *Loopback) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr names the listener; it is no address on any network.
func (l *Loopback) Addr() net.Addr { return pipeAddr{} }

// Dial connects to the server, whatever address is asked for.
func (l *Loopback) Dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-ctx.Done():
		client.Close()
		server.Close()
		return nil, ctx.Err()
	case <-l.done:
		client.Close()
		server.Close()
		return nil, net.ErrClosed
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "local" }
