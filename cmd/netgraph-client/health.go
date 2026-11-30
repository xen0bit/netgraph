package main

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xen0bit/netgraph/internal/clientproto"
)

// lineTail passes a role's stderr through and keeps its last line, so that
// when the role stops the server hears why in its own words.
type lineTail struct {
	w    io.Writer
	mu   sync.Mutex
	cur  []byte
	last string
}

func (t *lineTail) Write(p []byte) (int, error) {
	t.mu.Lock()
	for _, c := range p {
		if c == '\n' {
			if l := strings.TrimSpace(string(t.cur)); l != "" {
				t.last = l
			}
			t.cur = t.cur[:0]
			continue
		}
		if len(t.cur) < 1024 {
			t.cur = append(t.cur, c)
		}
	}
	t.mu.Unlock()
	return t.w.Write(p)
}

func (t *lineTail) line() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l := strings.TrimSpace(string(t.cur)); l != "" {
		return l
	}
	return t.last
}

// roleHealth is what the client remembers of a role across its restarts.
type roleHealth struct {
	restarts   int
	lastExit   string
	lastExitAt time.Time
}

// exited records why a role stopped.
func (s *supervisor) exited(p *proc, err error) {
	if s.health == nil {
		s.health = map[string]*roleHealth{}
	}
	h := s.health[p.role]
	if h == nil {
		h = &roleHealth{}
		s.health[p.role] = h
	}
	why := "exited"
	if err != nil {
		why = err.Error()
	}
	if p.tail != nil {
		if l := p.tail.line(); l != "" {
			why += ": " + l
		}
	}
	h.restarts++
	h.lastExit, h.lastExitAt = exitText(why), time.Now()
}

// roleStatus is the report's view of the roles.
func (s *supervisor) roleStatus() map[string]clientproto.RoleStatus {
	out := map[string]clientproto.RoleStatus{}
	for r, p := range s.procs {
		st := out[r]
		st.Version = p.version
		if !p.started.IsZero() {
			st.Since = p.started.UnixMilli()
		}
		out[r] = st
	}
	for r, h := range s.health {
		st := out[r]
		st.Restarts, st.LastExit = h.restarts, h.lastExit
		if !h.lastExitAt.IsZero() {
			st.LastExitAt = h.lastExitAt.UnixMilli()
		}
		out[r] = st
	}
	return out
}

// exitText is a role's words made safe to report: printable, one line, and
// at most clientproto.MaxExitText bytes.
func exitText(s string) string {
	var b bytes.Buffer
	for _, r := range s {
		if !unicode.IsPrint(r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > clientproto.MaxExitText {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
