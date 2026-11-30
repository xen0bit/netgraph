package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// When a role stops, the client remembers why, in the role's last line on
// stderr, bounded and printable, and counts it.
func TestARoleSaysWhyItStopped(t *testing.T) {
	var out bytes.Buffer
	tail := &lineTail{w: &out}
	_, _ = tail.Write([]byte("starting\nerror: can't open br-lan\x1b[0m\n\n"))
	if out.String() != "starting\nerror: can't open br-lan\x1b[0m\n\n" {
		t.Fatal("stderr wasn't passed through")
	}
	s := &supervisor{}
	s.exited(&proc{role: "sensor", tail: tail}, errors.New("exit status 1"))
	s.exited(&proc{role: "sensor", tail: &lineTail{w: &out}}, nil)
	st := s.roleStatus()["sensor"]
	if st.Restarts != 2 || st.LastExit != "exited" || st.LastExitAt == 0 {
		t.Fatalf("status %+v", st)
	}
	s.exited(&proc{role: "agent", tail: tail}, errors.New("exit status 1"))
	if got := s.roleStatus()["agent"].LastExit; got != "exit status 1: error: can't open br-lan [0m" {
		t.Errorf("last exit %q", got)
	}
	if got := exitText(strings.Repeat("é", 500)); len(got) > 256 {
		t.Errorf("unbounded: %d bytes", len(got))
	}
}
