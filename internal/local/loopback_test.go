package local

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestLoopbackServesLongRequests(t *testing.T) {
	loop := NewLoopback()
	release := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wait" {
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	})}
	go func() { _ = srv.Serve(loop) }()
	defer srv.Close()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: loop.Dial}}

	waited := make(chan string, 1)
	go func() {
		resp, err := c.Get(BaseURL + "/wait")
		if err != nil {
			waited <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		waited <- string(b)
	}()
	// Another request is answered while the first is held open.
	resp, err := c.Get(BaseURL + "/now")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ok /now" {
		t.Errorf("got %q", b)
	}
	close(release)
	if got := <-waited; got != "ok /wait" {
		t.Errorf("long request: %q", got)
	}

	loop.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := loop.Dial(ctx, "tcp", "x"); err == nil {
		t.Error("dialled a closed loopback")
	}
}
