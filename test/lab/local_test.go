//go:build lab

package lab

import (
	"bytes"
	"context"
	"net/http"
	"os/exec"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/apiclient"
	"github.com/xen0bit/netgraph/internal/model"
)

// TestServerCapturesItself runs the netgraph-full image with only NET_RAW, as
// docs/local.md says, turns its own sensor on from the API as a person does
// from Fleet, and sees the connections made to it captured and attributed to
// its own machine. With no capability, the role can't be turned on.
func TestServerCapturesItself(t *testing.T) {
	if out, err := exec.Command("docker", "build", "-q", "-f", "../../deploy/Dockerfile", "--target", "full", "-t", "netgraph-full:lab", "../..").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(name, port string, caps ...string) {
		t.Helper()
		_ = exec.Command("docker", "rm", "-f", name).Run()
		args := []string{"run", "-d", "--name", name, "--cap-drop", "ALL", "-p", "127.0.0.1:" + port + ":8443",
			"-e", "NETGRAPH_TOKEN=local-ingest", "-e", "NETGRAPH_READ_TOKEN=local-read"}
		for _, c := range caps {
			args = append(args, "--cap-add", c)
		}
		args = append(args, "netgraph-full:lab", "serve", "-db", "/data/ng.db", "-listen", ":8443", "-local-name", "self")
		if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
			t.Fatalf("run %s: %v\n%s", name, err, out)
		}
		t.Cleanup(func() {
			if t.Failed() {
				out, _ := exec.Command("docker", "logs", "--tail", "40", name).CombinedOutput()
				t.Logf("--- %s\n%s", name, out)
			}
			_ = exec.Command("docker", "rm", "-f", name).Run()
		})
	}
	run("netgraph-local-raw", "18446", "NET_RAW")
	run("netgraph-local-none", "18447")

	setRoles := func(port, roles string) int {
		req, _ := http.NewRequest("PUT", "http://127.0.0.1:"+port+"/api/v1/clients/self", bytes.NewReader([]byte(`{"roles":`+roles+`}`)))
		req.Header.Set("Authorization", "Bearer local-read")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, port := range []string{"18446", "18447"} {
		waitFor(t, "the server on "+port, time.Minute, func() bool {
			resp, err := http.Get("http://127.0.0.1:" + port + "/healthz")
			if err == nil {
				resp.Body.Close()
			}
			return err == nil && resp.StatusCode == 200
		})
	}
	if code := setRoles("18447", `["sensor"]`); code != http.StatusBadRequest {
		t.Errorf("turned the sensor on with no capability: %d", code)
	}
	if code := setRoles("18446", `["sensor"]`); code != http.StatusNoContent {
		t.Fatalf("turning the sensor on: %d", code)
	}
	c := apiclient.NewClient("http://127.0.0.1:18446", "local-read")
	ctx := context.Background()
	waitFor(t, "its own sensor to report", time.Minute, func() bool {
		s, err := c.Sensors(ctx)
		if err != nil {
			return false
		}
		for _, x := range s {
			if x.Name == "self" {
				return true
			}
		}
		return false
	})
	// Asking it questions is traffic to it, on its own interface.
	waitFor(t, "connections to it, captured", 90*time.Second, func() bool {
		fl, err := c.Flows(ctx, model.Filter{From: time.Now().Add(-10 * time.Minute), To: time.Now().Add(time.Minute), Port: 8443})
		return err == nil && len(fl) > 0
	})
}
