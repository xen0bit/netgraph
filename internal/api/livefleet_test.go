package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The live feed says when a machine checks in, apart from traffic, so the
// Fleet pages update as machines report without polling. If this fails, a
// person who just ran an installer waits for a page to refresh by itself.
func TestTheLiveFeedSaysWhenTheFleetChanges(t *testing.T) {
	srv, _, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", AdminToken: "admin"})
	_, body := do(t, srv, call{method: "POST", path: "/api/v1/clients/box/enrollment", body: `{"roles": ["agent"]}`, token: "admin"})
	var issued struct{ Token string }
	_ = json.Unmarshal([]byte(body), &issued)
	_, body = do(t, srv, call{method: "POST", path: "/api/v1/client/enroll", body: `{"client": "box", "token": "` + issued.Token + `"}`})
	var cred struct{ Credential string }
	_ = json.Unmarshal([]byte(body), &cred)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/live", nil)
	req.Header.Set("Authorization", "Bearer read")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, _ := br.ReadString('\n'); !strings.HasPrefix(line, ": netgraph live") {
		t.Fatalf("preamble %q", line)
	}
	do(t, srv, call{method: "POST", path: "/api/v1/client/manifest", body: `{"allowed":["agent"]}`, token: cred.Credential})
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("no fleet event: %v", err)
		}
		if line == "event: fleet\n" {
			data, _ := br.ReadString('\n')
			if !strings.Contains(data, `"type":"client"`) || !strings.Contains(data, `"label":"box"`) {
				t.Errorf("fleet event: %s", data)
			}
			return
		}
		if line == "event: ingest\n" {
			t.Error("a client's report came as ingest")
		}
	}
}
