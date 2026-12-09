package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestSitesAPI(t *testing.T) {
	srv, st, _ := authServer(t, Config{IngestToken: "ingest", ReadToken: "read", OperatorToken: "operator", AdminToken: "admin"})
	call1 := func(method, path, body, token string) (int, string) {
		resp, b := do(t, srv, call{method: method, path: path, body: body, token: token})
		return resp.StatusCode, b
	}
	if code, body := call1("POST", "/api/v1/sites", `{"name":"branch","prefixes":["10.7.0.0/16"]}`, "operator"); code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}
	if code, _ := call1("POST", "/api/v1/sites", `{"name":"bad","prefixes":["10.7.0.0"]}`, "operator"); code != http.StatusBadRequest {
		t.Errorf("a prefix without its length: %d", code)
	}
	if code, _ := call1("POST", "/api/v1/sites", `{"name":"two words"}`, "operator"); code != http.StatusBadRequest {
		t.Errorf("a name with a space: %d", code)
	}
	if code, body := call1("PUT", "/api/v1/sites/assign", `{"kind":"sensor","name":"attic","site":"branch"}`, "operator"); code != http.StatusNoContent {
		t.Fatalf("assign: %d %s", code, body)
	}
	if code, _ := call1("PUT", "/api/v1/sites/assign", `{"kind":"sensor","name":"attic","site":"nowhere"}`, "operator"); code != http.StatusNotFound {
		t.Errorf("assign to no site: %d", code)
	}
	// A machine enrolled into a site runs its roles there.
	if code, body := call1("POST", "/api/v1/clients/laptop/enrollment", `{"roles":["agent"],"site":"branch"}`, "admin"); code != 200 {
		t.Fatalf("enroll: %d %s", code, body)
	}
	if code, _ := call1("POST", "/api/v1/clients/desk/enrollment", `{"roles":["agent"],"site":"nowhere"}`, "admin"); code != http.StatusNotFound {
		t.Errorf("enroll into no site: %d", code)
	}
	if site, err := st.ClientSite(t.Context(), "laptop"); err != nil || site != 2 {
		t.Errorf("laptop's site: %d %v", site, err)
	}
	code, body := call1("GET", "/api/v1/sites", "", "read")
	if code != 200 {
		t.Fatalf("list: %d %s", code, body)
	}
	var sites []struct {
		ID       int64    `json:"id"`
		Name     string   `json:"name"`
		Prefixes []string `json:"prefixes"`
	}
	if err := json.Unmarshal([]byte(body), &sites); err != nil || len(sites) != 2 || sites[1].Name != "branch" || sites[1].Prefixes[0] != "10.7.0.0/16" {
		t.Fatalf("sites: %s %v", body, err)
	}
	// A site someone is placed at can't be deleted until they're moved.
	if code, _ := call1("DELETE", "/api/v1/sites/2", "", "operator"); code != http.StatusBadRequest {
		t.Errorf("deleting a site in use: %d", code)
	}
	for _, m := range []struct{ kind, name string }{{"sensor", "attic"}, {"client", "laptop"}} {
		if err := st.AssignSite(t.Context(), m.kind, m.name, 0); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := call1("DELETE", "/api/v1/sites/2", "", "operator"); code != http.StatusNoContent {
		t.Errorf("deleting an empty site: %d", code)
	}
	if code, _ := call1("DELETE", "/api/v1/sites/1", "", "operator"); code != http.StatusBadRequest {
		t.Errorf("deleting the default: %d", code)
	}
}
