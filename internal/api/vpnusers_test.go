package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

// Users are kept once, at the server, as bcrypt verifiers, and reach an edge
// only inside the configuration it signs: a listener's users_from becomes a
// users file of the selected users' verifiers, and group:NAME in an access
// rule becomes the group's members. Changing a user re-signs the edges that
// refer to users; a disabled user drops out; a protocol that needs the
// password itself (MS-CHAPv2) can't take users from here. If this fails, a
// password is kept where it shouldn't be, or a change to a user doesn't
// reach the edges that let them in.
func TestVPNUsersAreSignedIntoTheEdgesThatReferToThem(t *testing.T) {
	srv, pubText := edgeServer(t, true)
	pub, _ := edgeconf.ParsePublicKey(pubText)
	u := srv.URL
	ok := func(c edgeCall) []byte {
		t.Helper()
		code, body := c.do(t, u)
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", c.method, c.path, code, body)
		}
		return body
	}
	fetch := func(cred string) edgeconf.Bundle {
		t.Helper()
		var s edgeconf.Signed
		_ = json.Unmarshal(ok(edgeCall{"GET", "/api/v1/edge/config", cred, "branch-1", nil}), &s)
		b, err := edgeconf.Open(pub, s, "branch-1")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	if code, _ := (edgeCall{"PUT", "/api/v1/vpn/users/carol", "rd-tok", "", map[string]any{"password": "correct horse", "groups": []string{"remote"}}}).do(t, u); code != http.StatusForbidden {
		t.Fatalf("a viewer made a user: %d", code)
	}
	ok(edgeCall{"PUT", "/api/v1/vpn/users/carol", "adm-tok", "", map[string]any{"password": "correct horse", "groups": []string{"remote"}}})
	if code, _ := (edgeCall{"PUT", "/api/v1/vpn/users/dave", "adm-tok", "", map[string]any{"groups": []string{"remote"}}}).do(t, u); code != http.StatusBadRequest {
		t.Fatalf("a new user without a password: %d", code)
	}
	list := ok(edgeCall{"GET", "/api/v1/vpn/users", "rd-tok", "", nil})
	if !bytes.Contains(list, []byte(`"carol"`)) || bytes.Contains(list, []byte("$2")) || bytes.Contains(list, []byte("horse")) {
		t.Fatalf("the user list: %s", list)
	}

	var issued struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edges/branch-1/enrollment", "adm-tok", "", nil}), &issued)
	var cred struct{ Credential string }
	_ = json.Unmarshal(ok(edgeCall{"POST", "/api/v1/edge/enroll", "", "", map[string]string{"edge": "branch-1", "token": issued.Token}}), &cred)

	ssl := map[string]any{"name": "ssl", "protocol": "anyconnect", "users_from": []string{"group:remote"},
		"access": map[string]any{"default": "deny", "rules": []map[string]any{
			{"action": "allow", "users": []string{"group:remote"}, "to": []string{"10.0.0.0/8"}},
			{"action": "deny", "users": []string{"group:contractors"}, "to": []string{"10.0.0.5/32"}},
		}}}
	if code, body := (edgeCall{"PUT", "/api/v1/edges/branch-1/config", "adm-tok", "", map[string]any{"listeners": []any{ssl}}}).do(t, u); code != http.StatusBadRequest || !strings.Contains(string(body), "contractors") {
		t.Fatalf("a group nobody is in: %d %s", code, body)
	}
	ssl["access"].(map[string]any)["rules"] = ssl["access"].(map[string]any)["rules"].([]map[string]any)[:1]
	sstp := map[string]any{"name": "sstp", "protocol": "sstp", "users_from": []string{"carol"}}
	if code, body := (edgeCall{"PUT", "/api/v1/edges/branch-1/config", "adm-tok", "", map[string]any{"listeners": []any{ssl, sstp}}}).do(t, u); code != http.StatusBadRequest || !strings.Contains(string(body), "password itself") {
		t.Fatalf("users from the server on MS-CHAPv2: %d %s", code, body)
	}
	ok(edgeCall{"PUT", "/api/v1/edges/branch-1/config", "adm-tok", "", map[string]any{"listeners": []any{ssl}}})

	b := fetch(cred.Credential)
	file := b.Listeners[0].Files["users-file"]
	name, verifier, _ := strings.Cut(strings.TrimSpace(file), ":")
	if name != "carol" || bcrypt.CompareHashAndPassword([]byte(verifier), []byte("correct horse")) != nil {
		t.Fatalf("the users file: %q", file)
	}
	if r := b.Listeners[0].Access.Rules; len(r) != 1 || strings.Join(r[0].Users, ",") != "carol" {
		t.Fatalf("the access rule's users: %+v", r)
	}
	draft := ok(edgeCall{"GET", "/api/v1/edges/branch-1/config", "adm-tok", "", nil})
	if !bytes.Contains(draft, []byte(`"users_from":["group:remote"]`)) || bytes.Contains(draft, []byte("$2")) {
		t.Errorf("the configuration as written: %s", draft)
	}

	// dave joins: the edge gets a new version with him in it.
	if body := ok(edgeCall{"PUT", "/api/v1/vpn/users/dave", "adm-tok", "", map[string]any{"password": "battery staple", "groups": []string{"remote"}}}); !bytes.Contains(body, []byte(`"resigned":["branch-1"]`)) {
		t.Fatalf("adding dave: %s", body)
	}
	if b := fetch(cred.Credential); b.Version != 2 || !strings.Contains(b.Listeners[0].Files["users-file"], "dave:") || strings.Join(b.Listeners[0].Access.Rules[0].Users, ",") != "carol,dave" {
		t.Fatalf("after dave joined: version %d, %q, %+v", b.Version, b.Listeners[0].Files["users-file"], b.Listeners[0].Access.Rules)
	}
	// carol is disabled, keeping her password: she drops out.
	ok(edgeCall{"PUT", "/api/v1/vpn/users/carol", "adm-tok", "", map[string]any{"groups": []string{"remote"}, "disabled": true}})
	if b := fetch(cred.Credential); strings.Contains(b.Listeners[0].Files["users-file"], "carol:") || strings.Join(b.Listeners[0].Access.Rules[0].Users, ",") != "dave" {
		t.Fatalf("after carol was disabled: %q, %+v", b.Listeners[0].Files["users-file"], b.Listeners[0].Access.Rules)
	}
	// Everyone gone: the users file is empty and the rule naming nobody goes.
	ok(edgeCall{"DELETE", "/api/v1/vpn/users/dave", "adm-tok", "", nil})
	ok(edgeCall{"DELETE", "/api/v1/vpn/users/carol", "adm-tok", "", nil})
	if b := fetch(cred.Credential); b.Listeners[0].Files["users-file"] != "" || len(b.Listeners[0].Access.Rules) != 0 || b.Listeners[0].Access.Default != "deny" {
		t.Fatalf("after everyone left: %+v", b.Listeners[0])
	}
}
