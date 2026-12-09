package store

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/agent"
	"github.com/xen0bit/netgraph/internal/testutil"
	"github.com/xen0bit/netgraph/internal/wire"
)

func openSites(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "ng.db"), Config{Now: func() time.Time { return testutil.Base.Add(time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func siteIDs(t *testing.T, st *Store) map[string]int64 {
	t.Helper()
	all, err := st.Sites(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, s := range all {
		out[s.Name] = s.ID
	}
	return out
}

func sensorSite(t *testing.T, st *Store, name string) (site, hint string) {
	t.Helper()
	ss, err := st.Sensors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.Name == name {
			return s.Site, s.SiteHint
		}
	}
	t.Fatalf("no sensor %s", name)
	return "", ""
}

func hello(st *Store, name, site string) error {
	_, err := st.Ingest(context.Background(), name, "boot", []wire.Event{{Seq: 1, Type: wire.TypeHello, TS: testutil.Base,
		Hello: &wire.Hello{Name: name, Version: "test", Site: site}}})
	return err
}

func TestSitesCRUD(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	all, err := st.Sites(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ID != DefaultSite || all[0].Name != "default" {
		t.Fatalf("a new database has only the default site: %+v", all)
	}
	id, err := st.PutSite(ctx, Site{Name: "branch", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.7/24")}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.SiteByName(ctx, "branch")
	if err != nil || b.ID != id || len(b.Prefixes) != 1 || b.Prefixes[0].String() != "192.168.1.0/24" {
		t.Fatalf("prefixes are stored masked: %+v %v", b, err)
	}
	if _, err := st.PutSite(ctx, Site{Name: "branch"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a second site of one name: %v", err)
	}
	for _, bad := range []string{"", "two words", "quote\"", string(make([]byte, 65))} {
		if _, err := st.PutSite(ctx, Site{Name: bad}); !errors.Is(err, ErrInvalid) {
			t.Errorf("name %q: %v", bad, err)
		}
	}
	if _, err := st.PutSite(ctx, Site{ID: id, Name: "office"}); err != nil {
		t.Fatal(err)
	}
	if got := siteIDs(t, st); got["office"] != id || got["branch"] != 0 {
		t.Errorf("rename keeps the id: %v", got)
	}
	if err := st.DeleteSite(ctx, DefaultSite); !errors.Is(err, ErrInvalid) {
		t.Errorf("the default can't be deleted: %v", err)
	}
	if err := st.DeleteSite(ctx, id); err != nil {
		t.Fatal(err)
	}
	// Ids are never reused: rows outside the default carry them.
	id2, err := st.PutSite(ctx, Site{Name: "branch"})
	if err != nil || id2 == id {
		t.Errorf("new id %d after deleting %d: %v", id2, id, err)
	}
}

func TestSiteHintAndAssignment(t *testing.T) {
	ctx := context.Background()
	st := openSites(t)
	branch, err := st.PutSite(ctx, Site{Name: "branch"})
	if err != nil {
		t.Fatal(err)
	}
	office, err := st.PutSite(ctx, Site{Name: "office"})
	if err != nil {
		t.Fatal(err)
	}

	// A suggestion naming a site that exists places it there.
	if err := hello(st, "r1", "branch"); err != nil {
		t.Fatal(err)
	}
	if site, hint := sensorSite(t, st, "r1"); site != "branch" || hint != "" {
		t.Errorf("r1 at %q (hint %q)", site, hint)
	}
	// One naming no site is only shown: a sensor never creates a site.
	if err := hello(st, "r2", "nowhere"); err != nil {
		t.Fatal(err)
	}
	if site, hint := sensorSite(t, st, "r2"); site != "default" || hint != "nowhere" {
		t.Errorf("r2 at %q (hint %q)", site, hint)
	}
	if len(siteIDs(t, st)) != 3 {
		t.Error("a suggestion made a site")
	}
	// Creating the site it named moves it there.
	if _, err := st.PutSite(ctx, Site{Name: "nowhere"}); err != nil {
		t.Fatal(err)
	}
	if site, _ := sensorSite(t, st, "r2"); site != "nowhere" {
		t.Errorf("r2 at %q once its site exists", site)
	}

	// A person's assignment beats the suggestion, even as it repeats it.
	if err := st.AssignSite(ctx, SiteSensor, "r1", office); err != nil {
		t.Fatal(err)
	}
	if err := hello(st, "r1", "branch"); err != nil {
		t.Fatal(err)
	}
	if site, hint := sensorSite(t, st, "r1"); site != "office" || hint != "branch" {
		t.Errorf("r1 at %q (hint %q) after assignment", site, hint)
	}
	// Removing it lets the suggestion apply again.
	if err := st.AssignSite(ctx, SiteSensor, "r1", 0); err != nil {
		t.Fatal(err)
	}
	if site, _ := sensorSite(t, st, "r1"); site != "branch" {
		t.Errorf("r1 at %q after unassigning", site)
	}

	// A sensor placed before it ever reports starts there.
	if err := st.AssignSite(ctx, SiteSensor, "r3", office); err != nil {
		t.Fatal(err)
	}
	if err := hello(st, "r3", ""); err != nil {
		t.Fatal(err)
	}
	if site, _ := sensorSite(t, st, "r3"); site != "office" {
		t.Errorf("pre-assigned r3 at %q", site)
	}
	// A client's site is its roles': its sensor and agent report under its name.
	if err := st.AssignSite(ctx, SiteClient, "laptop", branch); err != nil {
		t.Fatal(err)
	}
	if err := hello(st, "laptop", ""); err != nil {
		t.Fatal(err)
	}
	if site, _ := sensorSite(t, st, "laptop"); site != "branch" {
		t.Errorf("client's sensor at %q", site)
	}
	if err := st.RegisterAgent(ctx, &agent.Hello{Name: "laptop"}, "b"); err != nil {
		t.Fatal(err)
	}
	if err := st.RegisterAgent(ctx, &agent.Hello{Name: "desk", Site: "office"}, "b"); err != nil {
		t.Fatal(err)
	}
	ags, err := st.Agents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range ags {
		if want := map[string]string{"laptop": "branch", "desk": "office"}[a.Name]; a.Site != want {
			t.Errorf("agent %s at %q, want %q", a.Name, a.Site, want)
		}
	}

	// A site something is at can't be deleted; nor one someone is placed at.
	if err := st.DeleteSite(ctx, office); !errors.Is(err, ErrSiteInUse) {
		t.Errorf("deleting a site in use: %v", err)
	}
	if err := st.AssignSite(ctx, SiteSensor, "r1", 999); !errors.Is(err, ErrNotFound) {
		t.Errorf("assigning to no site: %v", err)
	}
	if err := st.AssignSite(ctx, "router", "r1", office); !errors.Is(err, ErrInvalid) {
		t.Errorf("assigning an unknown kind: %v", err)
	}

	all, err := st.Sites(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.Name == "office" && (len(s.Sensors) != 1 || s.Sensors[0] != "r3" || len(s.Agents) != 1) {
			t.Errorf("office members: %+v", s)
		}
	}
}
