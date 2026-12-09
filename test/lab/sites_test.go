//go:build lab

package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xen0bit/netgraph/internal/apiclient"
	"github.com/xen0bit/netgraph/internal/capture"
	"github.com/xen0bit/netgraph/internal/model"
	"github.com/xen0bit/netgraph/internal/sensor"
	"github.com/xen0bit/netgraph/internal/wire"
)

// labWrite sends a change with the read token, which does everything while no
// operator token exists.
func labWrite(t *testing.T, method, path string, body any) []byte {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, api+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+readToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	if resp.StatusCode/100 != 2 {
		t.Fatalf("%s %s: %s %s", method, path, resp.Status, out.String())
	}
	return out.Bytes()
}

// checkSites replays the lab's capture into the live server as a sensor at a
// second site, "branch": the same subnet and the same Docker MACs, as a
// second home or Docker host has. Its devices must stay apart from the
// default site's, while the laptop, with its vendor's MAC, is one device at
// both; site: must keep each to its own.
func checkSites(t *testing.T, c *apiclient.Client, f model.Filter, pcap string) {
	ctx := context.Background()
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(labWrite(t, "POST", "/api/v1/sites", map[string]any{"name": "branch"}), &created); err != nil || created.ID < 2 {
		t.Fatalf("created %+v: %v", created, err)
	}
	labWrite(t, "PUT", "/api/v1/sites/assign", map[string]string{"kind": "sensor", "name": "branch-sensor", "site": "branch"})

	src, err := capture.OpenFile(pcap)
	if err != nil {
		t.Fatal(err)
	}
	var out sink
	r := &sensor.Runner{Processor: sensor.NewProcessor(sensor.Config{}, &out), Out: &out}
	if err := r.RunFile(ctx, src); err != nil {
		t.Fatal(err)
	}
	sh := wire.NewShipper(wire.ShipperConfig{URL: api, Token: "lab-ingest-token", Sensor: "branch-sensor"})
	for _, ev := range out.events {
		sh.Emit(ev)
	}
	if err := sh.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	at := func(site string) model.Filter {
		g := f
		g.Site, g.Limit = site, 1000
		return g
	}
	suffix := fmt.Sprintf("@%d", created.ID)
	var branch []model.Flow
	waitFor(t, "the branch's connections", time.Minute, func() bool {
		branch, err = c.Flows(ctx, at("branch"))
		return err == nil && len(branch) > 0
	})
	home, err := c.Flows(ctx, at("default"))
	if err != nil {
		t.Fatal(err)
	}
	if len(home) == 0 {
		t.Fatal("site:default lost the live sensor's connections")
	}
	for _, fl := range home {
		if strings.HasSuffix(fl.ClientIP, suffix) || strings.HasSuffix(fl.RemoteIP, suffix) {
			t.Errorf("site:default has the branch's %s → %s", fl.ClientIP, fl.RemoteIP)
		}
	}
	for _, fl := range branch {
		if !strings.HasPrefix(fl.ClientIP, "10.") && !strings.HasPrefix(fl.ClientIP, "172.") && !strings.HasPrefix(fl.ClientIP, "192.168.") {
			continue
		}
		if !strings.HasSuffix(fl.ClientIP, suffix) {
			t.Errorf("a branch connection's private client %s has no site", fl.ClientIP)
		}
	}

	devs := func(site string) []model.Device {
		t.Helper()
		d, err := c.Devices(ctx, at(site))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	macs := func(ds []model.Device) []string {
		var out []string
		for _, d := range ds {
			out = append(out, d.MAC)
		}
		return out
	}
	hd, bd := macs(devs("default")), macs(devs("branch"))
	if !slices.Contains(hd, laptopMAC) || !slices.Contains(bd, laptopMAC) {
		t.Errorf("the laptop isn't one device at both sites: default %v, branch %v", hd, bd)
	}
	for _, m := range bd {
		if model.LocallyAdministered(strings.SplitN(m, "@", 2)[0]) && !strings.HasSuffix(m, suffix) {
			t.Errorf("a made-up MAC at the branch has no site: %s", m)
		}
		if strings.HasSuffix(m, suffix) && slices.Contains(hd, m) {
			t.Errorf("site:default lists the branch's %s", m)
		}
	}
	scoped := 0
	for _, m := range bd {
		if strings.HasSuffix(m, suffix) {
			scoped++
		}
	}
	if scoped == 0 {
		t.Errorf("no device at the branch is the branch's own: %v", bd)
	}

	assets, err := c.Assets(ctx, at(""))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range assets {
		if a.ID == model.EntityID(model.KindDevice, laptopMAC) && !(slices.Contains(a.Sites, "default") && slices.Contains(a.Sites, "branch")) {
			t.Errorf("the laptop's sites: %v", a.Sites)
		}
	}
}
