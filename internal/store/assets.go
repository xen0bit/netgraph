package store

import (
	"context"
	"slices"

	"github.com/xen0bit/netgraph/internal/model"
)

// Assets joins what's known of each real thing in the window, by evidence
// only, and stores nothing:
//
//   - a private MAC a person said is a device (same_as) is that device's; a
//     suggestion isn't, until it's answered;
//   - a host agent is the device whose connections its sockets matched (both
//     ends and the protocol, while open), the one most of them did: an agent
//     behind NAT matches nothing and names no device;
//   - a sensor is the router device that is its own interface;
//   - a machine (netgraph-client) is the agent or sensor reporting under its
//     name, and its VPN identity is <name>@client, as managed clients connect.
func (s *Store) Assets(ctx context.Context, f model.Filter) ([]model.Asset, error) {
	devs, err := s.Devices(ctx, f)
	if err != nil {
		return nil, err
	}
	from, to := s.window(f)

	// Which agent each device's connections matched.
	agentOf := map[string]string{}
	{
		ff := f
		ff.Limit = 5000
		flows, err := s.Flows(ctx, ff)
		if err != nil {
			return nil, err
		}
		votes := map[string]map[string]int{} // agent → device → matches
		for _, fl := range flows {
			if fl.Agent == "" || fl.Device == "" {
				continue
			}
			if votes[fl.Agent] == nil {
				votes[fl.Agent] = map[string]int{}
			}
			votes[fl.Agent][fl.Device]++
		}
		for a, byDev := range votes {
			best, n := "", 0
			for d, c := range byDev {
				if c > n || c == n && d < best {
					best, n = d, c
				}
			}
			if prev, ok := agentOf[best]; !ok || a < prev {
				agentOf[best] = a
			}
		}
	}
	hosts := map[string]string{}
	agents, err := s.Agents(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		hosts[a.Name] = a.Host
	}

	// The router devices that are a sensor's own interface.
	sensorOf := map[string]string{}
	rows, err := s.r.QueryContext(ctx, `SELECT key, json_extract(attrs, '$.sensor') FROM entities
		WHERE kind = 'device' AND json_valid(attrs) AND json_extract(attrs, '$.sensor') IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var key, sensor string
		if err := rows.Scan(&key, &sensor); err != nil {
			rows.Close()
			return nil, err
		}
		sensorOf[model.EntityID(model.KindDevice, key)] = sensor
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	clients := map[string]bool{}
	cl, err := s.Clients(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range cl {
		clients[c.Name] = true
	}
	// Managed clients' VPN sessions in the window.
	vpnUsers := map[string]bool{}
	rows, err = s.r.QueryContext(ctx, `SELECT DISTINCT user FROM vpn_sessions WHERE user LIKE '%@client' AND t_start < ? AND coalesce(t_end, ?) >= ?`, to, to, from)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			rows.Close()
			return nil, err
		}
		vpnUsers[u] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Where each device was recorded.
	names := s.siteNamesOr(ctx)
	siteSets := map[int64]map[int64]bool{}
	rows, err = s.r.QueryContext(ctx, `SELECT client_device, site_id FROM connections WHERE last_seen >= ? AND first_seen < ? AND client_device != 0 GROUP BY 1, 2
		UNION SELECT client_device, site_id FROM dns WHERE ts >= ? AND ts < ? AND client_device != 0 GROUP BY 1, 2`, from, to, from, to)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var dev, site int64
		if err := rows.Scan(&dev, &site); err != nil {
			rows.Close()
			return nil, err
		}
		if siteSets[dev] == nil {
			siteSets[dev] = map[int64]bool{}
		}
		siteSets[dev][site] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	devIDs, err := s.deviceIDsByKey(ctx)
	if err != nil {
		return nil, err
	}

	// A private MAC a person linked folds into the device it is, when that
	// device is here too.
	byID := map[string]*model.Device{}
	for i := range devs {
		byID[devs[i].ID] = &devs[i]
	}
	into := map[string]string{}
	for _, d := range devs {
		if d.SameAs == "" {
			continue
		}
		if key, ok := deviceKey(d.SameAs); ok {
			if id := model.EntityID(model.KindDevice, key); id != d.ID && byID[id] != nil && byID[id].SameAs == "" {
				into[d.ID] = id
			}
		}
	}
	assets := map[string]*model.Asset{}
	var order []string
	add := func(a *model.Asset, d model.Device) {
		a.MACs = append(a.MACs, d.MAC)
		a.IPs = append(a.IPs, d.IPs...)
		a.Bytes += d.BytesOut + d.BytesIn
		if a.FirstSeen == 0 || d.FirstSeen < a.FirstSeen {
			a.FirstSeen = d.FirstSeen
		}
		a.LastSeen = max(a.LastSeen, d.LastSeen)
		cov := func(c string) {
			if !slices.Contains(a.Coverage, c) {
				a.Coverage = append(a.Coverage, c)
			}
		}
		if d.Flows > 0 || len(d.IPs) > 0 {
			cov("network")
		}
		if d.DNSQueries > 0 {
			cov("dns")
		}
		sites := map[int64]bool{}
		if d.Site != 0 {
			sites[d.Site] = true
		}
		for site := range siteSets[devIDs[d.MAC]] {
			sites[site] = true
		}
		for site := range sites {
			n := names[site]
			if n == "" {
				n = model.ScopedKey("site", site)
			}
			if !slices.Contains(a.Sites, n) {
				a.Sites = append(a.Sites, n)
			}
		}
		if ag := agentOf[d.ID]; ag != "" && a.Agent == "" {
			a.Agent, a.Host = ag, hosts[ag]
			cov("agent")
		}
		if sn := sensorOf[d.ID]; sn != "" && a.Sensor == "" {
			a.Sensor = sn
		}
	}
	for _, d := range devs {
		if into[d.ID] != "" {
			continue
		}
		a := &model.Asset{ID: d.ID, Label: d.Label, Type: d.Type, Owner: d.Owner, Groups: d.Groups, Role: d.Role,
			Vendor: firstNonEmpty(d.VendorShort, d.Vendor), Sites: []string{}, Coverage: []string{}}
		if d.Randomized {
			a.Vendor = "private MAC"
		}
		add(a, d)
		assets[d.ID], order = a, append(order, d.ID)
	}
	for _, d := range devs {
		if id := into[d.ID]; id != "" {
			add(assets[id], d)
		}
	}
	out := make([]model.Asset, 0, len(order))
	for _, id := range order {
		a := assets[id]
		for _, name := range []string{a.Agent, a.Sensor} {
			if name != "" && clients[name] {
				a.Client = name
				break
			}
		}
		if a.Client != "" && vpnUsers[a.Client+"@client"] {
			a.VPN = a.Client + "@client"
			a.Coverage = append(a.Coverage, "vpn")
		}
		slices.Sort(a.Sites)
		slices.Sort(a.IPs)
		a.IPs = slices.Compact(a.IPs)
		out = append(out, *a)
	}
	return out, nil
}

// deviceIDsByKey maps each device's key to its entity row id.
func (s *Store) deviceIDsByKey(ctx context.Context) (map[string]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT key, id FROM entities WHERE kind = 'device'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var k string
		var id int64
		if err := rows.Scan(&k, &id); err != nil {
			return nil, err
		}
		out[k] = id
	}
	return out, rows.Err()
}

// siteNamesOr is the sites' names by id, or none when they can't be read.
func (s *Store) siteNamesOr(ctx context.Context) map[int64]string {
	out := map[int64]string{}
	all, err := s.Sites(ctx)
	if err != nil {
		return out
	}
	for _, st := range all {
		out[st.ID] = st.Name
	}
	return out
}
