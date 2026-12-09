package store

import (
	"context"
	"path/filepath"
	"testing"
)

// tableErasure says how each table's data leaves. A new table fails this test
// until someone decides: db forget and db purge must not leave it behind by
// accident. Rows are checked by hand here; TestErasure* check the behaviour.
var tableErasure = map[string]string{
	"sensors":           "operational: a sensor's name and counters, not about any device",
	"sensor_config":     "operational: settings for a sensor, not about any device",
	"archive_location":  "operational: where the archive is. What's in it follows forget and purge",
	"ingest_seq":        "operational: batch sequence numbers",
	"entities":          "forget, purge",
	"facts":             "forget, purge, disk guard",
	"flows":             "forget, purge, disk guard",
	"connections":       "forget, purge, disk guard",
	"dns":               "forget, purge, disk guard",
	"dns_answers":       "forget, purge, disk guard",
	"observations":      "forget, purge, disk guard",
	"traffic_hourly":    "forget, purge, disk guard",
	"dns_hourly":        "forget, purge, disk guard",
	"wifi_handshakes":   "forget, purge",
	"wifi_group_keys":   "forget, purge",
	"anomaly_mutes":     "forget, purge",
	"timeline_events":   "forget, purge, disk guard",
	"annotations":       "forget, purge",
	"bookmarks":         "forget, purge",
	"incidents":         "forget, purge",
	"incident_entities": "forget, purge",
	"incident_notes":    "forget, purge",
	"incident_evidence": "forget, purge",
	"traffic_minute":    "forget, purge, disk guard",
	"map_pins":          "forget, purge; too small for the disk guard to matter",
	"findings":          "forget, purge; too small for the disk guard to matter",
	"audit_log":         "forget, purge; too small for the disk guard to matter",
	"policies":          "configuration a person wrote: forget and purge leave it. A rule naming a device stays until someone edits it",
	"policy_rules":      "configuration: follows its policy",
	"rule_groups":       "configuration: forget and purge leave it",
	"blocklists":        "configuration: forget and purge leave it",
	"blocklist_entries": "configuration: names from a published list, not about any device here",
	"profiles":          "configuration: forget and purge leave it",
	"network_triggers":  "configuration: forget and purge leave it",
	"policy_decisions":  "forget, purge, retention (raw); too small for the disk guard to matter",
	"app_purposes":      "configuration: what an application uses a host for, not about any device here",
	"agents":            "operational: a host agent's name and counters, not about any device here",
	"agent_processes":   "retention (raw), purge; a host's processes, which no MAC names, so forget can't find them",
	"agent_connections": "retention (raw), purge; a host's sockets, which no MAC names, so forget can't find them",
	"dns_rules":         "configuration a person wrote: purge leaves it; forget deletes the rules for that device's MAC",
	"vpn_sessions":      "retention (raw), purge; a VPN user's sessions, which no MAC names, so forget can't find them",
	"edges":             "configuration: forget and purge leave it. Holds listener secrets, so it is never archived; credentials only as hashes",
	"clients":           "configuration: forget and purge leave it. Machines a person enrolled; credentials only as hashes, and what each last said it runs",
	"vpn_users":         "configuration a person wrote: forget and purge leave it. bcrypt verifiers only, never a password",
	"vpn_user_groups":   "configuration: follows its user",
	"wg_peers":          "configuration a person made: forget and purge leave it. Public keys and preshared keys; never a peer's private key",
	"vpn_ca":            "configuration: forget and purge leave it. The server's VPN CA, which signs managed clients' certificates; never archived",
	"edge_kicks":        "configuration: forget and purge leave it. Requests to end an open session, for minutes until the edge answers or they expire; no identity beyond the session's row id",
	"nebula_ca":         "configuration: forget and purge leave it. The server's Nebula CA, which signs managed clients' Nebula certificates; never archived",
	"vpn_revoked":       "configuration: forget and purge leave it. Serials of managed clients' certificates taken back before they ran out, with the client's name, until they would have; never archived",
	"server_settings":   "configuration: forget and purge leave it. What the server itself runs: its sensor's interfaces, its DNS server; never archived, and a custom DNS upstream is never returned",
	"sites":             "configuration: forget and purge leave it. The networks a person runs, their names and prefixes; rows outside the default carry a site's id, so one that recorded anything is never deleted",
	"sensor_links":      "configuration: forget and purge leave it. Which sensors a person says see the same path, by name",
	"link_copies":       "forget, purge, retention (a day). Which copies of a linked connection were seen, by flow key, with a hash of its ends and never an address; never archived",
	"site_assignments":  "configuration: forget and purge leave it. Which site a person placed a sensor, agent or client at, by name",
	"client_vpn_creds":  "configuration: forget and purge leave it; forgetting the client deletes its row. A machine's VPN credential: a verifier, or a random secret made for it",
}

func TestEveryTableHasAnErasureDecision(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "ng.db"), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rows, err := st.r.QueryContext(context.Background(), `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		seen[name] = true
		if tableErasure[name] == "" {
			t.Errorf("table %s has no erasure decision: add it to db forget, db purge and the disk guard as it needs, then to tableErasure", name)
		}
	}
	for name := range tableErasure {
		if !seen[name] {
			t.Errorf("tableErasure names %s, which no longer exists", name)
		}
	}
}
