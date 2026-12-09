# Deployment

A deployment is one **server** and one or more **sensors**. The server
holds the database, the API and the UIs. Each sensor captures somewhere on
the network and posts what it sees to the server. Sensors keep nothing on
disk. Optional **host agents** on laptops and servers name the program
behind each connection a sensor saw ([below](#host-agents)).

The simplest way to put any of them on a machine is **netgraph-client**: install
it once, enroll it with a token from Fleet → Machines, and it runs the sensor,
agent, edge or VPN connection the server asks for, from signed releases the
server keeps, and follows the server's upgrades ([clients.md](clients.md)). The
sections below install each binary on its own, which still works.

```
 router                                   server
 ┌──────────────────────┐   HTTP(S) POST   ┌───────────────────────────────┐
 │ netgraph-sensor      │  zstd JSON lines │ netgraph serve                │
 │  AF_PACKET on br-lan │ ───────────────► │  SQLite, API, web UI on :8443 │
 └──────────────────────┘   bearer token   └───────────────────────────────┘
```

## Where to capture

Capture on the **LAN side** of the router, usually the bridge (`br-lan`
on OpenWrt, `br0` or `lan` elsewhere). There the sensor sees client
addresses before NAT, and the LAN broadcasts and multicasts that identify
devices (DHCP, mDNS, SSDP, NetBIOS, ARP).

The sensor sees what passes through the interface it captures:

- **LAN to internet**: yes, on the router.
- **Device to device on the same switch**: no. A switch forwards it
  directly and the router never sees it. Use a mirror (SPAN) port with
  `-promisc` if you need it.
- **Hardware-offloaded flows**: some routers' "hardware flow offloading"
  forwards established connections without the CPU, and no capture
  sees those packets. Software flow offloading is fine. Turn hardware
  offloading off if connections look truncated.

`-iface` takes interface names (`br-lan`, or several: `br-lan,wlan0`) or an
address or CIDR that the interface holds (`192.168.1.1`, `10.0.0.0/24`),
which survives interface renames. Do not list both a bridge and one of its
member ports, or packets are counted twice.

## The server

```sh
export NETGRAPH_TOKEN=$(openssl rand -hex 32)        # sensors present this
export NETGRAPH_READ_TOKEN=$(openssl rand -hex 32)   # optional: protects queries and the UI
netgraph serve -db /var/lib/netgraph/netgraph.db -listen :8443
```

| Flag | Default | |
|---|---|---|
| `-db` | `netgraph.db` (`$NETGRAPH_DB`) | database file; created and migrated on start |
| `-listen` | `:8443` (`$NETGRAPH_LISTEN`) | |
| `-token-file` | `$NETGRAPH_TOKEN` | ingest token; required unless `-no-auth` |
| `-read-token-file` | `$NETGRAPH_READ_TOKEN`; unit: `read.token` | query token; when empty, queries and the UI are open (a warning is logged) |
| `-tls-cert`, `-tls-key` | unit: `tls.crt`, `tls.key` | serve HTTPS |
| `-wifi-key-file` | `$NETGRAPH_WIFI_KEY_FILE`; unit: `wifi.keys` | WPA/WPA2 passphrases, PMKs and WEP keys for Wi-Fi sensors ([Wi-Fi capture](#wi-fi-capture)); needs an ingest token |
| `-raw-retention` | `14d` | keep raw connections, lookups and observations |
| `-rollup-retention` | `180d` | keep hourly rollups and facts |
| `-minute-retention` | `30d` | keep per-minute traffic, which the Recorder's timeline and long timelines read |
| `-exact-max` | `48h` | longer windows are answered from hourly rollups |
| `-fact-gap` | `1h` | silence after which a relationship starts a new period |
| `-asn-file` | `$NETGRAPH_ASN_FILE`; release builds: built in | an ASN table: the network and country of remote addresses ([networks](#networks-and-countries)); `none` for no table |
| `-geo-file` | `$NETGRAPH_GEO_FILE`; empty: off | a local CSV of address ranges to city/region/organisation, read once at start ([Geo lookup](#geo-lookup)) |
| `-notify-file` | `$NETGRAPH_NOTIFY` | notification channels, one URL a line: see [Notifications](#notifications) |
| `-operator-token-file` | `$NETGRAPH_OPERATOR_TOKEN` | the token for changing things. With this or an admin token set, the read token only reads: see [Who can do what](#who-can-do-what) |
| `-admin-token-file` | `$NETGRAPH_ADMIN_TOKEN` | the token for the audit log and test notifications |
| `-agent-token-file` | `$NETGRAPH_AGENT_TOKEN`; unit: `agent.token` | the token [host agents](#host-agents) use; none: the agent endpoints are off |
| `-trusted-proxy` | | addresses or CIDRs of a reverse proxy to trust to say who someone is |
| `-proxy-user-header` | `Remote-User` | the header it says so in |
| `-proxy-roles-file` | | lines of `user role`; `* role` sets the default, otherwise `viewer` |
| `-archive-dir`, `-archive-raw`, `-archive-max-mb` | off | keep what retention would delete, in files: see [Long-term archive](#long-term-archive) |
| `-netflow-listen`, `-netflow-allow` | | receive NetFlow v5, v9 and IPFIX on a UDP address, from these addresses only: see [Other sources](#other-sources) |
| `-sflow-listen`, `-sflow-allow` | | receive sFlow v5 on a UDP address, from these addresses only |
| `-dns-log`, `-dns-log-format` | `dnsmasq` | follow a DNS server's log: `dnsmasq` (also Pi-hole), `adguard`, `unbound` or `bind` |
| `-dns-syslog-listen`, `-dns-syslog-allow` | off | receive a DNS server's syslog on a UDP address, from these addresses only: the same formats as `-dns-log` |
| `-ipfix-listen`, `-ipfix-allow` | | receive IPFIX over TCP, from these addresses only |
| `-dns-listen`, `-dns-upstream-file`, `-dns-allow`, `-dns-block-mode` | off | be the network's DNS server, recording every lookup and refusing names you block: see [DNS server](dns.md) |
| `-leases-file`, `-leases-format` | `dnsmasq` | read names and addresses from a DHCP server's lease file: `dnsmasq`, `isc` or `kea` |
| `-source-local` | private ranges | the CIDRs that are "here", for those |
| `-llm-file` | `$NETGRAPH_LLM` | let Ask use a language model: an OpenAI-compatible URL such as `http://localhost:11434/v1?model=llama3.2`, or `https://api.example.com/v1?model=name&key=KEY`. Off by default: a model on another network receives your network's data, and the page warns before sending any |
| `-mqtt-file` | `$NETGRAPH_MQTT` | publish to Home Assistant: see [Home Assistant](#home-assistant) |
| `-alert-webhook` | `$NETGRAPH_ALERT_WEBHOOK` | POST a JSON alert when a new device joins, and optionally for anomalies and scheduled reports ([alerts](#new-device-alerts)) |
| `-report-every` | off | with `-alert-webhook`, POST a summary report every interval, for example `24h` |
| `-alert-learn` | `24h` | learn the network this long after the first sensor connects before alerting on new devices |
| `-alert-anomalies` | | also POST anomalies at or above this severity: `low`, `medium` or `high`; repeats of one finding are cooled down for an hour |
| `-alert-anomaly-kinds` | | comma-separated finding kinds to alert on, such as `scan,rogue_dhcp`; empty means all |
| `-max-db-mb` | | emergency database ceiling in MiB; when crossed, old raw rows (rollups and facts only with `-trim-rollups`) are deleted |
| `-trim-rollups` | off | allow the disk guard to delete the oldest hourly rollups and facts too |
| `-web-dir` | | serve the UI from a directory instead of the embedded copy |

"unit:" defaults apply under the packaged systemd unit, which hands the
server the files in `/etc/netgraph` ([Linux with systemd](#linux-with-systemd)).

Retention runs hourly. Back up a live database with `netgraph db backup
-db netgraph.db backup.db`; the copy is written beside the destination and
renamed only after `PRAGMA integrity_check`, so an interrupted backup never
leaves a plausible partial file. `-force` replaces an existing destination;
`db migrate -backup FILE` copies the old schema before upgrading. For a disk
emergency, `netgraph db purge '2026-10-01'` drops everything older than that
time without changing the retention settings, and `db forget MAC` removes
one device and all of its history; both accept `-dry-run`.

### Monitoring

`GET /metrics` serves Prometheus metrics, behind the read token when one
is set. Sensors report their counters to the server, so one scrape covers
every sensor, labelled `sensor="<name>"`:

```yaml
scrape_configs:
  - job_name: netgraph
    scheme: https
    authorization: { credentials_file: /etc/prometheus/netgraph.token }
    static_configs: [{ targets: ["netgraph.lan:8443"] }]
```

Worth alerting on: `time() - netgraph_sensor_last_seen_timestamp_seconds`
(a sensor went quiet), `rate(netgraph_sensor_kernel_drops_total[5m])`
(capture overload), `rate(netgraph_sensor_events_dropped_total[5m])` (the
server was unreachable longer than the spool lasts), and
`netgraph_ingest_errors_total`.

### Networks and countries

With an ASN table, the server records which network (autonomous system)
and country each remote address belongs to: a web server's visitors read
as `AS24940 HETZNER-AS · DE` instead of bare addresses, the graph draws
them one node per network, and queries filter with `asn:` and `cc:`
([usage](usage.md#choosing-a-window)). The table is
[iptoasn.com](https://iptoasn.com)'s `ip2asn-combined.tsv.gz` (IPv4 and
IPv6, public domain under the PDDL, updated hourly). The server never
fetches it itself.

**Release binaries, packages and images have one built in**, downloaded
when the release was built: nothing to set up. It costs about 9 MB of
binary, 30 MB of memory and a third of a second at start; the log says
`using the built-in asn table` with the day it was downloaded.
`-asn-file none` turns it off.

**A newer table**, or one for a build without it (`go install`, `go
build`), is a file and a flag:

```sh
sudo mkdir -p /usr/local/share/netgraph
sudo curl -fsSLo /usr/local/share/netgraph/ip2asn-combined.tsv.gz https://iptoasn.com/data/ip2asn-combined.tsv.gz
netgraph serve -asn-file /usr/local/share/netgraph/ip2asn-combined.tsv.gz ...
```

A file replaces the built-in table. The server reloads it when it changes
(it checks every 5 minutes) or on `SIGHUP`, so a weekly timer keeps it
fresh:

```ini
# /etc/systemd/system/netgraph-asn.service
[Service]
Type=oneshot
ExecStart=/usr/bin/curl -fsSLo /usr/local/share/netgraph/ip2asn-combined.tsv.gz.new https://iptoasn.com/data/ip2asn-combined.tsv.gz
ExecStart=/usr/bin/mv /usr/local/share/netgraph/ip2asn-combined.tsv.gz.new /usr/local/share/netgraph/ip2asn-combined.tsv.gz

# /etc/systemd/system/netgraph-asn.timer
[Timer]
OnCalendar=weekly
Persistent=true
[Install]
WantedBy=timers.target
```

Under the packaged unit, keep the file **out of `/etc/netgraph`**: the unit
hands that directory to the server as systemd credentials, which are capped
at about 1 MB in all, and a larger file stops the unit from starting. Pass
`-asn-file` in `server.conf` instead. In Docker, mount the file read-only
and pass the flag.

Connections stored before a table was loaded (or by a server without one)
are looked up when it loads; `netgraph db enrich` does the same for a
database offline, with the built-in table or `-asn-file`. The networks'
names are kept in the database, so `netgraph query` reading the file shows
them without the table.

### Geo lookup

`-geo-file` loads a local CSV that maps address ranges to a continent,
country, region, city and organisation. netgraph never fetches one, so it is
whatever table you already keep (a GeoIP export, or a hand-written list of
your own networks). It is separate from the ASN table: ASN names the network
and country, this adds a place and an organisation. The file is read once at
start, so restart the server after replacing it.

The header is optional. Rows are either `start,end,...` or `cidr,...`:

```csv
# start,end,continent,country,region,city,org
203.0.113.0,203.0.113.255,NA,US,California,Los Angeles,Example CDN
2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,NA,US,California,Los Angeles,Example CDN
```

```csv
cidr,continent,country,region,city,org
198.51.100.0/24,EU,NL,North Holland,Amsterdam,Example Hosting
```

`start` and `end` must be the same family and `start` must not be after
`end`; a CIDR covers its whole prefix. Columns after the range are
`continent`, `country`, `region`, `city` and `org`, in that order, and each
may be empty. The country is upper-cased; the other fields are kept as
written. Blank lines and lines beginning with `#` are ignored, and up
to five million ranges load. Where ranges overlap the one starting closest
below the address (the narrower, in a nested table) answers. A malformed row
stops the server at start with its line number.

Loaded ranges fill `continent`, `region`, `city` and `geo_org` on each
connection's remote end; `country` still comes from the ASN table.
`GET /api/v1/geo?ip=` looks one address up and `GET /api/v1/geo/status` says
whether a table is loaded and how many ranges it has.

### Long-term archive

`-archive-dir /var/lib/netgraph/archive` keeps hourly rollups beyond `-rollup-retention`, in files
outside the database: `traffic_hourly/2026-03-01.jsonl.gz`, one per table per day. Add `-archive-raw`
to keep raw connections and lookups too: far larger, and far more detailed about what people did,
so think about whether you want them kept. `-archive-max-mb` removes the oldest days beyond a limit.

Nothing leaves the database until it's safely in a file. If the archive can't be written, say with a
full disk, the rows stay and the error is logged, so the database grows until it's fixed. A day is
archived once all of it is past retention, so data can stay up to a day longer than its setting.

The server doesn't read the archive, so the web UI doesn't show this history. Read it with:

```sh
netgraph archive list -dir DIR
netgraph archive read -dir DIR -table traffic_hourly -from 2026-01-01 -device aa:bb:cc:dd:ee:ff
zcat DIR/traffic_hourly/*.jsonl.gz | jq .
duckdb -c "SELECT device, sum(bytes_out) FROM read_json_auto('DIR/traffic_hourly/*.jsonl.gz') GROUP BY 1"
```

Each row says when (`t`, unix milliseconds) and whose it is (`device`, `device_label`), and stands
alone from the database. `db forget MAC` and `db purge BEFORE` rewrite the archive too, without
being told where it is, including for a device that's aged out of the database. The disk guard
(`-max-db-mb`) doesn't apply to the archive, and what it trims from the database isn't archived,
as it's for a disk that's already full. A backup of the archive keeps what erasure later removes.

### Other sources

Useful where a sensor can't see everything, such as with hardware offload on the router,
or can't run at all. Each shows up as its own entry under Sensors.

- **NetFlow and IPFIX** (`-netflow-listen :2055 -netflow-allow 192.168.1.1`): gives
  connections and volumes, from a router that can export them. UDP has no login, so only
  allowed addresses are heard. Each direction arrives separately: the side on a well-known
  port, or failing that the one below 32768, is taken as the server and the two are joined. With
  two ports above that, nothing says who began, so that traffic shows as two connections. A flow only says what it says: no
  names, no MACs, no fingerprints. Add a lease file, or a sensor, to tie addresses to devices.
  `-ipfix-listen :4739 -ipfix-allow 192.168.1.1` takes IPFIX over TCP instead, for an exporter
  that only offers that.
- **sFlow** (`-sflow-listen :6343 -sflow-allow 192.168.1.2`): samples packets from a switch
  or router. A sample stands for as many packets as the sampling rate, so volumes are
  estimates, and a short connection between samples isn't seen at all. A sampled header
  includes MAC addresses, so unlike NetFlow it can name devices.
- **DNS logs** (`-dns-log /var/log/pihole.log`, `-dns-log-format adguard` for AdGuard
  Home's `querylog.json`, or `unbound`/`bind` for those servers' query logs): gives names,
  and shows lookups a filter blocked as `BLOCKED`. dnsmasq needs `log-queries`. It reads
  from the end of the file on, and follows rotation. dnsmasq logs nothing for some answers,
  so a lookup with no reply shows as `UNKNOWN`. Only the log's arrival is timed, so DNS
  latency isn't available from dnsmasq or Pi-hole. AdGuard's answers are decoded when its
  querylog carries them.
- **DNS syslog** (`-dns-syslog-listen :5514 -dns-syslog-allow 192.168.1.3`): the same log
  lines over UDP syslog (RFC 3164 or 5424), for a DNS server that logs to a collector rather
  than a file. The format is the `-dns-log-format` one.
- **Lease files** (`-leases-file /var/lib/misc/dnsmasq.leases`, or `-leases-format isc` for
  `dhcpd.leases`, as OPNsense and pfSense keep too, or `-leases-format kea` for Kea's memfile
  CSV): gives each device's MAC, address and name, which also lets the others attribute
  traffic to a device. dnsmasq's DHCPv6 lines (a DUID, an address and a name) are read as
  name-to-address bindings, without a MAC.

A file has to be readable from where the server runs. Routers' own APIs aren't read: copy the
lease file across, or run a sensor there.

### Managing sensors

Fleet → Sensors shows how each sensor is doing: `Reporting`, `Quiet`, or `Struggling` with what's
going wrong now (dropped packets, lost events, failed sends, a full flow table), judged from the
change between its last two reports, so last week's drops don't count. A sensor older than the
server gets an `Upgrade` prompt saying what to install. netgraph never changes software on a router itself.

Open a sensor to change how it runs, or use "Settings for all sensors" (an operator's job):
log level, reverse DNS, seconds between records of a long flow, and seconds between batches.
A sensor asks every minute, applies them without restarting, and reports what it's doing, so the
panel shows whether it's picked them up. It keeps them in memory only, and asks again after a
restart. Clearing a setting returns it to the sensor's flag. Nothing here can run anything on a
sensor or change where it sends data; `-remote-config=false` refuses even this.

### Connection tracking

Hardware offload moves a router's busiest connections off the CPU, where a capture can't see
them. The kernel still counts them, so a sensor on the router can read its connection table:

```sh
# Capture as usual, and add what offload hides.
netgraph-sensor run -iface br-lan -server ... -conntrack offloaded
# Or don't capture at all: less detail, almost no CPU. -iface only says what's local.
netgraph-sensor run -iface br-lan -server ... -conntrack all -capture=false
```

This needs `CAP_NET_ADMIN`, on top of what capture needs, and
`sysctl net.netfilter.nf_conntrack_acct=1`, or connections show with no volume. The table is
read every `-conntrack-every` (10s). Each read gives totals, so a connection's last bytes
before it ends can be lost, and a connection that comes and goes between reads isn't seen.
It says who talked to whom and how much: no names, MACs or fingerprints, so tying an address
to a device takes capture or a lease file. A connection that begins under
capture and is then offloaded appears as two records: the part captured, and the part counted.

### Who can do what

| Role | Can |
|---|---|
| `viewer` | read everything, ask questions, try what-if |
| `operator` | also rename devices and set their type and owner, write notes, act on findings and incidents, pin the map, and ask a language model |
| `admin` | also read the audit log and send test notifications |

**Nothing changes until you set one of these.** With only `-read-token-file`, the read
token does everything, as it always has. Add `-operator-token-file` and it only reads.
Without `-admin-token-file` the operator token is the highest there is, so it's admin too.

The page trades whichever token you give it for a session cookie that scripts can't
read, lasting 30 days, and stops keeping the token. Changing a token ends every session
it started. "Sign out" only makes this browser forget: anyone who copied the cookie
keeps it until then. `SIGHUP` reloads the tokens.

**Behind a login proxy** such as Authelia, say which addresses to trust, and who's who:

```sh
netgraph serve -trusted-proxy 172.18.0.0/16 -proxy-roles-file roles
```
```
alice admin
bob operator
* viewer
```

The header counts only from those addresses, so make sure nothing else can reach this
server: anyone who can connect from a trusted address can claim to be anyone. Notes and
incident updates are then signed with the name. Requests that rely on a cookie must come
from this site, so a proxy that rewrites `Host` will have its writes refused.

Every change made through the API is logged, with who made it; admins see it in
Settings, and at `GET /api/v1/audit`. `db forget` and `db purge` erase entries about what
they remove, and it follows the rollups' retention. Changes made directly to the database
file, such as `netgraph label` without `-server`, aren't logged.

### Notifications

Put channels in a file, one URL a line, and pass `-notify-file` (or set
`$NETGRAPH_NOTIFY`). They hold tokens, which is why they aren't flags. A channel
that's down holds up only itself.

```
ntfy://ntfy.sh/my-network?token=tk_abc          # ntfy+http:// for no TLS
gotify://gotify.lan/?token=AbCdEf&min=medium    # gotify+http:// for no TLS
telegram://123456:BOT-TOKEN@987654321?min=high  # the number is the chat
smtp://me:password@mail.example.com:587/?from=net@example.com&to=me@example.com
https://hooks.example.com/netgraph
```

Each takes `min=low|medium|high`, `kinds=scan,rogue_dhcp` and
`quiet=22:00-07:00`, in the server's time. In quiet hours only high severity goes
through; the rest arrive as one summary afterwards, up to 50 lines and a count of
the others. New devices and reports count as normal severity for this.

New devices always notify. Findings also need `-alert-anomalies low` (or higher), a
floor for every channel, and they notify when new and when they come back, not while
they continue. For a daily digest, use `-report-every 24h`. Settings lists the
channels, with a button to send each a test.

Email won't send a password to a server that doesn't offer TLS, unless it's on
this machine.

### Home Assistant

Put the broker's URL in a file and pass `-mqtt-file` (or set `$NETGRAPH_MQTT`):

```
mqtt://user:password@broker.lan:1883/netgraph
mqtts://user:password@broker.lan/netgraph?devices=all
```

With Home Assistant's MQTT integration, entities appear by themselves through
discovery: a presence tracker per device, a count of open findings, and an event for
each new or returning finding. A device is home if it moved traffic in the last 10
minutes, so a phone asleep on the network reads as away.

It sends names and presence to the broker, so it's off until you ask. By default
only devices you named or gave an owner are published; `devices=all` publishes
everything, including every private MAC. A device that's forgotten or loses its name
is taken back while the server runs. Anything published before a restart, and since
removed, stays in the broker until you clear it.

### New-device alerts

With `-alert-webhook URL`, the server posts an alert the first time a
device uses an address on the LAN: a phone, laptop or plug joining your
network. Devices merely heard over the air by a Wi-Fi sensor (access
points, passers-by probing for networks) do not count, and neither does the
router itself. For `-alert-learn` (default `24h`) after the first sensor
connects nothing is sent, so a new install learns the house quietly; the
devices already in an upgraded database are never reported.

The body is JSON that Slack, Mattermost and Discord webhooks accept as-is,
and that anything else can read:

```json
{"event": "new_device",
 "text": "New device on the network: alice-iphone (192.168.1.23, 3c:22:fb:01:02:03, Apple, Inc.)",
 "content": "…same as text…",
 "device": {"id": "device:3c:22:fb:01:02:03", "mac": "3c:22:fb:01:02:03", "label": "alice-iphone",
            "vendor": "Apple, Inc.", "ip": "192.168.1.23", "sensor": "router", "ts": "2026-10-26T12:00:00Z"},
 "allowed_mentions": {"parse": []}}
```

Device names come from the LAN, so the text has mentions (`@everyone`),
markup (`<!channel>`) and control characters neutralised; `device` carries
the raw values. Delivery is retried three times with backoff; alerts are
not stored, so ones queued when the server stops are lost.

With `-alert-anomalies medium` (or `low`/`high`) the same webhook also gets
an `event: "anomaly"` payload, with the finding in `anomaly` and the same
inert one-line `text`. `-alert-anomaly-kinds scan,rogue_dhcp` narrows it to
those kinds. The notifier checks the last hour every five minutes and cools
down a repeated finding for an hour, so a persistent scan does not page
continuously. A mute set from the web UI or `POST /api/v1/anomalies/mute`
suppresses that finding before the notifier sees it.

**Disk guard.** `-max-db-mb 8000` is a last-resort ceiling: once the
database (including its WAL) is over it, the server runs retention and then
deletes the oldest raw rows in bounded chunks. Rollups are untouched unless
`-trim-rollups` is also set; the guard logs every trim and leaves the
configured retention policy unchanged for the next minute. Use it so a
runaway capture cannot fill the server's disk; it is not a replacement for a
sensible `-raw-retention`.

**Sizing.** Storage depends on how many connections the network makes. A
busy synthetic home (40 devices, 120k connections a day) needs about
280 MB of raw data per day. Typical homes are a fraction of that. With the
default 14 days of raw data and 180 days of rollups, plan for a few GB.

## The sensor

```sh
netgraph-sensor run -iface br-lan -server https://netgraph.lan:8443 -token-file /etc/netgraph/sensor.token
```

| Flag | Default | |
|---|---|---|
| `-iface` | `$NETGRAPH_IFACE` | names, or an address/CIDR the interface holds |
| `-pcap` | | replay a pcap/pcapng file instead |
| `-server` | `$NETGRAPH_SERVER` | server URL, or `-` to print JSON lines |
| `-token-file` | `$NETGRAPH_TOKEN` | |
| `-name` | hostname (`$NETGRAPH_SENSOR_NAME`) | how the server knows this sensor |
| `-ca-file`, `-insecure-skip-verify` | | for a server with a private CA or self-signed certificate |
| `-promisc` | off | for SPAN/mirror ports |
| `-active-timeout` | `30s` | how often long connections report; also the server's freshness lag |
| `-tcp-idle`, `-udp-idle` | `5m`, `60s` | silence after which a connection is considered gone |
| `-max-flows` | `65536` | tracked connections; about 720 B each |
| `-spool-mb` | `32` | batches held while the server is unreachable; oldest dropped beyond |
| `-flush` | `2s` | send batches at least this often |
| `-log-level`, `-log-format` | `info`, `text` | `debug`/`info`/`warn`/`error`; `text` or `json` (the server takes the same two) |
| `-mem-limit-mb` | `128` | Go soft memory limit (unless `$GOMEMLIMIT`) |
| `-ring-mb` | `8` | AF_PACKET ring per interface |
| `-rdns` | on | reverse DNS for local hosts while they are observed (live capture only) |
| `-rdns-timeout`, `-rdns-workers`, `-rdns-ttl` | `2s`, `4`, `1h` | lookup bound, concurrency and answer cache |
| `-wifi-hop`, `-wifi-channels`, `-wifi-frequencies`, `-wifi-6ghz`, `-wifi-dwell` | off, common 2.4/5 GHz, `250ms` | channel hopping on monitor interfaces. `-wifi-frequencies` selects by MHz (needed for 6 GHz, whose channel numbers overlap 5 GHz); `-wifi-6ghz` adds the 20 MHz 6 GHz plan |
| `-wifi-data` | off | emit one event per data frame (noisy; management and handshakes are always reported) |

Before starting a sensor, `netgraph-sensor check -iface br-lan -server
https://netgraph.lan:8443 -token-file ...` resolves the interface, opens it
with `CAP_NET_RAW`, prints the kernel link type (including monitor mode),
checks `/healthz`, and verifies that the ingest token can fetch Wi-Fi keys.

Live capture survives an interface reset: if a read fails (a bridge is
recreated, a USB adapter is unplugged, the kernel resets the ring), that
capture source is reopened with backoff while the other interfaces keep
running. An address/CIDR `-iface` is resolved again, so a renamed interface
is still found. The reopen attempts and the new link are logged.

Capturing needs `CAP_NET_RAW`. Run as root, use the systemd unit
(below), or grant the capability once:

```sh
sudo setcap cap_net_raw+ep /usr/bin/netgraph-sensor
# Wi-Fi channel hopping (-wifi-hop) also needs CAP_NET_ADMIN:
sudo setcap cap_net_raw,cap_net_admin+ep /usr/bin/netgraph-sensor
```

File capabilities are ignored on a `nosuid` mount (such as many `/tmp`
setups), so install the binary on a normal filesystem.

The sensor ignores its own connection to the server. If the server is
unreachable it keeps capturing, holds up to `-spool-mb` of batches, and
delivers them in order when the server is back. Retried batches are
recognised and not counted twice.

Reverse DNS uses the system resolver (`/etc/resolv.conf`), which on a
router normally means dnsmasq and its DHCP leases. It runs only for live
capture, at most four lookups at once, and is turned off with `-rdns=false`.
A `-pcap` replay never performs active lookups, so replaying the same file
twice gives the same events.

### Wi-Fi capture

A monitor-mode interface gives the sensor raw 802.11 frames, so it decodes
Wi-Fi natively — no bridge or router capture needed. This sees what a wired
sensor cannot: beacons, probe requests, (re)associations, deauth/disassoc,
signal strength and nearby/rogue APs, plus, for WPA2-PSK networks whose
passphrase you hold, the decrypted traffic itself.

**Put the interface into monitor mode.** The adapter and its driver must
support monitor mode (`iw phy <phyN> info` should list `* monitor` under
"Supported interface modes"). Then:

```sh
# Stop NetworkManager (or wpa_supplicant) from managing the adapter, or it
# will reset monitor mode mid-capture. This is the most common failure.
sudo nmcli dev set wlan1 managed no

sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
sudo iw dev wlan1 set channel 6         # or let -wifi-hop manage it
iw dev wlan1 info | grep -E 'type|channel'   # expect: type monitor
```

The sensor never changes the interface type; it only sets the channel (with
`-wifi-hop`). Run it against the monitor interface:

```sh
netgraph-sensor run -iface wlan1 -server https://netgraph.lan:8443 \
  -wifi-hop -wifi-channels 1,6,11,36,40,44,48,149
  # 6 GHz: pin the interface, or hop by frequency (channel numbers are ambiguous)
  -wifi-hop -wifi-frequencies 5955,5975,6115,6135
```

**Hopping vs. pinning.** `-wifi-hop` tunes the wireless extensions ioctl
(`SIOCSIWFREQ`) through the channel list, dwelling `-wifi-dwell` (default
250 ms) on each. Hopping is the right default for open-ended monitoring: a
key learned from a 4-way handshake is kept for the whole session, so once a
client's handshake is captured the sensor decrypts that client's traffic on
any channel from then on — leaving a channel and returning does **not**
invalidate the key. What hopping costs is only the chance of being on a
client's channel at the moment it associates; since clients associate rarely
and then stay connected, a single pass will not catch every handshake, but
coverage accumulates over time as devices reboot, reconnect and roam. A key
only goes stale if that client re-associates (a new handshake, a new key)
while the sensor is on another channel. To capture a *specific* network's
handshake within a short window — for example when you deliberately trigger a
reconnect — **pin to its channel** instead (`-wifi-channels <ch>` with one
channel, or set a fixed channel with `iw` and omit `-wifi-hop`). Hopping
works for ordinary mac80211 interfaces on 2.4 and 5 GHz; 6 GHz and some
fullmac drivers need a fixed channel.

A dual-band SSID runs a separate AP (and BSSID) per band, often on very
different channels. Decryption is per-AP, so pin to the band/channel the
target device actually uses — many clients prefer 5 GHz.

**Keys are configured on the server**, never on the sensor: the sensor has
no key file and writes nothing to disk. Give `netgraph serve` a root-only
key file with `-wifi-key-file` (never flags, so keys do not appear in `ps`
or a shell history). The server turns each passphrase into its PMK and
serves the PMKs and WEP keys — not the passphrases — to sensors that present
the ingest token. A sensor fetches them into memory before it starts
capturing and again every minute. After editing the file, send the server
`SIGHUP` (`kill -HUP`, or `docker kill -s HUP <container>`) to reload it
without a restart; a file that fails to parse is logged and the previous
keys stay in use. SIGHUP also re-reads the ingest and read token files, so a
leaked token can be rotated without downtime. The change reaches every sensor within a minute, and a
removed network's keys are dropped from the sensors' memory. Because
the PMKs travel to the sensors, serve over HTTPS (`-tls-cert`) or a TLS
proxy unless the sensor link is trusted; the server warns otherwise. One
line per *distinct SSID* (the WPA2 key is derived from the passphrase and
the SSID, so the same SSID on both bands needs only one line):

```sh
# on the server
sudo mkdir -p /etc/netgraph
sudo install -m 600 /dev/null /etc/netgraph/wifi.keys
sudo tee /etc/netgraph/wifi.keys >/dev/null <<'EOF'
# WPA/WPA2-PSK: <ssid> <passphrase or 64 hex digits>. The passphrase is the
# rest of the line, so it may contain spaces; the SSID may not.
wpa2 home-iot correct horse battery staple
# WPA3/SAE, OWE or 802.1X: see below. A PMK is <ssid> <64 hex digits>. It may repeat.
pmk some-eap-net 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
# WEP: <index 0-3> <5, 13 or 16 bytes of hex>
wep 0 0102030405
EOF
netgraph serve -token-file /etc/netgraph/server.token -wifi-key-file /etc/netgraph/wifi.keys ...
```

With the systemd unit, drop the file at `/etc/netgraph/wifi.keys`; the
unit loads it as a credential and the server uses it without a flag.
systemd copies credentials when the service starts, so after editing the
file use `systemctl restart netgraph` rather than a reload.

**What can be decrypted — WPA2-PSK yes, WPA3-SAE no.** For WPA2-PSK the
pairwise master key is `PBKDF2(passphrase, SSID)`, a static value, so knowing
the passphrase and capturing a client's 4-way handshake is enough to derive
its keys and decrypt its traffic. WEP likewise. **WPA3-SAE is different by
design**: the master key comes from an ephemeral per-session Dragonfly
exchange, so even with the passphrase a passive observer cannot derive it
(this is SAE's forward secrecy). OWE (open WPA3) is the same. These show up
fully in management and handshake events, and their data isn't decryptable
unless you get that session's PMK from the AP or the client, for instance
`hostapd -dd -K` on a network of your own, and add it as a `pmk` line. Each
association has its own, so list as many as you like (the last 64 per network
are kept): the handshake's MIC picks the right one, and a server reload
(SIGHUP) adds new ones without losing keys already in use. **WPA2/WPA3 "transition" networks
are decryptable per client:** a device that joins over WPA2-PSK can be
decrypted; one that chooses SAE (most modern phones) cannot, on the same
SSID.

For WPA3 devices, capture on the **router/bridge with a wired sensor**
instead — there the AP has already decrypted the traffic. The Wi-Fi sensor's
strengths are WPA2-PSK/IoT decryption and the layer-2 visibility a wired
sensor cannot see.

Decrypted data frames enter the normal flow, DNS, TLS and HTTP pipeline, so
the connection graph looks the same as for a wired capture. Open networks
need no keys.

**Keys survive restarts, and sync across sensors, through the server** — no
configuration needed. Pairwise keys live only in sensor memory, but when a
sensor installs one it ships the handshake's public nonces to the server,
which keeps the latest per client. Each key fetch returns them alongside
the PMKs, and the sensor re-derives the pairwise keys, so a restarted sensor
recovers its decryption coverage, and a second sensor decrypts clients whose
handshake another sensor caught. No key or MIC is ever sent by a sensor, and
nothing is written to the sensor's disk. The server stores only the
cleartext-broadcast nonces; the key file stays a file and is never copied
into the database.

If the interface is not in monitor mode, or no packets are 802.11, the
sensor treats it as Ethernet. Channel hopping is only started for interfaces
whose kernel link type is 802.11.

### OpenWrt

Download the `netgraph-sensor_<version>_linux_<arch>.tar.gz` that matches
your router (`mipsle` for most ramips/MT7621 boards, `mips` for ath79,
`armv7` for ipq40xx/mvebu, `arm64` for filogic/rockchip). Check with `uname -m`
and `opkg print-architecture`. Then:

```sh
scp netgraph-sensor root@router:/usr/bin/
scp openwrt/netgraph-sensor.init root@router:/etc/init.d/netgraph-sensor
scp openwrt/netgraph.config root@router:/etc/config/netgraph
ssh root@router '
  mkdir -p /etc/netgraph && echo "<token>" > /etc/netgraph/sensor.token
  uci set netgraph.sensor.server="http://192.168.1.10:8443"; uci commit netgraph
  /etc/init.d/netgraph-sensor enable && /etc/init.d/netgraph-sensor start'
```

The binary is about 8 MB. On routers with little flash, keep it in
`/tmp` (RAM) and fetch it at boot, or compress it with `upx --lzma`.

To install it as a package instead, build an OpenWrt `.ipk` from the tree
(`IPK_GOARCH` and `IPK_ARCH` select the target; `opkg print-architecture` on
the router says what its architecture is called):

```sh
make ipk IPK_GOARCH=mipsle IPK_ARCH=mipsel_24kc
opkg install bin/ipk/netgraph-sensor_<version>_mipsel_24kc.ipk
```

An `.ipk` is a gzipped tar of `debian-binary`, `control.tar.gz` and
`data.tar.gz` (OpenWrt's opkg refuses the `ar` archive a `.deb` uses). The package installs `/usr/bin/netgraph-sensor`, the procd
init script as `/etc/init.d/netgraph-sensor` and `/etc/config/netgraph`, and
depends only on `libc`. It is not built by the release workflow, and the
OpenWrt architecture names are per target rather than per CPU, so check
`opkg print-architecture` when the default does not match. Set the server and
token as above, then `/etc/init.d/netgraph-sensor enable && /etc/init.d/netgraph-sensor start`.

### Linux with systemd

The `.deb`, `.rpm` and `.apk` packages install `netgraph-sensor.service`
and `/etc/netgraph/sensor.conf`:

```sh
sudo apt install ./netgraph-sensor_<version>_linux_amd64.deb
sudoedit /etc/netgraph/sensor.conf     # NETGRAPH_SENSOR_ARGS=-iface br0 -server https://...
echo "<token>" | sudo tee /etc/netgraph/sensor.token >/dev/null && sudo chmod 600 /etc/netgraph/sensor.token
sudo systemctl enable --now netgraph-sensor
```

The units run as a dynamic, unprivileged user (the sensor with only
`CAP_NET_RAW`) and read tokens through systemd credentials, so the token
files can stay root-only. The server package installs `netgraph.service`
the same way: its token goes in `/etc/netgraph/server.token`, and the
database lives in `/var/lib/netgraph`. It also loads these optional files,
when present, and `netgraph serve` uses each without a flag: a read token in
`/etc/netgraph/read.token`, an agent token in `/etc/netgraph/agent.token`, Wi-Fi keys in `/etc/netgraph/wifi.keys`, and a
certificate and key in `/etc/netgraph/tls.crt` and `/etc/netgraph/tls.key`.
Do not point flags in `server.conf` at `${CREDENTIALS_DIRECTORY}`: systemd
does not expand variables inside an `EnvironmentFile`.

### Nix

`packaging/nix/flake.nix` builds the three binaries with CGO off and a dev
shell. They call themselves `dev-<commit>`, not a release number, so the
fleet never prompts a Nix-built sensor to "upgrade" to the server's version:

```sh
nix build ./packaging/nix#netgraph
nix build ./packaging/nix#netgraph-sensor
nix build ./packaging/nix#netgraph-agent
nix develop ./packaging/nix
```

The server embeds the web UI. The ASN table is downloaded at release time and
is not in git, so a Nix build has none: pass `-asn-file` as for a plain `go
build`. There is no `flake.lock` in the tree; the first build writes one, and
you can keep or ignore it. Use a git checkout (not an extracted tarball), as
the flake's source is the repository root.

## Upgrading

The server creates and migrates the database when it opens it. Before a
release that changes the schema, stop the server and keep a copy: `netgraph
db migrate -backup FILE` writes one and then migrates, and `db backup FILE`
does the backup alone (safe while serving). Both check the copy with `PRAGMA
integrity_check` before renaming it into place.

If the database was written by a newer netgraph, the server refuses to open
it rather than guess: it logs `database schema is version N, newer than this
binary's M (upgrade netgraph)`. Upgrade the server binary and leave the
database alone. The reverse is fine: an older schema is migrated forward on
start.

Sensors report their version. One older than the server gets an `Upgrade`
prompt in Fleet → Sensors saying what to install; netgraph never changes
software on a standalone sensor. Run by [netgraph-client](clients.md), it
follows the server: `netgraph dist fetch -version` the new server's release,
and clients move to it, each checking the release's signature, and putting the
old one back by itself if the new one doesn't stay up. Sensors ask for settings every minute
(`-remote-config`, on by default; `-remote-config=false` ignores them).

A restart is not needed for tokens, Wi-Fi keys or the ASN table: `SIGHUP`
re-reads the token files, `wifi.keys` and the ASN table. Changing a token ends
every web session it started, so the page asks for the new one. Under
systemd, credentials are copied when the unit starts, so after editing a
token file reload (or restart) the unit rather than only sending `SIGHUP`.

Writes made directly to the database file, such as `netgraph label` without
`-server` (or `db vacuum`), are not seen by a running server: stop it first.

## Docker

Images: `ghcr.io/xen0bit/netgraph` (server, with the web UI),
`ghcr.io/xen0bit/netgraph-sensor` and `ghcr.io/xen0bit/netgraph-agent`
(the optional host agent). The compose files in `deploy/compose/`
cover the shapes:

- **`sidecar.yml`**: the sensor shares an application container's network
  namespace (`network_mode: service:app`) and sees its traffic. The lab
  tests run this file as written.
- **`host.yml`**: the sensor on a router or Linux host, with
  `network_mode: host`.
- **`server.yml`**: the server on its own.
- **`agent.yml`**: the host agent on a Docker host, with the host's PID and
  network namespaces ([Host agents](#host-agents)).

The sensor needs only `cap_add: [NET_RAW]`; the examples drop everything
else and run read-only.

The server can also capture, name programs and run VPN listeners itself,
turned on from Fleet → Machines → this server, once its container is given the
capabilities: see [The server's own roles](local.md).

### What a sidecar sees

A sidecar beside a server with published ports (a reverse proxy, say)
mostly sees connections *to* it: they are `in` connections, drawn as each
client's address pointing at the container (filter `dir:in`). Docker
forwards a published IPv4 port with NAT and keeps the client's address.
Some connections lose it on the way in:

- **IPv6 clients**, when the compose network has no IPv6: Docker's
  userland proxy (`docker-proxy`) accepts them on the host and opens a new
  IPv4 connection to the container from the bridge's gateway. The same
  goes for the host connecting to its own published port. All of these
  show as LAN connections from one device, the gateway (`172.18.0.1` or
  similar, often named after the host by reverse DNS), carrying every such
  client's TLS fingerprint and user agent. To see the real clients, give
  the network IPv6 (`enable_ipv6: true` and an IPv6 subnet on the network;
  Docker 27 and later NAT IPv6 with `ip6tables` and keep the client's
  address), or run the proxy and the sensor with `network_mode: host`.
- **Docker's DNS** answers on `127.0.0.11` inside the namespace, on `lo`,
  so a sidecar on `eth0` sees no lookups. The container's own outbound
  connections are still named by their TLS SNI or HTTP Host.
- **Loopback**: traffic between processes in the namespace (a proxy and
  a backend sharing it, the sensor shipping to a server there) never
  reaches `eth0`.
- **Programs**: which program behind the namespace made or accepted a
  connection (the proxy, or a backend's outbound call) takes a host agent
  in the same network namespace, with the host's PID namespace
  ([Host agent](agent.md#linux-in-docker); `sidecar.yml`'s `agent`
  profile).

The capture interface's own MAC is the sensor's device, tagged `router`
and named after the sensor (`-name`).

## Host agents

A sensor sees which device connected where; it can't see which program on
the device did. `netgraph-agent` can, on Linux, macOS and Windows: it reports
each socket and its process to the server, which matches them to the
sensor's connections by protocol, addresses and ports. The graph then draws
`laptop ──runs──▶ firefox ──connects──▶ example.com`, and the tables carry a
process column. On Linux it can also enforce host-wide deny rules in a
dedicated nftables table, off unless asked for.

```
 laptop                                    server
 ┌──────────────────────┐  HTTP(S) POST    ┌───────────────────────────────┐
 │ netgraph-agent       │  JSON, agent     │ netgraph serve                │
 │  /proc, lsof or      │  token           │  -agent-token-file ...        │
 │  GetExtendedTcpTable │ ───────────────► │  matches sockets to the       │
 └──────────────────────┘                  │  sensor's connections         │
                                           └───────────────────────────────┘
```

1. Give the server an agent token: `-agent-token-file /etc/netgraph/agent.token`
   or `$NETGRAPH_AGENT_TOKEN` (the server's systemd unit reads
   `/etc/netgraph/agent.token` when it exists). Agents use it, and nothing
   else does.
2. Install the agent on each host: the `netgraph-agent` package (systemd),
   `deploy/compose/agent.yml` (Docker, `pid: host` and `network_mode: host`),
   the launchd plist in the macOS archive, or a Windows service. [Host
   agent](agent.md#installing) has each.
3. Check it under Manage → Host agents, or with `netgraph agents list`.

On Windows, `packaging/windows/install-service.ps1` installs the agent as the
service `netgraph-agent` (elevated PowerShell; the token file and removal are
in `packaging/windows/README.md`).

Matching needs the sensor and the agent to see the same addresses: an agent
behind NAT from the sensor (a VM on a NAT network, a container on a bridge)
names nothing until it runs where the sensor's addresses are. Connections
shorter than the agent's scan interval (2 s on Linux, 10 s elsewhere) are
usually missed, and hour-precision
windows, which come from rollups, name no programs. See
[Host agent](agent.md#programs-in-the-graph-and-the-tables).

## Several sensors

Any number of sensors can ship to one server, each with its own `-name`
(set it explicitly: the default is the hostname, and two sensors on one host
would otherwise merge). The server learns each sensor's interface prefixes
and uses them, together with the private ranges, to decide which addresses
are local. Sequence numbers, boot IDs and flow IDs are scoped per sensor, so
two sensors can record the same flow ID without colliding; the `sensors`
query and the web UI's Sensors tab show each one's version, interfaces and
counters. Two sensors that see the same packets (say on both sides of a
bridge, or a router and the edge behind it) record them twice: capture each
segment once, or link the two in Fleet → Sensors so each connection is kept
once ([links](concepts.md#links)).

### Sites

A site is a network you run with its own address space: home, an office, a
Docker host. Two Docker hosts both number containers in 172.17.0.0/16, and two
homes may both use 192.168.1.0/24; placing their sensors at different sites
keeps them apart. Everything starts at the `default` site.

Create sites under **Fleet → Sites** (or `POST /api/v1/sites`) and place each
sensor, host agent or enrolled machine at one. A machine's owner can suggest
its site with `-site branch` (or `$NETGRAPH_SITE`) on `netgraph-sensor` and
`netgraph-agent`. The server decides: a person's placement wins, and a
suggestion naming no site is only shown, never creates one. You can place a
sensor before it first reports, so its first batch is already recorded there.
What a sensor records is recorded at the site it was at then: moving it later
leaves its history where it was.

Planning sites:

- **One site per address space**, not per building: a LAN and the Docker host
  on it that NATs its containers are one site if nothing else numbers
  172.17.0.0/16, two if another host does. A machine with its vendor's MAC
  (a laptop) is one device at every site it visits; a private address or a
  MAC a device made up (containers, VMs, a phone's private MAC) is per site.
- **Give a site its prefixes** when traffic reaches it from another site
  through a router or a tunnel: an address with no MAC of its own on the
  sensor's link is placed at the one site whose prefixes hold it.
- **Link sensors that see the same path** (Fleet → Sensors), a router and the
  edge behind it or both ends of a tunnel, so each connection is kept once
  ([links](concepts.md#links)).
- **Place before the first report.** A site starts learning when its first
  sensor reports: for a day, the devices it finds aren't reported as joining.
  What a sensor recorded before it was placed stays at `default`.

`site:branch` in the filter box, or the window bar's site switcher, keeps
every view to one site; Devices → Assets lists each real thing with every site
it was at.

## Securing it

- Always set `NETGRAPH_TOKEN`. Without it (`-no-auth`) anyone who can reach
  the port can write to your database.
- Give host agents their own token (`NETGRAPH_AGENT_TOKEN`); it can report
  processes and read the active policy, nothing else.
- Set `NETGRAPH_READ_TOKEN` unless the server listens on a trusted network
  only. The data includes every device's browsing destinations.
- Use `-tls-cert`/`-tls-key`, or a reverse proxy, when sensors ship across
  networks you do not control.
