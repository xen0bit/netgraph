// Package clientproto is what netgraph-client and the server say to each
// other, beyond enrolling: the client's report of itself, and the server's
// answer of what to run. It's shared by both ends and imports nothing heavy,
// so the client stays small enough for a router.
package clientproto

// Report is what a client says about itself each time it asks what to run.
type Report struct {
	Version string            `json:"version"` // the client's own
	OS      string            `json:"os"`
	Arch    string            `json:"arch"`
	ARM     string            `json:"arm,omitempty"`
	Allowed []string          `json:"allowed"`           // the roles the machine allows (-roles)
	Running map[string]string `json:"running,omitempty"` // role -> the version it runs
	VPNKey  string            `json:"vpn_key,omitempty"` // its WireGuard public key, for the vpn role
}

// Manifest is the server's answer: the roles it asks the client to run, and
// the release to run them from, as the release key signed it. The client
// checks the signature itself; the server only chose the release.
type Manifest struct {
	Client    string   `json:"client"`
	Roles     []string `json:"roles"`
	Server    string   `json:"server"`            // the server's own version
	Release   string   `json:"release,omitempty"` // the release offered; "" when the server holds none
	Signed    []byte   `json:"signed,omitempty"`  // release.json, byte for byte as signed
	Signature []byte   `json:"signature,omitempty"`
	VPN       *VPN     `json:"vpn,omitempty"`
	EdgeKey   string   `json:"edge_key,omitempty"` // the controller's public key, for the edge role
	PollS     int      `json:"poll_s"`             // seconds until it should ask again
}

// VPN is what the vpn role connects with: a WireGuard peer the server made
// for the client's own public key. The private key never leaves the client.
type VPN struct {
	Edge       string   `json:"edge"`
	Listener   string   `json:"listener"`
	Endpoint   string   `json:"endpoint"` // host:port
	ServerKey  string   `json:"server_key"`
	Address    string   `json:"address"` // the client's tunnel address, CIDR
	Routes     []string `json:"routes,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	PresharedB string   `json:"preshared_key,omitempty"`
}

// Paths, under the server's URL.
const (
	EnrollPath   = "/api/v1/client/enroll"
	ManifestPath = "/api/v1/client/manifest"
	DistPath     = "/api/v1/client/dist/" // + version/file
)
