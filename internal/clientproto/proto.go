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
	// VPNCSR is a PEM certificate request for the key the vpn role holds,
	// for protocols that authenticate it with a certificate the server
	// signs. The key never leaves the client.
	VPNCSR string `json:"vpn_csr,omitempty"`
	// VPNSecretSum is the SHA-256 (hex) of the secret the vpn role holds for
	// a protocol that authenticates with one, so the server knows whether to
	// send it a new one. Never the secret.
	VPNSecretSum string `json:"vpn_secret_sum,omitempty"`
	// Roles is how each role it runs is doing.
	Roles map[string]RoleStatus `json:"roles,omitempty"`
}

// RoleStatus is how one role is doing, as the client sees it.
type RoleStatus struct {
	Version  string `json:"version,omitempty"`
	Since    int64  `json:"since,omitempty"`    // when it last started, Unix milliseconds; 0 when it isn't running
	Restarts int    `json:"restarts,omitempty"` // since the client started
	// LastExit is why it last stopped, with its last line on stderr: at
	// most MaxExitText bytes, of text from the role's binary.
	LastExit   string `json:"last_exit,omitempty"`
	LastExitAt int64  `json:"last_exit_at,omitempty"`
}

// MaxExitText bounds RoleStatus.LastExit.
const MaxExitText = 256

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
	// Gen numbers the server's changes to what this client should run; a
	// wait on WaitPath with it answers once it differs.
	Gen uint64 `json:"gen"`
}

// Wait is the server's answer to a wait that saw a change: the generation it
// saw. It says nothing of what changed: the manifest does.
type Wait struct {
	Gen uint64 `json:"gen"`
}

// VPN is what the vpn role connects with. For WireGuard (Protocol "" or
// "wireguard"), a peer the server made for the client's own public key, whose
// private key never leaves the client. For another protocol, veepin's connect
// options for it: the server's address and settings, what verifies the
// server, and the client's own credential, a certificate the server signed
// for the client's key or a secret the server made for it.
type VPN struct {
	Edge       string   `json:"edge"`
	Listener   string   `json:"listener"`
	Endpoint   string   `json:"endpoint"` // host:port
	ServerKey  string   `json:"server_key"`
	Address    string   `json:"address"` // the client's tunnel address, CIDR
	Routes     []string `json:"routes,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	PresharedB string   `json:"preshared_key,omitempty"`

	Protocol string            `json:"protocol,omitempty"`
	Options  map[string]string `json:"options,omitempty"` // veepin connect options: no paths
	Files    map[string]string `json:"files,omitempty"`   // option -> the file's content, which the client writes and names
	// Secret is sent only when the client doesn't hold it (VPNSecretSum), to
	// put in option SecretOption.
	Secret       string `json:"secret,omitempty"`
	SecretOption string `json:"secret_option,omitempty"`
	// Cert is the certificate the server signed for the client's key, for
	// options CertOption and KeyOption.
	Cert       string `json:"cert,omitempty"`
	CertOption string `json:"cert_option,omitempty"`
	KeyOption  string `json:"key_option,omitempty"`
	// WGKeyOption is the option taking the client's own WireGuard private key
	// (AmneziaWG), which never leaves it: the server made a peer for its
	// public half.
	WGKeyOption string `json:"wg_key_option,omitempty"`
	// NebulaKeyOption is the file option taking that same key as Nebula reads
	// it (a NEBULA X25519 PRIVATE KEY PEM): a Nebula certificate is for the
	// client's WireGuard key.
	NebulaKeyOption string `json:"nebula_key_option,omitempty"`
}

// WireGuard is whether v is a WireGuard peer, connected with a wg-quick config.
func (v *VPN) WireGuard() bool { return v.Protocol == "" || v.Protocol == "wireguard" }

// Paths, under the server's URL.
const (
	EnrollPath   = "/api/v1/client/enroll"
	ManifestPath = "/api/v1/client/manifest"
	DistPath     = "/api/v1/client/dist/" // + version/file
	WaitPath     = "/api/v1/client/wait"  // ?gen=N
)
