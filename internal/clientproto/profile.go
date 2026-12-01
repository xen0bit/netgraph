package clientproto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ProfileName is the veepin profile the vpn role connects with:
// `VEEPIN_PROFILE_DIR=<dir> veepin connect netgraph`.
const ProfileName = "netgraph"

var (
	optionKey = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	protoName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Limits on what the server may send for a profile.
const (
	maxOptions   = 32
	maxValue     = 4 << 10
	maxFileBytes = 64 << 10
)

// Profile is the files the vpn role writes under dir for a protocol other than
// WireGuard: each file the options name, the client's key, and the veepin
// profile itself (profiles/netgraph.json), by path. secret is the one the
// client holds, keyPEM its certificate's key and wgKey its WireGuard private
// key, for the protocol's credential. Sum, a
// digest of all of it, changes when anything the connection uses does.
//
// What the server sent is data, and checked as such: option keys and the
// protocol are names, values hold no line breaks, and a file goes only where
// the client puts it, never where the server says.
func (v *VPN) Profile(dir, secret, keyPEM, wgKey string) (files map[string][]byte, sum string, err error) {
	if v.WireGuard() {
		return nil, "", errors.New("a WireGuard peer connects with a wg-quick config, not a profile")
	}
	if !protoName.MatchString(v.Protocol) {
		return nil, "", fmt.Errorf("%q isn't a protocol name", v.Protocol)
	}
	if len(v.Options)+len(v.Files) > maxOptions {
		return nil, "", errors.New("too many options")
	}
	opts := map[string]string{}
	for k, val := range v.Options {
		if !optionKey.MatchString(k) || len(val) > maxValue || strings.ContainsAny(val, "\r\n\x00") {
			return nil, "", fmt.Errorf("option %q isn't one a profile can hold", k)
		}
		opts[k] = val
	}
	files = map[string][]byte{}
	put := func(opt, content string) error {
		if !optionKey.MatchString(opt) || len(content) > maxFileBytes {
			return fmt.Errorf("file option %q isn't one a profile can hold", opt)
		}
		if _, ok := opts[opt]; ok {
			return fmt.Errorf("option %q given twice", opt)
		}
		path := filepath.Join(dir, "files", opt)
		files[path] = []byte(content)
		opts[opt] = path
		return nil
	}
	for k, content := range v.Files {
		if err := put(k, content); err != nil {
			return nil, "", err
		}
	}
	if v.SecretOption != "" {
		if secret == "" {
			return nil, "", errors.New("no secret yet for " + v.Protocol)
		}
		if !optionKey.MatchString(v.SecretOption) || strings.ContainsAny(secret, "\r\n\x00") {
			return nil, "", errors.New("the secret's option isn't one a profile can hold")
		}
		if _, ok := opts[v.SecretOption]; ok {
			return nil, "", fmt.Errorf("option %q given twice", v.SecretOption)
		}
		opts[v.SecretOption] = secret
	}
	if v.CertOption != "" || v.KeyOption != "" {
		if v.Cert == "" || keyPEM == "" {
			return nil, "", errors.New("no certificate yet for " + v.Protocol)
		}
		if err := put(v.CertOption, v.Cert); err != nil {
			return nil, "", err
		}
		if err := put(v.KeyOption, keyPEM); err != nil {
			return nil, "", err
		}
	}
	if v.NebulaKeyOption != "" {
		raw, err := base64.StdEncoding.DecodeString(wgKey)
		if err != nil || len(raw) != 32 {
			return nil, "", errors.New("no WireGuard key for " + v.Protocol)
		}
		if err := put(v.NebulaKeyOption, string(pem.EncodeToMemory(&pem.Block{Type: "NEBULA X25519 PRIVATE KEY", Bytes: raw}))); err != nil {
			return nil, "", err
		}
	}
	if v.WGKeyOption != "" {
		if wgKey == "" || strings.ContainsAny(wgKey, "\r\n\x00") || !optionKey.MatchString(v.WGKeyOption) {
			return nil, "", errors.New("no WireGuard key for " + v.Protocol)
		}
		if _, ok := opts[v.WGKeyOption]; ok {
			return nil, "", fmt.Errorf("option %q given twice", v.WGKeyOption)
		}
		opts[v.WGKeyOption] = wgKey
	}
	prof, err := json.MarshalIndent(struct {
		Name     string            `json:"name"`
		Protocol string            `json:"protocol"`
		Options  map[string]string `json:"options"`
	}{ProfileName, v.Protocol, opts}, "", "  ")
	if err != nil {
		return nil, "", err
	}
	files[filepath.Join(dir, "profiles", ProfileName+".json")] = prof
	h := sha256.New()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		fmt.Fprintf(h, "%s\x00%d\x00", p, len(files[p]))
		h.Write(files[p])
	}
	for _, r := range v.Routes {
		fmt.Fprintf(h, "route\x00%s\x00", r)
	}
	return files, hex.EncodeToString(h.Sum(nil)), nil
}

// SecretSum is what a client reports for the secret it holds.
func SecretSum(secret string) string {
	if secret == "" {
		return ""
	}
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}
