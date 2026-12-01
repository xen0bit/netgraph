package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xen0bit/netgraph/internal/clientproto"
	"github.com/xen0bit/netgraph/internal/release"
)

// The roles, in the order they start.
var allRoles = []string{"sensor", "agent", "edge", "vpn"}

func parseRoles(s string) ([]string, error) {
	var out []string
	for _, r := range strings.Split(s, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if !slices.Contains(allRoles, r) {
			return nil, fmt.Errorf("%q is not a role (%s)", r, strings.Join(allRoles, ", "))
		}
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out, nil
}

// roleFlags are each role's extra flags, from -<role>-flags.
type roleFlags map[string]*string

func (f *roleFlags) of(role string) flagString {
	if *f == nil {
		*f = roleFlags{}
	}
	s := new(string)
	(*f)[role] = s
	return flagString{s}
}

type flagString struct{ s *string }

func (f flagString) String() string {
	if f.s == nil {
		return ""
	}
	return *f.s
}
func (f flagString) Set(v string) error { *f.s = v; return nil }

func (f roleFlags) args(role string) []string {
	if p := f[role]; p != nil {
		return strings.Fields(*p)
	}
	return nil
}

func defaultStateDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "netgraph-client")
	case "darwin":
		return "/Library/Application Support/netgraph-client"
	}
	return "/var/lib/netgraph-client"
}

// state is what enroll leaves for run: no more than a sensor's token file
// would be, plus where the server is.
type state struct {
	Dir        string `json:"-"`
	Server     string `json:"server"`
	Name       string `json:"name"`
	CAFile     string `json:"ca_file,omitempty"`
	Insecure   bool   `json:"insecure_skip_verify,omitempty"`
	Credential string `json:"credential"`
}

const stateFile = "client.json"

func (s state) save() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := filepath.Join(s.Dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.Dir, stateFile))
}

func loadState(dir string) (state, error) {
	var s state
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, fmt.Errorf("not enrolled: no %s in %s (netgraph-client enroll first)", stateFile, dir)
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	if s.Server == "" || s.Name == "" || s.Credential == "" {
		return s, fmt.Errorf("%s is incomplete: enroll again", filepath.Join(dir, stateFile))
	}
	s.Dir = dir
	return s, nil
}

// conn talks to the server.
type conn struct {
	base   string
	client *http.Client
}

func newConn(server, caFile string, insecure bool) (*conn, error) {
	if !strings.HasPrefix(server, "https://") && !strings.HasPrefix(server, "http://") {
		return nil, fmt.Errorf("%q isn't an http(s) URL", server)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure} //nolint:gosec // asked for, for testing
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	return &conn{base: strings.TrimRight(server, "/"), client: &http.Client{Transport: tr, Timeout: 5 * time.Minute}}, nil
}

func (c *conn) do(ctx context.Context, method, path, cred string, body any, max int64) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: answer too large", path)
	}
	if resp.StatusCode/100 != 2 {
		var e struct{ Error string }
		_ = json.Unmarshal(b, &e)
		return nil, &httpErr{code: resp.StatusCode, msg: fmt.Sprintf("%s: %s %s", path, resp.Status, e.Error)}
	}
	return b, nil
}

type httpErr struct {
	code int
	msg  string
}

func (e *httpErr) Error() string { return e.msg }

func (c *conn) enroll(ctx context.Context, name, token string) (string, error) {
	b, err := c.do(ctx, http.MethodPost, clientproto.EnrollPath, "", map[string]string{"client": name, "token": token}, 4096)
	if err != nil {
		return "", err
	}
	var out struct{ Credential string }
	if err := json.Unmarshal(b, &out); err != nil || out.Credential == "" {
		return "", errors.New("the server answered without a credential")
	}
	return out.Credential, nil
}

// wait holds a request open until the server's generation for this client
// differs from since (woke, with the new one), or the server gives up.
func (c *conn) wait(ctx context.Context, cred string, since uint64) (uint64, bool, error) {
	b, err := c.do(ctx, http.MethodGet, clientproto.WaitPath+"?gen="+strconv.FormatUint(since, 10), cred, nil, 4096)
	if err != nil || len(b) == 0 {
		return since, false, err
	}
	var w clientproto.Wait
	if err := json.Unmarshal(b, &w); err != nil {
		return since, false, fmt.Errorf("%s: %w", clientproto.WaitPath, err)
	}
	return w.Gen, w.Gen != since, nil
}

func (c *conn) manifest(ctx context.Context, cred string, rep clientproto.Report) (*clientproto.Manifest, error) {
	b, err := c.do(ctx, http.MethodPost, clientproto.ManifestPath, cred, rep, 2<<20)
	if err != nil {
		return nil, err
	}
	var m clientproto.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (c *conn) archive(ctx context.Context, cred, version string, a release.Archive) ([]byte, error) {
	b, err := c.do(ctx, http.MethodGet, clientproto.DistPath+version+"/"+a.File, cred, nil, release.MaxBinary)
	if err != nil {
		return nil, err
	}
	// The archive is the one the release key signed, or nothing runs.
	if err := a.Check(b); err != nil {
		return nil, err
	}
	return b, nil
}
