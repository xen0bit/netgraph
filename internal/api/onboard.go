package api

import (
	"bytes"
	"embed"
	"errors"
	htmltemplate "html/template"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/release"
	"github.com/xen0bit/netgraph/internal/store"
)

// Onboarding: a client enrollment's token is also a one-time URL,
// /e/<token>, good for as long as the token is. Fetched by curl or wget it's
// a shell installer, by PowerShell a PowerShell one, and in a browser a page
// with the commands. Each installer downloads netgraph-client from the
// release the server offers (the archive the release key signed, checked
// against the manifest's SHA-256), enrolls with the token, and installs a
// service that runs it within the roles a person chose for the machine.
//
// The installers are the one thing the server gives a machine that the
// release key didn't sign. So they're fixed templates built into this
// binary, filled only with values checked against a safe alphabet (the
// server's URL, the token, the client's name and roles, and the version),
// and nothing a person configures can change them. From the first run on,
// the client again runs only what the release key signed.
//
// None of it needs a session: the token is the credential, and an unknown or
// spent one gets 404. Requests are rate-limited by address.

//go:embed onboard/install.sh.tmpl onboard/install.ps1.tmpl onboard/page.html.tmpl
var onboardFS embed.FS

var (
	installSh  = template.Must(template.ParseFS(onboardFS, "onboard/install.sh.tmpl"))
	installPS1 = template.Must(template.ParseFS(onboardFS, "onboard/install.ps1.tmpl"))
	onboardPg  = htmltemplate.Must(htmltemplate.ParseFS(onboardFS, "onboard/page.html.tmpl"))

	safeURL     = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~\-/]*)?$|^https?://\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?(/[A-Za-z0-9._~\-/]*)?$`)
	safeToken   = regexp.MustCompile(`^[A-Za-z0-9_\-]{16,128}$`)
	safeVersion = regexp.MustCompile(`^[0-9A-Za-z.\-+]{1,64}$`)
	safeOSArch  = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
)

func (s *Server) registerOnboardRoutes() {
	s.mux.HandleFunc("GET /e/{token}", s.onboard(s.onboardIndex))
	s.mux.HandleFunc("GET /e/{token}/install.sh", s.onboard(s.onboardScript(installSh, "text/x-shellscript")))
	s.mux.HandleFunc("GET /e/{token}/install.ps1", s.onboard(s.onboardScript(installPS1, "text/plain")))
	s.mux.HandleFunc("GET /e/{token}/enrollment", s.onboard(s.onboardEnrollment))
	s.mux.HandleFunc("GET /e/{token}/client", s.onboard(s.onboardClient))
	s.mux.HandleFunc("GET /e/{token}/dist/{file}", s.onboard(s.onboardDist))
}

// onboarding is what a live token's routes know.
type onboarding struct {
	Server  string
	Token   string
	Client  string
	Roles   []string
	Release string // "" when the server holds none
	Expires time.Time
}

func (o onboarding) RolesCSV() string { return strings.Join(o.Roles, ",") }

func (s *Server) onboard(h func(http.ResponseWriter, *http.Request, onboarding)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex")
		if !s.onboardLimit.allow(remoteAddr(r)) {
			httpError(w, http.StatusTooManyRequests, errors.New("too many requests: try again in a minute"))
			return
		}
		if s.ingestToken() == "" {
			http.NotFound(w, r)
			return
		}
		tok := r.PathValue("token")
		if !safeToken.MatchString(tok) {
			http.NotFound(w, r)
			return
		}
		c, err := s.cfg.Store.ClientEnrollment(r.Context(), hashSecret(tok))
		if errors.Is(err, store.ErrNoClient) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		server, err := s.publicURL(r)
		if err != nil {
			httpError(w, http.StatusBadRequest, err)
			return
		}
		o := onboarding{Server: server, Token: tok, Client: c.Name, Roles: c.Roles}
		if c.EnrollExpires != nil {
			o.Expires = *c.EnrollExpires
		}
		for _, role := range o.Roles {
			if !slices.Contains(store.ClientRoles, role) {
				s.fail(w, errors.New("a client's roles aren't ones the server knows"))
				return
			}
		}
		if s.cfg.Dist != nil {
			if v, err := s.cfg.Dist.Offer(buildinfo.Version); err == nil && safeVersion.MatchString(v) {
				o.Release = v
			}
		}
		h(w, r, o)
	}
}

// publicURL is the server's URL as a client should reach it: -public-url, or
// the request's own, its scheme from TLS or from a -trusted-proxy's
// X-Forwarded-Proto.
func (s *Server) publicURL(r *http.Request) (string, error) {
	u := strings.TrimRight(s.cfg.PublicURL, "/")
	if u == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		} else if s.fromTrustedProxy(r) && r.Header.Get("X-Forwarded-Proto") == "https" {
			scheme = "https"
		}
		u = scheme + "://" + r.Host
	}
	if !safeURL.MatchString(u) {
		return "", errors.New("the server's URL has characters an installer can't carry: set serve -public-url")
	}
	return u, nil
}

func (s *Server) fromTrustedProxy(r *http.Request) bool {
	p := s.proxyAuth()
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	for _, pre := range p.Trusted {
		if pre.Contains(ap.Addr().Unmap()) {
			return true
		}
	}
	return false
}

func remoteAddr(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ap.Addr().Unmap().String()
}

// onboardIndex answers the URL itself: an installer for curl, wget and
// PowerShell, the page for anything else.
func (s *Server) onboardIndex(w http.ResponseWriter, r *http.Request, o onboarding) {
	ua := r.Header.Get("User-Agent")
	switch {
	case strings.HasPrefix(ua, "curl/"), strings.HasPrefix(ua, "Wget"), strings.Contains(ua, "uclient-fetch"):
		s.onboardScript(installSh, "text/x-shellscript")(w, r, o)
	case strings.Contains(ua, "PowerShell"):
		s.onboardScript(installPS1, "text/plain")(w, r, o)
	default:
		var b bytes.Buffer
		if err := onboardPg.Execute(&b, o); err != nil {
			s.fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		_, _ = w.Write(b.Bytes())
	}
}

func (s *Server) onboardScript(t *template.Template, ctype string) func(http.ResponseWriter, *http.Request, onboarding) {
	return func(w http.ResponseWriter, r *http.Request, o onboarding) {
		// Every value is checked again where it's put into a script.
		if !safeURL.MatchString(o.Server) || !safeToken.MatchString(o.Token) || !validName(o.Client) ||
			(o.Release != "" && !safeVersion.MatchString(o.Release)) {
			s.fail(w, errors.New("an onboarding value failed its check"))
			return
		}
		var b bytes.Buffer
		if err := t.Execute(&b, o); err != nil {
			s.fail(w, err)
			return
		}
		w.Header().Set("Content-Type", ctype+"; charset=utf-8")
		_, _ = w.Write(b.Bytes())
	}
}

func validName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for _, c := range n {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// onboardEnrollment is what `netgraph-client enroll <url>` reads: the name
// the machine was added under.
func (s *Server) onboardEnrollment(w http.ResponseWriter, _ *http.Request, o onboarding) {
	writeJSON(w, map[string]any{"server": o.Server, "client": o.Client, "roles": o.Roles, "release": o.Release, "expires": o.Expires.UnixMilli()})
}

// onboardClient names the netgraph-client archive for a platform, and its
// SHA-256 from the signed manifest: "<file> <sha256>".
func (s *Server) onboardClient(w http.ResponseWriter, r *http.Request, o onboarding) {
	q := r.URL.Query()
	p := release.Platform{OS: q.Get("os"), Arch: q.Get("arch"), ARM: q.Get("arm")}
	if !safeOSArch.MatchString(p.OS) || !safeOSArch.MatchString(p.Arch) || (p.ARM != "" && !safeOSArch.MatchString(p.ARM)) {
		httpError(w, http.StatusBadRequest, errors.New("os and arch, as Go names them"))
		return
	}
	a, ok := s.onboardArchive(o, func(m *release.Manifest) (release.Archive, bool) { return m.For(release.Binaries["client"], p) })
	if !ok {
		httpError(w, http.StatusNotFound, errors.New("the release the server offers has no netgraph-client for "+p.OS+"/"+p.Arch+p.ARM))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(a.File + " " + a.SHA256 + "\n"))
}

// onboardDist serves a netgraph-client archive of the offered release, and
// nothing else.
func (s *Server) onboardDist(w http.ResponseWriter, r *http.Request, o onboarding) {
	file := r.PathValue("file")
	a, ok := s.onboardArchive(o, func(m *release.Manifest) (release.Archive, bool) {
		for _, a := range m.Archives {
			if a.File == file && a.Binary == release.Binaries["client"] {
				return a, true
			}
		}
		return release.Archive{}, false
	})
	if !ok {
		http.NotFound(w, r)
		return
	}
	b, err := s.cfg.Dist.Archive(o.Release, a.File)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := a.Check(b); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}

func (s *Server) onboardArchive(o onboarding, pick func(*release.Manifest) (release.Archive, bool)) (release.Archive, bool) {
	if o.Release == "" || s.cfg.Dist == nil {
		return release.Archive{}, false
	}
	m, _, _, err := s.cfg.Dist.Manifest(o.Release)
	if err != nil {
		return release.Archive{}, false
	}
	return pick(m)
}

// rateLimit allows each address n requests a minute.
type rateLimit struct {
	mu    sync.Mutex
	n     int
	start time.Time
	seen  map[string]int
}

func (l *rateLimit) allow(addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); now.Sub(l.start) > time.Minute || l.seen == nil {
		l.start, l.seen = now, map[string]int{}
	}
	if len(l.seen) > 4096 {
		return false
	}
	l.seen[addr]++
	return l.seen[addr] <= l.n
}
