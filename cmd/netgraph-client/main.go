// netgraph-client is a small loader: enrolled once with a server, it asks that
// server what to run (a sensor, a host agent, an edge, a VPN connection),
// fetches the binaries from the release the server offers, checks them
// against the release key built in here, and runs and supervises them.
//
// What it runs is bounded twice. The server can choose only among releases the
// release key signed, never a binary of its own; and only roles this machine
// allows with -roles, never more. On Linux a binary runs from memory
// (memfd), so a sensor under it still writes nothing but its credential.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xen0bit/netgraph/internal/buildinfo"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "run":
		var service bool
		if service, err = runService(os.Args[2:]); !service {
			err = runRun(os.Args[2:])
		}
	case "version", "-version", "--version":
		fmt.Println(buildinfo.String("netgraph-client"))
	case "-h", "-help", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "netgraph-client: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netgraph-client:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: netgraph-client <command> [flags]

commands:
  enroll   spend a one-time token, or onboarding URL, for this machine's credential
  run      run what the server asks of this machine, within -roles
  version  print the version

Fleet → Add a client, in the server's web UI, shows the command for a machine.
`)
}

// runEnroll spends the enrollment token and keeps what run needs: the
// server, this machine's name, and its credential.
func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	server := fs.String("server", "", "the netgraph server's URL")
	name := fs.String("name", hostname(), "this machine's name, as the server enrolled it")
	token := fs.String("token", "", "the one-time enrollment token (or -token-file, or $NETGRAPH_ENROLL_TOKEN)")
	tokenFile := fs.String("token-file", "", "a file holding the enrollment token")
	stateDir := fs.String("state-dir", envOr("NETGRAPH_CLIENT_STATE_DIR", defaultStateDir()), "where the credential is kept (mode 0700)")
	caFile := fs.String("ca-file", "", "PEM CA bundle to verify the server's certificate")
	insecure := fs.Bool("insecure-skip-verify", false, "don't verify the server's certificate (testing only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// enroll <url> [flags]: flags may follow the URL.
	onboard := ""
	if fs.NArg() > 0 {
		onboard = fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return err
		}
	}
	tok := strings.TrimSpace(*token)
	if fs.NArg() > 0 {
		return errors.New("enroll takes one onboarding URL, or none with -server and -token")
	}
	if onboard != "" {
		// The onboarding URL a person was given: the server, the token, and
		// the name the machine was added under.
		base, t, err := parseOnboardURL(onboard)
		if err != nil {
			return err
		}
		if *server == "" {
			*server = base
		}
		if tok == "" {
			tok = t
		}
		named := false
		fs.Visit(func(f *flag.Flag) { named = named || f.Name == "name" })
		if !named {
			c, err := newConn(*server, *caFile, *insecure)
			if err != nil {
				return err
			}
			b, err := c.do(context.Background(), "GET", "/e/"+tok+"/enrollment", "", nil, 4096)
			if err != nil {
				return fmt.Errorf("reading the onboarding URL (spent, or past its day?): %w", err)
			}
			var info struct {
				Client string `json:"client"`
			}
			if err := json.Unmarshal(b, &info); err != nil || info.Client == "" {
				return errors.New("the onboarding URL didn't name this machine")
			}
			*name = info.Client
		}
	}
	if tok == "" && *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("NETGRAPH_ENROLL_TOKEN"))
	}
	if *server == "" || tok == "" {
		return errors.New("-server and an enrollment token are required")
	}
	c, err := newConn(*server, *caFile, *insecure)
	if err != nil {
		return err
	}
	cred, err := c.enroll(context.Background(), *name, tok)
	if err != nil {
		return err
	}
	st := state{Dir: *stateDir, Server: strings.TrimRight(*server, "/"), Name: *name, CAFile: *caFile, Insecure: *insecure, Credential: cred}
	if err := st.save(); err != nil {
		return err
	}
	fmt.Printf("enrolled %s with %s; state in %s. Start: netgraph-client run -roles <roles>\n", *name, st.Server, *stateDir)
	return nil
}

func runRun(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runRunCtx(ctx, args)
}

func runRunCtx(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	stateDir := fs.String("state-dir", envOr("NETGRAPH_CLIENT_STATE_DIR", defaultStateDir()), "where enroll kept the credential")
	roles := fs.String("roles", os.Getenv("NETGRAPH_CLIENT_ROLES"), "the roles this machine allows: sensor, agent, edge, vpn (comma-separated). The server may ask for fewer, never more; $NETGRAPH_CLIENT_ROLES")
	logLevel := fs.String("log-level", "info", "debug, info, warn or error")
	selfUpd := fs.Bool("self-update", envBool("NETGRAPH_CLIENT_SELF_UPDATE", true), "update this client itself to the release the server offers, when it's newer and signed; off for a package's or an image's install, which update with it; $NETGRAPH_CLIENT_SELF_UPDATE")
	var extra roleFlags
	for _, r := range allRoles {
		env := "NETGRAPH_CLIENT_" + strings.ToUpper(r) + "_FLAGS"
		v := extra.of(r)
		_ = v.Set(os.Getenv(env))
		fs.Var(v, r+"-flags", "extra flags for the "+r+" role's binary, as one string; $"+env)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	allowed, err := parseRoles(*roles)
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return errors.New("-roles is required: the roles this machine allows the server to run")
	}
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	if err := enrollFromEnv(*stateDir); err != nil {
		return err
	}
	st, err := loadState(*stateDir)
	if err != nil {
		return err
	}
	c, err := newConn(st.Server, st.CAFile, st.Insecure)
	if err != nil {
		return err
	}
	sup := &supervisor{log: log, conn: c, state: st, allowed: allowed, extra: extra, noSelfUpdate: !*selfUpd}
	if *selfUpd {
		if sup.exe, err = selfExe(); err != nil {
			log.Warn("can't find this client's own binary: it won't update itself", "err", err)
			sup.noSelfUpdate = true
		}
	}
	return sup.run(ctx)
}

// enrollFromEnv enrolls a machine that isn't yet, when its environment
// holds the server and a one-time token ($NETGRAPH_SERVER,
// $NETGRAPH_ENROLL_TOKEN, and $NETGRAPH_CLIENT_NAME or the hostname): so a
// container or an installed service starts with one step. An enrolled
// machine ignores them: the token is spent.
func enrollFromEnv(stateDir string) error {
	if _, err := os.Stat(filepath.Join(stateDir, stateFile)); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	server, tok := os.Getenv("NETGRAPH_SERVER"), os.Getenv("NETGRAPH_ENROLL_TOKEN")
	if server == "" || tok == "" {
		return nil
	}
	args := []string{"-server", server, "-state-dir", stateDir}
	if n := os.Getenv("NETGRAPH_CLIENT_NAME"); n != "" {
		args = append(args, "-name", n)
	}
	if ca := os.Getenv("NETGRAPH_CA_FILE"); ca != "" {
		args = append(args, "-ca-file", ca)
	}
	return runEnroll(args)
}

// parseOnboardURL splits https://server[/prefix]/e/<token> into the
// server's URL and the token.
func parseOnboardURL(raw string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", "", fmt.Errorf("%q isn't an onboarding URL (https://server/e/<token>)", raw)
	}
	i := strings.LastIndex(u.Path, "/e/")
	tok := ""
	if i >= 0 {
		tok, _, _ = strings.Cut(u.Path[i+3:], "/")
	}
	if tok == "" {
		return "", "", fmt.Errorf("%q isn't an onboarding URL (https://server/e/<token>)", raw)
	}
	return u.Scheme + "://" + u.Host + u.Path[:i], tok, nil
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// envBool reads a true/false setting from the environment, or def.
func envBool(name string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}
