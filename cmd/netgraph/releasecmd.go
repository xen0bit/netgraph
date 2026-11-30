package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xen0bit/netgraph/internal/dist"
	"github.com/xen0bit/netgraph/internal/release"
)

// runRelease is what CI does with the release key: make one, and sign a
// release's manifest. The key is the project's, not a server's; a server only
// checks what it signed (runDist).
func runRelease(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, `usage: netgraph release <keygen|sign|verify> [flags]

  keygen -out FILE         make a release key (FILE, mode 0600) and print its public half
  sign -dist DIR -version V  write DIR/release.json and its signature, from the
                           archives goreleaser left in DIR; the key from
                           $NETGRAPH_RELEASE_KEY or -key-file
  verify -dir DIR          check DIR/release.json against the built-in keys,
                           and every archive it names that DIR holds
`)
		return flag.ErrHelp
	}
	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("release keygen", flag.ContinueOnError)
		out := fs.String("out", "", "where to write the private key (refuses to overwrite)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("-out is required")
		}
		priv, pub, err := release.GenerateKey()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(priv + "\n"); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Println(pub)
		return nil
	case "sign":
		fs := flag.NewFlagSet("release sign", flag.ContinueOnError)
		dir := fs.String("dist", "dist", "goreleaser's output directory")
		version := fs.String("version", "", "the release's version, as tagged (v0.3.0)")
		keyFile := fs.String("key-file", "", "the release key (default $NETGRAPH_RELEASE_KEY)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *version == "" {
			return errors.New("-version is required")
		}
		keyText := os.Getenv("NETGRAPH_RELEASE_KEY")
		if *keyFile != "" {
			b, err := os.ReadFile(*keyFile)
			if err != nil {
				return err
			}
			keyText = string(b)
		}
		key, err := release.ParsePrivateKey(keyText)
		if err != nil {
			return err
		}
		files := map[string][]byte{}
		entries, err := os.ReadDir(*dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if _, _, ok := release.ParseArchiveName(e.Name()); !ok {
				continue
			}
			b, err := os.ReadFile(filepath.Join(*dir, e.Name()))
			if err != nil {
				return err
			}
			files[e.Name()] = b
		}
		m, err := release.Build(*version, files)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, dist.ManifestFile), raw, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, dist.SignatureFile), release.Sign(key, raw), 0o644); err != nil {
			return err
		}
		fmt.Printf("signed %d archives of %s with %s\n", len(m.Archives), *version, release.PublicKeyText(key))
		return nil
	case "verify":
		fs := flag.NewFlagSet("release verify", flag.ContinueOnError)
		dir := fs.String("dir", "dist", "a directory holding release.json, its signature and archives")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		m, n, err := dist.VerifyDir(*dir)
		if err != nil {
			return err
		}
		fmt.Printf("%s: signed, %d archives named, %d here and intact\n", m.Version, len(m.Archives), n)
		return nil
	}
	return fmt.Errorf("unknown release command %q", args[0])
}

// runDist fills the server's store of signed releases, which it offers to
// netgraph-client: from GitHub, or from files carried in.
func runDist(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, `usage: netgraph dist <fetch|import|list> [flags]

  fetch -version V [-dir DIR]   download release V's signed manifest and the
                                archives clients run, checking each
  import -dir DIR SRC           copy a release from SRC (release.json, its
                                signature and the archives), checking each:
                                for a server with no way out
  list [-dir DIR]               the releases DIR holds

DIR is serve's -dist-dir (default $NETGRAPH_DIST_DIR or /var/lib/netgraph/dist).
Nothing is kept that the release key didn't sign.
`)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("dist "+args[0], flag.ContinueOnError)
	dir := fs.String("dir", envOr("NETGRAPH_DIST_DIR", dist.DefaultDir), "the store of releases")
	version := fs.String("version", "", "the release, as tagged (v0.3.0)")
	repo := fs.String("repo", "xen0bit/netgraph", "the GitHub repository releases come from")
	all := fs.Bool("all", false, "with fetch, every archive, not just those clients run")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	st := dist.Store{Dir: *dir}
	switch args[0] {
	case "fetch":
		if *version == "" {
			return errors.New("-version is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		base := "https://github.com/" + *repo + "/releases/download/" + *version + "/"
		get := func(name string) ([]byte, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+name, nil)
			if err != nil {
				return nil, err
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return nil, fmt.Errorf("%s: %s", name, resp.Status)
			}
			return io.ReadAll(io.LimitReader(resp.Body, release.MaxBinary))
		}
		n, err := st.Add(get, *all, func(msg string) { fmt.Println(msg) })
		if err != nil {
			return err
		}
		fmt.Printf("%s: %d archives in %s\n", *version, n, *dir)
		return nil
	case "import":
		if fs.NArg() != 1 {
			return errors.New("import takes one source directory")
		}
		src := fs.Arg(0)
		get := func(name string) ([]byte, error) {
			if strings.ContainsAny(name, `/\`) {
				return nil, fmt.Errorf("%q isn't a file name", name)
			}
			return os.ReadFile(filepath.Join(src, name))
		}
		n, err := st.Add(get, true, func(msg string) { fmt.Println(msg) })
		if err != nil {
			return err
		}
		fmt.Printf("%d archives in %s\n", n, *dir)
		return nil
	case "list":
		vs, err := st.Versions()
		if err != nil {
			return err
		}
		for _, v := range vs {
			fmt.Println(v)
		}
		return nil
	}
	return fmt.Errorf("unknown dist command %q", args[0])
}
