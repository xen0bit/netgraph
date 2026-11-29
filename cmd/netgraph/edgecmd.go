package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/xen0bit/netgraph/internal/edgeconf"
)

// runEdge holds the controller's side of netgraph-edge that isn't an API
// route: making the key that signs every edge's configuration.
func runEdge(args []string) error {
	if len(args) == 0 || args[0] != "keygen" {
		fmt.Fprint(os.Stderr, `usage: netgraph edge keygen -out FILE [-pub FILE]

  keygen   make the controller's signing key. FILE (mode 0600) goes to
           netgraph serve -edge-key-file; the public key it prints goes to
           each edge as netgraph-edge run -controller-key.
`)
		return flag.ErrHelp
	}
	fs := flag.NewFlagSet("edge keygen", flag.ContinueOnError)
	out := fs.String("out", "", "where to write the private key (refuses to overwrite)")
	pubOut := fs.String("pub", "", "also write the public key here, for edges (default: print it)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	priv, pub, err := edgeconf.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(priv); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if *pubOut != "" {
		return os.WriteFile(*pubOut, []byte(pub), 0o644)
	}
	fmt.Print(pub)
	return nil
}
