// Command netgraph is the persistence host: it ingests sensor events into
// SQLite, correlates them into a graph of devices, addresses, names and
// services over time, and serves queries, graphs, a TUI and the web UI.
//
//	netgraph serve  -db netgraph.db -listen :8443
//	netgraph query  devices|flows|dns|facts|... -from -24h [filters]
//	netgraph graph  -from ... -to ... -o out.svg|.d2|.txt
//	netgraph tui
//	netgraph import capture.pcap
//	netgraph db     migrate|backup|retain|vacuum
//	netgraph mcp
//	netgraph version
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/xen0bit/netgraph/internal/buildinfo"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version", "-version", "--version":
		fmt.Println(buildinfo.String("netgraph"))
	case "help", "-h", "-help", "--help":
		usage()
	case "serve":
		err = runServe(os.Args[2:])
	case "query", "q":
		err = runQuery(os.Args[2:])
	case "graph":
		err = runGraph(os.Args[2:])
	case "tui":
		err = runTUI(os.Args[2:])
	case "import":
		err = runImport(os.Args[2:])
	case "db":
		err = runDB(os.Args[2:])
	case "label":
		err = runLabel(os.Args[2:])
	case "whatif":
		err = runWhatIf(os.Args[2:])
	case "policy":
		err = runPolicy(os.Args[2:])
	case "blocklist":
		err = runBlocklist(os.Args[2:])
	case "dns":
		err = runDNS(os.Args[2:])
	case "profile":
		err = runProfile(os.Args[2:])
	case "decisions":
		err = runDecisions(os.Args[2:])
	case "purpose":
		err = runPurpose(os.Args[2:])
	case "agents":
		err = runAgents(os.Args[2:])
	case "archive":
		err = runArchive(os.Args[2:])
	case "mcp":
		err = runMCP(os.Args[2:])
	case "ask":
		err = runAsk(os.Args[2:])
	case "note":
		err = runNote(os.Args[2:])
	case "bookmark":
		err = runBookmark(os.Args[2:])
	case "incident":
		err = runIncident(os.Args[2:])
	case "edge":
		err = runEdge(os.Args[2:])
	case "release":
		err = runRelease(os.Args[2:])
	case "dist":
		err = runDist(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "netgraph: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netgraph:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: netgraph <command> [flags]

commands:
  serve      ingest sensor events and serve the API and web UI
  query      print summary, devices, flows, dns, facts, timeseries, an entity, sensors
  graph      render the graph for a time window (.svg, .d2, .txt, .json)
  tui        interactive terminal UI
  label      name a device by hand (or -clear the name)
  whatif     test a proposed policy against observed traffic
  policy     save, audit, explain, export or restore policy (learn/export are still here)
  blocklist  manage parsed domain/host/address blocklists
  dns        the DNS server's block and allow rules, and its stats
  profile    manage profiles and the network triggers that activate them
  decisions  review passive would-ask decisions
  purpose    import and look up application purpose metadata
  agents     list optional host agents, their processes and connections
  archive    read the long-term archive
  ask        answer a question from recorded evidence, with citations
  mcp        serve read-only tools to an AI assistant, on stdin and stdout
  edge       make the key that signs netgraph-edge configuration
  release    make the release key, sign a release's manifest, or check one
  dist       keep signed releases for netgraph-client to run (fetch, import, list)
  note       add a timestamped note to the Flight Recorder rail
  bookmark   mark a moment
  incident   list, show, autopsy, export or resolve saved investigations
  import     ingest pcap/pcapng files directly
  db         database maintenance (migrate, backup, retain, vacuum)
  version    print version information

Queries go to -server URL ($NETGRAPH_SERVER) when set, else read the
database file -db ($NETGRAPH_DB, default netgraph.db).
Run 'netgraph <command> -h' for a command's flags.
`)
}
