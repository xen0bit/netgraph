package local

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/xen0bit/netgraph/internal/agent"
	"github.com/xen0bit/netgraph/internal/agent/linux"
	"github.com/xen0bit/netgraph/internal/agent/linux/bpf"
	"github.com/xen0bit/netgraph/internal/buildinfo"
)

func init() { implemented[RoleAgent] = runAgent }

// runAgent names the programs behind this machine's connections, as
// netgraph-agent does on Linux: from /proc, and from the kernel's connection
// events too when it has CAP_BPF and CAP_PERFMON. It never enforces: the
// standalone agent's -enforce stays its own.
func runAgent(ctx context.Context, rt *Runtime) error {
	set, err := rt.Settings(ctx)
	if err != nil {
		return err
	}
	log := rt.log.With("role", RoleAgent)
	logf := func(format string, a ...any) { log.Info(fmt.Sprintf(format, a...)) }
	s := &linux.Scanner{Cmdlines: set.Agent.Cmdlines, Logf: logf}
	if rt.currentProbe().Has(RoleAgent, reqBPF) {
		// Only this network namespace's sockets, as the agent's -events=bpf.
		var st syscall.Stat_t
		if err := syscall.Stat("/proc/self/ns/net", &st); err == nil {
			if r, err := bpf.Open(uint32(st.Ino)); err != nil {
				log.Warn("connection events unavailable; reading /proc only", "err", err)
			} else {
				defer r.Close()
				if m := r.Missing(); len(m) > 0 {
					log.Info("this kernel can't report some events; /proc covers them", "missing", strings.Join(m, ", "))
				}
				s.Listen(r)
			}
		}
	}
	host, _ := os.Hostname()
	client := &agent.Client{Base: BaseURL, Token: rt.cred, Agent: rt.cfg.Name, Boot: bootID(), HTTP: rt.HTTPClient(30 * time.Second)}
	runner := &agent.Runner{Client: client, Scanner: s, Interval: 2 * time.Second, Refresh: time.Minute,
		Hello: agent.Hello{Host: host, Version: buildinfo.Version}, Logf: logf}
	err = runner.Run(ctx)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func bootID() string {
	if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		return strings.TrimSpace(string(b))
	}
	return fmt.Sprintf("%d", time.Now().UnixNano())
}
