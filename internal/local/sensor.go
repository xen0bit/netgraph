package local

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/xen0bit/netgraph/internal/buildinfo"
	"github.com/xen0bit/netgraph/internal/capture"
	"github.com/xen0bit/netgraph/internal/flow"
	"github.com/xen0bit/netgraph/internal/rdns"
	"github.com/xen0bit/netgraph/internal/sensor"
	"github.com/xen0bit/netgraph/internal/wifi"
	"github.com/xen0bit/netgraph/internal/wire"
)

func init() { implemented[RoleSensor] = runSensor }

// runSensor captures the chosen interfaces as netgraph-sensor run does, with
// its defaults, and ships under the server's own name.
func runSensor(ctx context.Context, rt *Runtime) error {
	set, err := rt.Settings(ctx)
	if err != nil {
		return err
	}
	names := set.Sensor.Interfaces
	if len(names) == 0 {
		names = rt.currentProbe().DefaultInterfaces()
	}
	if len(names) == 0 {
		return errNoInterface
	}
	log := rt.log.With("role", RoleSensor)
	const active = 30 * time.Second
	shipper := wire.NewShipper(wire.ShipperConfig{
		URL: BaseURL, Token: rt.cred, Sensor: rt.cfg.Name, Dial: rt.cfg.Dial, Logger: log,
	})
	shipCtx, stopShipping := context.WithCancel(context.Background())
	shipped := make(chan struct{})
	go func() { defer close(shipped); shipper.Run(shipCtx) }()
	defer func() {
		// Run drains what's queued (bounded) when its context ends.
		stopShipping()
		<-shipped
	}()

	var mu sync.Mutex
	live := append([]string(nil), names...)
	activeNow := active
	buildHello := func() wire.Hello {
		mu.Lock()
		defer mu.Unlock()
		return wire.Hello{Name: rt.cfg.Name, Version: buildinfo.Version, OS: runtime.GOOS, Arch: runtime.GOARCH,
			Interfaces: sensor.InterfaceInfo(live), ActiveTimeout: activeNow}
	}
	hello := buildHello()
	wifiProc := wifi.NewProcessor(wifi.Config{Keys: wifi.NewKeyring(), Logger: log, Emit: func(ev wire.Event) { shipper.Emit(ev) }})
	reverse := rdns.New(rdns.Config{
		Timeout: 2 * time.Second, Workers: 4, TTL: time.Hour, Logger: log,
		Emit: func(n rdns.Name) {
			shipper.Emit(wire.Event{Type: wire.TypeName, TS: n.TS, Name: &wire.Name{MAC: n.MAC, IP: n.IP, Name: n.Name, Proto: "rdns"}})
		},
	})
	defer reverse.Close()
	reverse.SetEnabled(true)
	proc := sensor.NewProcessor(sensor.Config{
		Flow:   flow.Config{ActiveTimeout: active, TCPIdle: 5 * time.Minute, UDPIdle: time.Minute, MaxFlows: 65536},
		Logger: log, RDNS: reverse, IsLocal: sensor.LocalChecker(hello.Interfaces), WiFi: wifiProc,
	}, shipper)
	r := &sensor.Runner{Processor: proc, Out: shipper, Hello: hello, HelloFunc: buildHello, ShipperStats: shipper.Stats}

	// Wi-Fi keys and the settings a person set for this sensor, as a remote
	// sensor takes them, held in memory.
	var keySince int64
	sync1 := func(ctx context.Context) {
		sensor.SyncWiFiKeys(ctx, shipper, wifiProc.Keys(), log, &keySince)
		c, err := shipper.FetchConfig(ctx)
		if err != nil {
			return
		}
		if d := time.Duration(c.ActiveTimeoutS) * time.Second; d > 0 {
			proc.SetActiveTimeout(d)
			mu.Lock()
			activeNow = d
			mu.Unlock()
		}
		if c.RDNS != nil {
			reverse.SetEnabled(*c.RDNS)
		}
		shipper.SetFlushInterval(time.Duration(c.FlushS) * time.Second)
	}
	first, cancel := context.WithTimeout(ctx, 10*time.Second)
	sync1(first)
	cancel()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				sync1(ctx)
				r.RefreshHello()
			}
		}
	}()

	var sources []capture.Source
	for i, n := range names {
		open := func() (capture.Source, error) {
			return capture.OpenLive(capture.LiveConfig{Interface: n, RingBytes: 8 << 20, Promiscuous: set.Sensor.Promisc})
		}
		src, err := open()
		if err != nil {
			for _, s := range sources {
				s.Close()
			}
			return fmt.Errorf("capture %s: %w", n, err)
		}
		rc := capture.NewReconnect(src, open, log)
		rc.OnReopen = func() {
			mu.Lock()
			live[i] = rc.Name()
			mu.Unlock()
			r.RefreshHello()
		}
		sources = append(sources, rc)
		log.Info("capturing", "iface", n)
	}
	err = r.RunLive(ctx, sources)
	if ctx.Err() != nil {
		return nil
	}
	return err
}
