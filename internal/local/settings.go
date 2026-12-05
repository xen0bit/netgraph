package local

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Settings are what a person chose for the roles the server runs itself.
type Settings struct {
	Sensor SensorSettings `json:"sensor"`
	Agent  AgentSettings  `json:"agent"`
}

// SensorSettings choose what the server's own sensor captures.
type SensorSettings struct {
	// Interfaces to capture; none means the default ones (the interface of
	// the default route).
	Interfaces []string `json:"interfaces"`
	Promisc    bool     `json:"promisc,omitempty"`
}

// AgentSettings choose what the server's own host agent reports.
type AgentSettings struct {
	// Cmdlines sends a program's arguments as well as its name, as the
	// agent's -cmdlines does.
	Cmdlines bool `json:"cmdlines,omitempty"`
}

// maxInterfaces bounds the interfaces a sensor captures.
const maxInterfaces = 16

// Validate says what's wrong with settings, in terms a person can act on.
func (s Settings) Validate() error {
	if len(s.Sensor.Interfaces) > maxInterfaces {
		return fmt.Errorf("at most %d interfaces", maxInterfaces)
	}
	for _, n := range s.Sensor.Interfaces {
		if !validIface(n) {
			return fmt.Errorf("%q is not an interface name", n)
		}
	}
	return nil
}

func (s *Settings) normalize() {
	if s.Sensor.Interfaces == nil {
		s.Sensor.Interfaces = []string{}
	}
	slices.Sort(s.Sensor.Interfaces)
	s.Sensor.Interfaces = slices.Compact(s.Sensor.Interfaces)
}

// fingerprint is a role's settings, to restart it when they change.
func (s Settings) fingerprint(role string) string {
	var v any
	switch role {
	case RoleSensor:
		v = s.Sensor
	case RoleAgent:
		v = s.Agent
	default:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// validIface accepts a Linux interface name: up to 15 bytes, no slash or
// space.
func validIface(n string) bool {
	if n == "" || len(n) > 15 || n == "." || n == ".." {
		return false
	}
	for _, c := range n {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-@:", c)
		if !ok {
			return false
		}
	}
	return true
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var errNoEdgeKey = errors.New("the server has no edge key: set -edge-key-file, or give it an ingest token so it makes one")

var errNoInterface = errors.New("no interface to capture: choose one under Fleet → this server")
