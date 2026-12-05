//go:build !linux

package local

// RunProbe reports every role unsupported: the server runs roles itself
// only on Linux.
func RunProbe(noAuth bool) Probe {
	p := Probe{Roles: map[string]RoleProbe{}, Interfaces: interfaces("")}
	for _, r := range AllRoles {
		p.Roles[r] = roleProbe(r, Requirement{Name: "Linux", Hint: hintPlatform})
	}
	return p
}
