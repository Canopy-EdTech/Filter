package filter

import (
	"net/http"
	"net/netip"
)

// DefaultGroupID is used for clients outside every configured group network.
const DefaultGroupID = 1

// WithGroupNetworks assigns clients to groups by source network. When networks
// overlap, the most specific one wins.
func WithGroupNetworks(networks map[netip.Prefix]int) Option {
	return func(e *Engine) {
		e.networks = make(map[netip.Prefix]int, len(networks))
		for network, groupID := range networks {
			e.networks[network.Masked()] = groupID
		}
	}
}

// resolveGroupID maps a request to its filtering group using the address of
// the client connection. Request headers are deliberately not consulted:
// clients control them, so they could pick a less restricted group.
func (e *Engine) resolveGroupID(req *http.Request) int {
	if req == nil || len(e.networks) == 0 {
		return DefaultGroupID
	}
	client, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return DefaultGroupID
	}
	// Dual-stack listeners report IPv4 clients as ::ffff:a.b.c.d, and prefixes
	// never contain addresses that carry an IPv6 zone.
	addr := client.Addr().Unmap().WithZone("")

	groupID, bits := DefaultGroupID, -1
	for network, id := range e.networks {
		if network.Bits() > bits && network.Contains(addr) {
			groupID, bits = id, network.Bits()
		}
	}
	return groupID
}
