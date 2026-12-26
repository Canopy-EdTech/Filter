package filter

import (
	"net/netip"
	"testing"
)

func TestResolveGroupID(t *testing.T) {
	e := NewEngine(nil, WithGroupNetworks(map[netip.Prefix]int{
		netip.MustParsePrefix("10.20.0.0/16"): 2,
		netip.MustParsePrefix("10.20.5.9/24"): 3, // host bits are ignored
		netip.MustParsePrefix("fe80::/10"):    4,
	}))
	for remote, want := range map[string]int{
		"10.20.1.1:1234":          2,
		"10.20.5.1:1234":          3, // most specific network wins
		"10.21.0.1:1234":          DefaultGroupID,
		"[::ffff:10.20.1.1]:1234": 2,
		"[fe80::1%eth0]:1234":     4,
		"":                        DefaultGroupID,
		"garbage":                 DefaultGroupID,
	} {
		req := get("https://x.example/")
		req.RemoteAddr = remote
		req.Header.Set("X-Group-ID", "99") // must never matter
		if got := e.resolveGroupID(req); got != want {
			t.Errorf("client %q: group %d, want %d", remote, got, want)
		}
	}
	if got := e.resolveGroupID(nil); got != DefaultGroupID {
		t.Errorf("nil request: group %d", got)
	}
}
