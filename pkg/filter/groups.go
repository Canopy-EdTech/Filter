package filter

import (
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// DefaultGroupID is used for clients outside every row of group_networks.
const DefaultGroupID = 1

const networksQuery = `SELECT network::text, group_id FROM group_networks`

// networkState caches which client networks belong to which group. It is
// refreshed on the same interval as the rules.
type networkState struct {
	reloadMu sync.Mutex // held while talking to the database

	mu      sync.RWMutex
	groups  map[netip.Prefix]int // replaced, never modified; nil until first loaded
	expires time.Time            // when to re-read (or retry) from the database
}

// LoadNetworks reads the client networks from the database now. Calling it at
// startup surfaces a missing or outdated schema instead of silently treating
// every client as part of the default group.
func (e *Engine) LoadNetworks() error {
	e.networks.reloadMu.Lock()
	defer e.networks.reloadMu.Unlock()
	return e.reloadNetworks(e.now())
}

// resolveGroupID maps a request to its filtering group using the address of
// the client connection; the most specific network wins. Request headers are
// deliberately not consulted: clients control them, so they could pick a less
// restricted group.
func (e *Engine) resolveGroupID(req *http.Request) int {
	if req == nil {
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
	for network, id := range e.currentNetworks() {
		if network.Bits() > bits && network.Contains(addr) {
			groupID, bits = id, network.Bits()
		}
	}
	return groupID
}

// currentNetworks returns the cached networks, refreshing them when stale. If
// the database is unreachable the previous networks stay in force; if none
// were ever loaded, every client falls back to the default group.
func (e *Engine) currentNetworks() map[netip.Prefix]int {
	s, now := &e.networks, e.now()
	groups, fresh := s.snapshot(now)
	if fresh {
		return groups
	}

	if groups == nil {
		s.reloadMu.Lock() // first load: every caller needs the result
	} else if !s.reloadMu.TryLock() {
		return groups // someone else is refreshing
	}
	defer s.reloadMu.Unlock()
	if groups, fresh = s.snapshot(now); fresh {
		return groups // loaded while we waited
	}
	_ = e.reloadNetworks(now)
	groups, _ = s.snapshot(now)
	return groups
}

func (s *networkState) snapshot(now time.Time) (groups map[netip.Prefix]int, fresh bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.groups, !s.expires.IsZero() && !now.After(s.expires)
}

// reloadNetworks must be called with reloadMu held.
func (e *Engine) reloadNetworks(now time.Time) error {
	groups, err := e.queryNetworks()

	s := &e.networks
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.expires = now.Add(min(maxRetryDelay, e.refresh))
		if e.logger != nil {
			e.logger.Warn("Failed to load group networks", "error", err, "keeping_previous_networks", s.groups != nil)
		}
		return err
	}
	s.groups, s.expires = groups, now.Add(e.refresh)
	return nil
}

func (e *Engine) queryNetworks() (map[netip.Prefix]int, error) {
	rows, err := e.db.Query(networksQuery)
	if err != nil {
		return nil, fmt.Errorf("query group networks: %w", err)
	}
	defer rows.Close()

	groups := make(map[netip.Prefix]int)
	for rows.Next() {
		var (
			network string
			groupID int
		)
		if err := rows.Scan(&network, &groupID); err != nil {
			return nil, fmt.Errorf("scan group network: %w", err)
		}
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			return nil, fmt.Errorf("parse group network: %w", err)
		}
		groups[prefix] = groupID
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate group networks: %w", err)
	}
	return groups, nil
}
