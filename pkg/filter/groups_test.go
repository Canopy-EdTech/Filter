package filter

import (
	"errors"
	"testing"
	"time"
)

func TestResolveGroupID(t *testing.T) {
	e, fake := newTestEngine(t, nil)
	fake.SetNetworks(map[string]int{"10.20.0.0/16": 2, "10.20.5.0/24": 3, "fe80::/10": 4})
	for remote, want := range map[string]int{
		"10.20.1.1:1234":          2,
		"10.20.5.1:1234":          3, // most specific network wins
		"10.21.0.1:1234":          DefaultGroupID,
		"[::ffff:10.20.1.1]:1234": 2,
		"[fe80::1%eth0]:1234":     4,
		"":                        DefaultGroupID,
		"garbage":                 DefaultGroupID,
	} {
		if got := groupOf(e, remote); got != want {
			t.Errorf("client %q: group %d, want %d", remote, got, want)
		}
	}
	if got := e.resolveGroupID(nil); got != DefaultGroupID {
		t.Errorf("nil request: group %d", got)
	}
}

func groupOf(e *Engine, remote string) int {
	req := get("https://x.example/")
	req.RemoteAddr = remote
	req.Header.Set("X-Group-ID", "99") // must never matter
	return e.resolveGroupID(req)
}

func TestNetworkEditsAndOutages(t *testing.T) {
	const client = "10.20.1.1:1234"
	e, fake, clock := newScheduledEngine(t, monday("12:00:00"), nil, WithRefreshInterval(time.Minute))

	// Nothing loaded yet and the database is down: default group.
	fake.SetNetworks(map[string]int{"10.20.0.0/16": 2})
	fake.SetError(errors.New("db down"))
	if err := e.LoadNetworks(); err == nil {
		t.Error("LoadNetworks hid the failure")
	}
	if got := groupOf(e, client); got != DefaultGroupID {
		t.Fatalf("group %d before any load, want the default", got)
	}

	fake.SetError(nil)
	clock.Advance(maxRetryDelay + time.Second)
	if got := groupOf(e, client); got != 2 {
		t.Fatalf("group %d after recovery, want 2", got)
	}

	fake.SetNetworks(map[string]int{"10.20.0.0/16": 3})
	if got := groupOf(e, client); got != 2 {
		t.Fatalf("group %d: edit visible before the refresh interval", got)
	}
	clock.Advance(time.Minute + time.Second)
	if got := groupOf(e, client); got != 3 {
		t.Fatalf("group %d after refresh, want 3", got)
	}

	// An outage keeps the last known networks.
	fake.SetError(errors.New("db down"))
	clock.Advance(2 * time.Minute)
	if got := groupOf(e, client); got != 3 {
		t.Fatalf("group %d during an outage, want 3", got)
	}
}
