package accesslog

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Canopy-EdTech/Filter/internal/pgtest"
)

func TestPostgresUnblockRequests(t *testing.T) {
	db := pgtest.NewDB(t)
	r, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx := context.Background()
	block := func(host, user string) string {
		id := NewRequestID()
		r.Record(Entry{Kind: Block, Method: "GET", Host: host, URL: "https://" + host + "/?token=x", GroupID: 3, Username: user,
			ClientIP: netip.MustParseAddr("10.0.0.1"), Reason: "why", RequestID: id})
		return id
	}
	pending := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM unblock_requests WHERE status = 'pending'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	first := block("games.example", "ann")
	if err := r.RequestUnblock(ctx, first); err != nil { // straight away, before it is written
		t.Fatal(err)
	}
	var user, url string
	var group int
	if err := db.QueryRow(`SELECT user_name, url, group_id FROM unblock_requests WHERE request_id = $1 AND status = 'pending'`, first).Scan(&user, &url, &group); err != nil || user != "ann" || group != 3 || url != "https://games.example/?token=REDACTED" {
		t.Fatalf("%q %q %d, %v", user, url, group, err)
	}
	for name, id := range map[string]string{"again": first, "same site": block("games.example", "ann")} {
		if err := r.RequestUnblock(ctx, id); err != nil || pending() != 1 {
			t.Errorf("%s: %v, %d pending", name, err, pending())
		}
	}
	if err := r.RequestUnblock(ctx, block("games.example", "")); err != nil || pending() != 2 {
		t.Errorf("someone else: %v, %d pending", err, pending())
	}
	if err := r.RequestUnblock(ctx, "AAAA-AAAA-AAAA"); !errors.Is(err, ErrUnknownRequest) {
		t.Errorf("unknown ID: %v", err)
	}

	if _, err := db.Exec(`UPDATE unblock_requests SET status = 'refused' WHERE request_id = $1`, first); err != nil {
		t.Fatal(err)
	}
	if err := r.RequestUnblock(ctx, first); !errors.Is(err, ErrAnswered) {
		t.Errorf("answered: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO unblock_requests (request_id, blocked_at, user_name, group_id, host) SELECT 'x' || n, now(), 'bob', 1, 'site' || n FROM generate_series(1, $1) n`, maxPendingRequests); err != nil {
		t.Fatal(err)
	}
	if err := r.RequestUnblock(ctx, block("more.example", "bob")); !errors.Is(err, ErrTooManyRequests) {
		t.Errorf("too many: %v", err)
	}

	if _, err := db.Exec(`UPDATE unblock_requests SET blocked_at = now() - interval '366 days'; SELECT maintain_access_log()`); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM unblock_requests`).Scan(&group); err != nil || group != 0 {
		t.Errorf("%d old requests kept (err %v)", group, err)
	}
}
