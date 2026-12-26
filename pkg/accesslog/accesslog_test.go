package accesslog

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Filter/internal/pgtest"
)

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"":                                   "",
		"https://x.example/a?q=how+to&hl=en": "https://x.example/a?q=how+to&hl=en",
		"https://x.example/?access_token=abc&q=cats":  "https://x.example/?access_token=REDACTED&q=cats",
		"https://x.example/cb?code=1&state=2":         "https://x.example/cb?code=REDACTED&state=2",
		"https://x.example/?reset%5Ftoken=abc":        "https://x.example/?reset%5Ftoken=REDACTED",
		"https://x.example/?Password=a=b":             "https://x.example/?Password=REDACTED",
		"http://user:pw@x.example/p?q=1":              "http://x.example/p?q=1",
		"https://x.example/@name?q=a@b":               "https://x.example/@name?q=a@b",
		"https://x.example/?postcode=AB1&keyword=dog": "https://x.example/?postcode=AB1&keyword=dog",
	} {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRecordNeverBlocksAndCountsDrops(t *testing.T) {
	r := newRecorder(nil, nil, 2) // no writer running
	for i := 0; i < 5; i++ {
		r.Record(Entry{Kind: Visit, Host: "x.example"})
	}
	if len(r.queue) != 2 || r.dropped.Load() != 3 {
		t.Fatalf("queued %d, dropped %d; want 2 and 3", len(r.queue), r.dropped.Load())
	}
	var none *Recorder
	none.Record(Entry{})
	none.Close()
}

func TestRepeatedTunnelsAreRecordedOnce(t *testing.T) {
	r := newRecorder(nil, nil, 10)
	start := time.Now()
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	for _, e := range []Entry{
		{Time: start, ClientIP: a, Host: "x.example"},
		{Time: start.Add(time.Minute), ClientIP: a, Host: "x.example"}, // repeat
		{Time: start.Add(time.Minute), ClientIP: b, Host: "x.example"},
		{Time: start.Add(time.Minute), ClientIP: a, Host: "y.example"},
		{Time: start.Add(tunnelRepeat), ClientIP: a, Host: "x.example"},
	} {
		e.Kind = Tunnel
		r.Record(e)
	}
	if len(r.queue) != 4 {
		t.Fatalf("queued %d, want 4", len(r.queue))
	}
	r.forgetOldTunnels(start.Add(time.Hour))
	if len(r.tunnels) != 0 {
		t.Fatalf("%d tunnels still remembered", len(r.tunnels))
	}
}

func TestPostgresWritesEntries(t *testing.T) {
	db := pgtest.NewDB(t)
	r, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Microsecond)
	r.Record(Entry{Time: now, ClientIP: netip.MustParseAddr("10.0.0.1"), GroupID: 2, Username: "ann@school.example", Kind: Block, Method: "GET",
		Host: "x.example", URL: `https://x.example/?q="a,b"\{}` + "\x00\xff", Status: 403, Reason: "why"})
	for i := 0; i < 2*batchSize; i++ {
		r.Record(Entry{GroupID: 1, Kind: Visit, Method: "GET", Host: "y.example"})
	}
	r.Close()

	var (
		at               time.Time
		ip, url, reason  string
		user             *string
		group, status, n int
	)
	if err := db.QueryRow(`SELECT logged_at, host(client_ip), user_name, group_id, url, status, reason FROM access_log WHERE kind = 'block'`).
		Scan(&at, &ip, &user, &group, &url, &status, &reason); err != nil {
		t.Fatal(err)
	}
	if !at.Equal(now) || ip != "10.0.0.1" || user == nil || *user != "ann@school.example" || group != 2 || url != `https://x.example/?q="a,b"\{}`+"\uFFFD\uFFFD" || status != 403 || reason != "why" {
		t.Fatalf("got %v %q %v %d %q %d %q", at, ip, user, group, url, status, reason)
	}
	if err := db.QueryRow(`SELECT count(*) FROM access_log WHERE kind = 'visit' AND client_ip IS NULL AND url IS NULL AND status IS NULL`).Scan(&n); err != nil || n != 2*batchSize {
		t.Fatalf("%d visits (err %v), want %d", n, err, 2*batchSize)
	}
}

func TestPostgresKeepsGoodRowsAndRecordsGaps(t *testing.T) {
	db := pgtest.NewDB(t)
	r, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Record(Entry{Kind: Visit, Host: "good.example"})
	r.Record(Entry{Kind: "nonsense", Host: "bad.example"})
	r.Record(Entry{Kind: Visit, Host: "future.example", Time: time.Now().AddDate(1, 0, 0)}) // no partition
	r.Close()

	var rows, dropped int
	if err := db.QueryRow(`SELECT (SELECT count(*) FROM access_log), (SELECT sum(dropped) FROM access_log_gaps)`).Scan(&rows, &dropped); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || dropped != 2 {
		t.Fatalf("rows %d, dropped %d; want 1 and 2", rows, dropped)
	}
}

// An outage must lose nothing while the queue has room.
func TestPostgresRetriesAfterOutage(t *testing.T) {
	db := pgtest.NewDB(t)
	r, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := db.Exec(`ALTER TABLE access_log RENAME TO access_log_away`); err != nil {
		t.Fatal(err)
	}
	r.Record(Entry{Kind: Visit, Host: "patient.example"})
	time.Sleep(flushInterval + 500*time.Millisecond) // first attempt fails
	if _, err := db.Exec(`ALTER TABLE access_log_away RENAME TO access_log`); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(retryDelay + 3*time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM access_log`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			return
		}
	}
	t.Fatal("entry was not written after the database recovered")
}

func TestPostgresRetention(t *testing.T) {
	db := pgtest.NewDB(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	day := func(d int) time.Time { return time.Date(2026, 1, 1+d, 12, 0, 0, 0, time.UTC) }
	remaining := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM access_log`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	exec(`SELECT maintain_access_log($1)`, day(0))
	exec(`SELECT maintain_access_log($1)`, day(0)) // safe to repeat
	exec(`INSERT INTO access_log (logged_at, group_id, kind, method, host) VALUES ($1, 1, 'visit', 'GET', 'x'), ($2, 1, 'visit', 'GET', 'x')`, day(0), day(5))

	exec(`SELECT maintain_access_log($1)`, day(365))
	if n := remaining(); n != 2 {
		t.Fatalf("%d rows after exactly 365 days, want 2", n)
	}
	exec(`SELECT maintain_access_log($1)`, day(366))
	if n := remaining(); n != 1 {
		t.Fatalf("%d rows after 366 days, want 1", n)
	}
	exec(`UPDATE log_settings SET retention_days = 30`)
	exec(`SELECT maintain_access_log($1)`, day(366))
	if n := remaining(); n != 0 {
		t.Fatalf("%d rows after lowering retention, want 0", n)
	}
	if _, err := db.Exec(`UPDATE log_settings SET retention_days = 0`); err == nil {
		t.Fatal("retention of 0 days accepted")
	}
}

func TestMigrationsMatchSchema(t *testing.T) {
	for _, name := range []string{"002_access_log.sql", "003_sign_in.sql"} {
		_, body, _ := strings.Cut(pgtest.ReadSQL(t, "migrations/"+name), "BEGIN;\n")
		body, _, _ = strings.Cut(body, "\nCOMMIT;")
		if !strings.Contains(pgtest.ReadSQL(t, "schema.sql"), strings.TrimSpace(body)) {
			t.Errorf("%s and schema.sql have drifted apart", name)
		}
	}
}
