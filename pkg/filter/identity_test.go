package filter

import (
	"errors"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Filter/internal/fakedb"
	"github.com/Canopy-EdTech/Filter/internal/pgtest"
)

func clientAt(e *Engine, ip string) Client {
	req := get("https://x.example/")
	req.RemoteAddr = ip + ":1234"
	return e.Client(req)
}

func TestClientIdentity(t *testing.T) {
	e, fake, _ := newScheduledEngine(t, monday("12:00:00"), nil)
	fake.SetSignIn(fakedb.SignIn{
		Sessions: []fakedb.Session{
			{IP: "10.0.2.7", Username: "teacher", Source: "radius", Group: 99, Expires: time.Hour},
			{IP: "10.0.2.8", Username: "pupil", Source: "radius", Expires: time.Hour},
		},
		RequireSignIn: []int{2},
		SafeSearch:    []int{1, 2},
		YouTube:       map[int]string{2: "strict", 99: "moderate"},
	})
	for ip, want := range map[string]Client{
		"10.0.2.7":  {GroupID: 99, Username: "teacher", YouTube: YouTubeModerate}, // own group beats the network's
		"10.0.2.8":  {GroupID: 2, Username: "pupil", SafeSearch: true, YouTube: YouTubeStrict},
		"10.0.2.9":  {GroupID: 2, SignInRequired: true, SafeSearch: true, YouTube: YouTubeStrict},
		"10.0.1.9":  {GroupID: 1, SafeSearch: true, YouTube: YouTubeOff},
		"192.0.2.1": {GroupID: DefaultGroupID, SafeSearch: true, YouTube: YouTubeOff},
	} {
		if got := clientAt(e, ip); got != want {
			t.Errorf("%s: %+v, want %+v", ip, got, want)
		}
	}
}

func TestSessionsExpireEvenDuringAnOutage(t *testing.T) {
	e, fake, clock := newScheduledEngine(t, monday("12:00:00"), nil)
	fake.SetSignIn(fakedb.SignIn{Sessions: []fakedb.Session{{IP: "10.0.1.7", Username: "ann", Source: "radius", Expires: time.Hour}}})
	if got := clientAt(e, "10.0.1.7"); got.Username != "ann" {
		t.Fatalf("%+v", got)
	}
	fake.SetError(errors.New("db down"))
	clock.Advance(59 * time.Minute)
	if got := clientAt(e, "10.0.1.7"); got.Username != "ann" {
		t.Fatalf("outage dropped a valid session: %+v", got)
	}
	clock.Advance(2 * time.Minute)
	if got := clientAt(e, "10.0.1.7"); got.Username != "" {
		t.Fatalf("session outlived its expiry: %+v", got)
	}
}

func TestActivityExtendsBrowserSessionsUpToTheLimit(t *testing.T) {
	e, fake, clock := newScheduledEngine(t, monday("08:00:00"), nil)
	fake.SetSignIn(fakedb.SignIn{IdleMinutes: 30, Sessions: []fakedb.Session{
		{IP: "10.0.1.7", Username: "active", Source: "oidc", Expires: 30 * time.Minute, HardEnd: 2 * time.Hour},
		{IP: "10.0.1.8", Username: "idle", Source: "oidc", Expires: 30 * time.Minute, HardEnd: 2 * time.Hour},
	}})
	if err := e.LoadSessions(); err != nil {
		t.Fatal(err)
	}
	fake.SetError(errors.New("db down")) // so only the local copy counts
	for elapsed := time.Duration(0); elapsed < 110*time.Minute; elapsed += 10 * time.Minute {
		if got := clientAt(e, "10.0.1.7"); got.Username != "active" {
			t.Fatalf("active session ended after %s", elapsed)
		}
		clock.Advance(10 * time.Minute)
	}
	if got := clientAt(e, "10.0.1.8"); got.Username != "" {
		t.Fatal("idle session did not end")
	}
	clock.Advance(11 * time.Minute)
	if got := clientAt(e, "10.0.1.7"); got.Username != "" {
		t.Fatal("session outlived its maximum length")
	}
}

func TestIsLoginServer(t *testing.T) {
	e, fake := newTestEngine(t, nil)
	fake.SetSignIn(fakedb.SignIn{LoginURL: "https://signin.example/login"})
	for target, want := range map[string]bool{
		"https://signin.example/callback":     true,
		"https://SIGNIN.example:443/":         true,
		"https://signin.example:8080/":        false,
		"http://signin.example/":              false,
		"https://signin.example.evil.example": false,
	} {
		if got := e.IsLoginServer(get(target).URL); got != want {
			t.Errorf("%s: %v, want %v", target, got, want)
		}
	}
}

func TestPostgresSignInCodes(t *testing.T) {
	db := newSchemaDB(t)
	e := pgEngine(db)
	if err := e.LoadSessions(); err != nil || e.LoginURL() != nil {
		t.Fatalf("without canopy-signin: %v, %v", e.LoginURL(), err)
	}

	// canopy-signin is set up while the filter runs.
	if _, err := db.Exec(pgtest.ReadSQL(t, "testdata/signin.sql")); err != nil {
		t.Fatal(err)
	}
	if err := e.LoadSessions(); err != nil || e.LoginURL() != nil {
		t.Fatalf("before canopy-signin started: %v, %v", e.LoginURL(), err)
	}
	if _, err := db.Exec(`INSERT INTO signin.settings (login_url) VALUES ('https://signin.example/login'); INSERT INTO signin.services VALUES ('dashboard', 'https://x.example/')`); err != nil {
		t.Fatal(err)
	}
	if err := e.LoadSessions(); err != nil || e.LoginURL() == nil {
		t.Fatalf("with canopy-signin: %v, %v", e.LoginURL(), err)
	}
	if _, err := db.Exec(`UPDATE sign_in_settings SET browser_sign_in = FALSE`); err != nil {
		t.Fatal(err)
	}
	if err := e.LoadSessions(); err != nil || e.LoginURL() != nil {
		t.Fatalf("switched off: %v, %v", e.LoginURL(), err)
	}
	var complete string
	if err := db.QueryRow(`SELECT complete_url FROM signin.services WHERE id = 'filter'`).Scan(&complete); err != nil || complete != "https://canopy.internal/complete" {
		t.Fatalf("registered %q, %v", complete, err)
	}

	if _, err := db.Exec(`INSERT INTO signin.codes (code_hash, service, username, expires_at) VALUES
		($1, 'filter', 'ann', now() + interval '1 minute'), ($2, 'filter', 'old', now() - interval '1 second'),
		($3, 'dashboard', 'ann', now() + interval '1 minute')`,
		HashSignInCode("good"), HashSignInCode("expired"), HashSignInCode("for the dashboard")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users VALUES ('ann', 99)`); err != nil {
		t.Fatal(err)
	}
	req := get("https://x.example/")
	req.RemoteAddr = "10.0.2.7:1"

	for _, code := range []string{"", "unknown", "expired", "for the dashboard"} {
		if _, err := e.CompleteSignIn(req, code); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("code %q: %v", code, err)
		}
	}
	if name, err := e.CompleteSignIn(req, "good"); err != nil || name != "ann" {
		t.Fatalf("%q, %v", name, err)
	}
	if got := clientAt(e, "10.0.2.7"); got != (Client{GroupID: 99, Username: "ann", YouTube: YouTubeOff, youTube: youTubeSettings{shorts: "allow"}}) {
		t.Fatalf("after sign-in: %+v", got)
	}
	if _, err := e.CompleteSignIn(req, "good"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("code worked twice: %v", err)
	}
	if err := e.SignOut(req); err != nil {
		t.Fatal(err)
	}
	if got := clientAt(e, "10.0.2.7"); got.Username != "" {
		t.Fatalf("after sign-out: %+v", got)
	}
}

func TestPostgresLoginGroups(t *testing.T) {
	db := newSchemaDB(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(pgtest.ReadSQL(t, "testdata/signin.sql"))
	exec(pgtest.ReadSQL(t, "testdata/signin_003.sql"))
	exec(`INSERT INTO signin.services VALUES ('filter', 'https://x.example/')`)
	exec(`INSERT INTO groups (id, name) VALUES (201, 'Teachers'), (202, 'Sixth form'), (203, 'By hand')`)
	exec(`INSERT INTO login_groups (name, group_id) VALUES ('teachers', 201), ('sixth-form', 202)`)
	exec(`INSERT INTO users VALUES ('head', 203)`)
	e := pgEngine(db)
	network := clientAt(e, "10.0.2.7").GroupID

	signIn := func(name, groups string) int {
		t.Helper()
		exec(`INSERT INTO signin.codes (code_hash, service, username, expires_at, groups) VALUES ($1, 'filter', $2, now() + interval '1 minute', $3)`, HashSignInCode(name), name, groups)
		req := get("https://x.example/")
		req.RemoteAddr = "10.0.2.7:1"
		if _, err := e.CompleteSignIn(req, name); err != nil {
			t.Fatal(err)
		}
		return clientAt(e, "10.0.2.7").GroupID
	}
	for _, tt := range []struct {
		name, groups string
		want         int
	}{
		{"ann", `{everyone,teachers}`, 201},
		{"both", `{sixth-form,teachers}`, 201}, // the first in the list, not in the token
		{"cat", `{sixth-form}`, 202},
		{"other", `{chess}`, network},
		{"none", `{}`, network}, // and nothing is left from the person before
		{"head", `{teachers}`, 203},
	} {
		if got := signIn(tt.name, tt.groups); got != tt.want {
			t.Errorf("%s: group %d, want %d", tt.name, got, tt.want)
		}
	}

	// Changing the links applies to people who are already signed in.
	signIn("dan", `{sixth-form,teachers}`)
	exec(`UPDATE login_groups SET position = 0 WHERE name = 'sixth-form'`)
	if err := e.LoadSessions(); err != nil {
		t.Fatal(err)
	}
	if got := clientAt(e, "10.0.2.7").GroupID; got != 202 {
		t.Errorf("after reordering: group %d", got)
	}
}

func TestPostgresActivityIsSaved(t *testing.T) {
	db := newSchemaDB(t)
	if _, err := db.Exec(`INSERT INTO client_sessions VALUES
		('10.0.1.7', 'ann', 'oidc', '', now(), now(), now() + interval '5 minutes'),
		('10.0.1.8', 'bob', 'oidc', '', now() - interval '595 minutes', now(), now() + interval '2 minutes')`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e := pgEngine(db, WithClock(func() time.Time { return now }))
	clientAt(e, "10.0.1.7")
	clientAt(e, "10.0.1.8")
	now = now.Add(sessionRefresh)
	clientAt(e, "10.0.1.7")                                                   // the next refresh saves it
	for ip, want := range map[string]float64{"10.0.1.7": 30, "10.0.1.8": 5} { // 5 minutes until the 10 hour limit
		var minutes float64
		if err := db.QueryRow(`SELECT EXTRACT(EPOCH FROM expires_at - now())::float8 / 60 FROM client_sessions WHERE ip = $1`, ip).Scan(&minutes); err != nil {
			t.Fatal(err)
		}
		if minutes < want-0.5 || minutes > want {
			t.Errorf("%s expires in %.1f minutes, want %v", ip, minutes, want)
		}
	}
}
