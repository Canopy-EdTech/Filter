package radius

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Filter/internal/pgtest"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
)

const secret = "s3cret"

const (
	start   = rfc2866.AcctStatusType_Value_Start
	stop    = rfc2866.AcctStatusType_Value_Stop
	interim = rfc2866.AcctStatusType_Value_InterimUpdate
	reboot  = rfc2866.AcctStatusType_Value_AccountingOn
)

func startServer(t *testing.T, store Store) (addr string) {
	t.Helper()
	cfg := Config{ListenAddr: "x", DatabaseURL: "x", SessionTimeout: "1h", Clients: []ClientConfig{{"127.0.0.0/8", secret}}}
	if err := cfg.prepare(); err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(cfg, store, slog.New(slog.DiscardHandler))
	done := make(chan error, 1)
	go func() { done <- s.Serve(conn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Shutdown(ctx); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return conn.LocalAddr().String()
}

type message struct {
	status        rfc2866.AcctStatusType
	nas, session  string
	user, ip, mac string
	delay         int
}

func (m message) send(t *testing.T, addr, secret string) error {
	t.Helper()
	p := radius.New(radius.CodeAccountingRequest, []byte(secret))
	rfc2866.AcctStatusType_Set(p, m.status)
	rfc2865.NASIdentifier_SetString(p, m.nas)
	if m.session != "" {
		rfc2866.AcctSessionID_SetString(p, m.session)
	}
	if m.user != "" {
		rfc2865.UserName_SetString(p, m.user)
	}
	if m.ip != "" {
		rfc2865.FramedIPAddress_Set(p, net.ParseIP(m.ip))
	}
	if m.mac != "" {
		rfc2865.CallingStationID_SetString(p, m.mac)
	}
	rfc2866.AcctDelayTime_Set(p, rfc2866.AcctDelayTime(m.delay))
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	resp, err := radius.Exchange(ctx, p, addr)
	if err == nil && resp.Code != radius.CodeAccountingResponse {
		t.Fatalf("answered with %v", resp.Code)
	}
	return err
}

type call struct {
	kind, id, user string
	addrs          []netip.Addr
	age            time.Duration
}

type memoryStore struct {
	mu    sync.Mutex
	calls []call
	err   error
}

func (m *memoryStore) add(c call) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, c)
	return m.err
}
func (m *memoryStore) all() []call {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}
func (m *memoryStore) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}
func (m *memoryStore) Active(_ context.Context, id, user string, addrs []netip.Addr, age, _ time.Duration) error {
	return m.add(call{"active", id, user, addrs, age})
}
func (m *memoryStore) Ended(_ context.Context, id string) error {
	return m.add(call{kind: "ended", id: id})
}
func (m *memoryStore) EndedAll(_ context.Context, id string) error {
	return m.add(call{kind: "all", id: id})
}

func TestMessages(t *testing.T) {
	store := &memoryStore{}
	addr := startServer(t, store)
	for _, m := range []message{
		{status: start, nas: "ap1", session: "1", user: "Ann@School.example", ip: "10.0.0.7", delay: 3},
		{status: start, nas: "ap1", session: "2", user: "bob"},                          // no address yet
		{status: interim, nas: "ap1", session: "2", user: "bob", ip: "255.255.255.254"}, // means "unknown"
		{status: interim, nas: "ap1", user: "bob", ip: "10.0.0.8"},                      // no session id
		{status: stop, nas: "ap1", session: "1"},
		{status: reboot, nas: "ap1"},
	} {
		if err := m.send(t, addr, secret); err != nil {
			t.Fatalf("%+v: %v", m, err)
		}
	}
	calls := store.all()
	if len(calls) != 3 {
		t.Fatalf("calls %+v", calls)
	}
	active, ended, all := calls[0], calls[1], calls[2]
	if active.kind != "active" || active.user != "ann@school.example" || active.age != 3*time.Second ||
		len(active.addrs) != 1 || active.addrs[0].String() != "10.0.0.7" {
		t.Errorf("start: %+v", active)
	}
	if ended.kind != "ended" || ended.id != active.id {
		t.Errorf("stop: %+v", ended)
	}
	if all.kind != "all" || !strings.HasPrefix(active.id, all.id) {
		t.Errorf("restart: %+v", all)
	}
}

func TestLoginsThatAreNotPeople(t *testing.T) {
	store := &memoryStore{}
	addr := startServer(t, store)
	for _, m := range []message{
		{user: "anonymous@school.example"}, {user: "@school.example"}, {user: ""},
		{user: "host/lab-pc-1.school.example"}, {user: `LAB-PC-1$`},
		{user: "aabbccddeeff", mac: "AA-BB-CC-DD-EE-FF"},
	} {
		m.status, m.session, m.ip = interim, "1", "10.0.0.7"
		if err := m.send(t, addr, secret); err != nil {
			t.Fatal(err)
		}
		calls := store.all()
		if last := calls[len(calls)-1]; last.kind != "active" || last.user != "" {
			t.Errorf("%q treated as a person: %+v", m.user, last)
		}
	}
}

func TestUntrustedAndUnstoredMessagesGetNoAnswer(t *testing.T) {
	store := &memoryStore{}
	addr := startServer(t, store)
	m := message{status: start, session: "1", user: "mallory", ip: "10.0.0.7"}
	if err := m.send(t, addr, "wrong"); err == nil {
		t.Error("wrong secret was answered")
	}
	if calls := store.all(); len(calls) != 0 {
		t.Errorf("wrong secret was stored: %+v", calls)
	}
	store.fail(errors.New("db down"))
	if err := m.send(t, addr, secret); err == nil {
		t.Error("answered although nothing was stored")
	}
}

func TestLoadConfig(t *testing.T) {
	example, err := os.ReadFile("../../radius.example.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func(content string) error {
		path := filepath.Join(t.TempDir(), "radius.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		return err
	}
	if err := load(string(example)); err == nil {
		t.Error("placeholder secret accepted")
	}
	good := strings.ReplaceAll(string(example), "CHANGE_ME", "x")
	if err := load(good); err != nil {
		t.Error(err)
	}
	for _, edit := range [][2]string{{"10.0.0.5/32", "10.0.0.5"}, {`"1h"`, `"1s"`}, {`"1h"`, `"soon"`}} {
		if err := load(strings.Replace(good, edit[0], edit[1], 1)); err == nil {
			t.Errorf("%s accepted", edit[1])
		}
	}
}

func TestPostgresSessions(t *testing.T) {
	db := pgtest.NewDB(t)
	addr := startServer(t, Postgres{DB: db})
	send := func(m message) {
		t.Helper()
		if err := m.send(t, addr, secret); err != nil {
			t.Fatalf("%+v: %v", m, err)
		}
	}
	expect := func(step, want string) {
		t.Helper()
		var got string
		if err := db.QueryRow(`SELECT COALESCE(string_agg(host(ip) || '=' || username, ' ' ORDER BY ip), '') FROM client_sessions WHERE expires_at > now()`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s: sessions %q, want %q", step, got, want)
		}
	}

	send(message{status: start, nas: "ap1", session: "1", user: "ann", ip: "10.0.0.7"})
	send(message{status: start, nas: "ap2", session: "1", user: "bob", ip: "10.0.0.8"})
	expect("two people", "10.0.0.7=ann 10.0.0.8=bob")

	send(message{status: interim, nas: "ap1", session: "1", user: "ann", ip: "10.0.0.9"})
	expect("ann's address changed", "10.0.0.8=bob 10.0.0.9=ann")

	send(message{status: start, nas: "ap1", session: "2", user: "cat", ip: "10.0.0.9"})
	expect("ann's address was reused", "10.0.0.8=bob 10.0.0.9=cat")

	send(message{status: interim, nas: "ap1", session: "1", user: "ann", ip: "10.0.0.9", delay: 600})
	expect("late message", "10.0.0.8=bob 10.0.0.9=cat")

	send(message{status: stop, nas: "ap1", session: "1", user: "ann", ip: "10.0.0.9"})
	expect("late stop", "10.0.0.8=bob 10.0.0.9=cat")

	send(message{status: interim, nas: "ap3", session: "5", user: "anonymous", ip: "10.0.0.9"})
	expect("someone unknown has cat's address", "10.0.0.8=bob")

	send(message{status: start, nas: "ap1", session: "3", user: "dan", ip: "10.0.0.7"})
	send(message{status: reboot, nas: "ap2"})
	expect("bob's access point restarted", "10.0.0.7=dan")

	send(message{status: stop, nas: "ap1", session: "3"})
	expect("dan left", "")

	// Login groups from a browser sign-in stay with the person, not the address.
	if _, err := db.Exec(`INSERT INTO client_sessions (ip, username, source, started_at, updated_at, expires_at, login_groups)
		VALUES ('10.0.0.7', 'ann', 'oidc', now(), now() - interval '1 minute', now() + interval '1 hour', '{staff}')`); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		user string
		want int
	}{{"ann", 1}, {"bob", 0}} {
		send(message{status: start, nas: "ap1", session: "9" + step.user, user: step.user, ip: "10.0.0.7"})
		var groups int
		if err := db.QueryRow(`SELECT cardinality(login_groups) FROM client_sessions WHERE username = $1`, step.user).Scan(&groups); err != nil || groups != step.want {
			t.Errorf("%s has %d login groups (err %v), want %d", step.user, groups, err, step.want)
		}
	}
}
