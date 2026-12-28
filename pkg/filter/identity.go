package filter

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Canopy-EdTech/Filter/pkg/youtube"
	"github.com/lib/pq"
)

// InternalHost is a reserved name that only exists inside the proxy. Browsers
// are sent here to complete a sign-in, because only the filter can see which
// address they really have.
const InternalHost = "canopy.internal"

// SignInService is the filter's name at canopy-signin, the login service that
// all Canopy products share. It has its own tables in the "signin" schema: the
// filter registers itself in signin.services, sends browsers to the login page
// in signin.settings, and gets them back with a one-time code that it looks up
// in signin.codes.
const SignInService = "filter"

const (
	// sessionRefresh is how often sessions are re-read from the database.
	sessionRefresh = 2 * time.Second
	// sessionTimeout bounds how long a request can wait for that.
	sessionTimeout = 3 * time.Second
	// extendEvery limits how often activity extends a session.
	extendEvery = time.Minute
)

// ErrInvalidCode means a sign-in code is unknown, used or expired.
var ErrInvalidCode = errors.New("sign-in code is invalid or has expired")

// Client is what the filter knows about who sent a request.
type Client struct {
	GroupID        int
	Username       string // empty if not signed in
	SignInRequired bool   // the group requires a sign-in and there is none
	SafeSearch     bool   // search engines must filter their results
	YouTube        YouTubeMode

	youTube youTubeSettings
}

// YouTubeMode is how strictly YouTube must filter what it shows.
type YouTubeMode string

const (
	YouTubeOff      YouTubeMode = "off"
	YouTubeModerate YouTubeMode = "moderate"
	YouTubeStrict   YouTubeMode = "strict"
)

// youTubeSettings are the settings of a group that are not rules.
type youTubeSettings struct {
	onlyAllowed  bool
	shorts       youtube.Shorts
	hideComments bool
}

// YouTubePolicy returns what the sender of a request may see on YouTube.
func (e *Engine) YouTubePolicy(req *http.Request) youtube.Policy {
	client := e.Client(req)
	var policy youtube.Policy
	if slot, err := e.getSlot(client.GroupID); err == nil {
		policy = slot.YouTube
	}
	policy.OnlyAllowed = client.youTube.onlyAllowed
	policy.Shorts = client.youTube.shorts
	policy.HideComments = client.youTube.hideComments
	return policy
}

// groupSettings are the settings of one group.
type groupSettings struct {
	requireSignIn bool
	safeSearch    bool
	youTube       YouTubeMode
	youTubeSettings
}

type session struct {
	username string
	groupID  int // 0 if the user has no group of their own
	oidc     bool
	expires  time.Time
	hardEnd  time.Time // OIDC sessions are never extended past this
}

type identityState struct {
	reloadMu sync.Mutex // held while talking to the database

	mu        sync.Mutex
	loaded    bool
	sessions  map[netip.Addr]session
	extended  map[netip.Addr]struct{} // active since the last refresh
	groups    map[int]groupSettings
	loginURL  *url.URL
	idle      time.Duration
	refreshAt time.Time

	registered bool // with canopy-signin; guarded by reloadMu
}

// Client identifies the sender of a request by its address: a signed-in
// user's own group wins, then the one linked to their groups at the login
// provider, then the group of the network, then the default.
func (e *Engine) Client(req *http.Request) Client {
	e.refreshSessions()
	addr, known := clientAddr(req)
	client := Client{GroupID: DefaultGroupID}
	if known {
		client.GroupID = e.networkGroup(addr)
	}
	now := e.now()
	s := &e.identity
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.sessions[addr]; ok && now.Before(current.expires) {
		client.Username = current.username
		if current.groupID != 0 {
			client.GroupID = current.groupID
		}
		// Browser sign-ins last while the device is active; RADIUS says for
		// itself when a device leaves.
		if current.oidc && s.idle-current.expires.Sub(now) >= extendEvery {
			if until := earliest(now.Add(s.idle), current.hardEnd); until.After(current.expires) {
				current.expires = until
				s.sessions[addr] = current
				s.extended[addr] = struct{}{}
			}
		}
	}
	settings := s.groups[client.GroupID]
	client.SignInRequired = known && client.Username == "" && settings.requireSignIn
	client.SafeSearch, client.YouTube, client.youTube = settings.safeSearch, settings.youTube, settings.youTubeSettings
	return client
}

// GroupID returns the filtering group of the client that sent req.
func (e *Engine) GroupID(req *http.Request) int { return e.Client(req).GroupID }

// LoginURL returns where browsers sign in, or nil if that is not set up.
func (e *Engine) LoginURL() *url.URL {
	e.refreshSessions()
	s := &e.identity
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loginURL
}

// IsLoginServer reports whether u points at the sign-in service, which must
// stay reachable for clients that have yet to sign in.
func (e *Engine) IsLoginServer(u *url.URL) bool {
	login := e.LoginURL()
	return login != nil && strings.EqualFold(login.Hostname(), u.Hostname()) && portOf(login) == portOf(u)
}

func portOf(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}

// clientAddr returns the address of the client connection. Dual-stack
// listeners report IPv4 clients as ::ffff:a.b.c.d, and stored addresses never
// carry an IPv6 zone.
func clientAddr(req *http.Request) (netip.Addr, bool) {
	if req == nil {
		return netip.Addr{}, false
	}
	client, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return client.Addr().Unmap().WithZone(""), true
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// LoadSessions reads sessions, sign-in settings and group settings from the database now.
// Calling it at startup surfaces an outdated schema.
func (e *Engine) LoadSessions() error {
	e.identity.reloadMu.Lock()
	defer e.identity.reloadMu.Unlock()
	return e.reloadSessions()
}

// refreshSessions re-reads sessions when they are stale. During an outage the
// known sessions stay in force until they expire.
func (e *Engine) refreshSessions() {
	s := &e.identity
	stale := func() (stale, loaded bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !e.now().Before(s.refreshAt), s.loaded
	}
	needed, loaded := stale()
	if !needed {
		return
	}
	if !loaded {
		s.reloadMu.Lock() // first load: every caller needs the result
	} else if !s.reloadMu.TryLock() {
		return // someone else is refreshing
	}
	defer s.reloadMu.Unlock()
	if needed, _ = stale(); needed {
		_ = e.reloadSessions()
	}
}

const (
	extendQuery = `
UPDATE client_sessions s
SET expires_at = LEAST(now() + make_interval(mins => g.idle_minutes), s.started_at + make_interval(hours => g.max_hours))
FROM sign_in_settings g
WHERE s.source = 'oidc' AND s.ip = ANY($1::inet[])`

	sessionsQuery = `
SELECT host(s.ip), s.username,
       COALESCE(u.group_id, (SELECT l.group_id FROM login_groups l WHERE l.name = ANY(s.login_groups) ORDER BY l.position, l.name LIMIT 1), 0),
       s.source,
       EXTRACT(EPOCH FROM s.expires_at - now())::float8,
       EXTRACT(EPOCH FROM s.started_at + make_interval(hours => COALESCE(g.max_hours, 10)) - now())::float8
FROM client_sessions s
LEFT JOIN users u ON u.username = s.username
LEFT JOIN sign_in_settings g ON TRUE
WHERE s.expires_at > now()`

	signInSettingsQuery = `SELECT browser_sign_in, idle_minutes FROM sign_in_settings`

	// canopy-signin is optional, and may be set up after the filter.
	signInInstalledQuery = `SELECT to_regclass('signin.services') IS NOT NULL`
	registerQuery        = `
INSERT INTO signin.services (id, complete_url) VALUES ($1, $2)
ON CONFLICT (id) DO UPDATE SET complete_url = EXCLUDED.complete_url`
	loginURLQuery      = `SELECT login_url FROM signin.settings`
	groupSettingsQuery = `SELECT id, require_sign_in, safe_search, youtube_mode, youtube_only_allowed, youtube_shorts, youtube_hide_comments FROM groups`
)

// reloadSessions must be called with reloadMu held.
func (e *Engine) reloadSessions() error {
	s := &e.identity
	s.mu.Lock()
	extended := s.extended
	s.extended = make(map[netip.Addr]struct{})
	s.mu.Unlock()

	next, err := e.querySessions(extended)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		for addr := range extended { // try again next time
			s.extended[addr] = struct{}{}
		}
		s.refreshAt = e.now().Add(maxRetryDelay)
		if e.logger != nil {
			e.logger.Warn("Failed to load client sessions", "error", err, "keeping_previous_sessions", s.loaded)
		}
		return err
	}
	s.loaded = true
	s.sessions, s.groups, s.loginURL, s.idle = next.sessions, next.groups, next.loginURL, next.idle
	s.refreshAt = e.now().Add(sessionRefresh)
	return nil
}

func (e *Engine) querySessions(extended map[netip.Addr]struct{}) (*identityState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sessionTimeout)
	defer cancel()

	if len(extended) > 0 {
		var ips pq.StringArray
		for addr := range extended {
			ips = append(ips, addr.String())
		}
		if _, err := e.db.ExecContext(ctx, extendQuery, ips); err != nil {
			return nil, fmt.Errorf("extend sessions: %w", err)
		}
	}

	next := &identityState{sessions: make(map[netip.Addr]session), groups: make(map[int]groupSettings)}
	now := e.now()
	err := e.queryRows(ctx, sessionsQuery, func(rows *sql.Rows) error {
		var (
			ip, username, source string
			groupID              int
			remaining, hardEnd   float64
		)
		if err := rows.Scan(&ip, &username, &groupID, &source, &remaining, &hardEnd); err != nil {
			return err
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return err
		}
		next.sessions[addr.Unmap()] = session{
			username: username,
			groupID:  groupID,
			oidc:     source == "oidc",
			expires:  now.Add(secondsToDuration(remaining)),
			hardEnd:  now.Add(secondsToDuration(hardEnd)),
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load sessions: %w", err)
	}

	browserSignIn := false
	err = e.queryRows(ctx, signInSettingsQuery, func(rows *sql.Rows) error {
		var idle int
		if err := rows.Scan(&browserSignIn, &idle); err != nil {
			return err
		}
		next.idle = time.Duration(idle) * time.Minute
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load sign-in settings: %w", err)
	}
	if browserSignIn {
		if next.loginURL, err = e.queryLoginURL(ctx); err != nil {
			return nil, fmt.Errorf("load login page: %w", err)
		}
	}

	err = e.queryRows(ctx, groupSettingsQuery, func(rows *sql.Rows) error {
		var (
			id       int
			settings groupSettings
		)
		if err := rows.Scan(&id, &settings.requireSignIn, &settings.safeSearch, &settings.youTube, &settings.onlyAllowed, &settings.shorts, &settings.hideComments); err != nil {
			return err
		}
		next.groups[id] = settings
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load group settings: %w", err)
	}
	return next, nil
}

// queryLoginURL returns the login page of canopy-signin, or nil if that has
// not been set up. It must be called with reloadMu held.
func (e *Engine) queryLoginURL(ctx context.Context) (*url.URL, error) {
	if !e.identity.registered {
		var installed bool
		if err := e.db.QueryRowContext(ctx, signInInstalledQuery).Scan(&installed); err != nil || !installed {
			return nil, err
		}
		if _, err := e.db.ExecContext(ctx, registerQuery, SignInService, "https://"+InternalHost+"/complete"); err != nil {
			return nil, err
		}
		e.identity.registered = true
	}
	var login string
	if err := e.db.QueryRowContext(ctx, loginURLQuery).Scan(&login); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil // canopy-signin has not started yet
		}
		return nil, err
	}
	u, err := url.Parse(login)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%q is not a valid URL", login)
	}
	return u, nil
}

func (e *Engine) queryRows(ctx context.Context, query string, scan func(*sql.Rows) error) error {
	rows, err := e.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// HashSignInCode returns the form in which sign-in codes are stored.
func HashSignInCode(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

// Older versions of canopy-signin have no groups column; going through JSON
// makes it optional.
const completeSignInQuery = `
WITH code AS (
    DELETE FROM signin.codes c WHERE code_hash = $1 AND service = $3 AND expires_at > now()
    RETURNING username, to_jsonb(c) -> 'groups' AS groups
)
INSERT INTO client_sessions (ip, username, source, started_at, updated_at, expires_at, login_groups)
SELECT $2::inet, code.username, 'oidc', now(), now(),
       now() + LEAST(make_interval(mins => g.idle_minutes), make_interval(hours => g.max_hours)),
       ARRAY(SELECT jsonb_array_elements_text(CASE jsonb_typeof(code.groups) WHEN 'array' THEN code.groups ELSE '[]' END))
FROM code, sign_in_settings g
ON CONFLICT (ip) DO UPDATE SET
    username = EXCLUDED.username, source = EXCLUDED.source, source_id = EXCLUDED.source_id,
    started_at = EXCLUDED.started_at, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at,
    login_groups = EXCLUDED.login_groups
RETURNING username`

// CompleteSignIn exchanges a one-time code from the sign-in service for a
// session on the address req came from.
func (e *Engine) CompleteSignIn(req *http.Request, code string) (username string, err error) {
	addr, ok := clientAddr(req)
	if !ok {
		return "", errors.New("client address unknown")
	}
	ctx, cancel := context.WithTimeout(context.Background(), sessionTimeout)
	defer cancel()
	err = e.db.QueryRowContext(ctx, completeSignInQuery, HashSignInCode(code), addr.String(), SignInService).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidCode
	}
	if err != nil {
		return "", fmt.Errorf("complete sign-in: %w", err)
	}
	// Load it now, so that the browser's next request is recognised.
	return username, e.LoadSessions()
}

// SignOut ends the browser sign-in on the address req came from.
func (e *Engine) SignOut(req *http.Request) error {
	addr, ok := clientAddr(req)
	if !ok {
		return errors.New("client address unknown")
	}
	ctx, cancel := context.WithTimeout(context.Background(), sessionTimeout)
	defer cancel()
	if _, err := e.db.ExecContext(ctx, `DELETE FROM client_sessions WHERE source = 'oidc' AND ip = $1::inet`, addr.String()); err != nil {
		return fmt.Errorf("sign out: %w", err)
	}
	return e.LoadSessions()
}

// IsInternalHost reports whether host, with or without a port, is InternalHost.
func IsInternalHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), InternalHost)
}
