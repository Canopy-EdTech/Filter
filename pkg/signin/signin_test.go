package signin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Filter/internal/pgtest"
	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/Canopy-EdTech/Filter/pkg/proxy"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/elazarl/goproxy"
)

// idp is an identity provider that signs everybody in as claims.
type idp struct {
	url string

	mu        sync.Mutex
	claims    map[string]any
	userInfo  map[string]any // served only if set
	nonce     string
	challenge string
}

func newIDP(t *testing.T, claims map[string]any) *idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{claims: claims}
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k", Algorithm: "RS256"}}}
	mux := http.NewServeMux()
	mux.Handle("/", keys)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{"issuer": p.url, "authorization_endpoint": p.url + "/auth", "token_endpoint": p.url + "/token",
			"jwks_uri": p.url + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}}
		if p.userInfo != nil {
			doc["userinfo_endpoint"] = p.url + "/userinfo"
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer a" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(p.userInfo)
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p.mu.Lock()
		p.nonce, p.challenge = q.Get("nonce"), q.Get("code_challenge")
		p.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+q.Get("state"), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			http.Error(w, "bad verifier", http.StatusBadRequest)
			return
		}
		all := map[string]any{"iss": p.url, "aud": "client", "sub": "1", "nonce": p.nonce, "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range p.claims {
			all[k] = v
		}
		raw, _ := json.Marshal(all)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "token_type": "Bearer",
			"id_token": oidctest.SignIDToken(key, "k", "RS256", string(raw))})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.url = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	keys.SetIssuer(p.url)
	return p
}

type memoryStore struct {
	hash     []byte
	username string
}

func (m *memoryStore) SaveCode(_ context.Context, hash []byte, username string, _ time.Duration) error {
	m.hash, m.username = hash, username
	return nil
}

func newService(t *testing.T, p *idp, store CodeStore) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	cfg := Config{PublicURL: "http://" + srv.Listener.Addr().String(), Issuer: p.url, ClientID: "client", ClientSecret: "s",
		UsernameClaim: "email", AllowedDomains: []string{"school.example"}}
	s, err := New(context.Background(), cfg, store, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = s.Handler()
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// newBrowser follows redirects, but not to the filter's own host.
func newBrowser(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host == filter.SignInHost {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

func TestSignIn(t *testing.T) {
	store := &memoryStore{}
	srv := newService(t, newIDP(t, map[string]any{"email": "Ann@School.example", "email_verified": true}), store)
	resp, err := newBrowser(t).Get(srv.URL + "/login?return=" + url.QueryEscape("https://site.example/a?b=c"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	to, _ := url.Parse(resp.Header.Get("Location"))
	if to.Host != filter.SignInHost || to.Scheme != "https" || to.Query().Get("return") != "https://site.example/a?b=c" {
		t.Fatalf("%d, sent to %q", resp.StatusCode, to)
	}
	if store.username != "ann@school.example" || string(store.hash) != string(filter.HashSignInCode(to.Query().Get("code"))) {
		t.Fatalf("stored %+v", store)
	}
}

func TestSignInRejected(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"other domain":       {"email": "ann@gmail.example"},
		"lookalike domain":   {"email": "ann@evil-school.example"},
		"subdomain":          {"email": "ann@x.school.example"},
		"unverified":         {"email": "ann@school.example", "email_verified": false},
		"unverified string":  {"email": "ann@school.example", "email_verified": "false"},
		"no email":           {},
		"other audience":     {"email": "ann@school.example", "aud": "someone-else"},
		"expired":            {"email": "ann@school.example", "exp": 1},
		"nonce from another": {"email": "ann@school.example", "nonce": "other"},
	} {
		t.Run(name, func(t *testing.T) {
			store := &memoryStore{}
			srv := newService(t, newIDP(t, claims), store)
			resp, err := newBrowser(t).Get(srv.URL + "/login")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || store.username != "" {
				t.Fatalf("%d, stored %q", resp.StatusCode, store.username)
			}
		})
	}
}

func TestDetailsFromUserInfo(t *testing.T) {
	for name, tt := range map[string]struct {
		info map[string]any
		want string
	}{
		"email":        {map[string]any{"sub": "1", "email": "ann@school.example", "email_verified": true}, "ann@school.example"},
		"unverified":   {map[string]any{"sub": "1", "email": "ann@school.example", "email_verified": false}, ""},
		"another user": {map[string]any{"sub": "2", "email": "ann@school.example", "email_verified": true}, ""},
		"no email":     {map[string]any{"sub": "1"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			store := &memoryStore{}
			p := newIDP(t, nil)
			p.userInfo = tt.info
			resp, err := newBrowser(t).Get(newService(t, p, store).URL + "/login")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if store.username != tt.want {
				t.Fatalf("%d, stored %q, want %q", resp.StatusCode, store.username, tt.want)
			}
		})
	}
}

func TestCallbackNeedsTheBrowserThatStarted(t *testing.T) {
	srv := newService(t, newIDP(t, nil), &memoryStore{})
	resp, err := http.Get(srv.URL + "/callback?code=c&state=abc")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestGoogleAccountsMustBeManaged(t *testing.T) {
	s := &Service{cfg: Config{Issuer: googleIssuer, UsernameClaim: "email", AllowedDomains: []string{"school.example"}}}
	if _, err := s.username(map[string]any{"email": "ann@school.example", "email_verified": true}); err == nil {
		t.Error("personal account accepted")
	}
	if _, err := s.username(map[string]any{"email": "ann@school.example", "email_verified": true, "hd": "school.example"}); err != nil {
		t.Error(err)
	}
}

func TestLoadConfig(t *testing.T) {
	example, err := os.ReadFile("../../signin.example.json")
	if err != nil {
		t.Fatal(err)
	}
	load := func(content string) error {
		path := filepath.Join(t.TempDir(), "signin.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		return err
	}
	if err := load(string(example)); err == nil {
		t.Error("placeholder secrets accepted")
	}
	good := strings.ReplaceAll(string(example), "CHANGE_ME", "x")
	if err := load(good); err != nil {
		t.Error(err)
	}
	for name, edit := range map[string][2]string{
		"plain http":  {"https://signin.school.example", "http://signin.school.example"},
		"path":        {"https://signin.school.example", "https://signin.school.example/x"},
		"no domains":  {`["school.example"]`, `[]`},
		"wildcard":    {`["school.example"]`, `["*.example"]`},
		"half of tls": {"certs/signin.key", ""},
	} {
		if err := load(strings.Replace(good, edit[0], edit[1], 1)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

type recorder struct {
	mu      sync.Mutex
	entries []accesslog.Entry
}

func (r *recorder) Record(e accesslog.Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, e)
}

// A browser with no session opens a page and ends up on it, signed in.
func TestPostgresWholeSignIn(t *testing.T) {
	db := pgtest.NewDB(t)
	provider := newIDP(t, map[string]any{"email": "ann@school.example", "email_verified": true})
	service := newService(t, provider, Postgres{DB: db})
	for _, q := range []string{
		`UPDATE sign_in_settings SET login_url = '` + service.URL + `/login'`,
		`UPDATE groups SET require_sign_in = TRUE WHERE id = 1`,
		`INSERT INTO groups (id, name) VALUES (2, 'Staff')`,
		`INSERT INTO users VALUES ('ann@school.example', 2)`,
		`INSERT INTO rules (type, pattern, action) VALUES ('domain', 'localhost', 'accept')`, // the identity provider
		`INSERT INTO rule_groups VALUES (1, 1)`,
		`INSERT INTO rule_schedules VALUES (1, '00:00', '23:59:59.999999', 127)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	history := &recorder{}
	logger := slog.New(slog.DiscardHandler)
	mitm := &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: goproxy.TLSConfigFromCA(&goproxy.GoproxyCa)}
	server, err := proxy.NewServer("", filter.NewEngine(db), logger, mitm, "../../blockpage/blockpage.html", history)
	if err != nil {
		t.Fatal(err)
	}
	ps := httptest.NewServer(server.Handler)
	t.Cleanup(ps.Close)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "welcome to "+r.URL.String())
	}))
	t.Cleanup(site.Close)

	ca, err := x509.ParseCertificate(goproxy.GoproxyCa.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	proxyURL, _ := url.Parse(ps.URL)
	browser := newBrowser(t)
	browser.CheckRedirect = nil
	browser.Transport = &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}

	req, _ := http.NewRequest(http.MethodGet, site.URL+"/page?q=1", nil)
	req.Header.Set("Accept", "text/html")
	resp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "welcome to /page?q=1" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}

	history.mu.Lock()
	defer history.mu.Unlock()
	last := history.entries[len(history.entries)-1]
	if last.Username != "ann@school.example" || last.GroupID != 2 || last.URL != site.URL+"/page?q=1" {
		t.Fatalf("logged %+v", last)
	}
}
