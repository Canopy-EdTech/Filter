package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Filter/internal/fakedb"
	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
)

const loginURL = "https://signin.example/login"

func newSignInHarness(t *testing.T, signIn fakedb.SignIn) (*harness, *upstream) {
	h := newHarness(t, map[int64][]fakedb.Rule{filter.DefaultGroupID: {
		{Type: "domain", Pattern: "blocked.example", Action: "block"},
		{Type: "domain", Pattern: "localhost", Action: "accept"},
	}})
	h.db.SetSignIn(signIn)
	return h, newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "hello")
	})
}

func TestE2ESignInRequired(t *testing.T) {
	h, up := newSignInHarness(t, fakedb.SignIn{LoginURL: loginURL, RequireSignIn: []int{1}})

	resp, _ := h.do(http.MethodGet, up.URL+"/page?q=1", nil, navigate)
	to, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(to.String(), loginURL+"?") || to.Query().Get("return") != up.URL+"/page?q=1" {
		t.Fatalf("page: %d to %q", resp.StatusCode, to)
	}
	resp, _ = h.do(http.MethodPost, up.URL+"/form?q=1", strings.NewReader("a=b"), navigate)
	to, _ = url.Parse(resp.Header.Get("Location"))
	if to.Query().Get("return") != up.URL+"/" {
		t.Fatalf("form: to %q", to)
	}
	resp, _ = h.do(http.MethodGet, up.URL+"/image", nil, map[string]string{"Sec-Fetch-Dest": "image"})
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Location") != "" {
		t.Fatalf("image: %d", resp.StatusCode)
	}
	// The same over HTTPS, inside the decrypted tunnel.
	resp, _ = h.do(http.MethodGet, "https"+strings.TrimPrefix(up.URL, "http")+"/page", nil, navigate)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("https: %d", resp.StatusCode)
	}
	if up.hits.Load() != 0 {
		t.Fatal("a request got through without a sign-in")
	}

	// Blocked sites need a sign-in first, over HTTPS as well. A block now
	// would be recorded without a name.
	for _, scheme := range []string{"http", "https"} {
		target := scheme + "://blocked.example/x"
		resp, _ = h.do(http.MethodGet, target, nil, navigate)
		to, _ = url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusSeeOther || to.Query().Get("return") != target {
			t.Fatalf("blocked %s site: %d to %q", scheme, resp.StatusCode, to)
		}
	}
	if entries := h.history.all(); len(entries) != 0 {
		t.Fatalf("recorded before the sign-in: %+v", entries)
	}

	// Accepted sites work.
	if resp, body := h.do(http.MethodGet, asLocalhost(up), nil, navigate); resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("accepted site: %d %q", resp.StatusCode, body)
	}
}

func TestE2ESignInRequiredWithoutALoginPage(t *testing.T) {
	h, up := newSignInHarness(t, fakedb.SignIn{RequireSignIn: []int{1}})
	resp, body := h.do(http.MethodGet, up.URL, nil, navigate)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not set up") || up.hits.Load() != 0 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	// Nobody can sign in here, so blocks are still shown and recorded.
	resp, body = h.do(http.MethodGet, "http://blocked.example/", nil, navigate)
	assertBlockPage(t, resp, body)
	h.history.only(t, accesslog.Block)
}

func TestE2EBlocksAfterSigningInNameTheUser(t *testing.T) {
	h, _ := newSignInHarness(t, fakedb.SignIn{LoginURL: loginURL, RequireSignIn: []int{1}, Sessions: []fakedb.Session{
		{IP: "127.0.0.1", Username: "ann", Source: "oidc", Expires: time.Hour, HardEnd: time.Hour},
	}})
	resp, body := h.do(http.MethodGet, "http://blocked.example/", nil, navigate)
	assertBlockPage(t, resp, body)
	if e := h.history.only(t, accesslog.Block); e.Username != "ann" {
		t.Fatalf("entry %+v", e)
	}
}

// The group itself doesn't require a sign-in here; the rule does.
func TestE2EAcceptWithSignIn(t *testing.T) {
	h := newHarness(t, map[int64][]fakedb.Rule{filter.DefaultGroupID: {
		{Type: "domain", Pattern: "localhost", Action: "accept_sign_in"},
		{Type: "keyword", Pattern: "forbidden words", Action: "block"},
	}})
	signedIn := fakedb.SignIn{LoginURL: loginURL, Sessions: []fakedb.Session{
		{IP: "127.0.0.1", Username: "ann", Source: "oidc", Expires: time.Hour, HardEnd: time.Hour},
	}}
	h.db.SetSignIn(fakedb.SignIn{LoginURL: loginURL})
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "forbidden words") }))
	t.Cleanup(secure.Close)
	secureURL := strings.Replace(secure.URL, "127.0.0.1", "localhost", 1) + "/private"

	for _, target := range []string{asLocalhost(up) + "/x", secureURL} {
		resp, _ := h.do(http.MethodGet, target, nil, navigate)
		to, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(to.String(), loginURL+"?") || to.Query().Get("return") != target {
			t.Fatalf("signed out, %s: %d to %q", target, resp.StatusCode, to)
		}
	}
	if resp, body := h.do(http.MethodGet, up.URL, nil, navigate); resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("other sites: %d %q", resp.StatusCode, body)
	}
	if up.hits.Load() != 1 {
		t.Fatal("the site was reached without a sign-in")
	}

	// Browsers open connections before they need them, so one from before the
	// sign-in can carry requests after it.
	h.handler.Tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // the test server's certificate
	raw, err := net.Dial("tcp", h.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	secureHost := strings.TrimPrefix(strings.TrimSuffix(secureURL, "/private"), "https://")
	fmt.Fprintf(raw, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", secureHost)
	if resp, err := http.ReadResponse(bufio.NewReader(raw), nil); err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	early := tls.Client(raw, &tls.Config{ServerName: "localhost", RootCAs: h.client.Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if err := early.Handshake(); err != nil {
		t.Fatal(err)
	}

	h.db.SetSignIn(signedIn)
	if err := h.engine.LoadSessions(); err != nil {
		t.Fatal(err)
	}
	if resp, body := h.do(http.MethodGet, asLocalhost(up), nil, navigate); resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("signed in: %d %q", resp.StatusCode, body)
	}
	fmt.Fprintf(early, "GET /private HTTP/1.1\r\nHost: %s\r\n\r\n", secureHost)
	resp, err := http.ReadResponse(bufio.NewReader(early), nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(body) != "forbidden words" {
		t.Fatalf("connection from before the sign-in: %d %q", resp.StatusCode, body)
	}
	// A new connection is a tunnel to the site's own certificate, which the
	// client doesn't trust.
	h.client.CloseIdleConnections()
	if resp, err := h.client.Get(secureURL); err == nil {
		resp.Body.Close()
		t.Fatal("the connection was decrypted")
	}
	var tunnels int
	for _, e := range h.history.all() {
		if e.Kind == accesslog.Tunnel {
			tunnels++
			if e.Username != "ann" || e.Host != "localhost" || e.URL != "" {
				t.Errorf("entry %+v", e)
			}
		}
	}
	if tunnels != 2 { // the recorder used here keeps repeats
		t.Errorf("%d tunnels recorded", tunnels)
	}
}

func TestE2ELoginServerIsReachable(t *testing.T) {
	h, up := newSignInHarness(t, fakedb.SignIn{RequireSignIn: []int{1}})
	h.db.SetSignIn(fakedb.SignIn{LoginURL: up.URL + "/login", RequireSignIn: []int{1}})
	if resp, body := h.do(http.MethodGet, up.URL+"/callback", nil, navigate); resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if entries := h.history.all(); len(entries) != 0 {
		t.Fatalf("sign-in was logged as browsing: %+v", entries)
	}
}

func TestE2ESignedInVisitsNameTheUser(t *testing.T) {
	h, up := newSignInHarness(t, fakedb.SignIn{LoginURL: loginURL, RequireSignIn: []int{1}, Sessions: []fakedb.Session{
		{IP: "127.0.0.1", Username: "ann", Source: "radius", Expires: time.Hour},
	}})
	if resp, body := h.do(http.MethodGet, up.URL, nil, navigate); resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if e := h.history.only(t, accesslog.Visit); e.Username != "ann" {
		t.Fatalf("entry %+v", e)
	}

	resp, body := h.get("https://" + filter.InternalHost + "/")
	if resp.StatusCode != 200 || !strings.Contains(body, "ann") {
		t.Fatalf("status page: %d %q", resp.StatusCode, body)
	}
}

func TestE2EInternalHostRequests(t *testing.T) {
	h, _ := newSignInHarness(t, fakedb.SignIn{})
	base := "https://" + filter.InternalHost
	resp, _ := h.get("http://" + filter.InternalHost + "/complete?code=x")
	if resp.Header.Get("Location") != base+"/" {
		t.Errorf("plain HTTP: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	for origin, want := range map[string]int{base: http.StatusSeeOther, "https://evil.example": http.StatusForbidden, "": http.StatusForbidden} {
		if resp, _ := h.do(http.MethodPost, base+"/sign-out", nil, map[string]string{"Origin": origin}); resp.StatusCode != want {
			t.Errorf("sign out from %q: %d, want %d", origin, resp.StatusCode, want)
		}
	}
	if resp, _ := h.get(base + "/other"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown page: %d", resp.StatusCode)
	}
}

func TestE2EUnblockRequest(t *testing.T) {
	h, up := newSignInHarness(t, fakedb.SignIn{})
	_, body := h.do(http.MethodGet, "http://blocked.example/x", nil, navigate)
	_, rest, _ := strings.Cut(body, "id=[")
	id, _, _ := strings.Cut(rest, "]")
	if e := h.history.only(t, accesslog.Block); len(id) != 14 || e.RequestID != id {
		t.Fatalf("page shows %q, recorded %q", id, e.RequestID)
	}
	target := "https://" + filter.InternalHost + "/unblock"
	if !strings.Contains(body, "to="+target) {
		t.Fatalf("page: %s", body)
	}
	header := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for value, want := range map[string]int{id: http.StatusOK, "AAAA-AAAA-AAAA": http.StatusNotFound, "": http.StatusNotFound} {
		if resp, page := h.do(http.MethodPost, target, strings.NewReader(url.Values{"id": {value}}.Encode()), header); resp.StatusCode != want {
			t.Errorf("%q: %d %s", value, resp.StatusCode, page)
		}
	}
	if resp, _ := h.get(target); resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET: %d", resp.StatusCode)
	}
	h.do(http.MethodGet, up.URL, nil, navigate)
	for _, e := range h.history.all() {
		if e.Kind != accesslog.Block && e.RequestID != "" {
			t.Errorf("a visit has a request ID: %+v", e)
		}
	}
}

// Every page of the filter shares the block page's design, and carries it along.
func TestE2EPagesShareTheDesign(t *testing.T) {
	h, up := newSignInHarness(t, fakedb.SignIn{RequireSignIn: []int{1}})
	pages := map[string]string{
		"not set up":    up.URL,
		"not signed in": "https://canopy.internal/",
		"not found":     "https://canopy.internal/other",
		"invalid code":  "https://canopy.internal/complete?code=x",
	}
	for name, target := range pages {
		_, body := h.do(http.MethodGet, target, nil, navigate)
		for _, want := range []string{`class="govuk-heading-xl"`, `class="canopy-logo" src="data:image/png;base64,`, ".govuk-heading-xl{", "</html>"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: lacks %s", name, want)
			}
		}
	}
}
