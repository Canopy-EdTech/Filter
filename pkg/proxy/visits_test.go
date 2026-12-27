package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Canopy-EdTech/Filter/internal/fakedb"
	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
)

type fakeRecorder struct {
	mu      sync.Mutex
	entries []accesslog.Entry
}

func (r *fakeRecorder) Record(e accesslog.Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, e)
}

func (r *fakeRecorder) RequestUnblock(_ context.Context, id string) error {
	for _, e := range r.all() {
		if id != "" && e.RequestID == id {
			return nil
		}
	}
	return accesslog.ErrUnknownRequest
}

func (r *fakeRecorder) all() []accesslog.Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.entries)
}

func (r *fakeRecorder) only(t *testing.T, kind accesslog.Kind) accesslog.Entry {
	t.Helper()
	entries := r.all()
	if len(entries) != 1 || entries[0].Kind != kind {
		t.Fatalf("entries = %+v, want exactly one %s", entries, kind)
	}
	return entries[0]
}

func TestPageVisit(t *testing.T) {
	const accept = "text/html,application/xhtml+xml,*/*;q=0.8"
	tests := []struct {
		name        string
		method      string
		headers     map[string]string
		status      int
		contentType string
		want        accesslog.Kind // empty means not logged
	}{
		{"navigation", "GET", map[string]string{"Sec-Fetch-Dest": "document"}, 200, "text/html", accesslog.Visit},
		{"form post", "POST", map[string]string{"Sec-Fetch-Dest": "document"}, 200, "text/html", accesslog.Visit},
		{"pdf in a tab", "GET", map[string]string{"Sec-Fetch-Dest": "document"}, 200, "application/pdf", accesslog.Visit},
		{"missing page", "GET", map[string]string{"Sec-Fetch-Dest": "document"}, 404, "text/html", accesslog.Visit},
		{"cached page", "GET", map[string]string{"Sec-Fetch-Dest": "document"}, 304, "", accesslog.Visit},
		{"redirect", "GET", map[string]string{"Sec-Fetch-Dest": "document"}, 302, "text/html", ""},
		{"prefetch", "GET", map[string]string{"Sec-Fetch-Dest": "document", "Sec-Purpose": "prefetch;prerender"}, 200, "text/html", accesslog.Prefetch},
		{"frame", "GET", map[string]string{"Sec-Fetch-Dest": "iframe", "Accept": accept}, 200, "text/html", ""},
		{"image", "GET", map[string]string{"Sec-Fetch-Dest": "image"}, 200, "image/png", ""},
		{"fetch", "GET", map[string]string{"Sec-Fetch-Dest": "empty"}, 200, "text/html", ""},
		{"old browser page", "GET", map[string]string{"Accept": accept}, 200, "text/html; charset=utf-8", accesslog.Visit},
		{"old browser cached page", "GET", map[string]string{"Accept": accept}, 304, "", accesslog.Visit},
		{"old browser image", "GET", map[string]string{"Accept": "image/*"}, 200, "image/png", ""},
		{"old browser json", "GET", map[string]string{"Accept": accept}, 200, "application/json", ""},
		{"head", "HEAD", map[string]string{"Sec-Fetch-Dest": "document"}, 200, "text/html", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "https://x.example/", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			resp := &http.Response{StatusCode: tt.status, Header: http.Header{"Content-Type": {tt.contentType}}}
			kind, ok := pageVisit(req, resp)
			if kind != tt.want || ok != (tt.want != "") {
				t.Fatalf("got %q, %v; want %q", kind, ok, tt.want)
			}
		})
	}
}

var navigate = map[string]string{"Sec-Fetch-Dest": "document"}

func TestE2EVisitsAreRecorded(t *testing.T) {
	h := newHarness(t, defaultE2ERules(), map[string]int{"127.0.0.0/8": 1})
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "hello")
	})
	h.do(http.MethodGet, up.URL+"/style", nil, map[string]string{"Sec-Fetch-Dest": "style"})
	h.do(http.MethodGet, up.URL+"/search?q=otters", nil, navigate)

	e := h.history.only(t, accesslog.Visit)
	if e.URL != up.URL+"/search?q=otters" || e.Host != "127.0.0.1" || e.Status != 200 ||
		e.ClientIP.String() != "127.0.0.1" || e.GroupID != 1 || e.Method != "GET" {
		t.Fatalf("entry %+v", e)
	}
}

func TestE2EBlocksAreRecordedOnce(t *testing.T) {
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "a "+keyword)
	}
	for name, target := range map[string]func(*upstream) string{
		"keyword":           func(u *upstream) string { return u.URL + "/page" },
		"domain":            func(u *upstream) string { return asLocalhost(u) + "/page" },
		"domain over HTTPS": func(u *upstream) string { return "https://localhost:" + strings.Split(u.URL, ":")[2] + "/page" },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, defaultE2ERules())
			up := newUpstream(t, page)
			resp, body := h.do(http.MethodGet, target(up), nil, navigate)
			assertBlockPage(t, resp, body)

			e := h.history.only(t, accesslog.Block)
			if !strings.HasSuffix(e.URL, "/page") || e.Reason == "" || e.Status != 403 || e.ClientIP.String() != "127.0.0.1" {
				t.Fatalf("entry %+v", e)
			}
		})
	}
}

func TestE2EAcceptedSitesRecordOnlyTheHost(t *testing.T) {
	h := newHarness(t, map[int64][]fakedb.Rule{filter.DefaultGroupID: {{Type: "domain", Pattern: "localhost", Action: "accept"}}})
	secure := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(secure.Close)
	// The client rejects the test certificate; the tunnel itself still opens.
	if resp, err := h.client.Get(strings.Replace(secure.URL, "127.0.0.1", "localhost", 1) + "/private"); err == nil {
		resp.Body.Close()
	}
	if e := h.history.only(t, accesslog.Tunnel); e.Host != "localhost" || e.URL != "" {
		t.Fatalf("entry %+v", e)
	}
}
