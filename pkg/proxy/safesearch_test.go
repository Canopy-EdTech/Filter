package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Canopy-EdTech/Filter/internal/fakedb"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/elazarl/goproxy"
)

func TestSafeSearchServer(t *testing.T) {
	for host, want := range map[string]string{
		"www.google.com": "forcesafesearch.google.com", "google.com": "forcesafesearch.google.com", "WWW.Google.co.uk.": "forcesafesearch.google.com",
		"www.google.com.au": "forcesafesearch.google.com", "www.google.de": "forcesafesearch.google.com",
		"www.bing.com": "strict.bing.com", "www4.bing.com": "strict.bing.com", "cn.bing.com": "strict.bing.com", "edgeservices.bing.com": "strict.bing.com",
		"duckduckgo.com": "safe.duckduckgo.com", "html.duckduckgo.com": "safe.duckduckgo.com",
		// Other services of the same companies must keep working.
		"accounts.google.com": "", "docs.google.com": "", "classroom.google.com": "", "th.bing.com": "", "links.duckduckgo.com": "",
		"www.google.com.evil.example": "", "notgoogle.com": "", "google.example": "", "": "",
	} {
		if got := safeSearchServer(host); got != want {
			t.Errorf("%q -> %q, want %q", host, got, want)
		}
	}
}

func TestE2ESafeSearch(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("results for " + r.Host)) })
	var mu sync.Mutex
	var dialed []string
	previous := dialUpstream
	t.Cleanup(func() { dialUpstream = previous })
	dialUpstream = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	h := newHarness(t, map[int64][]fakedb.Rule{filter.DefaultGroupID: {{Type: "domain", Pattern: "bing.com", Action: "block"}}})
	h.db.SetSignIn(fakedb.SignIn{SafeSearch: []int{1}})

	resp, body := h.get("http://www.google.co.uk/search?q=x&safe=off")
	if resp.StatusCode != 200 || body != "results for www.google.co.uk" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if resp, _ := h.get("http://www.bing.com/"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a blocked search engine was served: %d", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialed) != 1 || dialed[0] != "forcesafesearch.google.com:80" {
		t.Errorf("connected to %q", dialed)
	}
}

func TestApplySafety(t *testing.T) {
	safe := goproxy.RoundTripperFunc(nil)
	apply := func(target string, client filter.Client) (http.Header, bool) {
		req := httptest.NewRequest("GET", target, nil)
		req.Header.Set(youTubeHeader, "sent by the browser")
		ctx := &goproxy.ProxyCtx{}
		applySafety(req, ctx, client, safe)
		return req.Header, ctx.RoundTripper != nil
	}
	for mode, want := range map[filter.YouTubeMode]string{filter.YouTubeStrict: "Strict", filter.YouTubeModerate: "Moderate"} {
		for _, host := range []string{"www.youtube.com", "m.youtube.com:443", "youtubei.googleapis.com", "WWW.youtube-nocookie.com"} {
			if h, _ := apply("https://"+host+"/watch", filter.Client{YouTube: mode}); len(h.Values(youTubeHeader)) != 1 || h.Get(youTubeHeader) != want {
				t.Errorf("%s %s: %q", mode, host, h.Values(youTubeHeader))
			}
		}
		if h, _ := apply("https://other.example/", filter.Client{YouTube: mode}); strings.EqualFold(h.Get(youTubeHeader), want) {
			t.Error("set the header for another site")
		}
	}
	if _, used := apply("https://www.google.com/search", filter.Client{}); used {
		t.Error("SafeSearch applied to a group without it")
	}
	if _, used := apply("https://www.google.com/search", filter.Client{SafeSearch: true}); !used {
		t.Error("SafeSearch not applied")
	}
}
