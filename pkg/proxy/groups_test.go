package proxy

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Canopy-EdTech/Filter/internal/fakedb"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
)

// newGroup2Harness puts the test client in group 2, whose rules are stricter
// than those of the default group.
func newGroup2Harness(t *testing.T) *harness {
	return newHarness(t, map[int64][]fakedb.Rule{
		filter.DefaultGroupID: {{Type: "domain", Pattern: "localhost", Action: "accept"}},
		2: {
			{Type: "domain", Pattern: "localhost", Action: "block"},
			{Type: "keyword", Pattern: keyword, Action: "block"},
		},
	}, filter.WithGroupNetworks(map[netip.Prefix]int{netip.MustParsePrefix("127.0.0.0/8"): 2}))
}

var claimDefaultGroup = map[string]string{"X-Group-ID": "1"}

func TestE2EConnectUsesTheClientsGroup(t *testing.T) {
	h := newGroup2Harness(t)
	h.client.Transport.(*http.Transport).ProxyConnectHeader = http.Header{"X-Group-Id": {"1"}}
	secure := newUpstream(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secret") })

	target := "https://localhost:" + strings.Split(secure.URL, ":")[2]
	resp, body := h.do(http.MethodGet, target, nil, claimDefaultGroup)
	assertBlockPage(t, resp, body)
	if secure.hits.Load() != 0 {
		t.Fatal("request was tunnelled using the default group's accept rule")
	}
}

func TestE2EGroupHeaderCannotEscapeKeywordRules(t *testing.T) {
	h := newGroup2Harness(t)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "a "+keyword)
	})
	resp, body := h.do(http.MethodGet, up.URL, nil, claimDefaultGroup)
	assertBlockPage(t, resp, body)
}

func TestE2EWebSocketUsesTheClientsGroup(t *testing.T) {
	h := newGroup2Harness(t)
	ws := newWSUpstream(t)
	conn, _ := dialWS(t, h, ws.URL)

	conn.Write(maskedFrame(1, true, "tell me a "+keyword))
	select {
	case msg := <-ws.fromClient:
		t.Fatalf("blocked message reached upstream: %q", msg)
	case <-time.After(500 * time.Millisecond):
	}
	h.waitForBlockLog("request body")
}
