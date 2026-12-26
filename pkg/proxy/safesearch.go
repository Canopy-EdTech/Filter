package proxy

import (
	"context"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/elazarl/goproxy"
)

// Search engines run special servers whose results are always filtered, meant
// to be used in place of the normal ones. The proxy connects to those while
// the browser still sees the normal address, so nothing in the browser can
// turn it off.
//
//	https://support.google.com/websearch/answer/186669
//	https://support.microsoft.com/topic/946059ed-992b-46a0-944a-28e8fb8f1814
//	https://duckduckgo.com/duckduckgo-help-pages/features/safe-search
var safeSearchServers = []struct {
	hosts  *regexp.Regexp
	server string
}{
	{regexp.MustCompile(`^(www\.)?google\.(com|cat|[a-z]{2}|com?\.[a-z]{2})$`), "forcesafesearch.google.com"},
	// Bing also answers on numbered names such as www4.bing.com.
	{regexp.MustCompile(`^((www\d*|cn|m|edgeservices)\.)?bing\.com$`), "strict.bing.com"},
	{regexp.MustCompile(`^((www|start|noai|html|lite)\.)?duckduckgo\.com$`), "safe.duckduckgo.com"},
}

// safeSearchServer returns the server to use in place of host, or "".
func safeSearchServer(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, engine := range safeSearchServers {
		if engine.hosts.MatchString(host) {
			return engine.server
		}
	}
	return ""
}

// youTubeHosts are the names YouTube reads the YouTube-Restrict header on.
//
//	https://knowledge.workspace.google.com/admin/youtube/control-youtube-content-available-to-users
var youTubeHosts = map[string]bool{
	"www.youtube.com":          true,
	"m.youtube.com":            true,
	"youtubei.googleapis.com":  true,
	"youtube.googleapis.com":   true,
	"www.youtube-nocookie.com": true,
}

const youTubeHeader = "YouTube-Restrict"

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// dialUpstream connects to safe search servers; tests replace it.
var dialUpstream dialFunc = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// safeSearchTransport sends requests for search engines to their filtered
// servers. It always connects directly: an upstream proxy would look up the
// normal address and silently undo this.
func safeSearchTransport() goproxy.RoundTripper {
	dial := dialUpstream
	transport := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if server := safeSearchServer(host); server != "" {
				addr = net.JoinHostPort(server, port)
			}
			return dial(ctx, network, addr)
		},
	}
	return goproxy.RoundTripperFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Response, error) {
		return transport.RoundTrip(req)
	})
}

// applySafety enforces the client's search and YouTube settings on a request
// that is about to be forwarded.
func applySafety(req *http.Request, ctx *goproxy.ProxyCtx, client filter.Client, safeSearch goproxy.RoundTripper) {
	host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	if client.SafeSearch && safeSearchServer(host) != "" {
		ctx.RoundTripper = safeSearch
	}
	if youTubeHosts[host] {
		switch client.YouTube {
		case filter.YouTubeStrict:
			req.Header.Set(youTubeHeader, "Strict")
		case filter.YouTubeModerate:
			req.Header.Set(youTubeHeader, "Moderate")
		}
	}
}
