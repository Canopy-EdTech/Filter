package proxy

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/Canopy-EdTech/Filter/pkg/youtube"
)

// Recorder stores browsing history. Record must not block.
type Recorder interface {
	Record(accesslog.Entry)
	// RequestUnblock asks staff to unblock what was blocked under id.
	RequestUnblock(ctx context.Context, id string) error
}

// describeYouTube adds the video or channel to an entry. Its page is what the
// person tried to open, rather than the background call that asked for it.
func describeYouTube(entry *accesslog.Entry, item youtube.Item) {
	entry.YouTube = item
	if strings.Contains(entry.URL, "/youtubei/") {
		page := youtube.PageURL(item.ID)
		entry.Method, entry.Host, entry.URL = http.MethodGet, page.Host, page.String()
	}
}

func newEntry(engine *filter.Engine, req *http.Request, kind accesslog.Kind) accesslog.Entry {
	client := engine.Client(req)
	entry := accesslog.Entry{
		GroupID:  client.GroupID,
		Username: client.Username,
		Kind:     kind,
		Method:   req.Method,
		Host:     strings.ToLower(req.URL.Hostname()),
	}
	if client, err := netip.ParseAddrPort(req.RemoteAddr); err == nil {
		entry.ClientIP = client.Addr().Unmap().WithZone("")
	}
	if kind != accesslog.Tunnel {
		entry.URL = req.URL.String()
	}
	return entry
}

// pageVisit reports whether a response is a page opened in a tab, as opposed
// to the images, scripts, frames and background calls that pages trigger.
// kind is Prefetch when the browser loaded it before anyone asked for it.
func pageVisit(req *http.Request, resp *http.Response) (kind accesslog.Kind, ok bool) {
	if !isNavigation(req) {
		return "", false
	}
	notModified := resp.StatusCode == http.StatusNotModified
	if resp.StatusCode < 200 || (resp.StatusCode >= 300 && resp.StatusCode < 400 && !notModified) {
		return "", false // for redirects, the page the client lands on is logged
	}

	if req.Header.Get("Sec-Fetch-Dest") == "" {
		// Without the browser's word for it, only count HTML as a page.
		contentType := strings.ToLower(resp.Header.Get("Content-Type"))
		if !notModified && !strings.HasPrefix(contentType, "text/html") && !strings.HasPrefix(contentType, "application/xhtml") {
			return "", false
		}
	}

	purpose := strings.ToLower(req.Header.Get("Sec-Purpose") + req.Header.Get("Purpose"))
	if strings.Contains(purpose, "prefetch") {
		return accesslog.Prefetch, true
	}
	return accesslog.Visit, true
}
