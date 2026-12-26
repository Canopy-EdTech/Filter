package proxy

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
)

// Recorder stores browsing history. Record must not block.
type Recorder interface {
	Record(accesslog.Entry)
}

func newEntry(engine *filter.Engine, req *http.Request, kind accesslog.Kind) accesslog.Entry {
	entry := accesslog.Entry{
		GroupID: engine.GroupID(req),
		Kind:    kind,
		Method:  req.Method,
		Host:    strings.ToLower(req.URL.Hostname()),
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
	if req.Method != http.MethodGet && req.Method != http.MethodPost {
		return "", false
	}
	notModified := resp.StatusCode == http.StatusNotModified
	if resp.StatusCode < 200 || (resp.StatusCode >= 300 && resp.StatusCode < 400 && !notModified) {
		return "", false // for redirects, the page the client lands on is logged
	}

	if dest := req.Header.Get("Sec-Fetch-Dest"); dest != "" {
		if dest != "document" {
			return "", false
		}
	} else {
		// Browsers omit Sec-Fetch-* on plain HTTP, and old ones never send it.
		if !strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/html") {
			return "", false
		}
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
