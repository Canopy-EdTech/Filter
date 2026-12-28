package youtube

import (
	"net/url"
	"strings"
)

var hosts = []string{"youtube.com", "youtube-nocookie.com", "youtubeeducation.com", "youtubekids.com", "youtubei.googleapis.com", "youtube.googleapis.com"}

// IsHost reports whether host serves YouTube's pages or its API. The servers
// that videos themselves come from are not included.
func IsHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// VideoID returns the ID of the video that an address on YouTube opens, or "".
func VideoID(u *url.URL) string {
	id := ""
	first, rest, _ := strings.Cut(strings.Trim(u.Path, "/"), "/")
	switch first {
	case "watch", "watch_popup":
		id = u.Query().Get("v")
	case "shorts", "embed", "live", "v", "e":
		id, _, _ = strings.Cut(rest, "/")
	}
	if !IsVideoID(id) || id == "videoseries" || id == "live_stream" {
		return ""
	}
	return id
}

// PageURL is the address of a video's or a channel's own page.
func PageURL(id string) *url.URL {
	u := &url.URL{Scheme: "https", Host: "www.youtube.com", Path: "/channel/" + id}
	if !IsChannelID(id) {
		u.Path, u.RawQuery = "/watch", "v="+url.QueryEscape(id)
	}
	return u
}
