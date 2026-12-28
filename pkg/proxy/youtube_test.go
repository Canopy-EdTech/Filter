package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Canopy-EdTech/Filter/internal/fakedb"
	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
)

const (
	badVideo, goodVideo     = "aaaaaaaaaaa", "bbbbbbbbbbb"
	badChannel, goodChannel = "UCaaaaaaaaaaaaaaaaaaaaaa", "UCbbbbbbbbbbbbbbbbbbbbbb"
)

// newYouTubeHarness is a filter whose requests all go to a pretend YouTube.
func newYouTubeHarness(t *testing.T, settings fakedb.SignIn, rules ...fakedb.Rule) (h *harness, lookups *atomic.Int32) {
	h = newHarness(t, map[int64][]fakedb.Rule{filter.DefaultGroupID: rules})
	h.db.SetSignIn(settings)
	lookups = new(atomic.Int32)
	player := func(id string) string {
		channel, category := goodChannel, "Education"
		if id == badVideo {
			channel, category = badChannel, "Gaming"
		}
		return `{"playabilityStatus":{"status":"OK"},"streamingData":{"at":"stream"},"videoDetails":{"videoId":"` + id + `","channelId":"` + channel + `","title":"` + keyword + `","author":"Name"},` +
			`"microformat":{"playerMicroformatRenderer":{"category":"` + category + `"}}}`
	}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		id := goodVideo
		if strings.Contains(string(body)+r.URL.String(), badVideo) {
			id = badVideo
		}
		switch {
		case r.URL.Path == "/youtubei/v1/player":
			if r.Header.Get("Cookie") == "" {
				lookups.Add(1)
			}
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			w.(http.Flusher).Flush() // sent in parts, as YouTube does
			io.WriteString(w, player(id))
		case r.URL.Path == "/watch" && r.Header.Get("Cookie") == "visitor=shorts":
			http.Redirect(w, r, "/shorts/"+id, http.StatusSeeOther)
		case r.URL.Path == "/watch":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<script>var ytInitialPlayerResponse = "+player(id)+";</script>")
		default:
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "page "+r.URL.Path)
		}
	}))
	t.Cleanup(up.Close)
	h.handler.Tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	h.handler.Tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
	}
	return h, lookups
}

var blockBadChannel = fakedb.Rule{Type: "youtube_channel", Pattern: badChannel, Action: "block"}

func (h *harness) play(id, current string) (*http.Response, string) {
	return h.do(http.MethodPost, "https://www.youtube.com/youtubei/v1/player", strings.NewReader(`{"videoId":"`+id+`","playbackContext":{"contentPlaybackContext":{"currentUrl":"`+current+`"}}}`),
		map[string]string{"Content-Type": "application/json", "Cookie": "visitor=1"})
}

func TestE2EYouTubeBlockedChannel(t *testing.T) {
	h, _ := newYouTubeHarness(t, fakedb.SignIn{}, blockBadChannel)

	resp, body := h.do(http.MethodGet, "https://www.youtube.com/watch?v="+badVideo, nil, navigate)
	assertBlockPage(t, resp, body)
	e := h.history.only(t, accesslog.Block)
	if e.YouTube.ID != badVideo || e.YouTube.ChannelName != "Name" || e.YouTube.Category != "Gaming" || !strings.HasPrefix(e.Reason, "YouTube channel rule") || e.RequestID == "" {
		t.Fatalf("entry %+v", e)
	}
	if resp, body := h.do(http.MethodGet, "https://www.youtube.com/watch?v="+goodVideo, nil, navigate); resp.StatusCode != 200 || !strings.Contains(body, "stream") {
		t.Fatalf("allowed video: %d %s", resp.StatusCode, body)
	}

	// Opened from another page of YouTube, without loading a new one.
	if _, body := h.play(goodVideo, "/watch?v="+goodVideo); !strings.Contains(body, "stream") {
		t.Fatalf("allowed video doesn't play: %s", body)
	}
	resp, body = h.play(badVideo, "/watch?v="+badVideo)
	if resp.StatusCode != 200 || strings.Contains(body, "stream") || !strings.Contains(body, "https://canopy.internal/youtube?id="+badVideo) {
		t.Fatalf("blocked video: %d %s", resp.StatusCode, body)
	}
	all := h.history.all()
	if e := all[len(all)-1]; len(all) != 3 || e.Kind != accesslog.Block || e.URL != "https://www.youtube.com/watch?v="+badVideo || e.Method != "GET" {
		t.Fatalf("entries %+v", all)
	}
	// A preview under the mouse isn't something anyone opened.
	if _, body := h.play(badVideo, "/"); strings.Contains(body, "stream") || len(h.history.all()) != 3 {
		t.Fatalf("preview: %d entries, %s", len(h.history.all()), body)
	}
	// Where the player's button leads.
	resp, body = h.do(http.MethodGet, "https://canopy.internal/youtube?id="+badVideo, nil, navigate)
	assertBlockPage(t, resp, body)
	if resp, _ := h.do(http.MethodGet, "https://canopy.internal/youtube?id="+goodVideo, nil, navigate); resp.Header.Get("Location") != "https://www.youtube.com/watch?v="+goodVideo {
		t.Fatalf("allowed by now: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestE2EYouTubeCompressedQuestion(t *testing.T) {
	h, _ := newYouTubeHarness(t, fakedb.SignIn{}, blockBadChannel)
	var body bytes.Buffer
	z := gzip.NewWriter(&body)
	io.WriteString(z, `{"videoId":"`+badVideo+`","playbackContext":{"contentPlaybackContext":{"currentUrl":"/"}}}`)
	z.Close()
	h.do(http.MethodPost, "https://www.youtube.com/youtubei/v1/player", &body, map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip", "Cookie": "a=b"})
	if n := len(h.history.all()); n != 0 {
		t.Errorf("the question wasn't understood: %d entries", n)
	}
}

func TestE2EYouTubeEmbedsAreLookedUp(t *testing.T) {
	h, lookups := newYouTubeHarness(t, fakedb.SignIn{YouTubeOnlyAllowed: true}, fakedb.Rule{Type: "youtube_category", Pattern: "Education", Action: "accept"})
	for range 2 {
		resp, body := h.get("https://www.youtube-nocookie.com/embed/" + badVideo)
		assertBlockPage(t, resp, body)
		if resp, body := h.get("https://www.youtube.com/embed/" + goodVideo); resp.StatusCode != 200 || body != "page /embed/"+goodVideo {
			t.Fatalf("%d %s", resp.StatusCode, body)
		}
	}
	if lookups.Load() != 2 {
		t.Errorf("%d lookups for two videos", lookups.Load())
	}
}

func TestE2EYouTubeShorts(t *testing.T) {
	short := "https://www.youtube.com/shorts/" + goodVideo
	for _, shorts := range []string{"hide", "block"} {
		h, _ := newYouTubeHarness(t, fakedb.SignIn{YouTubeShorts: shorts})
		for target, want := range map[string]string{short: "https://www.youtube.com/watch?v=" + goodVideo, "https://www.youtube.com/shorts/": "https://www.youtube.com/"} {
			if resp, _ := h.do(http.MethodGet, target, nil, navigate); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
				t.Errorf("%s %s: %d %s", shorts, target, resp.StatusCode, resp.Header.Get("Location"))
			}
		}
		if resp, _ := h.do(http.MethodPost, "https://www.youtube.com/youtubei/v1/reel/reel_item_watch", strings.NewReader("{}"), nil); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: feed %d", shorts, resp.StatusCode)
		}
		// YouTube sends some visitors back, which must not go round in circles.
		resp, body := h.do(http.MethodGet, "https://www.youtube.com/watch?v="+goodVideo, nil, map[string]string{"Accept": "text/html", "Cookie": "visitor=shorts"})
		if resp.StatusCode != 200 || !strings.Contains(body, "stream") {
			t.Errorf("%s: %d to %s", shorts, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	h, _ := newYouTubeHarness(t, fakedb.SignIn{}, blockBadChannel)
	if resp, body := h.get(short); resp.StatusCode != 200 || body != "page /shorts/"+goodVideo {
		t.Errorf("Shorts allowed: %d %s", resp.StatusCode, body)
	}
}

func TestE2EYouTubeWaysAround(t *testing.T) {
	h, _ := newYouTubeHarness(t, fakedb.SignIn{YouTubeHideComments: true}, blockBadChannel)
	for name, resp := range map[string]*http.Response{
		"phone app":    first(h.do(http.MethodPost, "https://youtubei.googleapis.com/youtubei/v1/player", strings.NewReader("\x0a\x01"), map[string]string{"Content-Type": "application/x-protobuf"})),
		"video server": first(h.do(http.MethodPost, "https://rr1.googlevideo.com/initplayback", strings.NewReader("x"), nil)),
		"live chat":    first(h.get("https://www.youtube.com/live_chat?v=" + goodVideo)),
	} {
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	if resp, _ := h.get("https://rr1.googlevideo.com/videoplayback"); resp.StatusCode != 200 {
		t.Errorf("videos themselves: %d", resp.StatusCode)
	}
}

func first(resp *http.Response, _ string) *http.Response { return resp }

// The pretend videos have a blocked phrase in their title.
func TestE2EYouTubeWordsAndChosenVideos(t *testing.T) {
	word := fakedb.Rule{Type: "keyword", Pattern: keyword, Action: "block"}
	h, _ := newYouTubeHarness(t, fakedb.SignIn{}, word)
	watch := "https://www.youtube.com/watch?v=" + goodVideo
	resp, body := h.do(http.MethodGet, watch, nil, navigate)
	assertBlockPage(t, resp, body)
	if e := h.history.only(t, accesslog.Block); e.YouTube.ID != goodVideo || e.YouTube.Title == "" || !strings.HasPrefix(e.Reason, "keyword") {
		t.Fatalf("entry %+v", e)
	}
	for _, rule := range []fakedb.Rule{{Type: "youtube_video", Pattern: goodVideo, Action: "accept"}, {Type: "youtube_channel", Pattern: goodChannel, Action: "accept"}} {
		h, _ = newYouTubeHarness(t, fakedb.SignIn{}, word, rule)
		if resp, _ := h.do(http.MethodGet, watch, nil, navigate); resp.StatusCode != 200 {
			t.Errorf("%s: page %d", rule.Type, resp.StatusCode)
		}
		if resp, body := h.play(goodVideo, "/watch?v="+goodVideo); resp.StatusCode != 200 || !strings.Contains(body, "stream") {
			t.Errorf("%s: player %d", rule.Type, resp.StatusCode)
		}
		if resp, _ := h.do(http.MethodGet, "https://www.youtube.com/watch?v="+badVideo, nil, navigate); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: another video %d", rule.Type, resp.StatusCode)
		}
	}
}
