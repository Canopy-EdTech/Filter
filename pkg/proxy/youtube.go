package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/Canopy-EdTech/Filter/pkg/youtube"
	"github.com/elazarl/goproxy"
)

// youTubePath is where YouTube's player leads when it won't play something. The
// block page has to be shown there: once someone has used YouTube, their
// browser opens its pages from a copy of its own.
const youTubePath = "/youtube"

// youTubeItemAsked returns the video or channel that a request to
// filter.InternalHost asks about, if any.
func youTubeItemAsked(req *http.Request) youtube.Item {
	id := req.URL.Query().Get("id")
	if req.URL.Path != youTubePath || req.Method != http.MethodGet || !youtube.IsVideoID(id) && !youtube.IsChannelID(id) {
		return youtube.Item{}
	}
	return youtube.Item{ID: id}
}

// youTubePage returns req as if it had been for the page of item.
func youTubePage(req *http.Request, item youtube.Item) *http.Request {
	page := req.Clone(req.Context())
	page.URL = youtube.PageURL(item.ID)
	page.Host = page.URL.Host
	return page
}

// maxYouTubeResponse is far above what YouTube sends for a page.
const maxYouTubeResponse = 64 << 20

// youTubeFilter applies the rules for YouTube. It does nothing for groups
// without any.
type youTubeFilter struct {
	engine *filter.Engine
	lookup *youtube.Lookup
}

func newYouTubeFilter(engine *filter.Engine, p *goproxy.ProxyHttpServer) *youTubeFilter {
	return &youTubeFilter{engine: engine, lookup: &youtube.Lookup{
		Do: func(req *http.Request) (*http.Response, error) { return p.Tr.RoundTrip(req) },
	}}
}

// youTubeCall is a request whose response has to be rewritten. It is kept as
// goproxy's UserData in between.
type youTubeCall struct {
	policy  youtube.Policy
	videoID string // the video asked for, if known
	page    bool   // a page or an embedded player, which a block page can replace
	player  bool   // its answer lets the browser play a video
	preview bool   // the browser asks by itself, for a video under the mouse
}

// shownBy returns the video that a request opens as a page or in a frame.
func (y *youTubeFilter) shownBy(req *http.Request) youtube.Item {
	if !youtube.IsHost(req.URL.Hostname()) {
		return youtube.Item{}
	}
	item := youtube.Item{ID: youtube.VideoID(req.URL)}
	if item.ID != "" {
		item = y.lookup.Resolve(item, true)
	}
	return item
}

// explain returns why the sender of req can't open item, if that is so.
func (y *youTubeFilter) explain(req *http.Request, item youtube.Item) (filter.BlockReason, bool) {
	if y.engine.Client(req).SignInRequired {
		return filter.BlockReason{}, false // the page itself asks for that
	}
	rewriter := youtube.Rewriter{Policy: y.engine.YouTubePolicy(req), Resolve: y.lookup.Resolve}
	item, decision := rewriter.Decide(item)
	return blockReason(youtube.Block{Item: item, Decision: decision}), decision.Verdict == youtube.Blocked
}

func blockReason(b youtube.Block) filter.BlockReason {
	return filter.BlockReason{Reason: b.Reason, AdminReason: b.AdminReason, YouTube: b.Item}
}

// request checks a request that no other rule blocked. It returns an answer if
// the request must not be sent.
func (y *youTubeFilter) request(req *http.Request) (*youTubeCall, *http.Response) {
	host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	// The apps can ask the video servers for a player response, encrypted.
	// Without that they ask the API.
	bypass := strings.HasSuffix(host, ".googlevideo.com") && req.URL.Path == "/initplayback"
	if !bypass && !youtube.IsHost(host) {
		return nil, nil
	}
	policy := y.engine.YouTubePolicy(req)
	if !policy.Active() {
		return nil, nil
	}
	if bypass {
		if policy.LimitsVideos() {
			return nil, refuse(req)
		}
		return nil, nil
	}

	call := &youTubeCall{policy: policy, videoID: youtube.VideoID(req.URL)}
	path := strings.TrimSuffix(req.URL.Path, "/")
	if policy.Shorts == youtube.ShortsHide || policy.Shorts == youtube.ShortsBlock {
		if path == "/shorts" {
			return nil, redirect(req, "https://"+req.URL.Host+"/")
		}
		if strings.HasPrefix(path, "/shorts/") && call.videoID != "" {
			// An ordinary page plays only this one. If Shorts are blocked, it
			// shows that.
			return nil, redirect(req, "https://"+req.URL.Host+"/watch?v="+call.videoID)
		}
		if strings.HasPrefix(path, "/youtubei/v1/reel/") {
			return nil, refuse(req)
		}
	}
	if policy.HideComments && (strings.HasPrefix(path, "/live_chat") || strings.HasPrefix(path, "/youtubei/v1/live_chat/")) {
		return nil, refuse(req)
	}

	endpoint, isAPI := strings.CutPrefix(path, "/youtubei/v1/")
	if !isAPI {
		call.page = !strings.HasPrefix(path, "/s/") && !strings.HasPrefix(path, "/api/")
		return call, nil
	}
	call.player = endpoint == "player" || endpoint == "get_watch" || strings.HasPrefix(endpoint, "reel/")
	if call.player && policy.LimitsVideos() && strings.Contains(req.Header.Get("Content-Type"), "protobuf") {
		return nil, refuse(req) // YouTube's phone apps; there is no telling what they play
	}
	call.readQuestion(req)
	return call, nil
}

// readQuestion finds out which video a call to the API is about.
func (c *youTubeCall) readQuestion(req *http.Request) {
	if req.Body == nil || req.Body == http.NoBody {
		return
	}
	sent, err := io.ReadAll(io.LimitReader(req.Body, maxRequestBodyInspect))
	req.Body = readCloser{Reader: io.MultiReader(bytes.NewReader(sent), req.Body), Closer: req.Body}
	if err != nil {
		return
	}
	var question struct {
		VideoID         string `json:"videoId"`
		PlayerRequest   struct{ VideoID string }
		PlaybackContext struct {
			ContentPlaybackContext struct {
				CurrentURL string `json:"currentUrl"`
			} `json:"contentPlaybackContext"`
		} `json:"playbackContext"`
	}
	if json.Unmarshal(decompressBody(req.Header.Get("Content-Encoding"), sent), &question) != nil {
		return
	}
	c.videoID = question.VideoID
	if c.videoID == "" {
		c.videoID = question.PlayerRequest.VideoID
	}
	// The address the browser shows while it asks.
	if current := question.PlaybackContext.ContentPlaybackContext.CurrentURL; current != "" {
		u, err := url.Parse(current)
		c.preview = err == nil && youtube.VideoID(u) != c.videoID
	}
}

// ordinaryPage deals with YouTube sending some visitors from the ordinary page
// of a Short back to the Shorts player, which would go round in circles. Which
// visitors is decided by their cookies, so it asks again as someone new.
func (y *youTubeFilter) ordinaryPage(resp *http.Response, call *youTubeCall) {
	if call.policy.Shorts != youtube.ShortsHide && call.policy.Shorts != youtube.ShortsBlock {
		return
	}
	for attempt := 0; attempt < maxPageAttempts; attempt++ {
		to, err := resp.Location()
		if err != nil || resp.StatusCode < 300 || resp.StatusCode > 399 || !strings.HasPrefix(to.Path, "/shorts/") || resp.Request.Method != http.MethodGet {
			return
		}
		again := resp.Request.Clone(resp.Request.Context())
		again.Body = nil
		again.Header.Set("Cookie", "SOCS=CAI") // skips the page about cookies
		next, err := y.lookup.Do(again)
		if err != nil {
			return
		}
		next.Header.Del("Set-Cookie") // the browser keeps its own
		resp.Body.Close()
		next.Request = resp.Request
		*resp = *next
	}
}

const maxPageAttempts = 4 // YouTube limits how much one address may ask

// response rewrites what YouTube sent. It returns what it blocked, and whether
// a rule allows the video or channel being opened.
func (y *youTubeFilter) response(resp *http.Response, call *youTubeCall) (blocks []youtube.Block, chosen bool) {
	if call.page {
		y.ordinaryPage(resp, call)
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	isHTML, isJSON := strings.HasPrefix(contentType, "text/html"), strings.Contains(contentType, "json")
	rewriter := &youtube.Rewriter{Policy: call.policy, Resolve: y.lookup.Resolve, UnblockURL: func(item youtube.Item) string {
		return "https://" + filter.InternalHost + youTubePath + "?id=" + item.ID
	}}
	if !isHTML && !isJSON {
		if call.player && call.policy.LimitsVideos() && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			setBody(resp, nil)
		}
		return nil, false
	}
	received, err := io.ReadAll(io.LimitReader(resp.Body, maxYouTubeResponse))
	resp.Body.Close()
	if err != nil {
		received = nil // half an answer is of no use
	}
	body := decompressBody(resp.Header.Get("Content-Encoding"), received)

	if isHTML {
		body = rewriter.HTML(body)
		setBody(resp, body)
		if call.videoID == "" || !call.policy.LimitsVideos() {
			return rewriter.Blocks, rewriter.Chosen
		}
		// Not every page says what it is about to play.
		item, decision := rewriter.Decide(youtube.Item{ID: call.videoID})
		if decision.Verdict == youtube.Blocked {
			return []youtube.Block{{Item: item, Decision: decision}}, false
		}
		return nil, decision.Chosen
	}

	rewritten, err := rewriter.JSON(body)
	if err != nil {
		if call.player && call.policy.LimitsVideos() {
			rewritten = nil
		} else {
			rewritten = body
		}
	}
	setBody(resp, rewritten)
	chosen = rewriter.Chosen
	if !chosen && call.videoID != "" && call.policy.LimitsVideos() {
		chosen = call.policy.Decide(y.lookup.Resolve(youtube.Item{ID: call.videoID}, false)).Chosen
	}
	return rewriter.Blocks, chosen
}

// setBody replaces a body with one that is not compressed.
func setBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.TransferEncoding = nil
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Transfer-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
}

// refuse answers a background request, where nobody would see a page.
func refuse(req *http.Request) *http.Response {
	resp := goproxy.NewResponse(req, goproxy.ContentTypeText, http.StatusForbidden, "")
	addCORSHeaders(req, resp)
	return resp
}
