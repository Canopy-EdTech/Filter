package youtube

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	zoo    = "jNQXAC9IVRw"
	song   = "dQw4w9WgXcQ"
	jawed  = "UC4QobU6STFB0P71PMvOGN5A"
	singer = "UCuAXFkgsw1L7xaCfnd5JJOw"
)

func TestDecide(t *testing.T) {
	video := Item{ID: zoo, ChannelID: jawed, Category: "Film & Animation", Checked: true}
	short := video
	short.Short = true
	bare := Item{ID: zoo}
	noCategory := Item{ID: zoo, ChannelID: jawed}
	channel := Item{ID: jawed, ChannelID: jawed}
	yes, no := true, false
	policy := func(v, c, k *bool, only bool) Policy {
		p := Policy{Videos: map[string]bool{}, Channels: map[string]bool{}, Categories: map[string]bool{}, OnlyAllowed: only}
		if v != nil {
			p.Videos[zoo] = *v
		}
		if c != nil {
			p.Channels[jawed] = *c
		}
		if k != nil {
			p.Categories["film & animation"] = *k
		}
		return p
	}
	for name, test := range map[string]struct {
		policy Policy
		item   Item
		want   Verdict
		chosen bool
	}{
		"nothing set":                          {policy(nil, nil, nil, false), bare, Allowed, false},
		"video beats channel":                  {policy(&yes, &no, &no, false), video, Allowed, true},
		"blocked video of an allowed channel":  {policy(&no, &yes, nil, false), video, Blocked, false},
		"channel beats category":               {policy(nil, &yes, &no, false), video, Allowed, true},
		"blocked channel, allowed category":    {policy(nil, &no, &yes, false), video, Blocked, false},
		"blocked category":                     {policy(nil, nil, &no, false), video, Blocked, false},
		"only allowed":                         {policy(nil, nil, nil, true), video, Blocked, false},
		"only allowed, by category":            {policy(nil, nil, &yes, true), video, Allowed, false},
		"unknown channel":                      {policy(nil, &no, nil, false), bare, Unknown, false},
		"unknown category":                     {policy(nil, nil, &no, false), noCategory, Unknown, false},
		"unknown category that can't matter":   {policy(nil, nil, &yes, false), noCategory, Allowed, false},
		"unknown category, only allowed":       {policy(nil, nil, &no, true), noCategory, Blocked, false},
		"channel page":                         {policy(nil, &no, nil, false), channel, Blocked, false},
		"channel page, only allowed":           {policy(nil, nil, nil, true), channel, Blocked, false},
		"channel page, some category allowed":  {policy(nil, nil, &yes, true), channel, Allowed, false},
		"Shorts blocked":                       {Policy{Shorts: ShortsBlock}, short, Blocked, false},
		"Shorts blocked, ordinary video":       {Policy{Shorts: ShortsBlock}, video, Allowed, false},
		"Shorts blocked, unknown":              {Policy{Shorts: ShortsBlock}, noCategory, Unknown, false},
		"Shorts blocked, this one allowed":     {Policy{Shorts: ShortsBlock, Videos: map[string]bool{zoo: true}}, short, Allowed, true},
		"Shorts blocked, from allowed channel": {Policy{Shorts: ShortsBlock, Channels: map[string]bool{jawed: true}}, short, Blocked, false},
		"Shorts hidden":                        {Policy{Shorts: ShortsHide}, short, Allowed, false},
	} {
		d := test.policy.Decide(test.item)
		if d.Verdict != test.want || d.Chosen != test.chosen {
			t.Errorf("%s: %+v", name, d)
		}
		if d.Verdict == Blocked && (d.Reason == "" || !strings.HasPrefix(d.AdminReason, AdminReasonPrefix)) {
			t.Errorf("%s: no reason: %+v", name, d)
		}
	}
}

func TestVideoID(t *testing.T) {
	for in, want := range map[string]string{
		"/watch?v=" + zoo: zoo, "/watch?list=x&v=" + zoo + "&t=5": zoo, "/shorts/" + zoo: zoo, "/shorts/" + zoo + "/?feature=share": zoo,
		"/embed/" + zoo + "?rel=0": zoo, "/live/" + zoo: zoo, "/v/" + zoo: zoo,
		"/embed/videoseries?list=x": "", "/embed/live_stream?channel=x": "", "/watch": "", "/watch?v=x": "", "/": "", "/@jawed": "", "/feed/" + zoo: "",
	} {
		u, _ := url.Parse("https://www.youtube.com" + in)
		if got := VideoID(u); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
	for host, want := range map[string]bool{"www.youtube.com": true, "YouTube.com.": true, "m.youtube.com": true, "www.youtube-nocookie.com": true, "youtubei.googleapis.com": true,
		"www.youtubeeducation.com": true, "notyoutube.com": false, "youtube.com.example": false, "www.googleapis.com": false} {
		if IsHost(host) != want {
			t.Errorf("%s: %v", host, !want)
		}
	}
}

func player(id, channel, category string) string {
	return `{"responseContext":{"x":1},"playabilityStatus":{"status":"OK"},"streamingData":{"secret":"address"},"videoDetails":{"videoId":"` + id + `","channelId":"` + channel +
		`","title":"Title of ` + id + `","author":"Someone"},"microformat":{"playerMicroformatRenderer":{"category":"` + category + `","isShortsEligible":false}}}`
}

func rewriter(p Policy) *Rewriter {
	return &Rewriter{Policy: p, Resolve: func(i Item, _ bool) Item { return i }, UnblockURL: func(i Item) string { return "https://unblock.example/" + i.ID }}
}

func TestPlayerResponses(t *testing.T) {
	r := rewriter(Policy{Channels: map[string]bool{jawed: false}})
	allowed := player(song, singer, "Music")
	if out, err := r.JSON([]byte(allowed)); err != nil || string(out) != allowed || len(r.Blocks) != 0 {
		t.Errorf("changed an allowed video: %s %v", out, err)
	}
	// On its own, and as part of a larger answer.
	for _, body := range []string{player(zoo, jawed, "Music"), `[{"playerResponse":` + player(zoo, jawed, "Music") + `},{"other":12345678901234567890}]`} {
		r = rewriter(r.Policy)
		out, err := r.JSON([]byte(body))
		if err != nil || !json.Valid(out) || strings.Contains(string(out), "address") || !strings.Contains(string(out), "This YouTube channel is blocked.") ||
			!strings.Contains(string(out), "https://unblock.example/"+zoo) || strings.HasPrefix(body, "[") && !strings.Contains(string(out), "12345678901234567890") {
			t.Errorf("%s %v", out, err)
		}
		if len(r.Blocks) != 1 || r.Blocks[0].Title != "Title of "+zoo {
			t.Errorf("blocks %+v", r.Blocks)
		}
	}
	// What can't be identified must not play.
	r = rewriter(Policy{Channels: map[string]bool{jawed: false}})
	if out, _ := r.JSON([]byte(`{"playabilityStatus":{},"streamingData":{"secret":"address"}}`)); strings.Contains(string(out), "address") {
		t.Errorf("played without details: %s", out)
	}
	if _, err := r.JSON([]byte("\n\x01protobuf")); err == nil {
		t.Error("no error for something else than JSON")
	}
}

func entry(kind, id, channel, link string) string {
	return `{"` + kind + `":{"videoId":"` + id + `","navigationEndpoint":{"commandMetadata":{"webCommandMetadata":{"url":"` + link + `"}}},"owner":[{"browseId":"` + channel + `"}]}}`
}

func TestLists(t *testing.T) {
	list := `{"contents":[` + strings.Join([]string{
		entry("videoRenderer", zoo, jawed, "/watch?v="+zoo),
		entry("videoRenderer", song, singer, "/watch?v="+song),
		`{"richItemRenderer":{"content":` + entry("videoRenderer", "aaaaaaaaaaa", jawed, "/watch") + `}}`,
		entry("videoRenderer", "bbbbbbbbbbb", singer, "/shorts/bbbbbbbbbbb"),
		`{"channelRenderer":{"channelId":"` + jawed + `"}}`,
		`{"gridShelfViewModel":{"contents":[{"shortsLockupViewModel":{}}]}}`,
		`{"guideEntryRenderer":{"icon":{"iconType":"TAB_SHORTS_CAIRO"}}}`,
		`{"tabRenderer":{"endpoint":{"commandMetadata":{"webCommandMetadata":{"url":"/@x/shorts"}}}}}`,
		`{"tabRenderer":{"selected":true,"endpoint":{"commandMetadata":{"webCommandMetadata":{"url":"/@x/shorts"}}}}}`,
		`{"chipCloudChipRenderer":{"text":{"simpleText":"Shorts"}}}`,
		`{"itemSectionRenderer":{"sectionIdentifier":"comment-item-section"}}`,
		`{"engagementPanelSectionListRenderer":{"panelIdentifier":"engagement-panel-comments-section"}}`,
		`{"itemSectionRenderer":{"sectionIdentifier":"other"}}`,
	}, ",") + `],"conversationBar":{"liveChatRenderer":{}}}`
	count := func(p Policy) (int, string) {
		out, err := rewriter(p).JSON([]byte(list))
		if err != nil {
			t.Fatal(err)
		}
		var tree struct{ Contents []any }
		if err := json.Unmarshal(out, &tree); err != nil {
			t.Fatal(err)
		}
		return len(tree.Contents), string(out)
	}
	if n, out := count(Policy{}); n != 13 || out != list {
		t.Errorf("no policy: %d", n)
	}
	if n, out := count(Policy{Channels: map[string]bool{jawed: false}}); n != 10 || strings.Contains(out, jawed) || !strings.Contains(out, song) {
		t.Errorf("blocked channel: %d %s", n, out)
	}
	if n, out := count(Policy{Shorts: ShortsHide}); n != 8 || !strings.Contains(out, `"selected":true`) {
		t.Errorf("Shorts: %d %s", n, out)
	}
	if n, out := count(Policy{HideComments: true}); n != 11 || strings.Contains(out, "liveChat") {
		t.Errorf("comments: %d %s", n, out)
	}
	// Videos whose category isn't known yet stay in lists.
	if n, _ := count(Policy{OnlyAllowed: true, Categories: map[string]bool{"education": true}}); n != 13 {
		t.Errorf("only a category: %d", n)
	}
	if n, out := count(Policy{OnlyAllowed: true, Channels: map[string]bool{singer: true}}); !strings.Contains(out, song) || strings.Contains(out, jawed) {
		t.Errorf("only a channel: %d %s", n, out)
	}
}

func TestChannelPage(t *testing.T) {
	page := `{"metadata":{"channelMetadataRenderer":{"externalId":"` + jawed + `","title":"jawed"}},"contents":{"secret":1}}`
	r := rewriter(Policy{Channels: map[string]bool{jawed: false}})
	out, err := r.JSON([]byte(page))
	if err != nil || strings.Contains(string(out), "secret") || !strings.Contains(string(out), "alertRenderer") || len(r.Blocks) != 1 || r.Blocks[0].Title != "jawed" {
		t.Errorf("%s %v %+v", out, err, r.Blocks)
	}
	r = rewriter(Policy{OnlyAllowed: true, Channels: map[string]bool{jawed: true}})
	if out, _ := r.JSON([]byte(page)); string(out) != page || !r.Chosen {
		t.Errorf("allowed channel: %s", out)
	}
}

func TestHTML(t *testing.T) {
	data := `{"contents":[` + entry("videoRenderer", zoo, jawed, "/watch") + `,{"title":"it's </script> \"é\" \\"}]}`
	policy := Policy{Channels: map[string]bool{jawed: false}}
	desktop := `<script>var ytInitialData = ` + strings.ReplaceAll(data, "</", `<\/`) + `;</script><p>rest</p>`
	out := string(rewriter(policy).HTML([]byte(desktop)))
	if strings.Contains(out, zoo) || !strings.HasSuffix(out, `;</script><p>rest</p>`) || strings.Count(out, "</script>") != 1 {
		t.Errorf("desktop: %s", out)
	}
	// Phones get the same as a string.
	mobile := `<script>var ytInitialData = '` + strings.NewReplacer("{", `\x7b`, `"`, `\x22`, `\`, `\\`, "'", `\x27`, "</", `\x3c\/`).Replace(data) + `';</script>`
	r := rewriter(policy)
	out = string(r.HTML([]byte(mobile)))
	value, ok := strings.CutPrefix(out, "<script>var ytInitialData = ")
	if !ok || strings.Contains(out, zoo) || !strings.HasSuffix(out, "';</script>") {
		t.Fatalf("mobile: %s", out)
	}
	plain, _, err := unquoteJS([]byte(value))
	var tree struct{ Contents []struct{ Title string } }
	if err != nil || json.Unmarshal(plain, &tree) != nil || len(tree.Contents) != 1 || tree.Contents[0].Title != `it's </script> "é" \` {
		t.Errorf("mobile: %s %v", plain, err)
	}
	if page := "<p>var ytInitialData = null;</p>"; string(rewriter(policy).HTML([]byte(page))) != page {
		t.Error("changed a page without data")
	}
}

func TestLookup(t *testing.T) {
	var calls atomic.Int32
	fail := true
	l := &Lookup{Do: func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if fail {
			return nil, errors.New("offline")
		}
		asked, _ := io.ReadAll(req.Body)
		if !strings.Contains(string(asked), song) || req.Header.Get("Cookie") != "" {
			t.Errorf("asked %s", asked)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(player(song, singer, "Music")))}, nil
	}}
	if got := l.Resolve(Item{ID: zoo}, true); got.Checked || calls.Load() != 1 {
		t.Errorf("%+v", got)
	}
	l.Resolve(Item{ID: zoo}, true)
	if calls.Load() != 1 {
		t.Error("asked again straight after a failure")
	}
	fail = false
	if got := l.Resolve(Item{ID: song}, false); got.Checked || calls.Load() != 1 {
		t.Error("asked without being told to")
	}
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			if got := l.Resolve(Item{ID: song}, true); got.Category != "Music" || got.ChannelID != singer {
				t.Errorf("%+v", got)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 2 {
		t.Errorf("%d calls for one video", calls.Load()-1)
	}
}
