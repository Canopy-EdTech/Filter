package youtube

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// YouTube describes everything it shows as JSON: pages carry it in script
// variables, and what loads later comes from its API. Lists hold one object
// per thing on screen, named after what draws it, such as
// {"videoRenderer": {...}}. Names change now and then. Something that is no
// longer recognised stays visible, but it still can't be played: that depends
// on the player response, which has to say which video it is for.

// Rewriter applies a policy to YouTube's data.
type Rewriter struct {
	Policy Policy
	// Resolve fills in what is missing from an item, if it can. With wait it
	// may ask YouTube.
	Resolve func(item Item, wait bool) Item
	// UnblockURL returns where people can ask for a blocked item.
	UnblockURL func(Item) string

	// Blocks lists what could have been opened but was blocked.
	Blocks []Block
	// Chosen is set if a rule allows the video or channel being opened.
	Chosen bool

	changed bool
}

// Block is an item that was asked for, and why it isn't shown.
type Block struct {
	Item
	Decision
}

// Decide applies the policy, asking YouTube for details if it depends on them.
func (r *Rewriter) Decide(item Item) (Item, Decision) {
	d := r.Policy.Decide(item)
	if d.Verdict == Unknown || d.Verdict == Blocked && item.Title == "" {
		if fuller := r.Resolve(item, true); fuller.ID == item.ID {
			item = fuller
			d = r.Policy.Decide(item)
		}
	}
	if d.Verdict == Unknown {
		d = CouldNotCheck()
	}
	return item, d
}

// JSON rewrites a response of the API. It returns body itself if nothing had
// to change.
func (r *Rewriter) JSON(body []byte) ([]byte, error) {
	tree, rest, err := parse(body)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("more than one JSON value")
	}
	r.changed = false
	tree = r.walk(tree)
	if !r.changed {
		return body, nil
	}
	return json.Marshal(tree)
}

// HTML rewrites the data in a page.
func (r *Rewriter) HTML(page []byte) []byte {
	for _, name := range []string{"ytInitialPlayerResponse", "ytInitialData"} {
		page = r.variable(page, name)
	}
	return page
}

func (r *Rewriter) variable(page []byte, name string) []byte {
	declaration := []byte("var " + name + " = ")
	at := bytes.Index(page, declaration)
	if at < 0 {
		return page
	}
	start := at + len(declaration)
	value := page[start:]
	r.changed = false
	switch {
	case bytes.HasPrefix(value, []byte("{")):
		tree, rest, err := parse(value)
		if err != nil {
			return page
		}
		tree = r.walk(tree)
		out, err := json.Marshal(tree) // escapes <, > and &, so it can't end the script
		if !r.changed || err != nil {
			return page
		}
		return bytes.Join([][]byte{page[:start], out, rest}, nil)

	case bytes.HasPrefix(value, []byte("'")): // the site for phones
		text, length, err := unquoteJS(value)
		if err != nil {
			return page
		}
		tree, _, err := parse(text)
		if err != nil {
			return page
		}
		tree = r.walk(tree)
		out, err := json.Marshal(tree)
		if !r.changed || err != nil {
			return page
		}
		return bytes.Join([][]byte{page[:start], quoteJS(out), value[length:]}, nil)
	}
	return page
}

// parse reads one JSON value and returns what follows it.
func parse(data []byte) (tree any, rest []byte, err error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&tree); err != nil {
		return nil, nil, err
	}
	return tree, data[d.InputOffset():], nil
}

// unquoteJS reads a string in single quotes, and returns its length in data.
func unquoteJS(data []byte) (text []byte, length int, err error) {
	for i := 1; i < len(data); i++ {
		switch c := data[i]; c {
		case '\'':
			return text, i + 1, nil
		case '\\':
			i++
			if i >= len(data) {
				return nil, 0, io.ErrUnexpectedEOF
			}
			digits := map[byte]int{'x': 2, 'u': 4}[data[i]]
			if digits == 0 {
				if plain, ok := map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', 'b': '\b', 'f': '\f'}[data[i]]; ok {
					text = append(text, plain)
				} else {
					text = append(text, data[i])
				}
				continue
			}
			if i+digits >= len(data) {
				return nil, 0, io.ErrUnexpectedEOF
			}
			n, err := strconv.ParseUint(string(data[i+1:i+1+digits]), 16, 32)
			if err != nil {
				return nil, 0, err
			}
			text = utf8.AppendRune(text, rune(n))
			i += digits
		default:
			text = append(text, c)
		}
	}
	return nil, 0, io.ErrUnexpectedEOF
}

func quoteJS(text []byte) []byte {
	out := []byte{'\''}
	for _, c := range text {
		if c == '\\' || c == '\'' || c < 0x20 {
			out = fmt.Appendf(out, `\x%02x`, c)
		} else {
			out = append(out, c)
		}
	}
	return append(out, '\'')
}

type object = map[string]any

// at follows names into nested objects.
func at(v any, path ...string) any {
	for _, name := range path {
		o, _ := v.(object)
		v = o[name]
	}
	return v
}

func text(v any, path ...string) string {
	s, _ := at(v, path...).(string)
	return s
}

func (r *Rewriter) walk(v any) any {
	switch v := v.(type) {
	case object:
		if _, ok := v["playabilityStatus"]; ok {
			return r.player(v)
		}
		if channel, ok := at(v, "metadata", "channelMetadataRenderer").(object); ok {
			if replaced, ok := r.channelPage(v, channel); ok {
				return replaced
			}
		}
		if _, ok := v["liveChatRenderer"]; ok && r.Policy.HideComments {
			delete(v, "liveChatRenderer")
			r.changed = true
		}
		for name, child := range v {
			v[name] = r.walk(child)
		}
		return v
	case []any:
		kept := v[:0]
		for _, child := range v {
			if o, ok := child.(object); ok && r.unwanted(o) {
				r.changed = true
				continue
			}
			kept = append(kept, r.walk(child))
		}
		return kept
	}
	return v
}

// playerItem reads which video a player response is for.
func playerItem(p object) Item {
	details, about := at(p, "videoDetails"), at(p, "microformat", "playerMicroformatRenderer")
	item := Item{
		ID:          text(details, "videoId"),
		Title:       text(details, "title"),
		ChannelID:   text(details, "channelId"),
		ChannelName: text(details, "author"),
	}
	if about, ok := about.(object); ok {
		item.Category = text(about, "category")
		item.Short, _ = about["isShortsEligible"].(bool)
		item.Checked = true
	}
	return item
}

// player replaces a player response whose video is blocked. Without one, the
// browser doesn't know where to get the video.
func (r *Rewriter) player(p object) any {
	item := playerItem(p)
	if item.ID != "" {
		item = r.Resolve(item, false) // remembers it, too
	}
	if _, playable := p["streamingData"]; !playable || !r.Policy.LimitsVideos() {
		return p
	}
	item, d := r.Decide(item)
	if d.Verdict != Blocked {
		r.Chosen = r.Chosen || d.Chosen
		return p
	}
	r.changed = true
	r.Blocks = append(r.Blocks, Block{item, d})
	return r.blockedPlayer(p["responseContext"], item, d)
}

// blockedPlayer is a player response that shows why a video doesn't play.
func (r *Rewriter) blockedPlayer(context any, item Item, d Decision) object {
	screen := object{
		"reason":    object{"simpleText": "Blocked by Canopy"},
		"subreason": object{"simpleText": d.Reason},
	}
	if IsVideoID(item.ID) {
		screen["proceedButton"] = object{"buttonRenderer": object{
			"style": "STYLE_OVERLAY", "size": "SIZE_DEFAULT", "isDisabled": false,
			"text":               object{"simpleText": "Details and unblocking"},
			"navigationEndpoint": r.unblockLink(item),
		}}
	}
	out := object{"playabilityStatus": object{
		"status": "ERROR", "reason": "Blocked by Canopy",
		"errorScreen": object{"playerErrorMessageRenderer": screen},
	}}
	if context != nil {
		out["responseContext"] = context
	}
	return out
}

func (r *Rewriter) unblockLink(item Item) object {
	address := r.UnblockURL(item)
	return object{
		"commandMetadata": object{"webCommandMetadata": object{"url": address, "webPageType": "WEB_PAGE_TYPE_UNKNOWN", "rootVe": 83769}},
		"urlEndpoint":     object{"url": address},
	}
}

// channelPage replaces the page of a blocked channel.
func (r *Rewriter) channelPage(page, channel object) (any, bool) {
	name := text(channel, "title")
	item := Item{ID: text(channel, "externalId"), Title: name, ChannelID: text(channel, "externalId"), ChannelName: name}
	if !IsChannelID(item.ID) || !r.Policy.LimitsVideos() {
		return nil, false
	}
	d := r.Policy.Decide(r.Resolve(item, false))
	if d.Verdict != Blocked {
		r.Chosen = r.Chosen || d.Chosen
		return nil, false
	}
	r.changed = true
	r.Blocks = append(r.Blocks, Block{item, d})
	out := object{"alerts": []any{object{"alertRenderer": object{
		"type": "ERROR", "text": object{"runs": []any{
			object{"text": "Blocked by Canopy. " + d.Reason + " "},
			object{"text": "Details and unblocking", "navigationEndpoint": r.unblockLink(item)},
		}},
	}}}}
	if context, ok := page["responseContext"]; ok {
		out["responseContext"] = context
	}
	return out, true
}

var (
	// Things on a page that lead to one video or channel.
	entries = map[string]bool{
		"videoRenderer": true, "compactVideoRenderer": true, "gridVideoRenderer": true, "playlistVideoRenderer": true,
		"playlistPanelVideoRenderer": true, "videoWithContextRenderer": true, "endScreenVideoRenderer": true,
		"lockupViewModel": true, "reelItemRenderer": true, "shortsLockupViewModel": true,
		"channelRenderer": true, "compactChannelRenderer": true, "gridChannelRenderer": true, "channelVideoPlayerRenderer": true,
	}
	shorts = map[string]bool{
		"reelShelfRenderer": true, "reelItemRenderer": true, "shortsLockupViewModel": true, "shortsSuggestedActionViewModel": true,
	}
	// Shelves that disappear as a whole if they hold Shorts.
	shelves = map[string]bool{"richSectionRenderer": true, "gridShelfViewModel": true, "shelfRenderer": true}
	// Links in menus.
	links = map[string]bool{"guideEntryRenderer": true, "miniGuideEntryRenderer": true, "pivotBarItemRenderer": true, "tabRenderer": true}
)

// unwanted reports whether something in a list has to go.
func (r *Rewriter) unwanted(o object) bool {
	for name, v := range o {
		if name == "richItemRenderer" {
			if content, ok := at(v, "content").(object); ok {
				return r.unwanted(content)
			}
		}
		if r.Policy.hidesShorts() && isShorts(name, v) || r.Policy.HideComments && isComments(name, v) {
			return true
		}
		if entries[name] && r.Policy.LimitsVideos() {
			if item, ok := entryItem(v); ok && r.Policy.Decide(r.Resolve(item, false)).Verdict == Blocked {
				return true
			}
		}
	}
	return false
}

func isShorts(name string, v any) bool {
	switch {
	case shorts[name]:
		return true
	case shelves[name]:
		return contains(v, shorts)
	case links[name]:
		selected, _ := at(v, "selected").(bool)
		if selected {
			return false // the page being looked at; it ends up empty
		}
		for _, endpoint := range []string{"endpoint", "navigationEndpoint", "serviceEndpoint"} {
			if strings.HasSuffix(strings.TrimSuffix(linkURL(at(v, endpoint)), "/"), "/shorts") {
				return true
			}
		}
		return strings.HasPrefix(text(v, "icon", "iconType"), "TAB_SHORTS")
	case name == "chipCloudChipRenderer": // the name is the same in every language
		return text(v, "text", "simpleText") == "Shorts"
	case entries[name]:
		return strings.HasPrefix(linkURL(at(v, "navigationEndpoint")), "/shorts/")
	}
	return false
}

func isComments(name string, v any) bool {
	switch name {
	case "commentThreadRenderer", "commentsEntryPointHeaderRenderer":
		return true
	case "itemSectionRenderer":
		return strings.Contains(text(v, "sectionIdentifier"), "comment")
	case "engagementPanelSectionListRenderer":
		return strings.Contains(text(v, "panelIdentifier")+text(v, "targetId"), "comment") || contains(v, map[string]bool{"liveChatRenderer": true})
	case "reloadContinuationItemsCommand", "appendContinuationItemsAction":
		return strings.Contains(text(v, "targetId"), "comment")
	}
	return false
}

func linkURL(endpoint any) string {
	return text(endpoint, "commandMetadata", "webCommandMetadata", "url")
}

func contains(v any, names map[string]bool) bool {
	switch v := v.(type) {
	case object:
		for name, child := range v {
			if names[name] || contains(child, names) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if contains(child, names) {
				return true
			}
		}
	}
	return false
}

// entryItem works out what something in a list leads to. A video made by
// several channels has no single one, so that is left out.
func entryItem(v any) (Item, bool) {
	channels := make(map[string]bool)
	findChannels(v, channels)
	var item Item
	if len(channels) == 1 {
		for id := range channels {
			item.ChannelID = id
		}
	}
	for _, id := range []string{text(v, "videoId"), text(v, "contentId"), text(v, "channelId")} {
		if IsVideoID(id) || IsChannelID(id) {
			item.ID = id
			break
		}
	}
	if IsChannelID(item.ID) {
		item.ChannelID = item.ID
	}
	return item, item.ID != ""
}

func findChannels(v any, found map[string]bool) {
	switch v := v.(type) {
	case object:
		if id := text(v, "browseId"); IsChannelID(id) {
			found[id] = true
		}
		for _, child := range v {
			findChannels(child, found)
		}
	case []any:
		for _, child := range v {
			findChannels(child, found)
		}
	}
}
