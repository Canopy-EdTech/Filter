// Package youtube decides which YouTube videos and channels may be watched,
// and takes the rest out of what YouTube sends to browsers.
package youtube

import (
	"regexp"
	"strings"
)

// Item is a video or a channel. The ID of a channel starts with UC and has 24
// characters; that of a video has 11.
type Item struct {
	ID                     string
	Title                  string // for a channel, its name
	ChannelID, ChannelName string
	Category               string // as YouTube names it in English, for videos
	Short                  bool
	// Checked means YouTube gave the details that only the video itself has:
	// Category and Short.
	Checked bool
}

var (
	videoID   = regexp.MustCompile(`^[A-Za-z0-9_-]{11}$`)
	channelID = regexp.MustCompile(`^UC[A-Za-z0-9_-]{22}$`)
)

// IsVideoID reports whether s looks like the ID of a video.
func IsVideoID(s string) bool { return videoID.MatchString(s) }

// IsChannelID reports whether s looks like the ID of a channel.
func IsChannelID(s string) bool { return channelID.MatchString(s) }

// Shorts says what happens to YouTube Shorts.
type Shorts string

const (
	ShortsAllow Shorts = "allow"
	ShortsHide  Shorts = "hide"  // no Shorts player or feed; they open as ordinary videos
	ShortsBlock Shorts = "block" // they can't be watched at all
)

// Policy is what applies to one client. The maps say whether something is
// allowed (true) or blocked (false).
type Policy struct {
	Videos       map[string]bool // by ID
	Channels     map[string]bool // by ID
	Categories   map[string]bool // by name in lower case
	OnlyAllowed  bool            // videos no rule covers are blocked
	Shorts       Shorts
	HideComments bool // comments and live chat
}

// Active reports whether anything about YouTube has to change.
func (p Policy) Active() bool { return p.LimitsVideos() || p.hidesShorts() || p.HideComments }

// LimitsVideos reports whether some videos may be blocked.
func (p Policy) LimitsVideos() bool {
	return p.OnlyAllowed || p.Shorts == ShortsBlock || len(p.Videos)+len(p.Channels)+len(p.Categories) > 0
}

func (p Policy) hidesShorts() bool { return p.Shorts == ShortsHide || p.Shorts == ShortsBlock }

// Verdict is the outcome for an item.
type Verdict int

const (
	Allowed Verdict = iota
	Blocked
	Unknown // depends on details that are missing from the item
)

// Decision is a verdict and the reason for a block.
type Decision struct {
	Verdict
	// Chosen means a rule allows this very video or channel. Someone looked at
	// it, so blocked words on its page don't matter.
	Chosen              bool
	Reason, AdminReason string
}

// AdminReasonPrefix starts the admin reason of every block made here. The
// dashboard relies on it.
const AdminReasonPrefix = "YouTube "

func blocked(reason, admin string) Decision {
	return Decision{Verdict: Blocked, Reason: reason, AdminReason: AdminReasonPrefix + admin}
}

// CouldNotCheck is the decision for a video YouTube gives no details of.
func CouldNotCheck() Decision {
	return blocked("Canopy could not check this YouTube video. Please try again in a moment.", "video could not be checked")
}

// Decide applies the most specific rule: one for the video, then its channel,
// then its category.
func (p Policy) Decide(item Item) Decision {
	if allowed, ok := p.Videos[item.ID]; ok {
		if allowed {
			return Decision{Chosen: true}
		}
		return blocked("This YouTube video is blocked.", "video rule matched: "+item.ID)
	}
	if IsChannelID(item.ID) {
		return p.decideChannel(item)
	}
	if p.Shorts == ShortsBlock {
		if item.Short {
			return blocked("YouTube Shorts are blocked.", "Shorts are blocked")
		}
		if !item.Checked {
			return Decision{Verdict: Unknown}
		}
	}
	if len(p.Channels) > 0 {
		if item.ChannelID == "" {
			return Decision{Verdict: Unknown}
		}
		if allowed, ok := p.Channels[item.ChannelID]; ok {
			return p.channelDecision(allowed, item)
		}
	}
	if len(p.Categories) > 0 {
		if !item.Checked {
			if p.categoriesMatter() {
				return Decision{Verdict: Unknown}
			}
		} else if allowed, ok := p.Categories[strings.ToLower(item.Category)]; ok {
			if allowed {
				return Decision{}
			}
			return blocked("YouTube videos in the category “"+item.Category+"” are blocked.", "category rule matched: "+item.Category)
		}
	}
	return p.fallback()
}

func (p Policy) channelDecision(allowed bool, item Item) Decision {
	if allowed {
		return Decision{Chosen: true}
	}
	name := item.ChannelID
	if item.ChannelName != "" {
		name = item.ChannelName + " (" + name + ")"
	}
	return blocked("This YouTube channel is blocked.", "channel rule matched: "+name)
}

// decideChannel is about the page of a channel. Without a rule for it, the
// page opens if any of its videos could be allowed.
func (p Policy) decideChannel(item Item) Decision {
	if allowed, ok := p.Channels[item.ID]; ok {
		return p.channelDecision(allowed, item)
	}
	for _, allowed := range p.Categories {
		if allowed {
			return Decision{}
		}
	}
	return p.fallback()
}

func (p Policy) fallback() Decision {
	if p.OnlyAllowed {
		return blocked("Only chosen YouTube videos can be opened here.", "video or channel is not on the allowed list")
	}
	return Decision{}
}

// categoriesMatter reports whether knowing the category can change anything.
func (p Policy) categoriesMatter() bool {
	for _, allowed := range p.Categories {
		if allowed == p.OnlyAllowed {
			return true
		}
	}
	return false
}
