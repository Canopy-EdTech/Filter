package youtube

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	lookupTimeout = 5 * time.Second
	rememberFor   = 12 * time.Hour
	retryAfter    = 30 * time.Second // after a failure
	maxRemembered = 20_000
)

// Lookup remembers details of videos, and asks YouTube for those of others.
// It never says who is asking.
type Lookup struct {
	// Do sends a request.
	Do func(*http.Request) (*http.Response, error)

	mu      sync.Mutex
	items   map[string]remembered
	running map[string]chan struct{} // closed when done
}

type remembered struct {
	Item
	until time.Time
}

// Remember keeps the details of a video.
func (l *Lookup) Remember(item Item) { l.store(item, rememberFor) }

func (l *Lookup) store(item Item, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.items == nil {
		l.items = make(map[string]remembered)
	}
	if len(l.items) >= maxRemembered {
		for id := range l.items { // any will do; they are quickly found again
			delete(l.items, id)
			if len(l.items) < maxRemembered*9/10 {
				break
			}
		}
	}
	l.items[item.ID] = remembered{item, time.Now().Add(d)}
}

// Resolve adds what is known about a video to item. With wait it asks YouTube
// if details are missing.
func (l *Lookup) Resolve(item Item, wait bool) Item {
	switch {
	case IsChannelID(item.ID):
		wait = false // rules for channels only need the ID
		if item.Title != "" {
			l.Remember(item)
			return item
		}
	case !IsVideoID(item.ID):
		return item
	case item.Checked && item.ChannelID != "":
		l.Remember(item)
		return item
	}
	for {
		l.mu.Lock()
		known, ok := l.items[item.ID]
		if ok && time.Now().Before(known.until) {
			l.mu.Unlock()
			return merge(item, known.Item)
		}
		if !wait {
			l.mu.Unlock()
			return item
		}
		if done, busy := l.running[item.ID]; busy {
			l.mu.Unlock()
			<-done // everyone in a class opens the same video at once
			continue
		}
		done := make(chan struct{})
		if l.running == nil {
			l.running = make(map[string]chan struct{})
		}
		l.running[item.ID] = done
		l.mu.Unlock()

		if found, err := l.ask(item.ID); err == nil {
			l.Remember(found)
		} else {
			l.store(Item{ID: item.ID}, retryAfter)
		}
		l.mu.Lock()
		delete(l.running, item.ID)
		l.mu.Unlock()
		close(done)
	}
}

func merge(item, known Item) Item {
	if known.Title != "" {
		return known
	}
	return item
}

// ask uses the same call as the player on YouTube's own site. For this, any
// version of that will do.
func (l *Lookup) ask(id string) (Item, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	question, err := json.Marshal(object{"videoId": id, "context": object{"client": object{"clientName": "WEB", "clientVersion": "2.20261222.00.00", "hl": "en"}}})
	if err != nil {
		return Item{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", bytes.NewReader(question))
	if err != nil {
		return Item{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.Do(req)
	if err != nil {
		return Item{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return Item{}, err
	}
	var answer object
	if err := json.Unmarshal(body, &answer); err != nil {
		return Item{}, fmt.Errorf("status %d: %w", resp.StatusCode, err)
	}
	item := playerItem(answer)
	if item.ID != id || item.ChannelID == "" || !item.Checked {
		return Item{}, fmt.Errorf("status %d without details", resp.StatusCode)
	}
	return item, nil
}
