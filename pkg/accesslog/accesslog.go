// Package accesslog records browsing history in Postgres. Entries are queued
// in memory and written in batches in the background, so a slow or unavailable
// database never delays a client's request.
package accesslog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Canopy-EdTech/Filter/pkg/youtube"
	"github.com/lib/pq"
)

// Kind says what an entry describes.
type Kind string

const (
	Visit    Kind = "visit"    // a page the client opened
	Prefetch Kind = "prefetch" // a page loaded in advance, possibly never seen
	Block    Kind = "block"    // any blocked request
	Tunnel   Kind = "tunnel"   // an undecrypted connection to an accepted site
)

// Entry is one row of access_log.
type Entry struct {
	Time     time.Time
	ClientIP netip.Addr // may be invalid if unknown
	GroupID  int
	Username string // empty if nobody was signed in
	Kind     Kind
	Method   string
	Host     string
	URL      string
	Status   int
	Reason   string
	// RequestID is for blocks only; see NewRequestID.
	RequestID string
	// YouTube is the video or channel a block is about, if any.
	YouTube youtube.Item
}

const (
	queueSize     = 50_000
	batchSize     = 500
	flushInterval = time.Second
	retryDelay    = 5 * time.Second
	writeTimeout  = 10 * time.Second
	maintainEvery = time.Hour

	// tunnelRepeat is how long repeated tunnels from one client to one host
	// count as the same entry; browsers open many connections per site.
	tunnelRepeat = 10 * time.Minute

	maxURLLength  = 4096
	maxTextLength = 512
)

// Recorder queues entries and writes them to the database. A nil Recorder is
// valid and discards everything.
type Recorder struct {
	db      *sql.DB
	logger  *slog.Logger
	queue   chan Entry
	dropped atomic.Int64
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once

	mu      sync.Mutex
	tunnels map[tunnelKey]time.Time
}

type tunnelKey struct {
	client netip.Addr
	host   string
}

// New prepares the log tables and starts the background writer. It fails if
// the database schema is missing or outdated.
func New(db *sql.DB, logger *slog.Logger) (*Recorder, error) {
	r := newRecorder(db, logger, queueSize)
	if err := r.maintain(); err != nil {
		return nil, err
	}
	go r.run()
	return r, nil
}

func newRecorder(db *sql.DB, logger *slog.Logger, size int) *Recorder {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Recorder{
		db:      db,
		logger:  logger,
		queue:   make(chan Entry, size),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		tunnels: make(map[tunnelKey]time.Time),
	}
}

// Record queues an entry without blocking. If the queue is full the entry is
// dropped and counted in access_log_gaps.
func (r *Recorder) Record(e Entry) {
	if r == nil {
		return
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	if e.Kind == Tunnel && r.repeatedTunnel(e) {
		return
	}
	e.URL = clean(RedactURL(e.URL), maxURLLength)
	e.Host = clean(e.Host, maxTextLength)
	e.Method = clean(e.Method, maxTextLength)
	e.Reason = clean(e.Reason, maxTextLength)
	e.Username = clean(e.Username, maxTextLength)

	select {
	case r.queue <- e:
	default:
		r.dropped.Add(1)
	}
}

func (r *Recorder) repeatedTunnel(e Entry) bool {
	key := tunnelKey{e.ClientIP, e.Host}
	r.mu.Lock()
	defer r.mu.Unlock()
	if last, ok := r.tunnels[key]; ok && e.Time.Sub(last) < tunnelRepeat {
		return true
	}
	r.tunnels[key] = e.Time
	return false
}

func (r *Recorder) forgetOldTunnels(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, last := range r.tunnels {
		if now.Sub(last) >= tunnelRepeat {
			delete(r.tunnels, key)
		}
	}
}

// Close writes what is still queued and stops the writer. Entries recorded
// afterwards are not written.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.once.Do(func() { close(r.stop) })
	<-r.done
}

func (r *Recorder) run() {
	defer close(r.done)
	flush := time.NewTicker(flushInterval)
	defer flush.Stop()
	maintenance := time.NewTicker(maintainEvery)
	defer maintenance.Stop()

	var (
		batch   []Entry
		retryAt time.Time
	)
	write := func() {
		if time.Now().Before(retryAt) {
			return
		}
		if err := r.write(batch); err != nil {
			r.logger.Warn("Failed to write access log; will retry", "entries", len(batch), "queued", len(r.queue), "error", err)
			retryAt = time.Now().Add(retryDelay)
			return
		}
		batch = batch[:0]
	}

	for {
		// While a full batch waits for the database, leave the rest queued.
		queue := r.queue
		if len(batch) >= batchSize {
			queue = nil
		}
		select {
		case e := <-queue:
			batch = append(batch, e)
			if len(batch) >= batchSize {
				write()
			}
		case <-flush.C:
			write()
		case <-maintenance.C:
			r.forgetOldTunnels(time.Now())
			if err := r.maintain(); err != nil {
				r.logger.Warn("Failed to maintain access log", "error", err)
			}
		case <-r.stop:
			r.drain(batch)
			return
		}
	}
}

// drain makes one attempt to write everything left at shutdown.
func (r *Recorder) drain(batch []Entry) {
	for {
		for len(batch) < batchSize && len(r.queue) > 0 {
			batch = append(batch, <-r.queue)
		}
		if err := r.write(batch); err != nil {
			r.logger.Error("Access log entries lost at shutdown", "entries", len(batch)+len(r.queue), "error", err)
			return
		}
		if len(r.queue) == 0 {
			return
		}
		batch = batch[:0]
	}
}

// write stores a batch and any count of dropped entries. An error means the
// batch should be retried.
func (r *Recorder) write(batch []Entry) error {
	if len(batch) > 0 {
		err := r.insert(batch)
		if isDataError(err) {
			// One bad row fails the whole statement; keep the good ones.
			for _, e := range batch {
				switch err := r.insert([]Entry{e}); {
				case isDataError(err):
					r.logger.Warn("Discarded an access log entry the database rejected", "error", err)
					r.dropped.Add(1)
				case err != nil:
					// Not retried, as that would duplicate the rows already written.
					r.dropped.Add(1)
				}
			}
		} else if err != nil {
			return err
		}
	}

	if n := r.dropped.Swap(0); n > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
		defer cancel()
		if _, err := r.db.ExecContext(ctx, `INSERT INTO access_log_gaps (dropped) VALUES ($1)`, n); err != nil {
			r.dropped.Add(n) // reported with a later batch
		} else {
			r.logger.Warn("Access log entries were dropped", "entries", n)
		}
	}
	return nil
}

const insertQuery = `
INSERT INTO access_log (logged_at, client_ip, group_id, kind, method, host, url, status, reason, user_name, request_id, youtube_id)
SELECT t, NULLIF(ip, '')::inet, g, k, m, h, NULLIF(u, ''), NULLIF(s, 0), NULLIF(r, ''), NULLIF(n, ''), NULLIF(q, ''), NULLIF(y, '')
FROM unnest($1::timestamptz[], $2::text[], $3::int[], $4::text[], $5::text[], $6::text[], $7::text[], $8::int[], $9::text[], $10::text[], $11::text[], $12::text[])
     AS e(t, ip, g, k, m, h, u, s, r, n, q, y)`

func (r *Recorder) insert(batch []Entry) error {
	var times, ips, kinds, methods, hosts, urls, reasons, users, requests, videos pq.StringArray
	var groups, statuses pq.Int64Array
	for _, e := range batch {
		ip := ""
		if e.ClientIP.IsValid() {
			ip = e.ClientIP.String()
		}
		times = append(times, e.Time.UTC().Format(time.RFC3339Nano))
		ips = append(ips, ip)
		groups = append(groups, int64(e.GroupID))
		kinds = append(kinds, string(e.Kind))
		methods = append(methods, e.Method)
		hosts = append(hosts, e.Host)
		urls = append(urls, e.URL)
		statuses = append(statuses, int64(e.Status))
		reasons = append(reasons, e.Reason)
		users = append(users, e.Username)
		requests = append(requests, e.RequestID)
		videos = append(videos, e.YouTube.ID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	if err := r.describe(ctx, batch); err != nil {
		return err
	}
	_, err := r.db.ExecContext(ctx, insertQuery, times, ips, groups, kinds, methods, hosts, urls, statuses, reasons, users, requests, videos)
	return err
}

const describeQuery = `
INSERT INTO youtube_items (id, title, channel_id, channel_name, category)
SELECT i, t, NULLIF(c, ''), NULLIF(n, ''), NULLIF(k, '')
FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS e(i, t, c, n, k) ORDER BY i
ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title, seen_at = now(),
    channel_id = COALESCE(EXCLUDED.channel_id, youtube_items.channel_id),
    channel_name = COALESCE(EXCLUDED.channel_name, youtube_items.channel_name),
    category = COALESCE(EXCLUDED.category, youtube_items.category)`

// describe stores what the YouTube videos and channels in a batch are.
func (r *Recorder) describe(ctx context.Context, batch []Entry) error {
	var ids, titles, channels, names, categories pq.StringArray
	seen := make(map[string]bool)
	for _, e := range batch {
		item := e.YouTube
		if item.ID == "" || item.Title == "" || seen[item.ID] {
			continue
		}
		seen[item.ID] = true
		ids = append(ids, item.ID)
		titles = append(titles, clean(item.Title, maxTextLength))
		channels = append(channels, clean(item.ChannelID, maxTextLength))
		names = append(names, clean(item.ChannelName, maxTextLength))
		categories = append(categories, clean(item.Category, maxTextLength))
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, describeQuery, ids, titles, channels, names, categories)
	return err
}

// isDataError reports whether the database rejected the values themselves
// (SQLSTATE classes 22 and 23), so that retrying cannot help.
func isDataError(err error) bool {
	var pgErr *pq.Error
	return errors.As(err, &pgErr) && (pgErr.Code.Class() == "22" || pgErr.Code.Class() == "23")
}

func (r *Recorder) maintain() error {
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	if _, err := r.db.ExecContext(ctx, `SELECT maintain_access_log()`); err != nil {
		return fmt.Errorf("maintain access log: %w", err)
	}
	return nil
}

// clean makes s storable in a Postgres text column and bounds its length.
func clean(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}
