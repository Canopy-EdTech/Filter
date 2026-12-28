package accesslog

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var (
	// ErrUnknownRequest means no recent block has this ID.
	ErrUnknownRequest = errors.New("no recent block has this request ID")
	// ErrAnswered means staff have already approved or refused the request.
	ErrAnswered = errors.New("request has already been answered")
	// ErrTooManyRequests means the person has too many requests waiting.
	ErrTooManyRequests = errors.New("too many requests are waiting")
)

const (
	maxPendingRequests = 20 // for each person
	unblockAttempts    = 4
)

// NewRequestID returns a random ID for a block, short enough to read out. Its
// letters and digits are A to Z and 2 to 7.
func NewRequestID() string {
	s := rand.Text()
	return s[:4] + "-" + s[4:8] + "-" + s[8:12]
}

const unblockQuery = `
WITH block AS (
    SELECT * FROM access_log WHERE request_id = $1 AND kind = 'block' AND logged_at > now() - interval '1 day' LIMIT 1
), waiting AS (
    SELECT count(*) AS n FROM unblock_requests u, block b
    WHERE u.status = 'pending' AND COALESCE(u.user_name, host(u.client_ip), '') = COALESCE(b.user_name, host(b.client_ip), '')
), added AS (
    INSERT INTO unblock_requests (request_id, blocked_at, client_ip, user_name, group_id, host, url, reason, youtube_id)
    SELECT request_id, logged_at, client_ip, user_name, group_id, host, url, reason, youtube_id FROM block, waiting WHERE waiting.n < $2
    ON CONFLICT DO NOTHING
)
SELECT waiting.n >= $2, COALESCE((SELECT status FROM unblock_requests WHERE request_id = $1), '') -- before adding it
FROM block, waiting`

// RequestUnblock asks staff to unblock what was blocked under id. It succeeds
// without adding anything if the person is already waiting for the same site, or video on YouTube.
func (r *Recorder) RequestUnblock(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	for attempt := 1; ; attempt++ {
		var (
			tooMany bool
			status  string
		)
		err := r.db.QueryRowContext(ctx, unblockQuery, clean(id, maxTextLength), maxPendingRequests).Scan(&tooMany, &status)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if attempt == unblockAttempts {
				return ErrUnknownRequest
			}
			// The block may still be waiting to be written.
			select {
			case <-time.After(flushInterval / 2):
			case <-ctx.Done():
				return ctx.Err()
			}
		case err != nil:
			return fmt.Errorf("save unblock request: %w", err)
		case status == "approved" || status == "refused":
			return ErrAnswered
		case tooMany && status == "":
			return ErrTooManyRequests
		default:
			return nil
		}
	}
}
