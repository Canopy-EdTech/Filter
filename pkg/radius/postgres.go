package radius

import (
	"context"
	"database/sql"
	"net/netip"
	"time"

	"github.com/lib/pq"
)

// Postgres is the Store used in production.
type Postgres struct{ DB *sql.DB }

// Active implements Store. Events older than what is already known about an
// address are ignored.
func (p Postgres) Active(ctx context.Context, sessionID, username string, addrs []netip.Addr, age, timeout time.Duration) error {
	var ips pq.StringArray
	for _, addr := range addrs {
		ips = append(ips, addr.String())
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// The device moved to another address, or its session has long expired.
	if _, err := tx.ExecContext(ctx, `
DELETE FROM client_sessions
WHERE (source = 'radius' AND source_id = $1 AND ip <> ALL($2::inet[]) AND updated_at <= now() - make_interval(secs => $3))
   OR expires_at < now() - interval '1 day'`, sessionID, ips, age.Seconds()); err != nil {
		return err
	}

	if username == "" {
		// Someone unknown has these addresses now; don't blame the last user.
		_, err = tx.ExecContext(ctx, `
DELETE FROM client_sessions
WHERE source = 'radius' AND ip = ANY($1::inet[]) AND updated_at <= now() - make_interval(secs => $2)`, ips, age.Seconds())
	} else {
		_, err = tx.ExecContext(ctx, `
INSERT INTO client_sessions AS s (ip, username, source, source_id, started_at, updated_at, expires_at)
SELECT DISTINCT ip, $2, 'radius', $3, now() - make_interval(secs => $4), now() - make_interval(secs => $4),
       now() + make_interval(secs => $5)
FROM unnest($1::inet[]) AS ip
ORDER BY ip
ON CONFLICT (ip) DO UPDATE SET
    username = EXCLUDED.username, source = EXCLUDED.source, source_id = EXCLUDED.source_id,
    started_at = CASE WHEN s.source = 'radius' AND s.source_id = EXCLUDED.source_id THEN s.started_at ELSE EXCLUDED.started_at END,
    updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at,
    -- RADIUS doesn't know these, so keep them only for the same person.
    login_groups = CASE WHEN s.username = EXCLUDED.username THEN s.login_groups ELSE '{}' END
WHERE s.updated_at <= EXCLUDED.updated_at`, ips, username, sessionID, age.Seconds(), timeout.Seconds())
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Ended implements Store.
func (p Postgres) Ended(ctx context.Context, sessionID string) error {
	_, err := p.DB.ExecContext(ctx, `DELETE FROM client_sessions WHERE source = 'radius' AND source_id = $1`, sessionID)
	return err
}

// EndedAll implements Store.
func (p Postgres) EndedAll(ctx context.Context, prefix string) error {
	_, err := p.DB.ExecContext(ctx, `DELETE FROM client_sessions WHERE source = 'radius' AND starts_with(source_id, $1)`, prefix)
	return err
}
