// Package db opens the filter's Postgres database and keeps its tables, which
// live in the "filter" schema, up to date.
package db

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"net/url"
	"strings"

	_ "github.com/lib/pq"
)

//go:embed migrations/*.sql legacy/*.sql
var files embed.FS

// legacyMarkers tell which of the files in legacy a database already has, from
// the time when they were applied by hand.
var legacyMarkers = []string{
	`to_regclass('public.group_networks') IS NOT NULL`,
	`to_regclass('public.access_log') IS NOT NULL`,
	`to_regclass('public.client_sessions') IS NOT NULL`,
	`EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('public.groups') AND attname = 'youtube_mode' AND NOT attisdropped)`,
}

// Open connects to the database and applies outstanding migrations. Queries on
// the returned pool find the filter's tables without naming their schema.
func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	pool, err := sql.Open("postgres", withSearchPath(dsn))
	if err != nil {
		return nil, err
	}
	pool.SetMaxOpenConns(20)
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// withSearchPath makes the filter schema the default on every connection.
func withSearchPath(dsn string) string {
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return dsn + " search_path=filter"
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn // reported when connecting
	}
	query := u.Query()
	query.Set("search_path", "filter")
	u.RawQuery = query.Encode()
	return u.String()
}

// migrate brings the database up to date, all or nothing.
func migrate(ctx context.Context, pool *sql.DB) error {
	names, err := fs.Glob(files, "migrations/*.sql") // sorted
	if err != nil {
		return err
	}
	tx, err := pool.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	defer tx.Rollback()
	exec := func(what, query string, args ...any) error {
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	}

	// The filter and canopy-radius may start at the same time.
	if err := exec("lock database", `SELECT pg_advisory_xact_lock(hashtext('canopy filter migrations'))`); err != nil {
		return err
	}
	if err := exec("prepare migrations", `
SET LOCAL search_path TO filter;
CREATE SCHEMA IF NOT EXISTS filter;
CREATE TABLE IF NOT EXISTS filter.schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) FROM filter.schema_migrations`).Scan(&current); err != nil {
		return err
	}
	if current > len(names) {
		return fmt.Errorf("the database is at version %d, newer than this program (%d); upgrade the filter", current, len(names))
	}

	if current == 0 {
		adopted, err := adoptLegacy(ctx, tx, exec)
		if err != nil {
			return err
		}
		if adopted { // already in the state of the first migration
			current = 1
			if err := exec("record version", `INSERT INTO filter.schema_migrations (version) VALUES (1)`); err != nil {
				return err
			}
		}
	}
	for version := current + 1; version <= len(names); version++ {
		name := names[version-1]
		script, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		if err := exec(name, string(script)); err != nil {
			return err
		}
		if err := exec("record version", `INSERT INTO filter.schema_migrations (version) VALUES ($1)`, version); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// adoptLegacy upgrades a database whose tables are still in the public schema.
// It reports false if there is none.
func adoptLegacy(ctx context.Context, tx *sql.Tx, exec func(what, query string, args ...any) error) (bool, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `
SELECT to_regclass('public.rules') IS NOT NULL AND to_regclass('public.rule_schedules') IS NOT NULL AND to_regclass('public.rule_groups') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return false, err
	}
	names, err := fs.Glob(files, "legacy/*.sql")
	if err != nil {
		return false, err
	}
	if err := exec("select old schema", `SET LOCAL search_path TO public`); err != nil {
		return false, err
	}
	for i, name := range names {
		if i < len(legacyMarkers) {
			var applied bool
			if err := tx.QueryRowContext(ctx, `SELECT `+legacyMarkers[i]).Scan(&applied); err != nil {
				return false, err
			}
			if applied {
				continue
			}
		}
		script, err := files.ReadFile(name)
		if err != nil {
			return false, err
		}
		if err := exec(name, string(script)); err != nil {
			return false, err
		}
	}
	return true, exec("select new schema", `SET LOCAL search_path TO filter`)
}
