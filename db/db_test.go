package db_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Canopy-EdTech/Filter/db"
	"github.com/Canopy-EdTech/Filter/internal/pgtest"
)

func open(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	pool, err := db.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

// describe lists everything in the filter schema, one definition per line.
func describe(t *testing.T, pool *sql.DB) string {
	t.Helper()
	var s string
	if err := pool.QueryRow(`
SELECT string_agg(line, E'\n' ORDER BY line COLLATE "C") FROM (
  SELECT format('column %s.%s %s notnull=%s default=%s identity=%s', c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(d.adbin, d.adrelid), a.attidentity) AS line
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum
  WHERE c.relnamespace = 'filter'::regnamespace AND a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p')
  UNION ALL SELECT format('constraint %s %s %s', conrelid::regclass, conname, pg_get_constraintdef(oid)) FROM pg_constraint WHERE connamespace = 'filter'::regnamespace
  UNION ALL SELECT format('index %s', indexdef) FROM pg_indexes WHERE schemaname = 'filter'
  UNION ALL SELECT format('function %s %s', proname, prosrc) FROM pg_proc WHERE pronamespace = 'filter'::regnamespace
) x`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// Databases from any earlier version end up the same as a new one, with their
// data.
func TestUpgrades(t *testing.T) {
	legacy := []string{"001_groups", "002_access_log", "003_sign_in", "004_safe_search"}
	fresh := open(t, pgtest.NewEmptyDB(t))
	if _, err := fresh.Exec(`SELECT maintain_access_log()`); err != nil {
		t.Fatal(err)
	}
	want := describe(t, fresh)

	for applied := 0; applied <= len(legacy); applied++ {
		t.Run(fmt.Sprintf("%d files applied by hand", applied), func(t *testing.T) {
			dsn := pgtest.NewEmptyDB(t)
			old, err := sql.Open("postgres", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			exec := func(query string) {
				t.Helper()
				if _, err := old.Exec(query); err != nil {
					t.Fatal(err)
				}
			}
			exec(pgtest.ReadSQL(t, "testdata/original.sql"))
			exec(`INSERT INTO rules (type, pattern, action) VALUES ('domain', 'kept.example', 'block');
				INSERT INTO rule_groups VALUES (1, 7); INSERT INTO rule_schedules VALUES (1, '09:00', '10:00', 1)`)
			for _, name := range legacy[:applied] {
				exec(pgtest.ReadSQL(t, "legacy/"+name+".sql"))
			}
			if applied >= 2 {
				exec(`SELECT maintain_access_log(); INSERT INTO access_log (logged_at, group_id, kind, method, host) VALUES (now(), 7, 'visit', 'GET', 'seen.example');
					UPDATE log_settings SET retention_days = 99`)
			}
			browserSignIn := false // nobody had set up a login page
			if applied == len(legacy) {
				exec(`UPDATE sign_in_settings SET login_url = 'https://signin.example/login', idle_minutes = 12`)
				browserSignIn = true
			}

			pool := open(t, dsn)
			if _, err := pool.Exec(`SELECT maintain_access_log()`); err != nil {
				t.Fatal(err)
			}
			if got := describe(t, pool); got != want {
				t.Errorf("differs from a new database:\n%s", diff(got, want))
			}
			var rules, left int
			var signIn bool
			if err := pool.QueryRow(`SELECT (SELECT count(*) FROM rules r JOIN rule_groups ON rule_id = r.id JOIN groups g ON g.id = group_id JOIN rule_schedules s ON s.rule_id = r.id WHERE g.id = 7),
				(SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace), (SELECT browser_sign_in FROM sign_in_settings)`).Scan(&rules, &left, &signIn); err != nil {
				t.Fatal(err)
			}
			if rules != 1 || left != 0 || signIn != browserSignIn {
				t.Errorf("%d rules kept, %d things left behind, browser sign-in %v", rules, left, signIn)
			}
			if applied >= 2 {
				var visits, days int
				if err := pool.QueryRow(`SELECT (SELECT count(*) FROM access_log WHERE host = 'seen.example'), (SELECT retention_days FROM log_settings)`).Scan(&visits, &days); err != nil || visits != 1 || days != 99 {
					t.Errorf("%d visits, kept %d days (err %v)", visits, days, err)
				}
			}
			var id int
			if err := pool.QueryRow(`INSERT INTO groups (name) VALUES ('New') RETURNING id`).Scan(&id); err != nil || id != 8 {
				t.Errorf("next group id = %d (err %v), want 8", id, err)
			}
			open(t, dsn) // a restart changes nothing
		})
	}
}

func diff(got, want string) string {
	var b strings.Builder
	for _, side := range []struct{ mark, a, b string }{{"+ ", got, want}, {"- ", want, got}} {
		for _, line := range strings.Split(side.a, "\n") {
			if !strings.Contains("\n"+side.b+"\n", "\n"+line+"\n") {
				b.WriteString(side.mark + line + "\n")
			}
		}
	}
	return b.String()
}

func TestStartingTogether(t *testing.T) {
	dsn := pgtest.NewEmptyDB(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			pool, err := db.Open(context.Background(), dsn)
			if err != nil {
				t.Error(err)
				return
			}
			pool.Close()
		})
	}
	wg.Wait()
	if _, err := open(t, dsn).Exec(`INSERT INTO schema_migrations VALUES (999)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Open(context.Background(), dsn); err == nil {
		t.Error("an old program accepted a newer database")
	}
}

// Other programs' tables in the public schema are left alone.
func TestUnrelatedTables(t *testing.T) {
	dsn := pgtest.NewEmptyDB(t)
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(`CREATE TABLE users (x int); CREATE TABLE groups (x int)`); err != nil {
		t.Fatal(err)
	}
	open(t, dsn)
	if _, err := pool.Exec(`SELECT u.x, g.x FROM public.users u, public.groups g`); err != nil {
		t.Error(err)
	}
}
