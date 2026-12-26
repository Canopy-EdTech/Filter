// Package pgtest gives tests an isolated schema in a real Postgres database.
package pgtest

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	_ "github.com/lib/pq"
)

// ReadSQL returns the contents of a file in the repository's db directory.
func ReadSQL(t testing.TB, name string) string {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(self), "../../db", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// NewDB creates an isolated schema, applies db/schema.sql to it, and
// returns a connection pool whose search_path points at that schema.
func NewDB(t testing.TB) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres tests")
	}

	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	if err := admin.Ping(); err != nil {
		t.Fatalf("cannot reach TEST_DATABASE_URL: %v", err)
	}

	suffix := make([]byte, 6)
	rand.Read(suffix)
	schema := "filter_test_" + hex.EncodeToString(suffix)
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec("DROP SCHEMA " + schema + " CASCADE") })

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	db, err := sql.Open("postgres", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	var path string
	if err := db.QueryRow("SHOW search_path").Scan(&path); err != nil || !strings.Contains(path, schema) {
		t.Fatalf("search_path = %q (err %v), want %s", path, err, schema)
	}
	if _, err := db.Exec(ReadSQL(t, "schema.sql")); err != nil {
		t.Fatalf("apply schema.sql: %v", err)
	}
	return db
}
