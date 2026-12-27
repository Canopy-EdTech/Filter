// Package pgtest gives tests their own database in a real Postgres server.
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Canopy-EdTech/Filter/db"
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

// NewDB creates a database with the filter's tables and drops it after the
// test.
func NewDB(t testing.TB) *sql.DB {
	t.Helper()
	pool, err := db.Open(context.Background(), NewEmptyDB(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

// NewEmptyDB is like NewDB, but creates no tables and returns the address.
// TEST_DATABASE_URL must allow creating databases; tests are skipped without it.
func NewEmptyDB(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres tests")
	}
	server, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	name := "filter_test_" + strings.ToLower(rand.Text())
	if _, err := server.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() { server.Exec("DROP DATABASE " + name + " WITH (FORCE)") })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}
