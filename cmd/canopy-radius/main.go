// Command canopy-radius records who is on the school's Wi-Fi from RADIUS
// accounting messages.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Canopy-EdTech/Filter/pkg/config"
	"github.com/Canopy-EdTech/Filter/pkg/radius"
	_ "github.com/lib/pq"
)

func main() {
	path := flag.String("config", "radius.json", "path to the JSON config file")
	flag.Parse()
	if err := run(*path); err != nil {
		fmt.Fprintln(os.Stderr, "canopy-radius:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := radius.LoadConfig(path)
	if err != nil {
		return err
	}
	logger, err := config.NewLogger(cfg.LogLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := sql.Open("postgres", cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(10)
	if _, err := db.ExecContext(ctx, `SELECT 1 FROM client_sessions LIMIT 1`); err != nil {
		return fmt.Errorf("check database (existing databases need db/migrations/003_sign_in.sql): %w", err)
	}

	conn, err := net.ListenPacket("udp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	server := radius.New(cfg, radius.Postgres{DB: db}, logger)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()

	logger.Info("RADIUS accounting listener ready", "addr", conn.LocalAddr().String())
	if err := server.Serve(conn); err != nil {
		return err
	}
	<-stopped
	return nil
}
