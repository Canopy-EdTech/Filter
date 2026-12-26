package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
)

// Decode reads the JSON file at path into v. Fields the file omits keep the
// values already in v; unknown fields are rejected so typos are noticed.
func Decode(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	return nil
}

// Placeholder is the value secrets have in the example config files.
const Placeholder = "CHANGE_ME"

// NewLogger returns a JSON logger on standard output.
func NewLogger(level string) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log_level: %w", err)
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l})), nil
}
