package radius

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/Canopy-EdTech/Filter/pkg/config"
)

// Config is the content of radius.json.
type Config struct {
	ListenAddr  string `json:"listen_addr"`
	DatabaseURL string `json:"database_url"`
	LogLevel    string `json:"log_level"`
	// SessionTimeout ends a session that has not been reported for this long.
	// It must be longer than the network's interim update interval.
	SessionTimeout string `json:"session_timeout"`
	// Clients are the Wi-Fi controllers or RADIUS servers that may report.
	Clients []ClientConfig `json:"clients"`

	timeout time.Duration
	secrets map[netip.Prefix][]byte
}

// ClientConfig is one sender of accounting messages.
type ClientConfig struct {
	Network string `json:"network"` // CIDR, e.g. "10.0.0.5/32"
	Secret  string `json:"secret"`
}

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (Config, error) {
	cfg := Config{ListenAddr: ":1813", LogLevel: "info", SessionTimeout: "1h"}
	if err := config.Decode(path, &cfg); err != nil {
		return cfg, err
	}
	if err := cfg.prepare(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) prepare() error {
	if c.ListenAddr == "" || c.DatabaseURL == "" {
		return errors.New("listen_addr and database_url must be set")
	}
	var err error
	if c.timeout, err = time.ParseDuration(c.SessionTimeout); err != nil || c.timeout < time.Minute {
		return fmt.Errorf("session_timeout %q must be a duration of at least 1m", c.SessionTimeout)
	}
	if len(c.Clients) == 0 {
		return errors.New("clients must list at least one sender")
	}
	c.secrets = make(map[netip.Prefix][]byte)
	for i, client := range c.Clients {
		network, err := netip.ParsePrefix(client.Network)
		if err != nil || network.Addr().Is4In6() {
			return fmt.Errorf("clients[%d]: network %q is not a valid CIDR range", i, client.Network)
		}
		if client.Secret == "" || client.Secret == config.Placeholder {
			return fmt.Errorf("clients[%d]: secret must be set", i)
		}
		network = network.Masked()
		if _, ok := c.secrets[network]; ok {
			return fmt.Errorf("clients[%d]: network %s is listed twice", i, network)
		}
		c.secrets[network] = []byte(client.Secret)
	}
	return nil
}
