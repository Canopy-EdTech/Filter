package signin

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/Canopy-EdTech/Filter/pkg/config"
)

// Config is the content of signin.json.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	// PublicURL is how browsers reach this service, without a path.
	PublicURL string `json:"public_url"`
	// TLSCertPath and TLSKeyPath are optional: leave them empty behind a
	// reverse proxy that handles HTTPS.
	TLSCertPath string `json:"tls_cert_path"`
	TLSKeyPath  string `json:"tls_key_path"`
	DatabaseURL string `json:"database_url"`
	LogLevel    string `json:"log_level"`

	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// UsernameClaim is the ID token claim holding the user's email address.
	UsernameClaim string `json:"username_claim"`
	// AllowedDomains are the email domains that may sign in. Without this,
	// anyone with a personal Google account could.
	AllowedDomains []string `json:"allowed_domains"`
}

// LoadConfig reads and validates the config file at path.
func LoadConfig(path string) (Config, error) {
	cfg := Config{ListenAddr: ":8443", LogLevel: "info", UsernameClaim: "email"}
	if err := config.Decode(path, &cfg); err != nil {
		return cfg, err
	}
	if err := cfg.validate(); err != nil {
		return cfg, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) validate() error {
	for name, value := range map[string]string{
		"listen_addr": c.ListenAddr, "database_url": c.DatabaseURL, "client_id": c.ClientID,
		"client_secret": c.ClientSecret, "username_claim": c.UsernameClaim,
	} {
		if value == "" || value == config.Placeholder {
			return fmt.Errorf("%s must be set", name)
		}
	}
	public, err := secureURL("public_url", c.PublicURL)
	if err != nil {
		return err
	}
	if strings.Trim(public.Path, "/") != "" || public.RawQuery != "" {
		return errors.New("public_url must not have a path")
	}
	c.PublicURL = public.Scheme + "://" + public.Host
	if _, err := secureURL("issuer", c.Issuer); err != nil {
		return err
	}
	if (c.TLSCertPath == "") != (c.TLSKeyPath == "") {
		return errors.New("tls_cert_path and tls_key_path must be set together")
	}
	if len(c.AllowedDomains) == 0 {
		return errors.New("allowed_domains must list your school's email domains")
	}
	for i, domain := range c.AllowedDomains {
		domain = strings.ToLower(strings.TrimSpace(domain))
		if domain == "" || strings.ContainsAny(domain, "@*/ ") {
			return fmt.Errorf("allowed_domains: %q is not a domain", c.AllowedDomains[i])
		}
		c.AllowedDomains[i] = domain
	}
	return nil
}

// secureURL requires HTTPS, except on this machine for development.
func secureURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%s must be a full URL", name)
	}
	ip := net.ParseIP(u.Hostname())
	local := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return nil, fmt.Errorf("%s must use https", name)
	}
	return u, nil
}
