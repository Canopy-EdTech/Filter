package accesslog

import (
	"net/url"
	"strings"
)

const redacted = "REDACTED"

// Query parameters whose values are credentials rather than browsing history.
var (
	secretNames = map[string]bool{
		"code": true, "key": true, "sig": true, "auth": true, "pwd": true,
		"sid": true, "otp": true, "ticket": true, "jwt": true, "pass": true,
	}
	secretParts = []string{"token", "password", "passwd", "secret", "session", "signature", "apikey", "api_key", "api-key", "credential"}
)

// RedactURL removes login details and the values of secret-looking query
// parameters. Everything else, including search terms, is kept as it was.
// Secrets in the path (as in some password reset links) can't be recognised.
func RedactURL(raw string) string {
	base, query, hasQuery := strings.Cut(raw, "?")

	if scheme, rest, ok := strings.Cut(base, "://"); ok {
		authority, path, hasPath := strings.Cut(rest, "/")
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			base = scheme + "://" + authority[at+1:]
			if hasPath {
				base += "/" + path
			}
		}
	}
	if !hasQuery {
		return base
	}

	params := strings.Split(query, "&")
	for i, param := range params {
		name, _, hasValue := strings.Cut(param, "=")
		if hasValue && isSecretName(name) {
			params[i] = name + "=" + redacted
		}
	}
	return base + "?" + strings.Join(params, "&")
}

func isSecretName(name string) bool {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	name = strings.ToLower(name)
	if secretNames[name] {
		return true
	}
	for _, part := range secretParts {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}
