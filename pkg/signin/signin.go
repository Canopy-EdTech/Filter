// Package signin is a small web service that signs people in with OpenID
// Connect. It never talks to the filter: it stores a one-time code in Postgres
// and sends the browser on to filter.SignInHost, where the filter exchanges
// the code for a session on the browser's real address.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	attemptLifetime = 10 * time.Minute // time to type a password
	codeLifetime    = time.Minute
	cookiePrefix    = "canopy_signin_"
	googleIssuer    = "https://accounts.google.com"
	requestTimeout  = 15 * time.Second
)

// CodeStore saves one-time sign-in codes.
type CodeStore interface {
	SaveCode(ctx context.Context, hash []byte, username string, lifetime time.Duration) error
}

// Service handles /login and /callback.
type Service struct {
	cfg      Config
	store    CodeStore
	logger   *slog.Logger
	provider *oidc.Provider
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// New contacts the identity provider and prepares the service.
func New(ctx context.Context, cfg Config, store CodeStore, logger *slog.Logger) (*Service, error) {
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("contact identity provider: %w", err)
	}
	return &Service{
		cfg:      cfg,
		store:    store,
		logger:   logger,
		provider: provider,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.PublicURL + "/callback",
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
	}, nil
}

// Handler returns the service's routes.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /callback", s.callback)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return mux
}

// attempt is kept in a cookie, tying the callback to the browser that began.
type attempt struct {
	State, Nonce, Verifier, Return string
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	a := attempt{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier()}
	if to, err := url.Parse(r.URL.Query().Get("return")); err == nil && to.Host != "" && (to.Scheme == "http" || to.Scheme == "https") {
		a.Return = to.String()
	}
	value, err := json.Marshal(a)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	// One cookie per attempt, so several tabs can sign in at once.
	cookie := s.cookie(a.State, base64.RawURLEncoding.EncodeToString(value), int(attemptLifetime.Seconds()))
	http.SetCookie(w, cookie)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.oauth.AuthCodeURL(a.State,
		oidc.Nonce(a.Nonce),
		oauth2.S256ChallengeOption(a.Verifier),
		// On shared devices, never silently reuse the last person's account.
		oauth2.SetAuthURLParam("prompt", "select_account"),
	), http.StatusSeeOther)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	query := r.URL.Query()

	a, ok := readAttempt(r, query.Get("state"))
	if !ok {
		s.fail(w, http.StatusBadRequest, "This sign-in has expired. Open any website to try again.")
		return
	}
	http.SetCookie(w, s.cookie(a.State, "", -1))
	if reason := query.Get("error"); reason != "" {
		s.logger.Warn("Identity provider refused a sign-in", "error", reason, "description", query.Get("error_description"))
		s.fail(w, http.StatusForbidden, "The sign-in was cancelled or refused.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	username, err := s.identify(ctx, query.Get("code"), a)
	if err != nil {
		s.logger.Warn("Sign-in rejected", "error", err)
		s.fail(w, http.StatusForbidden, "You could not be signed in. Make sure you are using your school account.")
		return
	}

	code := rand.Text()
	if err := s.store.SaveCode(ctx, filter.HashSignInCode(code), username, codeLifetime); err != nil {
		s.logger.Error("Failed to save a sign-in", "error", err)
		s.fail(w, http.StatusServiceUnavailable, "Sign-in is unavailable. Please try again in a moment.")
		return
	}
	s.logger.Info("Signed in", "username", username)
	complete := url.URL{Scheme: "https", Host: filter.SignInHost, Path: "/complete",
		RawQuery: url.Values{"code": {code}, "return": {a.Return}}.Encode()}
	http.Redirect(w, r, complete.String(), http.StatusSeeOther)
}

func readAttempt(r *http.Request, state string) (attempt, bool) {
	var a attempt
	if state == "" {
		return a, false
	}
	cookie, err := r.Cookie(cookiePrefix + state)
	if err != nil {
		return a, false
	}
	value, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || json.Unmarshal(value, &a) != nil {
		return a, false
	}
	return a, subtle.ConstantTimeCompare([]byte(a.State), []byte(state)) == 1
}

func (s *Service) cookie(state, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: cookiePrefix + state, Value: value, Path: "/callback", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(s.cfg.PublicURL, "https://"),
	}
}

// identify exchanges the provider's code and returns the verified username.
func (s *Service) identify(ctx context.Context, code string, a attempt) (string, error) {
	token, err := s.oauth.Exchange(ctx, code, oauth2.VerifierOption(a.Verifier))
	if err != nil {
		return "", fmt.Errorf("exchange code: %w", err)
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("identity provider returned no ID token")
	}
	idToken, err := s.verifier.Verify(ctx, raw)
	if err != nil {
		return "", fmt.Errorf("verify ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(a.Nonce)) != 1 {
		return "", errors.New("ID token belongs to another sign-in")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return "", fmt.Errorf("read claims: %w", err)
	}

	// Many providers, Nextcloud among them, only put the user's details in
	// the UserInfo response.
	if _, ok := claims[s.cfg.UsernameClaim]; !ok {
		info, err := s.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return "", fmt.Errorf("claim %q is not in the ID token, and fetching user info failed: %w", s.cfg.UsernameClaim, err)
		}
		if info.Subject != idToken.Subject {
			return "", errors.New("user info belongs to another user")
		}
		var extra map[string]any
		if err := info.Claims(&extra); err != nil {
			return "", fmt.Errorf("read user info: %w", err)
		}
		for name, value := range extra {
			if _, ok := claims[name]; !ok { // the signed token takes precedence
				claims[name] = value
			}
		}
	}
	return s.username(claims)
}

// username checks that the claims describe a school account.
func (s *Service) username(claims map[string]any) (string, error) {
	name, _ := claims[s.cfg.UsernameClaim].(string)
	name = strings.ToLower(strings.TrimSpace(name))
	at := strings.LastIndex(name, "@")
	if at <= 0 || strings.ContainsAny(name, "\x00\r\n") {
		return "", fmt.Errorf("claim %q is not an email address", s.cfg.UsernameClaim)
	}
	if !slices.Contains(s.cfg.AllowedDomains, name[at+1:]) {
		return "", fmt.Errorf("domain %q is not allowed", name[at+1:])
	}
	// Some providers send this as a string, and Microsoft omits it.
	if verified, present := claims["email_verified"]; present && verified != true && verified != "true" {
		return "", errors.New("email address is not verified")
	}
	if s.cfg.Issuer == googleIssuer {
		// Personal Google accounts can use any address; only hd proves that
		// the school manages this one.
		if hd, _ := claims["hd"].(string); !slices.Contains(s.cfg.AllowedDomains, strings.ToLower(hd)) {
			return "", errors.New("not a Google Workspace account of an allowed domain")
		}
	}
	return name, nil
}

func (s *Service) fail(w http.ResponseWriter, status int, message string) {
	http.Error(w, message, status)
}

// Postgres is the CodeStore used in production.
type Postgres struct{ DB *sql.DB }

// SaveCode stores a code and clears out expired ones.
func (p Postgres) SaveCode(ctx context.Context, hash []byte, username string, lifetime time.Duration) error {
	if _, err := p.DB.ExecContext(ctx, `DELETE FROM sign_in_codes WHERE expires_at < now()`); err != nil {
		return err
	}
	_, err := p.DB.ExecContext(ctx, `INSERT INTO sign_in_codes (code_hash, username, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))`,
		hash, username, lifetime.Seconds())
	return err
}
