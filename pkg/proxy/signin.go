package proxy

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/Canopy-EdTech/Filter/blockpage"
	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/elazarl/goproxy"
)

// maxReturnURL bounds the address carried through a sign-in; browsers and
// identity providers reject very long URLs.
const maxReturnURL = 2000

// signInServer answers requests for filter.InternalHost and turns away clients
// that have yet to sign in.
type signInServer struct {
	engine   *filter.Engine
	logger   *slog.Logger
	recorder Recorder // may be nil
}

// challenge is the answer to a request from a client that must sign in first:
// pages are redirected to the sign-in service, everything else is refused.
func (s *signInServer) challenge(req *http.Request) *http.Response {
	login := s.engine.LoginURL()
	if login == nil {
		return s.page(req, http.StatusForbidden, "Sign-in is not set up",
			"You need to sign in to open this, but no sign-in page has been configured. Please tell your administrator.", "")
	}
	if !isNavigation(req) {
		resp := goproxy.NewResponse(req, goproxy.ContentTypeText, http.StatusForbidden, "sign-in required")
		resp.Header.Set("Cache-Control", "no-store")
		addCORSHeaders(req, resp)
		return resp
	}

	target := req.URL.String()
	if req.Method != http.MethodGet || len(target) > maxReturnURL {
		target = (&url.URL{Scheme: req.URL.Scheme, Host: req.URL.Host, Path: "/"}).String()
	}
	to := *login
	query := to.Query()
	query.Set("service", filter.SignInService)
	query.Set("return", target)
	to.RawQuery = query.Encode()
	return redirect(req, to.String())
}

// serve handles a request to filter.InternalHost.
func (s *signInServer) serve(req *http.Request) *http.Response {
	if req.URL.Scheme != "https" { // codes must not cross the network in the clear
		return redirect(req, "https://"+filter.InternalHost+"/")
	}

	switch {
	case req.URL.Path == "/complete" && req.Method == http.MethodGet:
		username, err := s.engine.CompleteSignIn(req, req.URL.Query().Get("code"))
		if err != nil {
			if errors.Is(err, filter.ErrInvalidCode) {
				return s.page(req, http.StatusBadRequest, "Please try again", "This sign-in link has expired or was already used. Open any website to sign in again.", "")
			}
			s.logger.Error("Failed to complete a sign-in", "error", err)
			return s.page(req, http.StatusServiceUnavailable, "Sign-in is unavailable", "Please try again in a moment.", "")
		}
		s.logger.Info("Client signed in", "client", req.RemoteAddr, "username", username)
		if to, err := url.Parse(req.URL.Query().Get("return")); err == nil && to.Host != "" && (to.Scheme == "http" || to.Scheme == "https") {
			return redirect(req, to.String())
		}
		return redirect(req, "https://"+filter.InternalHost+"/")

	case req.URL.Path == unblockPath && req.Method == http.MethodPost && s.recorder != nil:
		return s.unblock(req)

	case req.URL.Path == "/sign-out" && req.Method == http.MethodPost:
		// Other sites must not be able to sign people out.
		if req.Header.Get("Origin") != "https://"+filter.InternalHost {
			return s.page(req, http.StatusForbidden, "Not signed out", "Please use the sign out button.", "")
		}
		if err := s.engine.SignOut(req); err != nil {
			s.logger.Error("Failed to sign a client out", "error", err)
			return s.page(req, http.StatusServiceUnavailable, "Not signed out", "Please try again in a moment.", "")
		}
		return redirect(req, "https://"+filter.InternalHost+"/")

	case req.URL.Path == "/" && req.Method == http.MethodGet:
		if name := s.engine.Client(req).Username; name != "" {
			return s.page(req, http.StatusOK, "You are signed in", "If you share this device, sign out when you are done.", name)
		}
		return s.page(req, http.StatusOK, "You are not signed in", "If this network needs you to sign in, you will be asked when you open a website.", "")
	}
	return s.page(req, http.StatusNotFound, "Page not found", "There is nothing at this address.", "")
}

// unblockPath is where the button on the block page leads.
const unblockPath = "/unblock"

// unblock passes a request from the block page on to staff. Knowing the ID,
// which can't be guessed, is all that is needed.
func (s *signInServer) unblock(req *http.Request) *http.Response {
	id := ""
	if body, err := io.ReadAll(io.LimitReader(req.Body, 1000)); err == nil {
		if form, err := url.ParseQuery(string(body)); err == nil {
			id = form.Get("id")
		}
	}
	switch err := s.recorder.RequestUnblock(req.Context(), id); {
	case err == nil:
		return s.page(req, http.StatusOK, "Request sent", "Staff will look at your request. Until they do, the page stays blocked. You can close this page.", "")
	case errors.Is(err, accesslog.ErrUnknownRequest):
		return s.page(req, http.StatusNotFound, "Request not sent", "This blocked page is too old. Open the website again, then ask from the new page.", "")
	case errors.Is(err, accesslog.ErrAnswered):
		return s.page(req, http.StatusOK, "Already answered", "Staff have already looked at this request. If the website is still blocked, please ask them about it.", "")
	case errors.Is(err, accesslog.ErrTooManyRequests):
		return s.page(req, http.StatusTooManyRequests, "Request not sent", "You already have many requests waiting. Please wait until staff have looked at them.", "")
	default:
		s.logger.Error("Failed to save an unblock request", "error", err)
		return s.page(req, http.StatusServiceUnavailable, "Request not sent", "Please try again in a moment.", "")
	}
}

func (s *signInServer) page(req *http.Request, status int, title, text, username string) *http.Response {
	var body bytes.Buffer
	if err := blockpage.MessagePage.Execute(&body, blockpage.Message{Title: title, Text: text, Username: username}); err != nil {
		s.logger.Error("Failed to render a page", "error", err)
	}
	resp := goproxy.NewResponse(req, "text/html; charset=utf-8", status, body.String())
	resp.Header.Set("Cache-Control", "no-store")
	// A request to unblock can come from a frame, such as a video in another
	// page. Only the page with a button must not be framed.
	ancestors := "*"
	if username != "" {
		ancestors = "'none'"
	}
	resp.Header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors "+ancestors+"; base-uri 'none'")
	return resp
}

func redirect(req *http.Request, to string) *http.Response {
	resp := goproxy.NewResponse(req, goproxy.ContentTypeText, http.StatusSeeOther, "")
	resp.Header.Set("Location", to)
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("Referrer-Policy", "no-referrer")
	return resp
}

// isNavigation reports whether a request opens a page in a tab. Browsers omit
// Sec-Fetch-* on plain HTTP, and old ones never send it.
func isNavigation(req *http.Request) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodPost {
		return false
	}
	if dest := req.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document"
	}
	return strings.Contains(strings.ToLower(req.Header.Get("Accept")), "text/html")
}
