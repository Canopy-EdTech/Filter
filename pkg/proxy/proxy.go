package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Canopy-EdTech/Filter/blockpage"
	"github.com/Canopy-EdTech/Filter/pkg/accesslog"
	"github.com/Canopy-EdTech/Filter/pkg/filter"
	"github.com/Canopy-EdTech/Filter/pkg/youtube"
	"github.com/elazarl/goproxy"
)

func NewServer(addr string, blockingEngine *filter.Engine, logger *slog.Logger, mitmConnect *goproxy.ConnectAction, blockPagePath string, recorder Recorder) (*http.Server, error) {
	p := goproxy.NewProxyHttpServer()
	blockPage, err := blockpage.Load(blockPagePath)
	if err != nil {
		return nil, fmt.Errorf("failed to load block page template: %w", err)
	}

	record := func(entry accesslog.Entry) {
		if recorder != nil {
			recorder.Record(entry)
		}
	}
	videos := newYouTubeFilter(blockingEngine, p)
	// reportBlock returns the reason with the ID the block is recorded under.
	reportBlock := func(req *http.Request, reason filter.BlockReason) filter.BlockReason {
		logBlock(logger, req.URL.Hostname(), reason)
		if isPreflight(req) {
			return reason // the real request, which follows, is recorded instead
		}
		if reason.YouTube.ID == "" {
			reason.YouTube = videos.shownBy(req)
		}
		if recorder == nil {
			return reason
		}
		reason.RequestID = accesslog.NewRequestID()
		entry := newEntry(blockingEngine, req, accesslog.Block)
		entry.Status = http.StatusForbidden
		entry.Reason = reason.AdminReason
		entry.RequestID = reason.RequestID
		if reason.YouTube.ID != "" {
			describeYouTube(&entry, reason.YouTube)
		}
		record(entry)
		return reason
	}

	signIn := &signInServer{engine: blockingEngine, logger: logger, recorder: recorder}
	if logger == nil {
		signIn.logger = slog.New(slog.DiscardHandler)
	}

	safeSearch := safeSearchTransport()

	// 1. HTTP/HTTPS Request Interception
	p.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		// Prevent client browsers from using Encrypted Client Hello (ECH) or HTTP/2 framing bypasses
		req.Header.Del("Accept-Encoding") // Forces plain text or simple gzip encoding
		// permessage-deflate would make WebSocket payloads uninspectable.
		req.Header.Del("Sec-WebSocket-Extensions")

		if filter.IsInternalHost(req.URL.Host) {
			ctx.UserData = uninspected{}
			if item := youTubeItemAsked(req); item.ID != "" {
				page := youTubePage(req, item)
				if reason, ok := videos.explain(page, item); ok {
					return req, renderBlockResponse(page, blockPage, reportBlock(page, reason))
				}
				return req, redirect(req, page.URL.String())
			}
			return req, signIn.serve(req)
		}
		if blockingEngine.IsLoginServer(req.URL) {
			ctx.UserData = uninspected{}
			return req, nil
		}

		decision, blockReason := blockingEngine.DecideWithReason(req)
		// Accepted sites work without a sign-in, as they do over HTTPS; the
		// identity provider's own pages depend on that.
		client := blockingEngine.Client(req)
		// Blocked sites ask for a sign-in too: the person's own group may allow
		// the site, and if not, the block is recorded under their name. Without
		// a login page nobody can sign in, so the block is all there is to show.
		if client.SignInRequired && (decision == filter.Inspect || decision == filter.Block && blockingEngine.LoginURL() != nil) {
			ctx.UserData = uninspected{}
			return req, signIn.challenge(req)
		}
		if decision == filter.AcceptSignedIn {
			if client.Username == "" {
				ctx.UserData = uninspected{}
				return req, signIn.challenge(req)
			}
			if req.URL.Scheme == "https" {
				// The browser is still using the connection on which it was
				// asked to sign in. Treat it like the tunnel that a new
				// connection would get.
				record(newEntry(blockingEngine, tunnelRequest(req), accesslog.Tunnel))
				ctx.UserData = uninspected{}
				return req, nil
			}
		}
		if decision != filter.Block {
			decision, blockReason = blockingEngine.CheckWithReason(req)
		}
		if decision != filter.Block {
			decision, blockReason = inspectRequestBody(req, blockingEngine)
		}
		if decision != filter.Block {
			applySafety(req, ctx, client, safeSearch)
			call, answer := videos.request(req)
			if answer != nil {
				ctx.UserData = uninspected{}
				return req, answer
			}
			if call != nil {
				ctx.UserData = call
			}
			return req, nil
		}

		blockReason = reportBlock(req, blockReason)
		ctx.UserData = uninspected{}
		return req, renderBlockResponse(req, blockPage, blockReason)
	})

	// 2. Response Body/Keyword Interception
	p.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil || resp.Body == nil {
			return resp
		}
		if _, skip := ctx.UserData.(uninspected); skip {
			return resp
		}

		// Finite responses are recorded once scanned, as a visit or a block.
		// Everything else is recorded as it starts.
		recordVisit := func() {
			if kind, ok := pageVisit(ctx.Req, resp); ok {
				entry := newEntry(blockingEngine, ctx.Req, kind)
				entry.Status = resp.StatusCode
				record(entry)
			}
		}

		// Streaming and WebSocket filters block mid-body, after the response
		// has started, so they report the block through this callback.
		onBlock := func(reason filter.BlockReason) {
			if resp.Request != nil {
				reportBlock(resp.Request, reason)
			}
		}

		if resp.StatusCode == http.StatusSwitchingProtocols ||
			strings.EqualFold(resp.Header.Get("Connection"), "upgrade") ||
			strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
			// goproxy hijacks after this hook. Wrapping the upstream body lets us
			// inspect server-to-client text frames without breaking the upgrade.
			if readWriter, ok := resp.Body.(io.ReadWriter); ok {
				resp.Body = &webSocketFilter{
					ReadWriter: readWriter,
					close:      resp.Body.Close,
					engine:     blockingEngine,
					resp:       resp,
					onBlock:    onBlock,
				}
			}
			return resp
		}

		// YouTube, for groups with rules about it.
		if call, ok := ctx.UserData.(*youTubeCall); ok {
			shown, chosen := videos.response(resp, call)
			for _, block := range shown {
				reason := blockReason(block)
				if call.page {
					resp.Body.Close()
					return renderBlockResponse(ctx.Req, blockPage, reportBlock(ctx.Req, reason))
				}
				if !call.preview {
					reportBlock(ctx.Req, reason)
				}
			}
			if chosen {
				// Someone looked at this and accepted it, so words on its page
				// don't block it.
				recordVisit()
				return resp
			}
		}

		// FIX 2: Only inspect text/HTML content (skips media, binaries, fonts)
		contentType := resp.Header.Get("Content-Type")
		if !isTextContentType(contentType) {
			recordVisit()
			return resp
		}

		if isStreamingResponse(resp) {
			recordVisit()
			resp.Body = &streamingFilter{reader: resp.Body, engine: blockingEngine, resp: resp, onBlock: onBlock}
			return resp
		}

		// Read raw body bytes for finite responses so a blocked response can be
		// replaced with the normal local block page.
		rawBody, err := io.ReadAll(resp.Body)
		if err != nil {
			return resp
		}
		resp.Body.Close()

		// FIX 3: Decompress Gzip/Deflate for keyword scanning
		decompressedBody := decompressBody(resp.Header.Get("Content-Encoding"), rawBody)

		decision, blockReason := checkVariants(decompressedBody, func(b []byte) (filter.Decision, filter.BlockReason) {
			return blockingEngine.CheckResponseWithReason(resp, b)
		})
		if decision == filter.Block && resp.Request != nil {
			blockReason = reportBlock(resp.Request, blockReason)

			// Render a clean local 403 response
			blocked := renderBlockResponse(resp.Request, blockPage, blockReason)

			// Extract custom HTML body
			blockedBody, _ := io.ReadAll(blocked.Body)
			blocked.Body.Close()

			// Overwrite remote server response with 403 Forbidden, keeping the
			// upstream CORS headers so cross-origin fetches (e.g. AI chat apps)
			// still receive the 403 instead of failing with a CORS error.
			corsHeaders := resp.Header.Clone()
			resp.StatusCode = blocked.StatusCode
			resp.Status = blocked.Status
			resp.Header = blocked.Header.Clone()
			for name, values := range corsHeaders {
				if strings.HasPrefix(http.CanonicalHeaderKey(name), "Access-Control-") || http.CanonicalHeaderKey(name) == "Vary" {
					resp.Header[name] = values
				}
			}
			resp.Header.Set("Content-Type", "text/html; charset=utf-8")
			resp.Header.Del("Content-Encoding") // Clear compression headers since we're serving plain HTML

			rawBody = blockedBody
		} else {
			recordVisit()
		}

		// Re-assign body buffer for downstream delivery
		resp.Body = io.NopCloser(bytes.NewReader(rawBody))
		resp.ContentLength = int64(len(rawBody))
		resp.Header.Set("Content-Length", strconv.Itoa(len(rawBody)))
		return resp
	})

	// 3. CONNECT / TLS Handshake Handling
	p.OnRequest().HandleConnectFunc(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		req, err := http.NewRequest(http.MethodConnect, "https://"+host, nil)
		if err != nil {
			return &goproxy.ConnectAction{Action: goproxy.ConnectReject}, host
		}
		// The client address decides the group; without it an accept rule for
		// the default group would open an unfiltered tunnel for everyone.
		req.RemoteAddr = ctx.Req.RemoteAddr

		if filter.IsInternalHost(host) {
			return mitmConnect, host // answered by the proxy itself
		}
		if blockingEngine.IsLoginServer(req.URL) {
			return &goproxy.ConnectAction{Action: goproxy.ConnectAccept}, host
		}

		decision, blockReason := blockingEngine.DecideWithReason(req)
		if decision == filter.AcceptSignedIn && blockingEngine.Client(req).Username != "" {
			decision = filter.Accept
		} // otherwise the request inside is answered with a sign-in
		switch decision {
		case filter.Block:
			// Recorded when the request inside the tunnel is blocked.
			logBlock(logger, host, blockReason)
			// Return MITM so goproxy can complete the TLS handshake and serve
			// your 403 HTML block page inside OnRequest/OnResponse.
			return mitmConnect, host

		case filter.Accept:
			if logger != nil {
				logger.Info("Allowed CONNECT without decryption", "host", host)
			}
			record(newEntry(blockingEngine, req, accesslog.Tunnel))
			return &goproxy.ConnectAction{Action: goproxy.ConnectAccept}, host

		default:
			return mitmConnect, host
		}
	})

	return &http.Server{
		Addr:    addr,
		Handler: p,
	}, nil
}

// tunnelRequest reduces req to what is known about a tunnel: client and host.
func tunnelRequest(req *http.Request) *http.Request {
	return &http.Request{Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: req.URL.Host}, Host: req.URL.Host, RemoteAddr: req.RemoteAddr, Header: http.Header{}}
}

// uninspected marks a request whose response is neither scanned nor recorded:
// the proxy's own pages (blocks are already reported), the sign-in service, and
// sites accepted for people who signed in.
type uninspected struct{}

// maxRequestBodyInspect caps how much of a request payload is buffered for
// keyword scanning. Larger bodies are forwarded without inspection.
const maxRequestBodyInspect = 10 << 20

// inspectRequestBody scans a text-like request payload for blocked keywords.
// The body is always restored so the request can still be forwarded.
func inspectRequestBody(req *http.Request, engine requestBodyChecker) (filter.Decision, filter.BlockReason) {
	if req.Body == nil || req.Body == http.NoBody || req.Method == http.MethodConnect ||
		!isInspectableRequestType(req.Header.Get("Content-Type")) {
		return filter.Accept, filter.BlockReason{}
	}

	buffered, err := io.ReadAll(io.LimitReader(req.Body, maxRequestBodyInspect+1))
	// Put back what was read plus anything unread, whatever happens next.
	req.Body = readCloser{
		Reader: io.MultiReader(bytes.NewReader(buffered), req.Body),
		Closer: req.Body,
	}
	if err != nil || len(buffered) > maxRequestBodyInspect {
		return filter.Accept, filter.BlockReason{}
	}

	body := decompressBody(req.Header.Get("Content-Encoding"), buffered)
	if strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "application/x-www-form-urlencoded") {
		// Browsers encode spaces as '+' / %20, so match against the decoded form.
		if decoded, err := url.QueryUnescape(string(body)); err == nil {
			body = []byte(decoded)
		}
	}
	return checkVariants(body, func(b []byte) (filter.Decision, filter.BlockReason) {
		return engine.CheckRequestBodyWithReason(req, b)
	})
}

// requestBodyChecker is the part of filter.Engine request inspection needs.
type requestBodyChecker interface {
	CheckRequestBodyWithReason(req *http.Request, body []byte) (filter.Decision, filter.BlockReason)
}

type readCloser struct {
	io.Reader
	io.Closer
}

func isInspectableRequestType(contentType string) bool {
	contentType = strings.ToLower(contentType)
	return contentType == "" ||
		isTextContentType(contentType) ||
		strings.HasPrefix(contentType, "application/x-www-form-urlencoded") ||
		strings.HasPrefix(contentType, "multipart/form-data")
}

// Helper: Decompresses Gzip and Deflate encoded streams for inspection
func decompressBody(encoding string, body []byte) []byte {
	switch strings.ToLower(encoding) {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		defer r.Close()
		decompressed, err := io.ReadAll(r)
		if err != nil {
			return body
		}
		return decompressed

	case "deflate":
		r := flate.NewReader(bytes.NewReader(body))
		defer r.Close()
		decompressed, err := io.ReadAll(r)
		if err != nil {
			return body
		}
		return decompressed

	default:
		return body
	}
}

func isStreamingResponse(resp *http.Response) bool {
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(contentType, "text/event-stream") {
		return true
	}
	// HTML documents are buffered even when chunked: once the streaming filter
	// has started sending a 200, a keyword hit can only truncate the page
	// (blank screen), whereas buffering lets us swap in the block page.
	if strings.HasPrefix(contentType, "text/html") {
		return false
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Transfer-Encoding")), "chunked") ||
		resp.ContentLength < 0
}

func isTextContentType(contentType string) bool {
	contentType = strings.ToLower(contentType)
	return strings.HasPrefix(contentType, "text/") ||
		strings.Contains(contentType, "javascript") ||
		strings.Contains(contentType, "json") ||
		strings.Contains(contentType, "xml") ||
		strings.Contains(contentType, "graphql")
}

// streamTailSize is how many trailing bytes of each chunk are held back and
// prepended to the next read, so a keyword match straddling a chunk
// boundary still gets caught. Keyword patterns are DB-driven and vary in
// length, so this is a generous fixed upper bound rather than a per-phrase
// value.
const streamTailSize = 256

// keywordMatcher is the part of filter.Engine the streaming filter needs.
type keywordMatcher interface {
	KeywordMatch(resp *http.Response, data []byte) (loc []int, found bool)
}

type streamingFilter struct {
	reader  io.ReadCloser
	engine  keywordMatcher
	resp    *http.Response
	tail    []byte
	pending []byte
	blocked bool
	readErr error
	onBlock func(filter.BlockReason)
}

func (f *streamingFilter) Read(p []byte) (int, error) {
	for {
		if len(f.pending) > 0 {
			n := copy(p, f.pending)
			f.pending = f.pending[n:]
			return n, nil
		}
		if f.blocked {
			return 0, io.EOF
		}
		if f.readErr != nil {
			return 0, f.readErr
		}

		buffer := make([]byte, 32*1024)
		n, err := f.reader.Read(buffer)
		if n > 0 {
			data := append(append([]byte{}, f.tail...), buffer[:n]...)
			if loc, found := f.engine.KeywordMatch(f.resp, data); found {
				f.pending = append(f.pending, data[:loc[0]]...)
				f.blocked = true
				if f.onBlock != nil {
					f.onBlock(filter.KeywordBlockReason(data, loc))
				}
				continue
			}

			keep := streamTailSize
			if len(data) > keep {
				f.pending = append(f.pending, data[:len(data)-keep]...)
				f.tail = append(f.tail[:0], data[len(data)-keep:]...)
			} else {
				f.tail = append(f.tail[:0], data...)
			}
		}
		if err != nil {
			// The held-back tail was already scanned; release it on a clean EOF
			// even when EOF arrives on a separate, empty read.
			if err == io.EOF {
				f.pending = append(f.pending, f.tail...)
				f.tail = nil
			}
			f.readErr = err
		}
	}
}

func (f *streamingFilter) Close() error { return f.reader.Close() }

// webSocketChecker is the part of filter.Engine WebSocket inspection needs.
type webSocketChecker interface {
	CheckResponseWithReason(resp *http.Response, body []byte) (filter.Decision, filter.BlockReason)
	CheckRequestBodyWithReason(req *http.Request, body []byte) (filter.Decision, filter.BlockReason)
}

// webSocketFilter inspects text messages in both directions. Read sees
// server-to-client frames; Write sees client-to-server frames (goproxy copies
// the client connection into the wrapped upstream body).
type webSocketFilter struct {
	io.ReadWriter
	close       func() error
	engine      webSocketChecker
	resp        *http.Response
	pending     []byte
	blocked     bool
	fragmented  bool
	textPayload []byte
	textFrames  []byte
	onBlock     func(filter.BlockReason)

	// Client-to-server state, touched only by Write.
	outBuf     []byte
	outKind    byte // opcode of the fragmented data message in progress, 0 if none
	outPayload []byte
	outFrames  []byte
	outBlocked bool
}

func (f *webSocketFilter) Read(p []byte) (int, error) {
	if len(f.pending) > 0 {
		n := copy(p, f.pending)
		f.pending = f.pending[n:]
		return n, nil
	}
	if f.blocked {
		return 0, io.EOF
	}

	header := make([]byte, 2)
	if _, err := io.ReadFull(f.ReadWriter, header); err != nil {
		return 0, err
	}
	frameLength := int64(header[1] & 0x7f)
	if frameLength == 126 {
		extended := make([]byte, 2)
		if _, err := io.ReadFull(f.ReadWriter, extended); err != nil {
			return 0, err
		}
		frameLength = int64(binary.BigEndian.Uint16(extended))
	} else if frameLength == 127 {
		extended := make([]byte, 8)
		if _, err := io.ReadFull(f.ReadWriter, extended); err != nil {
			return 0, err
		}
		frameLength = int64(binary.BigEndian.Uint64(extended))
	}
	if frameLength > 16*1024*1024 {
		return 0, fmt.Errorf("websocket frame exceeds inspection limit")
	}
	mask := header[1]&0x80 != 0
	maskKey := make([]byte, 0, 4)
	if mask {
		maskKey = make([]byte, 4)
		if _, err := io.ReadFull(f.ReadWriter, maskKey); err != nil {
			return 0, err
		}
	}
	payload := make([]byte, frameLength)
	if _, err := io.ReadFull(f.ReadWriter, payload); err != nil {
		return 0, err
	}
	if mask {
		for index := range payload {
			payload[index] ^= maskKey[index%4]
		}
	}

	frame := append([]byte{}, header...)
	if frameLength >= 126 && frameLength <= 65535 {
		extended := make([]byte, 2)
		binary.BigEndian.PutUint16(extended, uint16(frameLength))
		frame = append(frame, extended...)
	}
	if frameLength > 65535 {
		extended := make([]byte, 8)
		binary.BigEndian.PutUint64(extended, uint64(frameLength))
		frame = append(frame, extended...)
	}
	frame = append(frame, maskKey...)
	frame = append(frame, payload...)
	opcode := header[0] & 0x0f
	fin := header[0]&0x80 != 0
	if opcode == 1 && !fin {
		f.fragmented = true
		f.textPayload = append(f.textPayload[:0], payload...)
		f.textFrames = append(f.textFrames[:0], frame...)
		return f.Read(p)
	}
	if opcode == 0 && f.fragmented {
		f.textPayload = append(f.textPayload, payload...)
		f.textFrames = append(f.textFrames, frame...)
		if !fin {
			return f.Read(p)
		}
		decision, reason := f.checkIncoming(f.textPayload)
		if decision == filter.Block {
			f.blocked = true
			f.reportBlock(reason)
			return 0, io.EOF
		}
		// Release every buffered fragment, not just this last frame.
		f.pending = append(f.pending[:0], f.textFrames...)
		f.fragmented = false
		f.textPayload = nil
		f.textFrames = nil
		n := copy(p, f.pending)
		f.pending = f.pending[n:]
		return n, nil
	} else if opcode == 1 {
		decision, reason := f.checkIncoming(payload)
		if decision == filter.Block {
			f.blocked = true
			f.reportBlock(reason)
			return 0, io.EOF
		}
	}
	f.pending = frame
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

func (f *webSocketFilter) checkIncoming(payload []byte) (filter.Decision, filter.BlockReason) {
	return checkVariants(payload, func(b []byte) (filter.Decision, filter.BlockReason) {
		return f.engine.CheckResponseWithReason(f.resp, b)
	})
}

func (f *webSocketFilter) reportBlock(reason filter.BlockReason) {
	if f.onBlock != nil {
		f.onBlock(reason)
	}
}

func (f *webSocketFilter) Close() error { return f.close() }

func renderBlockResponse(req *http.Request, blockPage *template.Template, reason filter.BlockReason) *http.Response {
	if isPreflight(req) {
		return preflightResponse(req)
	}

	resp := renderBlockPage(req, blockPage, reason)
	addCORSHeaders(req, resp)
	return resp
}

func renderBlockPage(req *http.Request, blockPage *template.Template, reason filter.BlockReason) *http.Response {
	var body bytes.Buffer
	data := struct {
		Host, Reason, RequestID, UnblockURL string
		Title, Channel                      string // of a YouTube video, or just the title for a channel
	}{
		Host:       req.URL.Hostname(),
		Reason:     reason.Reason,
		RequestID:  reason.RequestID,
		UnblockURL: "https://" + filter.InternalHost + unblockPath,
		Title:      reason.YouTube.Title,
	}
	if youtube.IsVideoID(reason.YouTube.ID) {
		data.Channel = reason.YouTube.ChannelName
	}

	if err := blockPage.Execute(&body, data); err != nil {
		return goproxy.NewResponse(req, goproxy.ContentTypeText, http.StatusForbidden, "request blocked by policy")
	}
	return goproxy.NewResponse(req, goproxy.ContentTypeHtml, http.StatusForbidden, body.String())
}

func logBlock(logger *slog.Logger, host string, reason filter.BlockReason) {
	if logger != nil {
		logger.Info("Blocked request", "host", host, "admin_reason", reason.AdminReason)
	}
}
