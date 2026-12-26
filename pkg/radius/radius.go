// Package radius listens for RADIUS accounting messages, in which a school's
// Wi-Fi reports who connected with which address, and stores them as client
// sessions in Postgres. It takes no part in logins and never sees passwords.
package radius

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc6911"
)

const storeTimeout = 5 * time.Second

// Store applies what accounting messages say about sessions. at is when the
// event happened, as an age, because messages can be delayed or resent.
type Store interface {
	// Active records that a session uses exactly these addresses. An empty
	// username means the person is unknown.
	Active(ctx context.Context, sessionID, username string, addrs []netip.Addr, age, timeout time.Duration) error
	// Ended removes a session.
	Ended(ctx context.Context, sessionID string) error
	// EndedAll removes every session whose id starts with prefix.
	EndedAll(ctx context.Context, prefix string) error
}

// Server is a RADIUS accounting server.
type Server struct {
	cfg    Config
	store  Store
	logger *slog.Logger
	server radius.PacketServer

	mu     sync.Mutex
	warned map[string]bool
}

// New returns a server for a config returned by LoadConfig.
func New(cfg Config, store Store, logger *slog.Logger) *Server {
	s := &Server{cfg: cfg, store: store, logger: logger, warned: make(map[string]bool)}
	s.server = radius.PacketServer{
		SecretSource: s,
		Handler:      s,
		ErrorLog:     slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	return s
}

// Serve handles messages arriving on conn until Shutdown.
func (s *Server) Serve(conn net.PacketConn) error {
	if err := s.server.Serve(conn); err != radius.ErrServerShutdown {
		return err
	}
	return nil
}

// Shutdown stops the server and waits for messages being handled.
func (s *Server) Shutdown(ctx context.Context) error { return s.server.Shutdown(ctx) }

// RADIUSSecret returns the shared secret for a sender. Messages from unknown
// senders, or signed with the wrong secret, are dropped.
func (s *Server) RADIUSSecret(_ context.Context, remote net.Addr) ([]byte, error) {
	sender, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return nil, err
	}
	addr := sender.Addr().Unmap().WithZone("")
	var secret []byte
	bits := -1
	for network, candidate := range s.cfg.secrets {
		if network.Bits() > bits && network.Contains(addr) {
			secret, bits = candidate, network.Bits()
		}
	}
	if secret == nil {
		return nil, fmt.Errorf("%s is not a configured client", addr)
	}
	return secret, nil
}

// ServeRADIUS handles one authenticated message. No answer is sent if it could
// not be stored, so that the sender tries again.
func (s *Server) ServeRADIUS(w radius.ResponseWriter, r *radius.Request) {
	if r.Code != radius.CodeAccountingRequest {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	if err := s.handle(ctx, r); err != nil {
		s.logger.Error("Failed to store an accounting message", "sender", r.RemoteAddr.String(), "error", err)
		return
	}
	if err := w.Write(r.Response(radius.CodeAccountingResponse)); err != nil {
		s.logger.Warn("Failed to answer an accounting message", "error", err)
	}
}

func (s *Server) handle(ctx context.Context, r *radius.Request) error {
	device := deviceID(r)
	status := rfc2866.AcctStatusType_Get(r.Packet)
	if status == rfc2866.AcctStatusType_Value_AccountingOn || status == rfc2866.AcctStatusType_Value_AccountingOff {
		s.logger.Info("Access point restarted; ending its sessions", "device", device)
		return s.store.EndedAll(ctx, device)
	}

	accounting := rfc2866.AcctSessionID_Get(r.Packet)
	if len(accounting) == 0 {
		s.warnOnce(device, "Accounting messages have no session id and are ignored")
		return nil
	}
	sessionID := device + strconv.QuoteToASCII(string(accounting))

	switch status {
	case rfc2866.AcctStatusType_Value_Stop:
		return s.store.Ended(ctx, sessionID)
	case rfc2866.AcctStatusType_Value_Start, rfc2866.AcctStatusType_Value_InterimUpdate:
	default:
		return nil
	}

	addrs := addresses(r.Packet)
	if len(addrs) == 0 {
		// Normal for Start, which is often sent before the device has one.
		if status == rfc2866.AcctStatusType_Value_InterimUpdate {
			s.warnOnce(device, "Accounting updates have no client address, so people can't be identified; enable Framed-IP-Address on the network")
		}
		return nil
	}
	username := personName(r.Packet)
	if username == "" {
		s.warnOnce(device, "Some accounting messages do not name a person (anonymous or device login)")
	}
	age := time.Duration(rfc2866.AcctDelayTime_Get(r.Packet)) * time.Second
	return s.store.Active(ctx, sessionID, username, addrs, age, s.cfg.timeout)
}

// deviceID identifies the access point or controller that a message is about,
// which can differ from the sender if messages are relayed. Values are quoted
// so that no two devices' ids can run together.
func deviceID(r *radius.Request) string {
	sender := ""
	if addr, err := netip.ParseAddrPort(r.RemoteAddr.String()); err == nil {
		sender = addr.Addr().Unmap().String()
	}
	nasIP := ""
	if ip := rfc2865.NASIPAddress_Get(r.Packet); ip != nil {
		nasIP = ip.String()
	}
	return strconv.Quote(sender) + strconv.Quote(nasIP) + strconv.QuoteToASCII(rfc2865.NASIdentifier_GetString(r.Packet))
}

func addresses(p *radius.Packet) []netip.Addr {
	var addrs []netip.Addr
	v4, _ := rfc2865.FramedIPAddress_Gets(p)
	v6, _ := rfc6911.FramedIPv6Address_Gets(p)
	for _, ip := range append(v4, v6...) {
		addr, ok := netip.AddrFromSlice(ip)
		addr = addr.Unmap()
		// 255.255.255.255 and .254 are RADIUS for "address chosen elsewhere".
		if !ok || !addr.IsGlobalUnicast() || (addr.Is4() && addr.As4()[0] == 255) {
			continue
		}
		addrs = append(addrs, addr)
	}
	return addrs
}

// personName returns the username in lower case, or "" if the login does not
// name a person: an anonymous outer identity, a computer account, or a device
// admitted by its MAC address.
func personName(p *radius.Packet) string {
	name := strings.ToLower(strings.TrimSpace(rfc2865.UserName_GetString(p)))
	if !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return ""
	}
	account, _, _ := strings.Cut(name, "@")
	if account == "" || account == "anonymous" || strings.HasPrefix(name, "host/") || strings.HasSuffix(account, "$") {
		return ""
	}
	if mac := hexDigits(rfc2865.CallingStationID_GetString(p)); mac != "" && hexDigits(name) == mac {
		return ""
	}
	return name
}

// hexDigits strips the separators from a MAC address; "" if s is not one.
func hexDigits(s string) string {
	s = strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.ToLower(s))
	if len(s) != 12 || strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	return s
}

func (s *Server) warnOnce(device, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := device + message
	if s.warned[key] {
		return
	}
	s.warned[key] = true
	s.logger.Warn(message, "device", device)
}
