package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/malivvan/netmux"
	"github.com/malivvan/quic"
	"github.com/malivvan/quic/http3"
	"github.com/malivvan/server/autocert"
	"github.com/malivvan/server/fingerprint"
	"github.com/malivvan/server/geoip"
	"github.com/malivvan/tls"
	"github.com/pion/turn/v5"
)

// Server multiplexes one TCP and one UDP socket into HTTP/1.x, HTTP/2,
// WebSocket, HTTP/3 (QUIC), WebTransport, TURN and STUN serving, plus any
// additional protocols the caller registers via MatchTCP/MatchUDP. It is
// modelled after http.Server: configuration lives in exported fields, and
// every request is dispatched to Handler with the request's fingerprint
// attached.
type Server struct {
	// Addr is the address to bind (e.g. ":443"). It is only used when the
	// corresponding Listener/PacketConn field is nil; then the socket is
	// bound through the reuse package (SO_REUSEPORT/SO_REUSEADDR).
	Addr string

	// Handler receives every HTTP/1, HTTP/2, HTTP/3, WebSocket and
	// WebTransport request. A nil handler answers with 501.
	Handler Handler

	// TLS configures TLS for the TCP (h1/h2/wss) and QUIC (h3)
	// listeners. If nil, certificates are provisioned from ACME when
	// set, otherwise ephemeral self-signed certificates are generated per
	// SNI host.
	TLS *tls.Config

	// ACME, when set and TLS is nil, provisions TLS certificates
	// automatically via autocert (e.g. Let's Encrypt) for the SNI hosts
	// the manager is configured with (HostPolicy and Store). Certificates
	// are obtained and renewed using the "tls-alpn-01" challenge type, so
	// no HTTP-01 endpoint on port 80 is required.
	ACME *autocert.Manager

	// Listener is the TCP listener for HTTP/1, HTTP/2, WebSocket and
	// TURN/STUN over TCP. If nil, ListenAndServe binds Addr via the reuse
	// package.
	Listener net.Listener

	// PacketConn is the UDP socket for HTTP/3, WebTransport and TURN/STUN
	// over UDP. If nil, ListenAndServe binds Addr via the reuse package.
	PacketConn net.PacketConn

	// QUIC, when non-nil, starts the built-in QUIC (HTTP/3 + WebTransport)
	// server on the UDP socket with the given configuration. When nil, QUIC
	// is disabled. The QUIC matcher always has priority over user matchers
	// registered with MatchUDP. When TURN is enabled, TURN ChannelData
	// messages (RFC 5766 §11.4), which share the QUIC short-header
	// first-byte range, are routed to the TURN conn instead of QUIC.
	QUIC *quic.Config

	// TURN, when non-nil, starts the built-in TURN server (RFC 5766) on the
	// server's UDP and TCP sockets, demultiplexed from QUIC (UDP) and TLS
	// (TCP) traffic. When nil, TURN is disabled. The TURN matchers run
	// before the built-in QUIC matcher and user MatchUDP matchers, and
	// after user MatchTCP matchers but before the TLS catch-all.
	TURN *TURNConfig

	// STUN, when non-nil, starts the built-in STUN (RFC 5389) Binding
	// responder on the server's UDP and TCP sockets, demultiplexed from
	// QUIC/TURN (UDP) and TLS/TURN (TCP) traffic. When nil, STUN is
	// disabled and TURN (when enabled) answers Binding requests itself.
	// The STUN matcher runs before the TURN and QUIC matchers.
	STUN *STUNConfig

	// GeoIP, when non-nil, enables GeoIP lookups: the GeoLite2 Country,
	// City and ASN databases are downloaded from MaxMind (when a License
	// key is set and the file is missing or due for refresh), opened and
	// used to populate the Country, City and ASN fields of every Request
	// whose corresponding config flag is set.
	GeoIP *GeoIPConfig

	// Local marks local development mode. When set, TLS handshake errors of
	// the "unknown certificate" kind are swallowed instead of tearing down
	// the connection.
	Local bool

	// Device, when non-empty, enables passive TCP/IP fingerprinting:
	// packets destined for the TLS port are captured on the named network
	// interface (e.g. "eth0") and their IP/TCP fingerprints are attached to
	// matching requests as Request.Fingerprint.TCPIP.
	Device string

	// tcpFingerprints stores captured TCP/IP fingerprints keyed by
	// "sourceIP:sourcePort" (see fingerprint.SniffTCP).
	tcpFingerprints sync.Map

	// GeoIP runtime state (see GeoIPConfig).
	geoipOnce   sync.Once
	geoipCfg    *geoIPConfig
	geoipMu     sync.RWMutex
	geoipReader geoIPReaders
	geoipClosed []*geoip.Reader // retired readers, closed at shutdown
	geoipWG     sync.WaitGroup  // refresh loop, waited on at shutdown

	// internal state
	mu          sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	errCh       chan error
	done        chan struct{}
	closeOnce   sync.Once
	loops       sync.WaitGroup // accept/serve loop goroutines
	conns       sync.WaitGroup // in-flight request handlers
	tcpMux      *netmux.ConnMux
	udpMux      *netmux.PacketConnMux
	tcpTLS      net.Listener
	udpQUIC     net.PacketConn
	tcpSTUN     net.Listener
	udpSTUN     net.PacketConn
	tcpTURN     net.Listener
	udpTURN     net.PacketConn
	turnServers []*turn.Server
	tcpMatches  []*tcpMatchListener
	udpMatches  []*udpMatchPacketConn
	shakeOnce   sync.Once
	shakeErr    error
}

// NewServer returns a Server that will bind addr (e.g. ":443" or
// "127.0.0.1:8443") when no Listener/PacketConn are provided.
func NewServer(addr string) *Server {
	srv := &Server{
		Addr: addr,
		done: make(chan struct{}),
	}
	srv.ctx, srv.cancel = context.WithCancel(context.Background())
	return srv
}

// TCPFingerprints returns the map of captured TCP/IP fingerprints, keyed by
// "sourceIP:sourcePort". It is populated when Device is set.
func (srv *Server) TCPFingerprints() *sync.Map {
	return &srv.tcpFingerprints
}

// tcpTLSPort returns the TLS port used for TCP/IP fingerprint capture. It is
// derived from the bound listener when available (so ServeTCP with a custom
// listener works), falling back to Addr and then to 443.
func (srv *Server) tcpTLSPort() int {
	if srv.Listener != nil {
		if _, port, err := net.SplitHostPort(srv.Listener.Addr().String()); err == nil {
			if p, err := strconv.Atoi(port); err == nil {
				return p
			}
		}
	}
	_, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		return 443
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return 443
	}
	return p
}

// altSvcPort returns the UDP port the HTTP/3 server is bound to, preferring
// the bound PacketConn's actual port and falling back to the TLS/configured
// port (the conventional shared port for HTTP/3).
func (srv *Server) altSvcPort() int {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.PacketConn != nil {
		if _, port, err := net.SplitHostPort(srv.PacketConn.LocalAddr().String()); err == nil {
			if p, err := strconv.Atoi(port); err == nil {
				return p
			}
		}
	}
	return srv.tcpTLSPort()
}

// altSvc returns the Alt-Svc header value announcing the HTTP/3 endpoint to
// HTTP/2 clients, or "" when QUIC is disabled (srv.QUIC == nil).
func (srv *Server) altSvc() string {
	if srv.QUIC == nil {
		return ""
	}
	return fmt.Sprintf("%s=%q; ma=2592000", http3.NextProtoH3, ":"+strconv.Itoa(srv.altSvcPort()))
}

// MatchTCP registers an additional protocol on the TCP socket. The returned
// net.Listener delivers connections whose leading bytes are accepted by one
// of the matchers; matchers are tried in registration order, before the
// built-in TURN/STUN matchers and the built-in TLS catch-all. MatchTCP must
// be called before Shake/ListenAndServe.
func (srv *Server) MatchTCP(matchers ...netmux.ConnMatcher) net.Listener {
	ml := &tcpMatchListener{matchers: append([]netmux.ConnMatcher(nil), matchers...), ready: make(chan struct{})}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.tcpMux != nil {
		panic("server: MatchTCP must be called before Shake/ListenAndServe")
	}
	srv.tcpMatches = append(srv.tcpMatches, ml)
	return ml
}

// MatchUDP registers an additional protocol on the UDP socket. The returned
// net.PacketConn receives packets accepted by one of the matchers; user
// matchers are tried after the built-in STUN, TURN and QUIC matchers and
// before the netmux.AnyPacket() catch-all. MatchUDP must be called before
// Shake/ListenAndServe.
func (srv *Server) MatchUDP(matchers ...netmux.PacketConnMatcher) net.PacketConn {
	ml := &udpMatchPacketConn{matchers: append([]netmux.PacketConnMatcher(nil), matchers...), ready: make(chan struct{})}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.udpMux != nil {
		panic("server: MatchUDP must be called before Shake/ListenAndServe")
	}
	srv.udpMatches = append(srv.udpMatches, ml)
	return ml
}

// Shake binds the sockets (via the reuse package when Listener/PacketConn are
// nil), builds the netmux multiplexers, registers the built-in and
// user-provided matchers and starts serving. It returns once the sockets are
// bound and the serve loops are running. Shake is idempotent.
func (srv *Server) Shake() error {
	srv.shakeOnce.Do(func() { srv.shakeErr = srv.shake() })
	return srv.shakeErr
}

func (srv *Server) shake() error {
	srv.mu.Lock()
	defer srv.mu.Unlock()

	srv.errCh = make(chan error, 4)

	// ---- TCP side: user matchers, built-in STUN/TURN, TLS catch-all ----
	// Skipped when ServeTCP already started this side.
	if srv.tcpMux == nil {
		if srv.Listener == nil {
			if srv.Addr == "" {
				return errors.New("server: Addr must be set when Listener is nil")
			}
			l, err := netmux.Listen("tcp", srv.Addr)
			if err != nil {
				return fmt.Errorf("server: listen tcp %s: %w", srv.Addr, err)
			}
			srv.Listener = l
		}
		if err := srv.startTCPLocked(); err != nil {
			return err
		}
	}

	// ---- UDP side: STUN, TURN, QUIC, user matchers, Any() catch-all ----
	// Skipped when ServeUDP already started this side.
	if srv.udpMux == nil && srv.udpEnabled() {
		if srv.PacketConn == nil {
			if srv.Addr == "" {
				return errors.New("server: Addr must be set when PacketConn is nil")
			}
			c, err := netmux.ListenPacket("udp", srv.Addr)
			if err != nil {
				return fmt.Errorf("server: listen udp %s: %w", srv.Addr, err)
			}
			srv.PacketConn = c
		}
		if err := srv.startUDPLocked(); err != nil {
			return err
		}
	}

	return nil
}

// udpEnabled reports whether the UDP side has anything to serve.
func (srv *Server) udpEnabled() bool {
	return srv.QUIC != nil || srv.TURN != nil || srv.STUN != nil || len(srv.udpMatches) > 0
}

// startTCPLocked builds the TCP multiplexer (user matchers, built-in
// STUN/TURN, TLS catch-all) and starts its serve loops. The caller must hold
// srv.mu and srv.Listener must be set; srv.tcpMux must be nil.
func (srv *Server) startTCPLocked() error {
	srv.startGeoIP()
	srv.tcpMux = netmux.NewConnMux(srv.Listener)
	for _, m := range srv.tcpMatches {
		m.attach(srv.tcpMux)
	}

	// Built-in STUN/TURN matchers run after user matchers and before the
	// TLS catch-all: a user matcher can always override them, and they can
	// always override TLS.
	stunEnabled := srv.STUN != nil
	if stunEnabled {
		srv.tcpSTUN = srv.tcpMux.Match(stunTCPMatcher(srv.TURN != nil))
		srv.loops.Add(1)
		go srv.loop("stun tcp", func() error { return srv.serveSTUNTCP(srv.tcpSTUN) })
	}
	if srv.TURN != nil {
		srv.tcpTURN = srv.tcpMux.Match(turnTCPMatcher(stunEnabled))
		if err := srv.startTURNTCP(srv.tcpTURN); err != nil {
			return err
		}
	}

	srv.tcpTLS = tls.NewListener(srv.tcpMux.Match(netmux.AnyConn()), srv.tlsConfig("h2"))
	srv.loops.Add(2)
	go srv.loop("tcp mux", func() error { return srv.tcpMux.Serve() })
	go srv.loop("tcp", func() error { return srv.serveTCP(srv.tcpTLS) })

	// Passive TCP/IP fingerprinting: capture packets destined for the
	// TLS port on the configured device.
	if srv.Device != "" {
		srv.loops.Add(1)
		go srv.loop("tcp sniff", func() error {
			return fingerprint.SniffTCP(srv.Device, srv.tcpTLSPort(), &srv.tcpFingerprints, srv.done)
		})
	}

	return nil
}

// startUDPLocked builds the UDP multiplexer (built-in STUN, TURN, QUIC, user
// matchers, Any() catch-all) and starts its serve loops. The caller must
// hold srv.mu and srv.PacketConn must be set; srv.udpMux must be nil.
func (srv *Server) startUDPLocked() error {
	srv.startGeoIP()
	srv.udpMux = netmux.NewPacketConnMux(srv.PacketConn)

	// Built-in STUN/TURN matchers run before the built-in QUIC matcher and
	// user matchers. STUN Binding requests (top two bits 00) cannot be QUIC
	// packets, and the QUIC matcher yields TURN ChannelData (shared
	// first-byte range) to TURN, so neither built-in steals QUIC traffic.
	stunEnabled := srv.STUN != nil
	if stunEnabled {
		srv.udpSTUN = srv.udpMux.Match(stunPacketMatcher(srv.TURN != nil))
		srv.loops.Add(1)
		go srv.loop("stun", func() error { return srv.serveSTUN(srv.udpSTUN) })
	}
	if srv.TURN != nil {
		srv.udpTURN = srv.udpMux.Match(turnPacketMatcher(stunEnabled))
		if err := srv.startTURNUDP(srv.udpTURN); err != nil {
			return err
		}
	}

	srv.loops.Add(2)
	if srv.QUIC != nil {
		srv.udpQUIC = srv.udpMux.Match(quicPacketMatcher(srv.TURN != nil))
		go srv.loop("quic", func() error { return srv.serveQUIC(srv.udpQUIC) })
	} else {
		srv.loops.Done()
	}
	for _, m := range srv.udpMatches {
		m.attach(srv.udpMux)
	}
	_ = srv.udpMux.Match(netmux.AnyPacket()) // catch-all for unmatched user protocols
	go srv.loop("udp mux", func() error { return srv.udpMux.Serve() })

	return nil
}

// loop runs fn in a tracked serve-loop goroutine and forwards its error
// (unless the server is shutting down).
func (srv *Server) loop(name string, fn func() error) {
	defer srv.loops.Done()
	srv.report(name, fn)
}

// report runs fn and forwards its error (unless the server is shutting down).
func (srv *Server) report(name string, fn func() error) {
	if err := fn(); err != nil && !srv.isDone() {
		srv.errCh <- fmt.Errorf("server: %s: %w", name, err)
	}
}

// ListenAndServe shakes the server and blocks until the server shuts down or
// one of the serve loops fails.
func (srv *Server) ListenAndServe() error {
	if err := srv.Shake(); err != nil {
		return err
	}
	select {
	case err := <-srv.errCh:
		return err
	case <-srv.done:
		return nil
	}
}

// ServeTCP starts only the TCP side (HTTP/1, HTTP/2, WebSocket, TURN/STUN
// over TCP and any TCP matchers) on the given listener and blocks until it
// fails or the server is shut down.
func (srv *Server) ServeTCP(l net.Listener) error {
	srv.mu.Lock()
	if srv.tcpMux != nil {
		srv.mu.Unlock()
		return errors.New("server: TCP side already serving")
	}
	srv.Listener = l
	srv.errCh = make(chan error, 4)
	err := srv.startTCPLocked()
	srv.mu.Unlock()
	if err != nil {
		return err
	}

	select {
	case <-srv.done:
		return nil
	case err := <-srv.errCh:
		if srv.isDone() {
			return nil
		}
		return err
	}
}

// ServeUDP starts only the UDP side (STUN/TURN, QUIC/WebTransport when QUIC
// is set, plus any UDP matchers) on the given packet conn and blocks until
// it fails or the server is shut down.
func (srv *Server) ServeUDP(c net.PacketConn) error {
	srv.mu.Lock()
	if srv.udpMux != nil {
		srv.mu.Unlock()
		return errors.New("server: UDP side already serving")
	}
	srv.PacketConn = c
	srv.errCh = make(chan error, 4)
	err := srv.startUDPLocked()
	srv.mu.Unlock()
	if err != nil {
		return err
	}

	select {
	case <-srv.done:
		return nil
	case err := <-srv.errCh:
		if srv.isDone() {
			return nil
		}
		return err
	}
}

// closeSockets stops the TURN servers, multiplexers and sockets. Guarded by
// closeOnce so concurrent Shutdown/Close calls cannot double-close.
func (srv *Server) closeSockets() {
	srv.mu.Lock()
	tcpMux := srv.tcpMux
	udpMux := srv.udpMux
	l := srv.Listener
	pc := srv.PacketConn
	turnServers := append([]*turn.Server(nil), srv.turnServers...)
	srv.mu.Unlock()

	// Closing the TURN servers closes the virtual conns/listeners they were
	// given, unregistering them from the multiplexers without touching the
	// base sockets.
	for _, ts := range turnServers {
		_ = ts.Close()
	}
	if tcpMux != nil {
		tcpMux.Close()
	}
	if udpMux != nil {
		udpMux.Close()
	}
	if l != nil {
		_ = l.Close()
	}
	if pc != nil {
		_ = pc.Close()
	}
}

// Shutdown gracefully stops the server: it stops accepting new connections,
// waits for in-flight requests to finish and then returns. It returns
// ctx.Err() if the context expires first.
func (srv *Server) Shutdown(ctx context.Context) error {
	srv.closeOnce.Do(func() {
		close(srv.done)
		srv.cancel()
		srv.closeSockets()
	})

	// Wait for the accept loops to stop (no further conns.Add), then for the
	// in-flight request handlers to finish.
	loopsDone := make(chan struct{})
	go func() {
		srv.loops.Wait()
		close(loopsDone)
	}()
	select {
	case <-loopsDone:
	case <-ctx.Done():
		return ctx.Err()
	}

	done := make(chan struct{})
	go func() {
		srv.conns.Wait()
		close(done)
	}()
	select {
	case <-done:
		// No more request handlers may call into the GeoIP readers.
		srv.closeGeoIP()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close immediately stops the server: it closes the multiplexers, the sockets
// and cancels the server context. In-flight requests are not waited for.
func (srv *Server) Close() error {
	srv.closeOnce.Do(func() {
		close(srv.done)
		srv.cancel()
		srv.closeSockets()
	})
	return nil
}

func (srv *Server) isDone() bool {
	select {
	case <-srv.done:
		return true
	default:
		return false
	}
}

// tcpMatchListener is a net.Listener that becomes live once Shake attaches it
// to the TCP mux.
type tcpMatchListener struct {
	matchers []netmux.ConnMatcher
	inner    net.Listener
	ready    chan struct{}
}

func (l *tcpMatchListener) attach(mux *netmux.ConnMux) {
	l.inner = mux.Match(l.matchers...)
	close(l.ready)
}

func (l *tcpMatchListener) Accept() (net.Conn, error) {
	<-l.ready
	return l.inner.Accept()
}

func (l *tcpMatchListener) Close() error {
	<-l.ready
	return l.inner.Close()
}

func (l *tcpMatchListener) Addr() net.Addr {
	<-l.ready
	return l.inner.Addr()
}

// udpMatchPacketConn is a net.PacketConn that becomes live once Shake
// attaches it to the UDP mux.
type udpMatchPacketConn struct {
	matchers []netmux.PacketConnMatcher
	inner    net.PacketConn
	ready    chan struct{}
}

func (l *udpMatchPacketConn) attach(mux *netmux.PacketConnMux) {
	l.inner = mux.Match(l.matchers...)
	close(l.ready)
}

func (l *udpMatchPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-l.ready
	return l.inner.ReadFrom(p)
}

func (l *udpMatchPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	<-l.ready
	return l.inner.WriteTo(p, addr)
}

func (l *udpMatchPacketConn) Close() error {
	<-l.ready
	return l.inner.Close()
}

func (l *udpMatchPacketConn) LocalAddr() net.Addr {
	<-l.ready
	return l.inner.LocalAddr()
}

func (l *udpMatchPacketConn) SetDeadline(t time.Time) error {
	<-l.ready
	return l.inner.SetDeadline(t)
}

func (l *udpMatchPacketConn) SetReadDeadline(t time.Time) error {
	<-l.ready
	return l.inner.SetReadDeadline(t)
}

func (l *udpMatchPacketConn) SetWriteDeadline(t time.Time) error {
	<-l.ready
	return l.inner.SetWriteDeadline(t)
}

const crashLogFile = "server-crashes.txt"

// logCrash appends panic information to the crash log file.
func logCrash(path string, r interface{}) {
	crashInfo := fmt.Sprintf("PANIC: %v\n", r)
	crashInfo += fmt.Sprintf("Time: %v\n", time.Now().Format(time.RFC3339))

	// Get stack trace
	buf := make([]byte, 1024*1024)
	n := runtime.Stack(buf, false)
	crashInfo += fmt.Sprintf("Stack trace:\n%s\n", buf[:n])
	crashInfo += "----------------------------------------\n\n"

	// Write to path
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("Error opening %s: %v\n", path, err)
		return
	}
	defer file.Close()

	if _, err := file.WriteString(crashInfo); err != nil {
		fmt.Printf("Error writing to %s: %v\n", path, err)
	}

	fmt.Printf("PANIC: %v\n", r)
	fmt.Printf("Crash details written to %s\n", path)
}
