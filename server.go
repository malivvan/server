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
	"github.com/malivvan/tls"
	"github.com/malivvan/server/autocert"
	"github.com/malivvan/server/fingerprint"
)

// Server multiplexes one TCP and one UDP socket into HTTP/1.x, HTTP/2,
// WebSocket, HTTP/3 (QUIC) and WebTransport serving, plus any additional
// protocols the caller registers via MatchTCP/MatchUDP. It is modelled after
// http.Server: configuration lives in exported fields, and every request is
// dispatched to Handler with the request's fingerprint attached.
type Server struct {
	// Addr is the address to bind (e.g. ":443"). It is only used when the
	// corresponding Listener/PacketConn field is nil; then the socket is
	// bound through the reuse package (SO_REUSEPORT/SO_REUSEADDR).
	Addr string

	// Handler receives every HTTP/1, HTTP/2, HTTP/3, WebSocket and
	// WebTransport request. A nil handler answers with 501.
	Handler Handler

	// TLSConfig configures TLS for the TCP (h1/h2/wss) and QUIC (h3)
	// listeners. If nil, certificates are provisioned from AutoCert when
	// set, otherwise ephemeral self-signed certificates are generated per
	// SNI host.
	TLSConfig *tls.Config

	// AutoCert, when set and TLSConfig is nil, provisions TLS certificates
	// automatically via golang.org/x/crypto/acme/autocert (e.g. Let's
	// Encrypt) for the SNI hosts the manager is configured with (HostPolicy
	// and Cache). The caller configures the Manager and is responsible for
	// serving the ACME http-01 challenges on port 80 via
	// autocert.Manager.HTTPHandler.
	AutoCert *autocert.Manager

	// Listener is the TCP listener for HTTP/1, HTTP/2 and WebSocket.
	// If nil, ListenAndServe binds Addr via the reuse package.
	Listener net.Listener

	// PacketConn is the UDP socket for HTTP/3 and WebTransport. If nil,
	// ListenAndServe binds Addr via the reuse package.
	PacketConn net.PacketConn

	// QUIC, when non-nil, starts the built-in QUIC (HTTP/3 + WebTransport)
	// server on the UDP socket with the given configuration. When nil, QUIC
	// is disabled. The QUIC matcher always has priority over user matchers
	// registered with MatchUDP.
	QUIC *quic.Config

	// Local marks local development mode. When set, TLS handshake errors of
	// the "unknown certificate" kind are swallowed instead of tearing down
	// the connection.
	Local bool

	// SniffDevice, when non-empty, enables passive TCP/IP fingerprinting:
	// packets destined for the TLS port are captured on the named network
	// interface (e.g. "eth0") and their IP/TCP fingerprints are attached to
	// matching requests as Request.Fingerprint.TCPIP.
	SniffDevice string

	// tcpFingerprints stores captured TCP/IP fingerprints keyed by
	// "sourceIP:sourcePort" (see fingerprint.SniffTCP).
	tcpFingerprints sync.Map

	// internal state
	mu         sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	errCh      chan error
	done       chan struct{}
	closeOnce  sync.Once
	loops      sync.WaitGroup // accept/serve loop goroutines
	conns      sync.WaitGroup // in-flight request handlers
	tcpMux     *netmux.ConnMux
	udpMux     *netmux.PacketConnMux
	tcpTLS     net.Listener
	udpQUIC    net.PacketConn
	tcpMatches []*tcpMatchListener
	udpMatches []*udpMatchPacketConn
	shakeOnce  sync.Once
	shakeErr   error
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
// "sourceIP:sourcePort". It is populated when SniffDevice is set.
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
// built-in TLS catch-all. MatchTCP must be called before Shake/ListenAndServe.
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
// matchers are tried after the built-in QUIC matcher and before the netmux.AnyPacket()
// catch-all. MatchUDP must be called before Shake/ListenAndServe.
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

	// ---- TCP side: user matchers, then TLS catch-all (h1/h2/ws) ----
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
		srv.tcpMux = netmux.NewConnMux(srv.Listener)
		for _, m := range srv.tcpMatches {
			m.attach(srv.tcpMux)
		}
		srv.tcpTLS = tls.NewListener(srv.tcpMux.Match(netmux.AnyConn()), srv.tlsConfig("h2"))
		srv.loops.Add(2)
		go srv.loop("tcp mux", func() error { return srv.tcpMux.Serve() })
		go srv.loop("tcp", func() error { return srv.serveTCP(srv.tcpTLS) })

		// Passive TCP/IP fingerprinting: capture packets destined for the
		// TLS port on the configured device.
		if srv.SniffDevice != "" {
			srv.loops.Add(1)
			go srv.loop("tcp sniff", func() error {
				return fingerprint.SniffTCP(srv.SniffDevice, srv.tcpTLSPort(), &srv.tcpFingerprints, srv.done)
			})
		}
	}

	// ---- UDP side: QUIC, user matchers, Any() catch-all ----
	// Skipped when ServeUDP already started this side.
	if srv.udpMux == nil && (srv.QUIC != nil || len(srv.udpMatches) > 0) {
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
		srv.udpMux = netmux.NewPacketConnMux(srv.PacketConn)
		srv.loops.Add(2)
		if srv.QUIC != nil {
			srv.udpQUIC = srv.udpMux.Match(netmux.PacketQUIC())
			go srv.loop("quic", func() error { return srv.serveQUIC(srv.udpQUIC) })
		} else {
			srv.loops.Done()
		}
		for _, m := range srv.udpMatches {
			m.attach(srv.udpMux)
		}
		_ = srv.udpMux.Match(netmux.AnyPacket()) // catch-all for unmatched user protocols
		go srv.loop("udp mux", func() error { return srv.udpMux.Serve() })
	}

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

// ServeTCP starts only the TCP side (HTTP/1, HTTP/2, WebSocket and any TCP
// matchers) on the given listener and blocks until it fails or the server is
// shut down.
func (srv *Server) ServeTCP(l net.Listener) error {
	srv.mu.Lock()
	if srv.tcpMux != nil {
		srv.mu.Unlock()
		return errors.New("server: TCP side already serving")
	}
	srv.Listener = l
	srv.errCh = make(chan error, 4)
	srv.tcpMux = netmux.NewConnMux(l)
	for _, m := range srv.tcpMatches {
		m.attach(srv.tcpMux)
	}
	srv.tcpTLS = tls.NewListener(srv.tcpMux.Match(netmux.AnyConn()), srv.tlsConfig("h2"))
	srv.loops.Add(2)
	go srv.loop("tcp mux", func() error { return srv.tcpMux.Serve() })
	go srv.loop("tcp", func() error { return srv.serveTCP(srv.tcpTLS) })

	// Passive TCP/IP fingerprinting: capture packets destined for the
	// TLS port on the configured device.
	if srv.SniffDevice != "" {
		srv.loops.Add(1)
		go srv.loop("tcp sniff", func() error {
			return fingerprint.SniffTCP(srv.SniffDevice, srv.tcpTLSPort(), &srv.tcpFingerprints, srv.done)
		})
	}
	srv.mu.Unlock()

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

// ServeUDP starts only the UDP side (QUIC/WebTransport when QUIC is set,
// plus any UDP matchers) on the given packet conn and blocks until it fails
// or the server is shut down.
func (srv *Server) ServeUDP(c net.PacketConn) error {
	srv.mu.Lock()
	if srv.udpMux != nil {
		srv.mu.Unlock()
		return errors.New("server: UDP side already serving")
	}
	srv.PacketConn = c
	srv.errCh = make(chan error, 4)
	srv.udpMux = netmux.NewPacketConnMux(c)
	srv.loops.Add(2)
	if srv.QUIC != nil {
		srv.udpQUIC = srv.udpMux.Match(netmux.PacketQUIC())
		go srv.loop("quic", func() error { return srv.serveQUIC(srv.udpQUIC) })
	} else {
		srv.loops.Done()
	}
	for _, m := range srv.udpMatches {
		m.attach(srv.udpMux)
	}
	_ = srv.udpMux.Match(netmux.AnyPacket())
	go srv.loop("udp mux", func() error { return srv.udpMux.Serve() })
	srv.mu.Unlock()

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

// closeSockets stops the multiplexers and sockets. Guarded by closeOnce so
// concurrent Shutdown/Close calls cannot double-close.
func (srv *Server) closeSockets() {
	srv.mu.Lock()
	tcpMux := srv.tcpMux
	udpMux := srv.udpMux
	l := srv.Listener
	pc := srv.PacketConn
	srv.mu.Unlock()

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
