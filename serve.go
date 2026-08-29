package server

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/malivvan/http"
	"github.com/malivvan/http/http2"
	"github.com/malivvan/quic"
	"github.com/malivvan/quic/http3"
	"github.com/malivvan/quic/webtransport"
	"github.com/malivvan/tls"
	"github.com/malivvan/server/fingerprint"
	"github.com/malivvan/zero/log"
)

const HTTP2_PREAMBLE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// handler returns the configured Handler or a default 501 responder.
func (srv *Server) handler() Handler {
	if srv.Handler != nil {
		return srv.Handler
	}
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotImplemented)
		fmt.Fprintln(w, "server: no handler registered")
	})
}

// serveTCP accepts TLS connections and dispatches each one to
// HandleTLSConnection in its own goroutine.
func (srv *Server) serveTCP(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if srv.isDone() {
				return nil
			}
			return err
		}
		srv.conns.Add(1)
		go func() {
			defer srv.conns.Done()
			defer func() {
				if r := recover(); r != nil {
					logCrash(crashLogFile, r)
					log.Error().Str("remote", conn.RemoteAddr().String()).Msg("Recovered from panic while handling request, closing connection")
					_ = conn.Close()
				}
			}()
			if err := srv.HandleTLSConnection(conn); err != nil {
				log.Error().Str("remote", conn.RemoteAddr().String()).Err(err).Msg("Error handling TLS connection")
				_ = conn.Close()
			}
		}()
	}
}

// HandleTLSConnection reads the first bytes of a TLS connection, extracts the
// client fingerprint and dispatches the connection to the HTTP/1 or HTTP/2
// handler.
func (srv *Server) HandleTLSConnection(conn net.Conn) error {
	// Read the first bytes to determine whether this is HTTP/1 or HTTP/2.
	// A short read can still be a prefix of the HTTP/2 preface (or of an
	// HTTP/1 request line); complete the preface so the framer starts at the
	// first frame instead of mid-preface.
	l := len([]byte(HTTP2_PREAMBLE))
	rawReq := make([]byte, l)

	n, err := conn.Read(rawReq)
	if err != nil {
		if strings.HasSuffix(err.Error(), "unknown certificate") && srv.Local {
			// Local development error - don't close connection
			return nil
		}
		return fmt.Errorf("failed to read rawReq: %w", err)
	}
	if n < l && bytes.HasPrefix(rawReq[:n], []byte(HTTP2_PREAMBLE)) {
		if _, err := io.ReadFull(conn, rawReq[n:]); err != nil {
			return fmt.Errorf("failed to complete HTTP/2 preface: %w", err)
		}
		n = l
	}
	rawReq = rawReq[:n]

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return fmt.Errorf("expected *tls.Conn, got %T", conn)
	}

	tlsDetails, err := fingerprintTLS(tlsConn.ClientHello, tlsConn.ConnectionState())
	if err != nil {
		return fmt.Errorf("failed to fingerprint TLS: %w", err)
	}

	// Check if the first line is HTTP/2
	if bytes.Equal(rawReq, []byte(HTTP2_PREAMBLE)) {
		return srv.handleHTTP2(conn, tlsDetails)
	}

	// Read the rest of the request: keep reading until the header block
	// terminator so short reads and multi-segment requests are handled
	// correctly instead of appending zero-padding or truncating headers.
	buf := make([]byte, 1024)
	for !bytes.Contains(rawReq, []byte("\r\n\r\n")) {
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("failed to read HTTP/1 rawReq: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("failed to read HTTP/1 rawReq: empty read")
		}
		rawReq = append(rawReq, buf[:n]...)
		if len(rawReq) > 32*1024 {
			break
		}
	}

	return srv.handleHTTP1(conn, rawReq, tlsDetails)
}

// fingerprintTLS runs the complete TLS fingerprint pipeline (JA3, PeetPrint,
// JA4) for a client hello.
func fingerprintTLS(clientHelloHex string, state tls.ConnectionState) (*fingerprint.TLSDetails, error) {
	parsedClientHello := fingerprint.ParseClientHello(clientHelloHex)
	JA3Data := fingerprint.CalculateJA3(parsedClientHello)
	peetfp, peetprintHash := fingerprint.CalculatePeetPrint(parsedClientHello, JA3Data)

	// Convert raw bytes to hex and base64
	rawBytes, err := hex.DecodeString(clientHelloHex)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hex: %w", err)
	}
	rawB64 := base64.StdEncoding.EncodeToString(rawBytes)

	return &fingerprint.TLSDetails{
		Ciphers:           JA3Data.ReadableCiphers,
		Extensions:        parsedClientHello.Extensions,
		RecordVersion:     JA3Data.Version,
		NegotiatedVersion: fmt.Sprintf("%v", state.Version),
		ServerName:        state.ServerName,
		NegotiatedCipher:  tls.CipherSuiteName(state.CipherSuite),
		JA3:               JA3Data.JA3,
		JA3Hash:           JA3Data.JA3Hash,
		PeetPrint:         peetfp,
		PeetPrintHash:     peetprintHash,
		SessionID:         parsedClientHello.SessionID,
		ClientRandom:      parsedClientHello.ClientRandom,
		RawBytes:          clientHelloHex,
		RawB64:            rawB64,
	}, nil
}

// attachTCPIP looks up a captured TCP/IP fingerprint for the given remote
// address ("ip:port") and attaches it to the fingerprint request.
func (srv *Server) attachTCPIP(req *fingerprint.Request, remote string) {
	v, ok := srv.tcpFingerprints.Load(remote)
	if !ok {
		return
	}
	tcpip, ok := v.(fingerprint.TCPIPDetails)
	if !ok {
		return
	}
	req.TCPIP = &tcpip
}

// handleHTTP1 parses a complete HTTP/1 request (headers already read into
// rawReq), builds the fingerprint + standard request, and dispatches it to
// the Handler. The body (anything after the header terminator, possibly
// already buffered in rawReq) is exposed as Request.Body.
func (srv *Server) handleHTTP1(conn net.Conn, rawReq []byte, tlsDetails *fingerprint.TLSDetails) error {
	headerEnd := bytes.Index(rawReq, []byte("\r\n\r\n"))
	if headerEnd == -1 {
		// The 32KB cap was hit without a header terminator: treat the whole
		// buffer as headers.
		headerEnd = len(rawReq) - 4
		if headerEnd < 0 {
			headerEnd = 0
		}
	}

	req := parseHTTP1(rawReq[:headerEnd+4])
	req.IP = conn.RemoteAddr().String()
	req.TLS = tlsDetails
	req.ObservedAt = time.Now().UTC()
	req = req.CalcJa4()
	srv.attachTCPIP(&req, conn.RemoteAddr().String())

	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)
	brw := bufio.NewReadWriter(br, bw)

	httpReq := httpRequestFromFprint(req)
	// The body continues on the connection: any bytes already read past the
	// header terminator, then the buffered reader. Known limitation: for
	// Transfer-Encoding: chunked requests the raw chunk framing is exposed
	// as-is rather than being decoded.
	leftover := rawReq[headerEnd+4:]
	body := io.MultiReader(bytes.NewReader(leftover), br)
	if httpReq.ContentLength >= 0 {
		body = io.LimitReader(body, httpReq.ContentLength)
	}
	httpReq.Body = io.NopCloser(body)

	w := &h1ResponseWriter{
		conn:   conn,
		brw:    brw,
		header: make(http.Header),
		req:    httpReq,
	}

	req2 := &Request{
		Request:     httpReq,
		Fingerprint: &req,
	}
	srv.attachGeoIP(req2, conn.RemoteAddr().String())
	srv.handler().ServeHTTP(w, req2)

	if w.hijacked {
		return nil
	}
	if err := w.brw.Writer.Flush(); err != nil {
		return fmt.Errorf("failed to flush HTTP/1 response: %w", err)
	}
	return conn.Close()
}

// handleHTTP2 reads the client's HTTP/2 frames until the first request
// headers, builds the fingerprint + standard request and dispatches it to the
// Handler.
func (srv *Server) handleHTTP2(conn net.Conn, tlsFingerprint *fingerprint.TLSDetails) error {
	// make a new framer to encode/decode frames
	fr := http2.NewFramer(conn, conn)
	// Buffer by one so parseHTTP2's final ERROR/ERROR_CLOSE send never blocks
	// forever if this function already returned.
	c := make(chan fingerprint.ParsedFrame, 1)
	var frames []fingerprint.ParsedFrame

	// Same settings that google uses
	if err := fr.WriteSettings(
		http2.Setting{
			ID: http2.SettingInitialWindowSize, Val: 1048576,
		},
		http2.Setting{
			ID: http2.SettingMaxConcurrentStreams, Val: 100,
		},
		http2.Setting{
			ID: http2.SettingMaxHeaderListSize, Val: 65536,
		},
	); err != nil {
		log.Error().Err(err).Msg("Error writing initial settings")
		return err
	}

	var frame fingerprint.ParsedFrame
	var headerFrame fingerprint.ParsedFrame

	go parseHTTP2(fr, c)

	for {
		frame = <-c
		if frame.Type == "ERROR_CLOSE" || frame.Type == "ERROR" {
			return fmt.Errorf("http2: %s", frame.Type)
		}
		frames = append(frames, frame)
		if frame.Type == "HEADERS" {
			headerFrame = frame
		}
		if len(frame.Flags) > 0 && frame.Flags[0] == "EndStream (0x1)" {
			break
		}
	}

	// get method, path and user-agent from the header frame
	var path string
	var method string
	var userAgent string

	for _, h := range headerFrame.Headers {
		if val := parseHeaderValue(h, ":method"); val != "" {
			method = val
		}
		if val := parseHeaderValue(h, ":path"); val != "" {
			path = val
		}
		if val := parseHeaderValue(h, "user-agent"); val != "" {
			userAgent = val
		}
	}

	var settings []string
	for _, frame := range frames {
		settings = append(settings, frame.Settings...)
	}

	req := fingerprint.Request{
		ObservedAt:  time.Now().UTC(),
		IP:          conn.RemoteAddr().String(),
		HTTPVersion: "h2",
		Path:        path,
		Method:      method,
		UserAgent:   userAgent,
		Http2: &fingerprint.Http2Details{
			SendFrames:            frames,
			Settings:              settings,
			AkamaiFingerprint:     fingerprint.GetAkamaiFingerprint(frames),
			AkamaiFingerprintHash: fingerprint.GetMD5Hash(fingerprint.GetAkamaiFingerprint(frames)),
		},
		TLS: tlsFingerprint,
	}
	req = req.CalcJa4()
	srv.attachTCPIP(&req, conn.RemoteAddr().String())

	w := &h2ResponseWriter{
		fr:       fr,
		streamID: headerFrame.Stream,
		header:   make(http.Header),
		altSvc:   srv.altSvc(),
	}

	req2 := &Request{
		Request:     httpRequestFromH2Headers(headerFrame.Headers),
		Fingerprint: &req,
	}
	srv.attachGeoIP(req2, conn.RemoteAddr().String())
	srv.handler().ServeHTTP(w, req2)

	w.finish()

	// Give the client a moment to read the response before closing.
	time.Sleep(time.Millisecond * 500)
	return conn.Close()
}

// serveQUIC runs the HTTP/3 + WebTransport server over the given packet conn.
//
// It deliberately does not use webtransport.Server.Serve: that entry point
// rejects every connection whose client did not negotiate QUIC datagrams AND
// stream resets with partial delivery — transport parameters browsers only
// advertise for WebTransport sessions. Ordinary HTTP/3 connections (the ones
// browsers open after seeing the Alt-Svc header) would be dropped right after
// the QUIC handshake without a response, leaving Chrome/Firefox hanging
// indefinitely. Instead the accept loop runs here and each connection is
// dispatched to the full WebTransport stack only when the client actually
// advertised WebTransport support, and to plain HTTP/3 otherwise.
func (srv *Server) serveQUIC(conn net.PacketConn) error {
	wt := &webtransport.Server{
		H3: &http3.Server{
			Addr:       conn.LocalAddr().String(),
			TLSConfig:  srv.tlsConfig("h3"),
			QUICConfig: srv.QUIC,
		},
		CheckOrigin: func(r *http.Request) bool {
			return true
		},
	}
	// Advertise the WebTransport SETTINGS and enable QUIC datagrams, the same
	// way webtransport.Server.init would. (Upgrade calls init lazily, but the
	// SETTINGS must be announced from the start.)
	webtransport.ConfigureHTTP3Server(wt.H3)
	wt.H3.Handler = srv.handleHTTP3(wt.Upgrade)

	// The WebTransport server forces datagram and partial-delivery support on
	// the QUIC layer; mirror that so WebTransport-capable clients get a fully
	// functional session.
	quicConf := wt.H3.QUICConfig
	if quicConf == nil {
		quicConf = &quic.Config{}
	} else {
		quicConf = quicConf.Clone()
	}
	quicConf.EnableDatagrams = true
	quicConf.EnableStreamResetPartialDelivery = true

	ln, err := quic.ListenEarly(conn, wt.H3.TLSConfig, quicConf)
	if err != nil {
		return err
	}
	defer ln.Close()

	for {
		qconn, err := ln.Accept(srv.ctx)
		if err != nil {
			if srv.isDone() || errors.Is(err, quic.ErrServerClosed) {
				return nil
			}
			return err
		}
		if srv.isDone() {
			_ = qconn.CloseWithError(0, "")
			return nil
		}
		go func() {
			if err := srv.serveQUICConn(wt, qconn); err != nil && !errors.Is(err, http.ErrServerClosed) && qconn.Context().Err() == nil {
				log.Error().Str("remote", qconn.RemoteAddr().String()).Err(err).Msg("Error serving QUIC connection")
			}
		}()
	}
}

// serveQUICConn serves a single accepted QUIC connection. Connections whose
// client advertised the WebTransport transport parameters (QUIC datagrams and
// stream resets with partial delivery) get the full webtransport.Server
// treatment; all others are served as plain HTTP/3, so WebTransport-only
// requirements never block ordinary requests. WebTransport CONNECT requests
// on a plain HTTP/3 connection fail with a proper HTTP error response instead
// of leaving the client hanging.
func (srv *Server) serveQUICConn(wt *webtransport.Server, qconn *quic.Conn) error {
	state := qconn.ConnectionState()
	if state.SupportsDatagrams && state.SupportsStreamResetPartialDelivery {
		return wt.ServeQUICConn(qconn)
	}
	return wt.H3.ServeQUICConn(qconn)
}

// handleHTTP3 returns the http.Handler that dispatches HTTP/3 and
// WebTransport requests to the Handler with the request fingerprint attached.
func (srv *Server) handleHTTP3(upgrade func(w http.ResponseWriter, r *http.Request) (*webtransport.Session, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h3c, ok := r.Context().Value(http3.RawConnContextKey).(http3.RawConn)
		if !ok {
			http.Error(w, "No HTTP/3 connection", http.StatusInternalServerError)
			return
		}

		h3state := h3c.ConnectionState()

		// Extract TLS fingerprint from the QUIC ClientHello
		var tlsDetails *fingerprint.TLSDetails
		if len(h3state.ClientHello) > 0 {
			clientHelloHex := hex.EncodeToString(h3state.ClientHello)
			parsedClientHello := fingerprint.ParseClientHello(clientHelloHex)
			JA3Data := fingerprint.CalculateJA3(parsedClientHello)
			peetfp, peetprintHash := fingerprint.CalculatePeetPrint(parsedClientHello, JA3Data)

			rawB64 := base64.StdEncoding.EncodeToString(h3state.ClientHello)

			tlsDetails = &fingerprint.TLSDetails{
				Ciphers:           JA3Data.ReadableCiphers,
				Extensions:        parsedClientHello.Extensions,
				RecordVersion:     JA3Data.Version,
				NegotiatedVersion: fmt.Sprintf("%v", h3state.TLS.Version),
				ServerName:        h3state.TLS.ServerName,
				NegotiatedCipher:  tls.CipherSuiteName(h3state.TLS.CipherSuite),
				JA3:               JA3Data.JA3,
				JA3Hash:           JA3Data.JA3Hash,
				PeetPrint:         peetfp,
				PeetPrintHash:     peetprintHash,
				SessionID:         parsedClientHello.SessionID,
				ClientRandom:      parsedClientHello.ClientRandom,
				RawBytes:          clientHelloHex,
				RawB64:            rawB64,
			}
		}

		// Extract settings for fingerprinting. Settings() is only valid once
		// the peer's SETTINGS frame has arrived (the library closes
		// ReceivedSettings() after writing them); reading earlier races with
		// the control-stream goroutine. Requests that beat the SETTINGS
		// frame (e.g. 0-RTT) simply get no settings fingerprint.
		var settings []fingerprint.Http3SettingPair
		select {
		case <-h3c.ReceivedSettings():
			for _, pair := range h3c.Settings().RawSettings {
				settings = append(settings, fingerprint.Http3SettingPair{
					ID:    pair.ID,
					Name:  fingerprint.GetHTTP3SettingName(pair.ID),
					Value: pair.Value,
				})
			}
		default:
		}

		// Extract headers in order (pseudo-headers first, then regular headers)
		var headers []string
		headers = append(headers, fmt.Sprintf(":method: %s", r.Method))
		headers = append(headers, fmt.Sprintf(":authority: %s", r.Host))
		headers = append(headers, ":scheme: https")
		headers = append(headers, fmt.Sprintf(":path: %s", r.URL.RequestURI()))
		for name, values := range r.Header {
			for _, value := range values {
				headers = append(headers, fmt.Sprintf("%s: %s", strings.ToLower(name), value))
			}
		}

		// Generate fingerprint
		headerOrder := fingerprint.GetHTTP3HeaderOrder(headers)
		settingsFingerprint := fingerprint.GetHTTP3SettingsFingerprint(settings, headerOrder)
		fingerprintHash := fingerprint.GetHTTP3FingerprintHash(settingsFingerprint)

		req := fingerprint.Request{
			ObservedAt:  time.Now().UTC(),
			IP:          r.RemoteAddr,
			HTTPVersion: "h3",
			Path:        r.URL.Path,
			Method:      r.Method,
			UserAgent:   r.Header.Get("User-Agent"),
			TLS:         tlsDetails,
			Http3: &fingerprint.Http3Details{
				Used0RTT:                           h3state.Used0RTT,
				SupportsDatagrams:                  h3state.SupportsDatagrams,
				SupportsStreamResetPartialDelivery: h3state.SupportsStreamResetPartialDelivery,
				Version:                            uint32(h3state.Version),
				GSO:                                h3state.GSO,
				Settings:                           settings,
				AkamaiFingerprint:                  settingsFingerprint,
				AkamaiFingerprintHash:              fingerprintHash,
				Headers:                            headers,
			},
		}
		req = req.CalcJa4()

		hw := &h3ResponseWriter{w: w, req: r, upgrade: upgrade}

		// Track the handler so Shutdown waits for in-flight HTTP/3 requests.
		srv.conns.Add(1)
		defer srv.conns.Done()
		req3 := &Request{
			Request:     r,
			Fingerprint: &req,
		}
		srv.attachGeoIP(req3, r.RemoteAddr)
		srv.handler().ServeHTTP(hw, req3)
	})
}
