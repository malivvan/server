package server

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/malivvan/http"
	"github.com/malivvan/http/http2"
	"github.com/malivvan/http/http2/hpack"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/quic/webtransport"
)

// ErrNotWebSocket is returned by UpgradeWebSocket when the underlying
// connection does not support the WebSocket upgrade.
var ErrNotWebSocket = errors.New("server: connection does not support WebSocket upgrade")

// ErrNotWebTransport is returned by UpgradeWebTransport when the underlying
// connection does not support the WebTransport upgrade.
var ErrNotWebTransport = errors.New("server: connection does not support WebTransport upgrade")

// ResponseWriter is the writer handed to a Handler. Besides the standard
// http.ResponseWriter methods it allows upgrading the connection:
//
//   - UpgradeWebSocket performs the WebSocket handshake on HTTP/1
//     connections and returns the established *websocket.Conn.
//   - UpgradeWebTransport upgrades an HTTP/3 request to a WebTransport
//     session and returns it.
type ResponseWriter interface {
	http.ResponseWriter
	http.Flusher

	// UpgradeWebSocket performs the WebSocket handshake. It returns
	// ErrNotWebSocket on connections that cannot be upgraded (HTTP/2
	// without RFC 8441 support, HTTP/3).
	UpgradeWebSocket(opts *websocket.AcceptOptions) (*websocket.Conn, error)

	// UpgradeWebTransport upgrades the request to a WebTransport session.
	// It returns ErrNotWebTransport on non-HTTP/3 connections.
	UpgradeWebTransport() (*webtransport.Session, error)
}

var _ ResponseWriter = (*h1ResponseWriter)(nil)
var _ ResponseWriter = (*h2ResponseWriter)(nil)
var _ ResponseWriter = (*h3ResponseWriter)(nil)

// ---------------------------------------------------------------------------
// HTTP/1 writer
// ---------------------------------------------------------------------------

// h1ResponseWriter is a minimal http.ResponseWriter over a raw net.Conn that
// also implements http.Hijacker, allowing the connection to be upgraded to
// WebSocket.
type h1ResponseWriter struct {
	conn        net.Conn
	brw         *bufio.ReadWriter
	header      http.Header
	req         *http.Request
	wroteHeader bool
	hijacked    bool
}

func (w *h1ResponseWriter) Header() http.Header {
	return w.header
}

func (w *h1ResponseWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	fmt.Fprintf(w.brw, "HTTP/1.1 %d %s\r\n", statusCode, http.StatusText(statusCode))
	if err := w.header.Write(w.brw); err != nil {
		fmt.Println("Error writing response headers:", err)
	}
	fmt.Fprint(w.brw, "\r\n")
}

func (w *h1ResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.brw.Write(p)
}

func (w *h1ResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	_ = w.brw.Writer.Flush()
}

// Hijack hands the raw connection to the caller (used by the WebSocket
// handshake). The buffered writer is flushed first so the client sees any
// response written so far.
func (w *h1ResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if err := w.brw.Writer.Flush(); err != nil {
		return nil, nil, err
	}
	w.hijacked = true
	return w.conn, w.brw, nil
}

// UpgradeWebSocket performs the WebSocket handshake on this HTTP/1
// connection.
func (w *h1ResponseWriter) UpgradeWebSocket(opts *websocket.AcceptOptions) (*websocket.Conn, error) {
	if w.hijacked {
		return nil, errors.New("server: connection already hijacked")
	}
	c, err := websocket.Accept(w, w.req, opts)
	if err != nil {
		return nil, err
	}
	w.hijacked = true
	return c, nil
}

func (w *h1ResponseWriter) UpgradeWebTransport() (*webtransport.Session, error) {
	return nil, ErrNotWebTransport
}

// ---------------------------------------------------------------------------
// HTTP/2 writer
// ---------------------------------------------------------------------------

// h2ResponseWriter writes an HTTP/2 response as HPACK-encoded HEADERS and
// DATA frames on a single stream.
type h2ResponseWriter struct {
	fr          *http2.Framer
	streamID    uint32
	header      http.Header
	altSvc      string
	status      int
	wroteHeader bool
}

func (w *h2ResponseWriter) Header() http.Header {
	return w.header
}

func (w *h2ResponseWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = statusCode

	// Announce HTTP/3 availability on HTTP/2 responses (Alt-Svc) when QUIC
	// is configured, unless the handler already set the header explicitly.
	if w.altSvc != "" && w.header.Get("Alt-Svc") == "" {
		w.header.Set("Alt-Svc", w.altSvc)
	}

	hbuf := bytes.NewBuffer(nil)
	encoder := hpack.NewEncoder(hbuf)
	_ = encoder.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(statusCode)})
	for name, values := range w.header {
		for _, value := range values {
			_ = encoder.WriteField(hpack.HeaderField{Name: strings.ToLower(name), Value: value})
		}
	}

	if err := w.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      w.streamID,
		BlockFragment: hbuf.Bytes(),
		EndHeaders:    true,
	}); err != nil {
		fmt.Println("Error writing HTTP/2 headers:", err)
	}
}

func (w *h2ResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	const maxChunk = 16 * 1024
	total := len(p)
	for len(p) > 0 {
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		if err := w.fr.WriteData(w.streamID, false, p[:n]); err != nil {
			return 0, err
		}
		p = p[n:]
	}
	return total, nil
}

func (w *h2ResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
}

// finish terminates the stream (END_STREAM) and closes the connection with a
// GOAWAY. It is called by the server once the handler returns.
func (w *h2ResponseWriter) finish() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if err := w.fr.WriteData(w.streamID, true, []byte{}); err != nil {
		fmt.Println("Error writing final HTTP/2 data frame:", err)
	}
	if err := w.fr.WriteGoAway(w.streamID, http2.ErrCodeNo, []byte{}); err != nil {
		fmt.Println("Error writing HTTP/2 go away:", err)
	}
}

func (w *h2ResponseWriter) UpgradeWebSocket(opts *websocket.AcceptOptions) (*websocket.Conn, error) {
	return nil, ErrNotWebSocket
}

func (w *h2ResponseWriter) UpgradeWebTransport() (*webtransport.Session, error) {
	return nil, ErrNotWebTransport
}

// ---------------------------------------------------------------------------
// HTTP/3 writer
// ---------------------------------------------------------------------------

// h3ResponseWriter adapts the http.ResponseWriter provided by the HTTP/3
// server and adds the WebTransport upgrade.
type h3ResponseWriter struct {
	w       http.ResponseWriter
	req     *http.Request
	upgrade func(w http.ResponseWriter, r *http.Request) (*webtransport.Session, error)
}

func (w *h3ResponseWriter) Header() http.Header {
	return w.w.Header()
}

func (w *h3ResponseWriter) WriteHeader(statusCode int) {
	w.w.WriteHeader(statusCode)
}

func (w *h3ResponseWriter) Write(p []byte) (int, error) {
	return w.w.Write(p)
}

func (w *h3ResponseWriter) Flush() {
	if f, ok := w.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *h3ResponseWriter) UpgradeWebSocket(opts *websocket.AcceptOptions) (*websocket.Conn, error) {
	return nil, ErrNotWebSocket
}

// UpgradeWebTransport upgrades this HTTP/3 request to a WebTransport session.
func (w *h3ResponseWriter) UpgradeWebTransport() (*webtransport.Session, error) {
	if w.upgrade == nil {
		return nil, ErrNotWebTransport
	}
	return w.upgrade(w.w, w.req)
}
