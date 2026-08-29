package server

import (
	"bufio"
	"errors"
	"io"
	"net"

	"github.com/malivvan/http"
	"github.com/malivvan/http/websocket"
	"github.com/malivvan/quic/webtransport"
)

// ToHTTPHandler adapts a server Handler into a github.com/malivvan/http
// Handler, so it can be served by the fork's HTTP server and exercised with
// its httptest package. Requests and response writers coming from the fork
// are converted to server types; the wrapped writer's upgrade methods report
// ErrNotWebSocket / ErrNotWebTransport, since the fork's writer cannot
// perform the server's connection upgrades.
func ToHTTPHandler(h Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Note: the adapter has no server instance, so GeoIP data is not
		// attached here.
		h.ServeHTTP(ToResponseWriter(w), &Request{Request: r})
	})
}

// ToHandler adapts a github.com/malivvan/http Handler into a server Handler,
// so fork handlers (e.g. a fork http.ServeMux) can be mounted inside a
// server router or wrapped by server middlewares. A server ResponseWriter
// already satisfies the fork's ResponseWriter interface, so no writer
// conversion is needed.
func ToHandler(h http.Handler) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		h.ServeHTTP(w, r.Request)
	})
}

// ToResponseWriter adapts a github.com/malivvan/http ResponseWriter into a
// server ResponseWriter. It forwards the standard response methods and the
// optional Flush / Push / ReadFrom capabilities of the wrapped writer, and
// reports ErrNotWebSocket / ErrNotWebTransport for connection upgrades.
func ToResponseWriter(w http.ResponseWriter) ResponseWriter {
	return &responseWriterAdapter{ResponseWriter: w}
}

// responseWriterAdapter adapts a fork http.ResponseWriter into a server
// ResponseWriter. Optional Flush / Push / Hijack / ReadFrom capabilities of
// the wrapped writer are forwarded when present; the upgrade methods report
// ErrNotWebSocket / ErrNotWebTransport, since a fork writer has no
// hijackable connection semantics that could perform the server's upgrades.
type responseWriterAdapter struct {
	http.ResponseWriter
}

func (w *responseWriterAdapter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *responseWriterAdapter) Push(target string, opts *http.PushOptions) error {
	if ps, ok := w.ResponseWriter.(http.Pusher); ok {
		return ps.Push(target, opts)
	}
	return errors.New("server: http.Pusher is unavailable on the writer")
}

func (w *responseWriterAdapter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, errors.New("server: http.Hijacker is unavailable on the writer")
}

func (w *responseWriterAdapter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	// Wrap w as a bare io.Writer so io.Copy does not call back into this
	// ReadFrom method.
	return io.Copy(struct{ io.Writer }{w}, r)
}

func (w *responseWriterAdapter) UpgradeWebSocket(opts *websocket.AcceptOptions) (*websocket.Conn, error) {
	return nil, ErrNotWebSocket
}

func (w *responseWriterAdapter) UpgradeWebTransport() (*webtransport.Session, error) {
	return nil, ErrNotWebTransport
}

// Unwrap returns the original fork ResponseWriter.
func (w *responseWriterAdapter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
