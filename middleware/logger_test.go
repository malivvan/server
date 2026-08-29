package middleware

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/malivvan/http/httptest"
	"github.com/malivvan/server"

	"github.com/malivvan/http"
)

type testLoggerWriter struct {
	*httptest.ResponseRecorder
}

func (cw testLoggerWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, nil
}

func TestRequestLogger(t *testing.T) {
	testHandler := server.HandlerFunc(func(w server.ResponseWriter, r *server.Request) {
		_, ok := w.(http.Hijacker)
		if !ok {
			t.Errorf("http.Hijacker is unavailable on the writer. add the interface methods.")
		}
	})

	r := httptest.NewRequest("GET", "/", nil)
	w := testLoggerWriter{
		ResponseRecorder: httptest.NewRecorder(),
	}

	handler := DefaultLogger(testHandler)
	server.ToHTTPHandler(handler).ServeHTTP(w, r)
}

func TestRequestLoggerReadFrom(t *testing.T) {
	data := []byte("file data")
	testHandler := server.HandlerFunc(func(w server.ResponseWriter, r *server.Request) {
		http.ServeContent(w, r.Request, "file", time.Time{}, bytes.NewReader(data))
	})

	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()

	handler := DefaultLogger(testHandler)
	server.ToHTTPHandler(handler).ServeHTTP(w, r)

	assertEqual(t, data, w.Body.Bytes())
}
