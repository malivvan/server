package middleware

import (
	"github.com/malivvan/http"
	"github.com/malivvan/server"
)

// RequestSize is a middleware that will limit request sizes to a specified
// number of bytes. It uses MaxBytesReader to do so.
func RequestSize(bytes int64) func(server.Handler) server.Handler {
	f := func(h server.Handler) server.Handler {
		fn := func(w server.ResponseWriter, r *server.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, bytes)
			h.ServeHTTP(w, r)
		}
		return server.HandlerFunc(fn)
	}
	return f
}
