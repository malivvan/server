package middleware

import (
	"context"

	"github.com/malivvan/server"
)

// WithValue is a middleware that sets a given key/value in a context chain.
func WithValue(key, val interface{}) func(next server.Handler) server.Handler {
	return func(next server.Handler) server.Handler {
		fn := func(w server.ResponseWriter, r *server.Request) {
			r = r.WithContext(context.WithValue(r.Context(), key, val))
			next.ServeHTTP(w, r)
		}
		return server.HandlerFunc(fn)
	}
}
