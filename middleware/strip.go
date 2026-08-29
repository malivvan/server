package middleware

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/malivvan/http"
	"github.com/malivvan/server"
)

// StripSlashes is a middleware that will match request paths with a trailing
// slash, strip it from the path and continue routing through the mux, if a route
// matches, then it will serve the handler.
func StripSlashes(next server.Handler) server.Handler {
	fn := func(w server.ResponseWriter, r *server.Request) {
		var path string
		rctx := server.RouteContext(r.Context())
		if rctx != nil && rctx.RoutePath != "" {
			path = rctx.RoutePath
		} else {
			path = r.URL.Path
		}
		if len(path) > 1 && path[len(path)-1] == '/' {
			newPath := path[:len(path)-1]
			if rctx == nil {
				r.URL.Path = newPath
			} else {
				rctx.RoutePath = newPath
			}
		}
		next.ServeHTTP(w, r)
	}
	return server.HandlerFunc(fn)
}

// RedirectSlashes is a middleware that will match request paths with a trailing
// slash and redirect to the same path, less the trailing slash.
//
// NOTE: RedirectSlashes middleware is *incompatible* with http.FileServer,
// see https://github.com/malivvan/server/issues/343
func RedirectSlashes(next server.Handler) server.Handler {
	fn := func(w server.ResponseWriter, r *server.Request) {
		var path string
		rctx := server.RouteContext(r.Context())
		if rctx != nil && rctx.RoutePath != "" {
			path = rctx.RoutePath
		} else {
			path = r.URL.Path
		}

		if len(path) > 1 && path[len(path)-1] == '/' {
			// Normalize backslashes to forward slashes to prevent "/\evil.com" style redirects
			// that some clients may interpret as protocol-relative.
			path = strings.ReplaceAll(path, `\`, `/`)

			// Collapse leading/trailing slashes and force a single leading slash.
			path := "/" + strings.Trim(path, "/")

			if r.URL.RawQuery != "" {
				path = fmt.Sprintf("%s?%s", path, r.URL.RawQuery)
			}
			http.Redirect(w, r.Request, path, 301)
			return
		}

		next.ServeHTTP(w, r)
	}
	return server.HandlerFunc(fn)
}

// StripPrefix is a middleware that will strip the provided prefix from the
// request path before handing the request over to the next handler.
func StripPrefix(prefix string) func(server.Handler) server.Handler {
	return func(next server.Handler) server.Handler {
		return server.HandlerFunc(func(w server.ResponseWriter, r *server.Request) {
			if p := strings.TrimPrefix(r.URL.Path, prefix); len(p) < len(r.URL.Path) {
				r2 := new(server.Request)
				*r2 = *r
				r2.URL = &url.URL{}
				*r2.URL = *r.URL
				r2.URL.Path = p
				next.ServeHTTP(w, r2)
			} else {
				next.ServeHTTP(w, r)
			}
		})
	}
}
