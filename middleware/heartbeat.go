package middleware

import (
	"strings"

	"github.com/malivvan/http"
	"github.com/malivvan/server"
)

// Heartbeat endpoint middleware useful to setting up a path like
// `/ping` that load balancers or uptime testing external services
// can make a request before hitting any routes. It's also convenient
// to place this above ACL middlewares as well.
func Heartbeat(endpoint string) func(server.Handler) server.Handler {
	f := func(h server.Handler) server.Handler {
		fn := func(w server.ResponseWriter, r *server.Request) {
			if (r.Method == "GET" || r.Method == "HEAD") && strings.EqualFold(r.URL.Path, endpoint) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				w.Write([]byte("."))
				return
			}
			h.ServeHTTP(w, r)
		}
		return server.HandlerFunc(fn)
	}
	return f
}
