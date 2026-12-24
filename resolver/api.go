package resolver

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// API returns the HTTP admin API and metrics.
func (h *Handler) API() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /add", h.protect(h.AddHttp))
	mux.Handle("POST /allow", h.protect(h.Allow))
	mux.Handle("POST /remove", h.protect(h.Remove))
	mux.Handle("POST /pause", h.protect(h.Pause))
	mux.Handle("POST /resume", h.protect(h.Resume))
	mux.Handle("GET /queries", h.protect(h.Queries))
	mux.Handle("GET /stats", h.protect(h.Stats))
	mux.HandleFunc("GET /status", h.Status)
	mux.HandleFunc("GET /list", h.Get)
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	return mux
}

// protect limits a handler to authorized callers, and keeps web pages from
// calling it through a visitor's browser. Without a token that takes a check of
// the Host header too: a page can point its own domain name at 127.0.0.1 (DNS
// rebinding), and then its requests are neither remote nor cross-origin.
func (h *Handler) protect(next http.HandlerFunc) http.Handler {
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.APIToken != "" {
			want := "Bearer " + h.APIToken
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "missing or wrong API token", http.StatusUnauthorized)
				return
			}
		} else if !isLoopback(r.RemoteAddr) || !isLoopback(r.Host) {
			http.Error(w, "without an API token, this only works from the machine itself, on localhost", http.StatusForbidden)
			return
		}
		next(w, r)
	}))
}

// isLoopback reports whether an address, with or without a port, is localhost
// or a loopback IP address.
func isLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = strings.Trim(address, "[]")
	}
	addr, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && addr.Unmap().IsLoopback())
}
