package resolver

import (
	"io"
	"net/http"
)

// Get lists the blocked entries, one per line.
func (h *Handler) Get(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, item := range h.blocklist.Get() {
		if _, err := io.WriteString(w, item+"\n"); err != nil {
			return
		}
	}
}
