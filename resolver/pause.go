package resolver

import (
	"encoding/json"
	"net/http"
	"time"
)

// Pause turns blocking off for the time in the duration query parameter.
func (h *Handler) Pause(w http.ResponseWriter, r *http.Request) {
	d, err := time.ParseDuration(r.URL.Query().Get("duration"))
	if err != nil {
		http.Error(w, "duration must look like 90s, 5m or 1h", http.StatusBadRequest)
		return
	}
	if _, err := h.blocklist.Pause(d); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	h.Status(w, r)
}

// Resume turns blocking back on.
func (h *Handler) Resume(w http.ResponseWriter, r *http.Request) {
	h.blocklist.Resume()
	h.Status(w, r)
}

// Status tells whether blocking is on and, if not, when it resumes.
func (h *Handler) Status(w http.ResponseWriter, _ *http.Request) {
	var status struct {
		Blocking    bool   `json:"blocking"`
		PausedUntil string `json:"paused_until,omitempty"`
	}
	until := h.blocklist.PausedUntil()
	status.Blocking = until.IsZero()
	if !until.IsZero() {
		status.PausedUntil = until.UTC().Format(time.RFC3339)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}
