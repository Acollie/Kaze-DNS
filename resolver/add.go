package resolver

import (
	"dns-server/blocklist"
	"errors"
	"net/http"
)

// AddHttp blocks the domain in the inputURL query parameter.
func (h *Handler) AddHttp(w http.ResponseWriter, r *http.Request) {
	if err := h.blocklist.Add(r.URL.Query().Get(httpInputQuery)); err != nil {
		changeError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// Allow exempts the domain in the inputURL query parameter from blocking.
func (h *Handler) Allow(w http.ResponseWriter, r *http.Request) {
	if err := h.blocklist.Allow(r.URL.Query().Get(httpInputQuery)); err != nil {
		changeError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// changeError reports why a change to the blocklist failed.
func changeError(w http.ResponseWriter, err error) {
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, blocklist.ErrDoesNotExist):
		status = http.StatusNotFound
	case errors.Is(err, blocklist.ErrNotSaved):
		status = http.StatusInternalServerError
	}
	http.Error(w, err.Error(), status)
}
