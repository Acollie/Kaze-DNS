package resolver

import "net/http"

// Remove unblocks the domain in the inputURL query parameter.
func (h *Handler) Remove(w http.ResponseWriter, r *http.Request) {
	if err := h.blocklist.Remove(r.URL.Query().Get(httpInputQuery)); err != nil {
		changeError(w, err)
	}
}
