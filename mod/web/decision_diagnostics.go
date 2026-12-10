package web

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/dynamiccapture"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
)

type decisionDiagnostic struct {
	At     time.Time      `json:"at"`
	Reason string         `json:"reason"`
	Match  *decisions.Ban `json:"match,omitempty"`
}

type decisionDiagnosticsResponse struct {
	IP     *netip.Addr          `json:"ip,omitempty"`
	Match  *decisions.Ban       `json:"match"`
	Recent []decisionDiagnostic `json:"recentDenials"`
}

// RegisterDecisionDiagnostics adds a read-only endpoint to the same loopback
// management mux used by config-status and the Zoraxy plugin UI.
func RegisterDecisionDiagnostics(mux *http.ServeMux, cache *decisions.Cache, denials *dynamiccapture.Denials) {
	mux.HandleFunc("GET "+info.UI_PATH+"api/decision-diagnostics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid query"}`))
			return
		}
		response := decisionDiagnosticsResponse{Recent: make([]decisionDiagnostic, 0)}
		if query.Has("ip") {
			match, found := cache.LookupBan(query.Get("ip"))
			if !match.IP.IsValid() {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":"invalid ip"}`))
				return
			}
			response.IP = &match.IP
			if found {
				response.Match = &match
			}
		}
		for _, denial := range denials.Recent() {
			if response.IP != nil && denial.Ban.IP != *response.IP {
				continue
			}
			event := decisionDiagnostic{At: denial.At, Reason: "ip-resolution-error"}
			if denial.Ban.IP.IsValid() {
				event.Reason = "ban"
				event.Match = &denial.Ban
			}
			response.Recent = append(response.Recent, event)
		}
		json.NewEncoder(w).Encode(response)
	})
}
