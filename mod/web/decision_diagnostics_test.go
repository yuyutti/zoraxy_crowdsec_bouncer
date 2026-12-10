package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/config"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/dynamiccapture"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/metrics"
	plugin "github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/zoraxy_plugin"
	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/sirupsen/logrus"
)

func TestDecisionDiagnosticsUsesRequestMatch(t *testing.T) {
	cache := decisions.NewCache()
	denials := &dynamiccapture.Denials{}
	scope, value, kind, duration, origin, scenario := "Range", "192.0.2.0/24", "ban", "1h", "lists", "fixture-range"
	cache.Apply(&models.DecisionsStreamResponse{New: []*models.Decision{{ID: 42, Scope: &scope, Value: &value, Type: &kind, Duration: &duration, Origin: &origin, Scenario: &scenario}}})
	mh := metrics.NewMetricsHandler(logrus.New())
	cfg := &config.PluginConfig{}
	if err := cfg.PostProcess(); err != nil {
		t.Fatal(err)
	}
	dynamiccapture.SniffHandler(mh, cfg, &plugin.DynamicSniffForwardRequest{ClientIP: "::ffff:192.0.2.15", Header: http.Header{"Cookie": {"fixture-secret"}}}, cache, denials)
	dynamiccapture.SniffHandler(mh, cfg, &plugin.DynamicSniffForwardRequest{ClientIP: "bad"}, cache, denials)
	mux := http.NewServeMux()
	RegisterDecisionDiagnostics(mux, cache, denials)
	get := func(query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/decision-diagnostics"+query, nil))
		return w
	}
	if w := get(""); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "fixture-secret") {
		t.Fatalf("wrong diagnostics response: %s", w.Body)
	} else {
		var response decisionDiagnosticsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if len(response.Recent) != 2 || response.Recent[0].Reason != "ip-resolution-error" || response.Recent[0].Match != nil || response.Recent[1].Reason != "ban" {
			t.Fatalf("wrong history: %+v", response.Recent)
		}
	}
	w := get("?ip=::ffff:192.0.2.15")
	var response decisionDiagnosticsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	match := response.Match
	if match == nil || match.ID != 42 || match.IP.String() != "192.0.2.15" || match.Prefix.String() != value || match.Scope != scope || match.Origin != origin || match.Scenario != scenario || !match.ExpiresAt.After(time.Now()) {
		t.Fatalf("wrong cache match: %+v", match)
	}
	if len(response.Recent) != 1 || response.Recent[0].Match == nil || *response.Recent[0].Match != *match {
		t.Fatalf("request and lookup match disagree: %+v", response.Recent)
	}
	if w := get("?ip=fe80::1%25eth0"); w.Code != http.StatusBadRequest {
		t.Fatalf("zoned IP returned HTTP %d", w.Code)
	}
}
