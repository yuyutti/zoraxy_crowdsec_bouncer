package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/decisions"
	"github.com/AnthonyMichaelTDM/zoraxycrowdsecbouncer/mod/info"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
)

const validDecisionStream = `{"new":[{"id":1,"scope":"Ip","value":"192.0.2.1","type":"ban","duration":"1h"}],"deleted":[]}`

func TestDecisionStreamTransportOptionsTLSAndCancellation(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/lapi/v1/decisions/stream" || r.Header.Get("X-Api-Key") != "fixture-only" || r.Header.Get("User-Agent") != info.BOUNCER_USER_AGENT {
			t.Error("LAPI path or authentication changed")
		}
		want := map[string]string{
			"dedup": "false", "additional_pull": "false", "scopes": "ip,range", "origins": "cscli,CAPI,lists",
			"scenarios_containing": "a b", "scenarios_not_containing": "skip&",
		}
		query := r.URL.Query()
		for field, value := range want {
			if query.Get(field) != value {
				t.Errorf("query %s=%q, want %q", field, query.Get(field), value)
			}
		}
		if query.Has("community_pull") {
			t.Error("true community pull should use LAPI's default")
		}
		if query.Get("startup") == "false" {
			<-r.Context().Done()
			return
		}
		if query.Get("startup") != "true" {
			t.Error("full pull missing startup=true")
		}
		fmt.Fprint(w, validDecisionStream)
	}))
	defer server.Close()
	b := &csbouncer.StreamBouncer{
		APIKey: "fixture-only", APIUrl: server.URL + "/lapi", UserAgent: info.BOUNCER_USER_AGENT,
		TickerInterval: "10s", Scopes: []string{"ip", "range"}, Origins: []string{"cscli", "CAPI", "lists"},
		ScenariosContaining: []string{"a b"}, ScenariosNotContaining: []string{"skip&"},
	}
	b.Opts.CommunityPull = true
	if err := b.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := decisionStreamFetcher(b)(context.Background(), true); err == nil {
		t.Fatal("untrusted server certificate accepted")
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	b.CAPath = ca
	if err := b.Init(); err != nil {
		t.Fatal(err)
	}
	fetch := decisionStreamFetcher(b)
	if update, err := fetch(context.Background(), true); err != nil || len(update.New) != 1 {
		t.Fatalf("trusted TLS stream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := fetch(ctx, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("delta timeout was lost: %v", err)
	}
}

func TestDecisionStreamRejectsIncompleteResponse(t *testing.T) {
	type reply struct {
		status int
		body   string
	}
	var next atomic.Pointer[reply]
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			t.Error("unexpected redirect with API credential")
		}
		if r.URL.Query().Get("community_pull") != "false" || r.URL.Query().Has("additional_pull") {
			t.Error("community/additional filters changed")
		}
		response := next.Load()
		if response.status == http.StatusFound {
			w.Header().Set("Location", "/redirected")
		}
		w.WriteHeader(response.status)
		fmt.Fprint(w, response.body)
	}))
	defer server.Close()
	b := &csbouncer.StreamBouncer{APIKey: "fixture-only", APIUrl: server.URL, TickerInterval: "10s"}
	b.Opts.AdditionalPull = true
	if err := b.Init(); err != nil {
		t.Fatal(err)
	}
	fetch := decisionStreamFetcher(b)
	next.Store(&reply{200, validDecisionStream})
	cache := decisions.NewCache()
	update, err := fetch(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	cache.Replace(update)
	for _, invalid := range []string{"", "null", "{}", `{"new":[]}`, `{"new":[],"deleted":[]`, `{"new":[null],"deleted":[]}`, `{"new":[{"value":"192.0.2.1"}],"deleted":[]}`, `{"new":[],"new":[],"deleted":[]}`, validDecisionStream + " {}"} {
		next.Store(&reply{200, invalid})
		if update, err := fetch(context.Background(), true); err == nil || update != nil {
			t.Fatalf("incomplete response accepted: %q", invalid)
		}
	}
	next.Store(&reply{206, validDecisionStream})
	if update, err := fetch(context.Background(), true); err == nil || update != nil {
		t.Fatal("206 was accepted as a full snapshot")
	}
	next.Store(&reply{302, validDecisionStream})
	if update, err := fetch(context.Background(), true); err == nil || update != nil {
		t.Fatal("redirect was accepted as a full snapshot")
	}
	if _, found := cache.LookupBan("192.0.2.1"); !found {
		t.Fatal("incomplete response cleared existing ban")
	}
	update, err = decodeDecisionStream(strings.NewReader(`{"deleted":null,"new":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	cache.Replace(update)
	if cache.ActiveCount() != 0 {
		t.Fatal("valid empty snapshot did not clear stale decision")
	}
}
