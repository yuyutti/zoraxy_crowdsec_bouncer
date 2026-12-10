package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	csbouncer "github.com/crowdsecurity/go-cs-bouncer"
)

const maxDecisionStreamBytes = 512 << 20

var errInvalidDecisionStream = errors.New("invalid LAPI decision stream")

func decisionStreamFetcher(b *csbouncer.StreamBouncer) streamFetch {
	api := b.APIClient
	// Keep the official API key/certificate transport and trust store. The key
	// transport adds the credential on each hop, so use the configured endpoint directly.
	client := *api.GetClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	params := url.Values{"dedup": {"false"}}
	if !b.Opts.CommunityPull {
		params.Set("community_pull", "false")
	}
	if !b.Opts.AdditionalPull {
		params.Set("additional_pull", "false")
	}
	for key, value := range map[string]string{
		"scopes": b.Opts.Scopes, "origins": b.Opts.Origins,
		"scenarios_containing": b.Opts.ScenariosContaining, "scenarios_not_containing": b.Opts.ScenariosNotContaining,
	} {
		if value != "" {
			params.Set(key, value)
		}
	}
	endpoint := api.URLPrefix + "/decisions/stream?"
	params.Set("startup", "true")
	fullURL := endpoint + params.Encode()
	params.Set("startup", "false")
	deltaURL := endpoint + params.Encode()

	return func(ctx context.Context, full bool) (update *models.DecisionsStreamResponse, err error) {
		csbouncer.TotalLAPICalls.Inc()
		defer func() {
			if err != nil {
				csbouncer.TotalLAPIError.Inc()
			}
		}()
		path := deltaURL
		if full {
			path = fullURL
		}
		request, err := api.PrepareRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("User-Agent", api.UserAgent)
		response, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return nil, errors.New("LAPI decision stream did not return HTTP 200")
		}
		update, err = decodeDecisionStream(response.Body)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return update, err
	}
}

// Decode each array item without retaining a second copy of the full JSON body.
// Require both keys and a clean EOF before returning anything to the cache.
func decodeDecisionStream(body io.Reader) (*models.DecisionsStreamResponse, error) {
	limited := &io.LimitedReader{R: body, N: maxDecisionStreamBytes + 1}
	decoder := json.NewDecoder(limited)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errInvalidDecisionStream
	}
	var update models.DecisionsStreamResponse
	var seenNew, seenDeleted bool
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, errInvalidDecisionStream
		}
		switch {
		case key == "new" && !seenNew:
			seenNew = true
			update.New, err = decodeDecisions(decoder)
		case key == "deleted" && !seenDeleted:
			seenDeleted = true
			update.Deleted, err = decodeDecisions(decoder)
		default:
			return nil, errInvalidDecisionStream
		}
		if err != nil {
			return nil, errInvalidDecisionStream
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || !seenNew || !seenDeleted {
		return nil, errInvalidDecisionStream
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) || limited.N <= 0 {
		return nil, errInvalidDecisionStream
	}
	return &update, nil
}

func decodeDecisions(decoder *json.Decoder) ([]*models.Decision, error) {
	token, err := decoder.Token()
	if err != nil || token == nil {
		return nil, err // Older LAPI versions can encode an empty list as null.
	}
	if token != json.Delim('[') {
		return nil, errInvalidDecisionStream
	}
	var list []*models.Decision
	for decoder.More() {
		var decision *models.Decision
		if err := decoder.Decode(&decision); err != nil {
			return nil, err
		}
		if decision == nil || decision.ID <= 0 {
			return nil, errInvalidDecisionStream
		}
		list = append(list, decision)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return nil, errInvalidDecisionStream
	}
	return list, nil
}
