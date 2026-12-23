package es

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/elohmeier/aap-leaks/internal/aap"
)

// ClientConfig configures a read-only Elasticsearch / OpenSearch client.
type ClientConfig struct {
	BaseURL    string
	Username   string
	Password   string
	APIKey     string
	Token      string
	HostHeader string
	CABundle   string
	Insecure   bool
	Timeout    time.Duration
}

// Client queries awx.analytics.job_events documents via Elasticsearch _search.
type Client struct {
	baseURL    string
	username   string
	password   string
	apiKey     string
	token      string
	hostHeader string
	httpClient *http.Client
}

// NewClient constructs a read-only Elasticsearch client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("elasticsearch base URL is required")
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.Insecure, //nolint:gosec // explicit opt-in for internal certs
	}
	if cfg.HostHeader != "" {
		tlsCfg.ServerName = strings.Split(cfg.HostHeader, ":")[0]
	}
	if cfg.CABundle != "" {
		pemData, err := os.ReadFile(cfg.CABundle)
		if err != nil {
			return nil, fmt.Errorf("read CA bundle: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("no certificates found in CA bundle %q", cfg.CABundle)
		}
		tlsCfg.RootCAs = pool
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	return &Client{
		baseURL:    strings.TrimRight(cfg.BaseURL, "/"),
		username:   cfg.Username,
		password:   cfg.Password,
		apiKey:     cfg.APIKey,
		token:      cfg.Token,
		hostHeader: cfg.HostHeader,
		httpClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		},
	}, nil
}

// QueryOptions controls windowed scanning of awx.analytics.job_events.
type QueryOptions struct {
	Index            string
	Since            time.Time
	Until            time.Time
	ExtraLucene      string
	BatchSize        int
	MaxDocs          int
	SkipNoLog        bool
	RunnerEventsOnly bool
	Slice            time.Duration
}

type searchResponse struct {
	Hits struct {
		Hits []struct {
			ID     string         `json:"_id"`
			Sort   []any          `json:"sort"`
			Source map[string]any `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

type msearchResponse struct {
	Responses []searchResponse `json:"responses"`
}

// StreamJobEvents paginates through Elasticsearch documents using search_after
// and converts each hit into an aap.JobEvent. When opts.Slice > 0, the time range
// is walked in bounded slices to keep Elasticsearch search_after memory small.
func (c *Client) StreamJobEvents(ctx context.Context, opts QueryOptions, yield func(aap.JobEvent) error) error {
	until := opts.Until
	if until.IsZero() {
		until = time.Now().UTC()
	}
	since := opts.Since
	if since.IsZero() {
		since = until.Add(-15 * time.Minute)
	}
	if opts.Slice <= 0 || until.Sub(since) <= opts.Slice {
		_, err := c.streamWindow(ctx, opts, since, until, opts.MaxDocs, yield)
		return err
	}

	remaining := opts.MaxDocs
	for winEnd := until; winEnd.After(since); {
		winStart := winEnd.Add(-opts.Slice)
		if winStart.Before(since) {
			winStart = since
		}
		n, err := c.streamWindow(ctx, opts, winStart, winEnd, remaining, yield)
		if err != nil {
			return err
		}
		if opts.MaxDocs > 0 {
			remaining -= n
			if remaining <= 0 {
				return nil
			}
		}
		winEnd = winStart
	}
	return nil
}

func (c *Client) streamWindow(ctx context.Context, opts QueryOptions, since, until time.Time, maxDocs int, yield func(aap.JobEvent) error) (int, error) {
	batch := opts.BatchSize
	if batch <= 0 || batch > 1000 {
		batch = 250
	}

	filters := []any{
		map[string]any{
			"range": map[string]any{
				"@timestamp": map[string]any{
					"gte": since.UTC().Format(time.RFC3339Nano),
					"lte": until.UTC().Format(time.RFC3339Nano),
				},
			},
		},
		map[string]any{
			"bool": map[string]any{
				"should": []any{
					map[string]any{"term": map[string]any{"logger_name": "awx.analytics.job_events"}},
					map[string]any{"term": map[string]any{"log.logger": "awx.analytics.job_events"}},
				},
				"minimum_should_match": 1,
			},
		},
	}
	if opts.RunnerEventsOnly {
		filters = append(filters, map[string]any{
			"bool": map[string]any{
				"should": []any{
					map[string]any{"terms": map[string]any{"event.action": aap.DefaultRunnerEvents}},
					map[string]any{"terms": map[string]any{"event": aap.DefaultRunnerEvents}},
				},
				"minimum_should_match": 1,
			},
		})
	}
	if strings.TrimSpace(opts.ExtraLucene) != "" {
		filters = append(filters, map[string]any{
			"query_string": map[string]any{
				"query": opts.ExtraLucene,
			},
		})
	}

	boolQuery := map[string]any{
		"filter": filters,
	}
	if opts.SkipNoLog {
		boolQuery["must_not"] = []any{
			map[string]any{"term": map[string]any{"event_data.res._ansible_no_log": true}},
			map[string]any{"exists": map[string]any{"field": "event_data.res.censored"}},
		}
	}

	var searchAfter []any
	seen := 0
	idx := strings.TrimLeft(strings.TrimSpace(opts.Index), "/")
	endpoint := c.baseURL + "/_search"
	if idx != "" {
		endpoint = fmt.Sprintf("%s/%s/_search", c.baseURL, idx)
	}
	useMSearch := false

	for {
		body := map[string]any{
			"size": batch,
			"query": map[string]any{
				"bool": boolQuery,
			},
			"sort": []any{
				map[string]any{"@timestamp": "asc"},
				map[string]any{"_shard_doc": "asc"},
			},
		}
		if len(searchAfter) > 0 {
			body["search_after"] = searchAfter
		}
		payload, err := json.Marshal(body)
		if err != nil {
			return seen, err
		}

		sr, statusCode, errBody, err := c.doSearchRequest(ctx, endpoint, idx, payload, useMSearch)
		if err != nil {
			return seen, err
		}
		// Some proxies (e.g. Grafana Elasticsearch datasource proxy) only permit POST /_msearch.
		if statusCode == http.StatusForbidden && !useMSearch && strings.Contains(strings.ToLower(errBody), "_msearch") {
			useMSearch = true
			endpoint = c.baseURL + "/_msearch"
			sr, statusCode, errBody, err = c.doSearchRequest(ctx, endpoint, idx, payload, true)
			if err != nil {
				return seen, err
			}
		}
		if statusCode < 200 || statusCode >= 300 {
			return seen, fmt.Errorf("elasticsearch search: HTTP %d: %s", statusCode, strings.TrimSpace(errBody))
		}
		if len(sr.Hits.Hits) == 0 {
			return seen, nil
		}

		for _, hit := range sr.Hits.Hits {
			ev := SourceToJobEvent(hit.Source)
			if err := yield(ev); err != nil {
				return seen, err
			}
			seen++
			if maxDocs > 0 && seen >= maxDocs {
				return seen, nil
			}
		}

		lastSort := sr.Hits.Hits[len(sr.Hits.Hits)-1].Sort
		if len(lastSort) == 0 || len(sr.Hits.Hits) < batch {
			return seen, nil
		}
		searchAfter = lastSort
	}
}

func (c *Client) doSearchRequest(ctx context.Context, endpoint, index string, searchBody []byte, useMSearch bool) (searchResponse, int, string, error) {
	var reqBody []byte
	contentType := "application/json"
	if useMSearch {
		hdr := map[string]any{}
		if index != "" {
			hdr["index"] = index
		}
		hb, err := json.Marshal(hdr)
		if err != nil {
			return searchResponse{}, 0, "", err
		}
		reqBody = append(append(append(hb, '\n'), searchBody...), '\n')
		contentType = "application/x-ndjson"
	} else {
		reqBody = searchBody
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return searchResponse{}, 0, "", err
	}
	if c.hostHeader != "" {
		req.Host = c.hostHeader
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	switch {
	case c.apiKey != "":
		req.Header.Set("Authorization", "ApiKey "+c.apiKey)
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	case c.username != "":
		req.SetBasicAuth(c.username, c.password)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return searchResponse{}, 0, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return searchResponse{}, resp.StatusCode, string(snippet), nil
	}
	if useMSearch {
		var mr msearchResponse
		if err := json.NewDecoder(resp.Body).Decode(&mr); err != nil {
			return searchResponse{}, resp.StatusCode, "", fmt.Errorf("decode elasticsearch _msearch response: %w", err)
		}
		if len(mr.Responses) == 0 {
			return searchResponse{}, resp.StatusCode, "", nil
		}
		return mr.Responses[0], resp.StatusCode, "", nil
	}
	var sr searchResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return searchResponse{}, resp.StatusCode, "", fmt.Errorf("decode elasticsearch response: %w", err)
	}
	return sr, resp.StatusCode, "", nil
}

// SourceToJobEvent converts an Elasticsearch _source document (supporting both nested
// JSON objects and dotted-key flattened documents) into an aap.JobEvent.
func SourceToJobEvent(src map[string]any) aap.JobEvent {
	nested := expandDottedMap(src)
	ev := aap.JobEvent{
		JobID:        firstInt(nested, "job", "job_id", "aap.job.id"),
		Counter:      firstInt(nested, "counter"),
		Created:      firstString(nested, "created", "@timestamp"),
		Event:        firstString(nested, "event", "event.action"),
		Play:         firstString(nested, "play", "event_data.play"),
		Playbook:     firstString(nested, "playbook", "event_data.playbook"),
		Role:         firstString(nested, "role", "event_data.role"),
		Task:         firstString(nested, "task", "event_data.task", "aap.task.name"),
		HostName:     firstString(nested, "host_name", "event_data.host", "host.name"),
		Stdout:       firstString(nested, "stdout"),
		Verbosity:    firstInt(nested, "verbosity"),
		Organization: firstString(nested, "organization.name"),
		Project:      firstString(nested, "aap.project.name"),
		JobTemplate:  firstString(nested, "aap.job_template.name"),
		Controller:   firstString(nested, "aap.controller.id"),
	}
	if ed, ok := nested["event_data"].(map[string]any); ok {
		ev.EventData = ed
	}
	return ev
}

func expandDottedMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if m, ok := v.(map[string]any); ok {
			v = expandDottedMap(m)
		}
		if !strings.Contains(k, ".") {
			if existing, ok := out[k].(map[string]any); ok {
				if vm, ok2 := v.(map[string]any); ok2 {
					mergeMaps(existing, vm)
					continue
				}
			}
			out[k] = v
			continue
		}
		parts := strings.Split(k, ".")
		cur := out
		for i := 0; i < len(parts)-1; i++ {
			next, ok := cur[parts[i]].(map[string]any)
			if !ok {
				next = make(map[string]any)
				cur[parts[i]] = next
			}
			cur = next
		}
		cur[parts[len(parts)-1]] = v
	}
	return out
}

func mergeMaps(dst, src map[string]any) {
	for k, v := range src {
		if dm, ok := dst[k].(map[string]any); ok {
			if sm, ok2 := v.(map[string]any); ok2 {
				mergeMaps(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

func lookupPath(m map[string]any, path string) any {
	var cur any = m
	for _, seg := range strings.Split(path, ".") {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = cm[seg]
	}
	return cur
}

func firstString(m map[string]any, paths ...string) string {
	for _, p := range paths {
		if v := lookupPath(m, p); v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func firstInt(m map[string]any, paths ...string) int {
	for _, p := range paths {
		v := lookupPath(m, p)
		switch n := v.(type) {
		case float64:
			if n != 0 {
				return int(n)
			}
		case int:
			if n != 0 {
				return n
			}
		case string:
			if i, err := strconv.Atoi(n); err == nil && i != 0 {
				return i
			}
		}
	}
	return 0
}
