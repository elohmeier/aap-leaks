package es

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/elohmeier/aap-leaks/internal/aap"
)

func TestSourceToJobEvent_DottedAndNested(t *testing.T) {
	doc := map[string]any{
		"@timestamp":                   "2026-01-15T10:00:00Z",
		"job":                          float64(101),
		"organization.name":            "org_demo",
		"aap.job_template.name":        "jt_demo",
		"aap.project.name":             "prj_demo",
		"aap.controller.id":            "live",
		"event_data.resolved_action":   "ansible.builtin.uri",
		"event_data.task_path":         "/runner/project/site.yml:9",
		"event_data.res.ansible_facts": map[string]any{"token": "redacted-test"},
	}

	ev := SourceToJobEvent(doc)
	if ev.JobID != 101 || ev.Organization != "org_demo" || ev.JobTemplate != "jt_demo" {
		t.Fatalf("unexpected metadata: %+v", ev)
	}
	if ev.TaskAction() != "ansible.builtin.uri" || ev.TaskPath() != "/runner/project/site.yml:9" {
		t.Fatalf("unexpected task metadata: action=%q path=%q", ev.TaskAction(), ev.TaskPath())
	}
}

func TestClient_StreamJobEvents_SearchAfter(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"hits": map[string]any{
					"hits": []map[string]any{
						{
							"_id":     "1",
							"sort":    []any{1700000000000, 0},
							"_source": map[string]any{"job": 1, "event": "runner_on_ok"},
						},
						{
							"_id":     "2",
							"sort":    []any{1700000001000, 1},
							"_source": map[string]any{"job": 2, "event": "runner_on_ok"},
						},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"hits": map[string]any{
				"hits": []map[string]any{
					{
						"_id":     "3",
						"sort":    []any{1700000002000, 2},
						"_source": map[string]any{"job": 3, "event": "runner_on_ok"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var got int
	err = client.StreamJobEvents(context.Background(), QueryOptions{
		Index:     "logs-aap-*",
		Since:     time.Now().Add(-time.Hour),
		BatchSize: 2,
	}, func(ev aap.JobEvent) error {
		got++
		return nil
	})
	if err != nil {
		t.Fatalf("StreamJobEvents error: %v", err)
	}
	if got != 3 || calls != 2 {
		t.Fatalf("expected 3 docs across 2 pages, got docs=%d calls=%d", got, calls)
	}
}
