package aap

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractSecretVarCatalog(t *testing.T) {
	types := []CredentialType{
		{
			ID:   1,
			Name: "Custom Vault",
			Inputs: CredentialTypeInputs{
				Fields: []CredentialField{
					{ID: "vault_url", Secret: false},
					{ID: "vault_token", Secret: true},
				},
			},
			Injectors: CredentialInjectors{
				ExtraVars: map[string]string{
					"my_vault_url":   "{{ vault_url }}",
					"my_vault_token": "{{ vault_token }}",
				},
				Env: map[string]string{
					"MY_VAULT_TOKEN": "{{ vault_token }}",
					"MY_VAULT_URL":   "{{ vault_url }}",
				},
			},
		},
	}

	cat := ExtractSecretVarCatalog(types)
	if len(cat.ExtraVars) != 1 || cat.ExtraVars[0] != "my_vault_token" {
		t.Fatalf("unexpected ExtraVars: %v", cat.ExtraVars)
	}
	if len(cat.EnvVars) != 1 || cat.EnvVars[0] != "MY_VAULT_TOKEN" {
		t.Fatalf("unexpected EnvVars: %v", cat.EnvVars)
	}
}

func TestClient_ReadOnlyPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/controller/v2/jobs/10/job_events/":
			page := r.URL.Query().Get("page")
			if page == "" || page == "1" {
				next := "https://aap.example.com/api/controller/v2/jobs/10/job_events/?page=2"
				_ = json.NewEncoder(w).Encode(pageEnvelope[JobEvent]{
					Count:   2,
					Next:    &next,
					Results: []JobEvent{{ID: 1, JobID: 10, Event: "runner_on_ok"}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(pageEnvelope[JobEvent]{
				Count:   2,
				Results: []JobEvent{{ID: 2, JobID: 10, Event: "runner_on_ok"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(ClientConfig{
		BaseURL: srv.URL,
		Token:   "test-token",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var count int
	err = client.StreamJobEvents(context.Background(), 10, DefaultRunnerEvents, func(ev JobEvent) error {
		count++
		return nil
	})
	if err != nil {
		t.Fatalf("StreamJobEvents: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 paginated events, got %d", count)
	}
}

func TestReadEventsFromReader_Formats(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  int
	}{
		{
			name:  "json array",
			input: `[{"id":1,"job":10,"event":"runner_on_ok"},{"id":2,"job":10,"event":"runner_on_ok"}]`,
			want:  2,
		},
		{
			name:  "aap envelope",
			input: `{"count":1,"results":[{"id":1,"job":10,"event":"runner_on_ok"}]}`,
			want:  1,
		},
		{
			name:  "jsonl",
			input: "{\"id\":1,\"job\":10}\n{\"id\":2,\"job\":10}\n",
			want:  2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got int
			err := ReadEventsFromReader(strings.NewReader(tc.input), func(JobEvent) error {
				got++
				return nil
			})
			if err != nil {
				t.Fatalf("ReadEventsFromReader error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("want %d events, got %d", tc.want, got)
			}
		})
	}
}

func TestBuildSourceURL(t *testing.T) {
	cases := []struct {
		scm, rev, taskPath, want string
	}{
		{
			scm:      "https://git.example.com/team/repo.git",
			rev:      "abc1234",
			taskPath: "/runner/project/roles/app/tasks/main.yml:13",
			want:     "https://git.example.com/team/repo/-/blob/abc1234/roles/app/tasks/main.yml#L13",
		},
		{
			scm:      "git@github.com:org/playbooks.git",
			rev:      "main",
			taskPath: "/runner/project/site.yml:42",
			want:     "https://github.com/org/playbooks/blob/main/site.yml#L42",
		},
		{
			scm:      "https://oauth2:secret@git.example.com/team/repo.git",
			rev:      "main",
			taskPath: "/runner/project/site.yml:5",
			want:     "https://git.example.com/team/repo/-/blob/main/site.yml#L5",
		},
		{
			scm:      "https://git.example.com/team/repo.git",
			rev:      "main",
			taskPath: "/runner/requirements_collections/ansible_collections/foo/bar/tasks/main.yml:10",
			want:     "",
		},
	}
	for _, tc := range cases {
		if got := BuildSourceURL(tc.scm, tc.rev, tc.taskPath); got != tc.want {
			t.Errorf("BuildSourceURL(%q, %q, %q) = %q, want %q", tc.scm, tc.rev, tc.taskPath, got, tc.want)
		}
	}
}
