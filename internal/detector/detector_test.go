package detector

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/elohmeier/aap-leaks/internal/aap"
	"github.com/elohmeier/aap-leaks/internal/report"
)

func TestDetector_JobEvents_DetectsAndRedactsSecrets(t *testing.T) {
	det, err := New(Options{
		FingerprintKey:  []byte("test-hmac-key-material"),
		KnownSecretVars: []string{"custom_vault_pass"},
	})
	if err != nil {
		t.Fatalf("New detector failed: %v", err)
	}

	fakeGitLabToken := "glpat-" + "AbCdEfGhIjKlMnOpQrSt" // synthetic fixture
	fakeBearer := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIiwiaWF0IjoxNzAwMDAwMDAwfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	fakeUnprefixedPass := "K9x!mP2qR7vL4zW8#nT1"

	t.Run("detects exposed token and auth header, redacts 100%", func(t *testing.T) {
		ev := aap.JobEvent{
			JobID:        42,
			Organization: "org_platform",
			Project:      "prj_demo",
			JobTemplate:  "jt_demo",
			Playbook:     "site.yml",
			Task:         "Call API",
			Event:        "runner_on_ok",
			EventData: map[string]any{
				"resolved_action": "ansible.builtin.uri",
				"task_path":       "/runner/project/roles/api/tasks/main.yml:14",
				"res": map[string]any{
					"invocation": map[string]any{
						"module_args": map[string]any{
							"headers": map[string]any{
								"Authorization": "Bearer " + fakeBearer,
								"PRIVATE-TOKEN": fakeGitLabToken,
							},
						},
					},
				},
			},
		}

		findings, censored, err := det.ScanJobEvent(context.Background(), ev)
		if err != nil {
			t.Fatalf("ScanJobEvent error: %v", err)
		}
		if censored {
			t.Fatal("expected uncensored event")
		}
		if len(findings) == 0 {
			t.Fatal("expected findings for exposed tokens")
		}
		for _, f := range findings {
			if strings.Contains(f.RedactedMatch, fakeGitLabToken) || strings.Contains(f.RedactedMatch, fakeBearer) {
				t.Fatalf("raw secret leaked into RedactedMatch: %q", f.RedactedMatch)
			}
			if !strings.HasPrefix(f.Fingerprint, "hmac-sha256:") {
				t.Errorf("expected hmac-sha256 fingerprint, got %q", f.Fingerprint)
			}
			if f.TaskPath != "/runner/project/roles/api/tasks/main.yml:14" {
				t.Errorf("unexpected task_path: %q", f.TaskPath)
			}
		}
	})

	t.Run("detects unprefixed password under synced custom credential var in ansible_facts", func(t *testing.T) {
		ev := aap.JobEvent{
			JobID: 43,
			Event: "runner_on_ok",
			EventData: map[string]any{
				"resolved_action": "ansible.builtin.set_fact",
				"task_path":       "/runner/project/tasks/creds.yml:7",
				"res": map[string]any{
					"ansible_facts": map[string]any{
						"custom_vault_pass": fakeUnprefixedPass,
					},
				},
			},
		}

		findings, _, err := det.ScanJobEvent(context.Background(), ev)
		if err != nil {
			t.Fatalf("ScanJobEvent error: %v", err)
		}
		if len(findings) == 0 {
			t.Fatal("expected finding for custom_vault_pass")
		}
		for _, f := range findings {
			if strings.Contains(f.RedactedMatch, fakeUnprefixedPass) {
				t.Fatalf("raw password leaked into RedactedMatch: %q", f.RedactedMatch)
			}
		}
	})

	t.Run("detects base64-encoded secret in stdout via recursive decoding", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte("PRIVATE-TOKEN: " + fakeGitLabToken))
		ev := aap.JobEvent{
			JobID:  44,
			Event:  "runner_on_ok",
			Stdout: "ok: [host1] => {\"payload\": \"" + encoded + "\"}",
			EventData: map[string]any{
				"resolved_action": "ansible.builtin.debug",
			},
		}
		findings, _, err := det.ScanJobEvent(context.Background(), ev)
		if err != nil {
			t.Fatalf("ScanJobEvent error: %v", err)
		}
		if len(findings) == 0 {
			t.Fatal("expected finding for base64-encoded token")
		}
	})

	t.Run("skips censored no_log events and common Ansible metadata false positives", func(t *testing.T) {
		censoredEv := aap.JobEvent{
			JobID: 45,
			Event: "runner_on_ok",
			EventData: map[string]any{
				"res": map[string]any{
					"censored":        "the output has been hidden due to the fact that 'no_log: true' was specified for this result",
					"_ansible_no_log": true,
				},
			},
		}
		findings, censored, err := det.ScanJobEvent(context.Background(), censoredEv)
		if err != nil || !censored || len(findings) != 0 {
			t.Fatalf("expected censored=true and 0 findings, got censored=%v len=%d err=%v", censored, len(findings), err)
		}

		noisyEv := aap.JobEvent{
			JobID: 46,
			Event: "runner_on_ok",
			EventData: map[string]any{
				"resolved_action": "ansible.builtin.user",
				"res": map[string]any{
					"invocation": map[string]any{
						"module_args": map[string]any{
							"password":        "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER",
							"update_password": "always",
							"ssh_key_bits":    "4096",
							"ssh_key_type":    "ed25519",
							"ssh_key_file":    "/home/app/.ssh/id_ed25519",
							"passno":          "0",
						},
					},
					"password":                   "NOT_LOGGING_PASSWORD",
					"access_key_expiration_date": "2027-01-15",
					"related": map[string]any{
						"credentials": "/api/controller/v2/job_templates/10/credentials/",
					},
				},
			},
		}
		findings, censored, err = det.ScanJobEvent(context.Background(), noisyEv)
		if err != nil || censored || len(findings) != 0 {
			t.Fatalf("expected 0 false positives on Ansible metadata, got %+v (err=%v)", findings, err)
		}
	})
}

func TestDetector_JobArtifactsAndTemplates(t *testing.T) {
	det, err := New(Options{})
	if err != nil {
		t.Fatalf("New detector failed: %v", err)
	}

	fakeToken := "glpat-" + "ZxCvBnMaSdFgHjKlQwEr"
	job := aap.Job{
		ID:        99,
		Playbook:  "deploy.yml",
		ExtraVars: "app_name: demo\napi_token: " + fakeToken + "\nencrypted_pw: $encrypted$\n",
		Artifacts: map[string]any{
			"service_token": fakeToken,
		},
	}

	findings, err := det.ScanJobMetadata(context.Background(), job, "prod")
	if err != nil {
		t.Fatalf("ScanJobMetadata error: %v", err)
	}
	if len(findings) < 2 {
		t.Fatalf("expected findings in both extra_vars and artifacts, got %d", len(findings))
	}

	jt := aap.JobTemplate{
		ID:        7,
		Name:      "jt_deploy",
		Playbook:  "deploy.yml",
		DiffMode:  true,
		Verbosity: 3,
	}
	jt.SummaryFields.Credentials = []aap.NamedRef{{ID: 1, Name: "cred_vault"}}
	spec := &aap.SurveySpec{
		Name: "Deploy survey",
		Spec: []aap.SurveyQuestion{
			{Variable: "db_password", Type: "text"},
			{Variable: "env_name", Type: "text"},
		},
	}

	auditFindings, err := det.AuditJobTemplate(context.Background(), jt, spec, "prod")
	if err != nil {
		t.Fatalf("AuditJobTemplate error: %v", err)
	}
	rulesSeen := make(map[string]bool)
	for _, f := range auditFindings {
		rulesSeen[f.RuleID] = true
		if f.Severity != report.SeverityHygiene {
			t.Errorf("expected HYGIENE for %s, got %s", f.RuleID, f.Severity)
		}
	}
	for _, want := range []string{
		"aap-survey-non-password-secret",
		"aap-template-diff-mode-with-credentials",
		"aap-template-high-verbosity-with-credentials",
	} {
		if !rulesSeen[want] {
			t.Errorf("expected posture rule %q in %v", want, rulesSeen)
		}
	}
}
