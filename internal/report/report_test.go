package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAggregatorBaselineAndFormats(t *testing.T) {
	agg := NewAggregator()
	base := Finding{
		Severity:     SeverityConfirmed,
		RuleID:       "gitlab-pat",
		Description:  "GitLab token",
		Surface:      "job_event.res",
		Controller:   "live",
		Organization: "org_platform",
		JobTemplate:  "jt_deploy",
		TaskPath:     "/runner/project/site.yml:12",
		JSONPath:     "res.invocation.module_args.headers.PRIVATE-TOKEN",
		Fingerprint:  "hmac-sha256:aaa",
	}

	agg.Add(base, 1001, "2026-01-15T10:00:00Z")
	agg.Add(base, 1002, "2026-01-15T10:05:00Z")

	findings := agg.Findings()
	if len(findings) != 1 {
		t.Fatalf("expected 1 deduped finding, got %d", len(findings))
	}
	if findings[0].Occurrences != 2 || len(findings[0].SampleJobIDs) != 2 {
		t.Fatalf("unexpected dedup counts: %+v", findings[0])
	}

	rep := Report{
		Tool:        "aap-leaks",
		Version:     "test",
		GeneratedAt: time.Now().UTC(),
		Stats: Stats{
			ScannedEvents:   10,
			CensoredEvents:  2,
			RawFindings:     2,
			DedupedFindings: 1,
		},
		Findings: findings,
	}

	// Verify all output formats render cleanly.
	for _, format := range []string{"table", "json", "jsonl", "sarif", "prometheus"} {
		var buf bytes.Buffer
		if err := Write(&buf, format, rep); err != nil {
			t.Fatalf("Write(%s) failed: %v", format, err)
		}
		if buf.Len() == 0 {
			t.Errorf("Write(%s) produced empty output", format)
		}
		if format == "sarif" {
			var parsed map[string]any
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("invalid SARIF JSON: %v", err)
			}
			if parsed["version"] != "2.1.0" {
				t.Errorf("unexpected SARIF version: %v", parsed["version"])
			}
		}
		if format == "prometheus" && !strings.Contains(buf.String(), `aap_leaks_findings{`) {
			t.Errorf("missing prometheus metric in %q", buf.String())
		}
	}

	// Baseline filtering.
	blPath := filepath.Join(t.TempDir(), "baseline.json")
	var jsonBuf bytes.Buffer
	_ = Write(&jsonBuf, "json", rep)
	if err := os.WriteFile(blPath, jsonBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	bl, err := LoadBaseline(blPath)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	kept, suppressed := bl.Filter(findings)
	if len(kept) != 0 || suppressed != 1 {
		t.Fatalf("expected 0 kept and 1 suppressed, got kept=%d suppressed=%d", len(kept), suppressed)
	}
}
