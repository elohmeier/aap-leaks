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

func TestAggregatorCoalescingBlastRadiusAndFormats(t *testing.T) {
	agg := NewAggregator()

	// Two overlapping rules hitting the exact same location/field should coalesce into 1 finding.
	patShort := Finding{
		Severity:     SeverityConfirmed,
		RuleID:       "gitlab-pat",
		Description:  "GitLab token",
		Surface:      "job_event.res",
		Controller:   "live",
		Organization: "org_platform",
		JobTemplate:  "jt_deploy",
		Task:         "Clone <script>alert(1)</script> repo",
		TaskPath:     "/runner/project/site.yml:12",
		SourceURL:    "https://git.example.com/team/repo/-/blob/abc123/site.yml#L12",
		JSONPath:     "res.invocation.module_args.repo",
		SecretLength: 26,
		Fingerprint:  "hmac-sha256:pat1",
	}
	patLong := patShort
	patLong.RuleID = "gitlab-pat-routable-versioned"
	patLong.SecretLength = 54
	patLong.DedupKey = ""

	agg.Add(patShort, 1001, "2026-01-15T10:00:00Z")
	agg.Add(patLong, 1002, "2026-01-15T10:05:00Z")

	// Same secret fingerprint propagating across two different orgs/templates triggers BlastRadius.
	jwtOrigin := Finding{
		Severity:     SeverityConfirmed,
		RuleID:       "jwt",
		Description:  "JWT leaked via set_stats",
		Surface:      "job.artifacts",
		Controller:   "live",
		Organization: "org_a",
		JobTemplate:  "jt_origin",
		JSONPath:     "artifacts.msg",
		SecretLength: 280,
		Entropy:      5.6,
		Fingerprint:  "hmac-sha256:sharedjwt",
	}
	jwtDownstream := Finding{
		Severity:     SeverityConfirmed,
		RuleID:       "jwt",
		Description:  "JWT propagated into extra_vars",
		Surface:      "job.extra_vars",
		Controller:   "live",
		Organization: "org_b",
		JobTemplate:  "jt_downstream",
		JSONPath:     "extra_vars.msg",
		SecretLength: 280,
		Entropy:      5.6,
		Fingerprint:  "hmac-sha256:sharedjwt",
	}
	agg.Add(jwtOrigin, 2001, "2026-01-15T10:00:00Z")
	agg.Add(jwtDownstream, 2002, "2026-01-15T10:01:00Z")

	findings := agg.Findings()
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings after coalescing overlapping gitlab rules, got %d: %+v", len(findings), findings)
	}

	var coalescedFound bool
	for _, f := range findings {
		if f.RuleID == "gitlab-pat-routable-versioned" {
			coalescedFound = true
			if len(f.RelatedRules) != 1 || f.RelatedRules[0] != "gitlab-pat" {
				t.Errorf("expected related_rules=[gitlab-pat], got %v", f.RelatedRules)
			}
		}
	}
	if !coalescedFound {
		t.Error("expected coalesced gitlab-pat-routable-versioned finding")
	}

	rep := Report{
		Tool:        "aap-leaks",
		Version:     "test",
		GeneratedAt: time.Now().UTC(),
		AAPUIURL:    "https://aap.example.com",
		Stats: Stats{
			ScannedEvents:   10,
			CensoredEvents:  2,
			RawFindings:     agg.RawCount(),
			DedupedFindings: len(findings),
		},
		Findings: findings,
	}
	rep.Enrich()

	if len(rep.RuleSummary) != 3 {
		t.Fatalf("expected 3 rule summary entries, got %+v", rep.RuleSummary)
	}
	if len(rep.BlastRadius) != 1 || len(rep.BlastRadius[0].Organizations) != 2 || rep.BlastRadius[0].DistinctSecrets != 1 {
		t.Fatalf("expected 1 cross-org blast-radius cluster, got %+v", rep.BlastRadius)
	}
	if len(rep.OrgScorecard) != 3 {
		t.Fatalf("expected 3 orgs in scorecard, got %+v", rep.OrgScorecard)
	}

	// Verify all output formats render cleanly.
	for _, format := range []string{"table", "json", "jsonl", "sarif", "prometheus", "html", "markdown", "gitlab-codequality"} {
		var buf bytes.Buffer
		if err := Write(&buf, format, rep); err != nil {
			t.Fatalf("Write(%s) failed: %v", format, err)
		}
		if buf.Len() == 0 {
			t.Errorf("Write(%s) produced empty output", format)
		}
		out := buf.String()
		switch format {
		case "sarif":
			var parsed map[string]any
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("invalid SARIF JSON: %v", err)
			}
			if parsed["version"] != "2.1.0" {
				t.Errorf("unexpected SARIF version: %v", parsed["version"])
			}
		case "prometheus":
			if !strings.Contains(out, `aap_leaks_findings{`) {
				t.Errorf("missing prometheus metric in %q", out)
			}
		case "html":
			if !strings.Contains(out, "Findings by Type") || !strings.Contains(out, "Secret Propagation") || !strings.Contains(out, "Organizations") {
				t.Errorf("HTML missing expected sections")
			}
			if strings.Contains(out, "<script") {
				t.Errorf("HTML report must stay static with zero <script> tags")
			}
			if strings.Contains(out, "<script>alert(1)</script>") {
				t.Errorf("unescaped script tag found in HTML output")
			}
		case "markdown":
			if !strings.Contains(out, "## Findings by Type") || !strings.Contains(out, "## Secret Propagation") || !strings.Contains(out, "## Organization Scorecard") {
				t.Errorf("Markdown missing expected sections")
			}
		case "gitlab-codequality":
			var issues []map[string]any
			if err := json.Unmarshal(buf.Bytes(), &issues); err != nil {
				t.Fatalf("invalid gitlab-codequality JSON: %v", err)
			}
			if len(issues) != 3 {
				t.Errorf("expected 3 gitlab codequality issues, got %d", len(issues))
			}
		}
	}

	// MergeReports + SplitByOrg.
	merged := MergeReports("test", rep, rep)
	if len(merged.Findings) != 3 {
		t.Fatalf("expected 3 deduped findings after MergeReports, got %d", len(merged.Findings))
	}
	split := SplitByOrg(merged)
	if len(split) != 3 {
		t.Fatalf("expected 3 split org reports, got %d", len(split))
	}

	// Baseline filtering + annotate mode.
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
	kept, suppressed, diff := bl.Filter(findings, false)
	if len(kept) != 0 || suppressed != 3 || diff.OpenCount != 3 || diff.NewCount != 0 {
		t.Fatalf("unexpected suppress filter result: kept=%d suppressed=%d diff=%+v", len(kept), suppressed, diff)
	}
	annotated, suppressed2, diff2 := bl.Filter(findings, true)
	if len(annotated) != 3 || suppressed2 != 0 || diff2.OpenCount != 3 || annotated[0].BaselineStatus != "open" {
		t.Fatalf("unexpected annotate filter result: len=%d suppressed=%d diff=%+v", len(annotated), suppressed2, diff2)
	}
}

func TestNormalizeJSONPathAndCrossRef(t *testing.T) {
	got := NormalizeJSONPath("res.results[0].patch_results.app01.prod.example.com.msg")
	want := "res.patch_results.<host>.msg"
	if got != want {
		t.Fatalf("NormalizeJSONPath = %q, want %q", got, want)
	}

	rep := Report{
		Findings: []Finding{
			{
				Severity: SeverityConfirmed,
				RuleID:   "gitlab-pat",
				Surface:  "job_event.res",
				TaskPath: "/runner/project/roles/git/tasks/main.yml:13",
			},
			{
				Severity: SeverityHygiene,
				RuleID:   "nolog-git-auth",
				Surface:  "playbook.static",
				File:     "team/repo/roles/git/tasks/main.yml",
				Line:     13,
			},
		},
	}
	rep.Enrich()
	if !rep.Findings[1].ObservedAtRuntime {
		t.Fatal("expected static finding matching runtime task_path to be marked ObservedAtRuntime")
	}
}
