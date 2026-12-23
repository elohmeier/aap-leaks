package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// Severity classifies finding urgency.
type Severity string

const (
	SeverityConfirmed Severity = "CONFIRMED_SECRET"
	SeverityLikely    Severity = "LIKELY_SECRET"
	SeverityHygiene   Severity = "HYGIENE"
)

// SeverityRank returns an integer rank for filtering (--fail-on).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityConfirmed:
		return 3
	case SeverityLikely:
		return 2
	case SeverityHygiene:
		return 1
	default:
		return 0
	}
}

// ParseSeverity parses a CLI severity string (confirmed, likely, hygiene, none).
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none":
		return "", nil
	case "confirmed", "confirmed_secret", "high":
		return SeverityConfirmed, nil
	case "likely", "likely_secret", "medium":
		return SeverityLikely, nil
	case "hygiene", "low", "any":
		return SeverityHygiene, nil
	default:
		return "", fmt.Errorf("unknown severity %q (want confirmed, likely, hygiene, or none)", s)
	}
}

// Finding represents a single redacted secret exposure or no_log hygiene finding.
// Raw secret values are never stored in Finding.
type Finding struct {
	DedupKey      string   `json:"dedup_key"`
	Severity      Severity `json:"severity"`
	RuleID        string   `json:"rule_id"`
	Description   string   `json:"description"`
	Remediation   string   `json:"remediation,omitempty"`
	Confidence    string   `json:"confidence,omitempty"`
	Surface       string   `json:"surface"`
	Controller    string   `json:"controller,omitempty"`
	Organization  string   `json:"organization,omitempty"`
	Project       string   `json:"project,omitempty"`
	JobTemplate   string   `json:"job_template,omitempty"`
	Playbook      string   `json:"playbook,omitempty"`
	Role          string   `json:"role,omitempty"`
	Task          string   `json:"task,omitempty"`
	TaskAction    string   `json:"task_action,omitempty"`
	TaskPath      string   `json:"task_path,omitempty"`
	SCMRevision   string   `json:"scm_revision,omitempty"`
	JSONPath      string   `json:"json_path,omitempty"`
	File          string   `json:"file,omitempty"`
	Line          int      `json:"line,omitempty"`
	RedactedMatch string   `json:"redacted_match,omitempty"`
	SecretLength  int      `json:"secret_length,omitempty"`
	Entropy       float64  `json:"entropy,omitempty"`
	Encodings     []string `json:"encodings,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	Occurrences   int      `json:"occurrences"`
	FirstSeen     string   `json:"first_seen,omitempty"`
	LastSeen      string   `json:"last_seen,omitempty"`
	SampleJobIDs  []int    `json:"sample_job_ids,omitempty"`
	Fingerprints  []string `json:"secret_fingerprints,omitempty"`
}

var arrayIndexRe = regexp.MustCompile(`\[\d+\]`)

// ComputeDedupKey builds a deterministic task-level deduplication key so recurring
// scheduled jobs and repeated loop iterations collapse into one prioritized finding.
func (f *Finding) ComputeDedupKey() string {
	normJSONPath := arrayIndexRe.ReplaceAllString(f.JSONPath, "[*]")
	parts := []string{
		f.Controller,
		f.Organization,
		f.Project,
		f.JobTemplate,
		f.Playbook,
		f.TaskPath,
		f.TaskAction,
		f.Surface,
		normJSONPath,
		f.File,
		strconv.Itoa(f.Line),
		f.RuleID,
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	f.DedupKey = hex.EncodeToString(sum[:12])
	return f.DedupKey
}

// Stats summarizes scan coverage and no_log ratio.
type Stats struct {
	ScannedEvents    int `json:"scanned_events,omitempty"`
	CensoredEvents   int `json:"censored_events,omitempty"`
	ScannedJobs      int `json:"scanned_jobs,omitempty"`
	ScannedTemplates int `json:"scanned_templates,omitempty"`
	ScannedFiles     int `json:"scanned_files,omitempty"`
	ScannedTasks     int `json:"scanned_tasks,omitempty"`
	NoLogTasks       int `json:"no_log_tasks,omitempty"`
	RawFindings      int `json:"raw_findings"`
	DedupedFindings  int `json:"deduped_findings"`
	Suppressed       int `json:"suppressed_by_baseline,omitempty"`
}

// Report is the top-level serialized scan report.
type Report struct {
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Stats       Stats     `json:"stats"`
	Findings    []Finding `json:"findings"`
}

// Aggregator deduplicates findings by task-level DedupKey.
type Aggregator struct {
	byKey map[string]*Finding
	order []string
	raw   int
}

func NewAggregator() *Aggregator {
	return &Aggregator{
		byKey: make(map[string]*Finding),
	}
}

func (a *Aggregator) Add(f Finding, jobID int, timestamp string) {
	a.raw++
	if f.DedupKey == "" {
		f.ComputeDedupKey()
	}
	if existing, ok := a.byKey[f.DedupKey]; ok {
		existing.Occurrences++
		if SeverityRank(f.Severity) > SeverityRank(existing.Severity) {
			existing.Severity = f.Severity
		}
		if timestamp != "" {
			if existing.FirstSeen == "" || timestamp < existing.FirstSeen {
				existing.FirstSeen = timestamp
			}
			if existing.LastSeen == "" || timestamp > existing.LastSeen {
				existing.LastSeen = timestamp
			}
		}
		if jobID > 0 && !slices.Contains(existing.SampleJobIDs, jobID) && len(existing.SampleJobIDs) < 5 {
			existing.SampleJobIDs = append(existing.SampleJobIDs, jobID)
		}
		if f.Fingerprint != "" && !slices.Contains(existing.Fingerprints, f.Fingerprint) && len(existing.Fingerprints) < 20 {
			existing.Fingerprints = append(existing.Fingerprints, f.Fingerprint)
		}
		return
	}

	cp := f
	cp.Occurrences = 1
	cp.FirstSeen = timestamp
	cp.LastSeen = timestamp
	if jobID > 0 {
		cp.SampleJobIDs = []int{jobID}
	}
	if f.Fingerprint != "" {
		cp.Fingerprints = []string{f.Fingerprint}
	}
	a.byKey[cp.DedupKey] = &cp
	a.order = append(a.order, cp.DedupKey)
}

func (a *Aggregator) RawCount() int { return a.raw }

func (a *Aggregator) Findings() []Finding {
	out := make([]Finding, 0, len(a.order))
	for _, k := range a.order {
		out = append(out, *a.byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].Occurrences != out[j].Occurrences {
			return out[i].Occurrences > out[j].Occurrences
		}
		return out[i].DedupKey < out[j].DedupKey
	})
	return out
}

// Baseline loads dedup keys (and optionally secret fingerprints) from a prior JSON report.
type Baseline struct {
	keys map[string]struct{}
}

func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse baseline %q: %w", path, err)
	}
	keys := make(map[string]struct{}, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.DedupKey != "" {
			keys[f.DedupKey] = struct{}{}
		}
	}
	return &Baseline{keys: keys}, nil
}

// Filter returns findings not present in the baseline and the suppressed count.
func (b *Baseline) Filter(findings []Finding) ([]Finding, int) {
	if b == nil || len(b.keys) == 0 {
		return findings, 0
	}
	var kept []Finding
	suppressed := 0
	for _, f := range findings {
		if _, ok := b.keys[f.DedupKey]; ok {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	return kept, suppressed
}

// Write renders a Report in table, json, jsonl, sarif, or prometheus format.
func Write(w io.Writer, format string, rep Report) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "table":
		return writeTable(w, rep)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	case "jsonl":
		enc := json.NewEncoder(w)
		for _, f := range rep.Findings {
			if err := enc.Encode(f); err != nil {
				return err
			}
		}
		return nil
	case "sarif":
		return writeSARIF(w, rep)
	case "prometheus", "prom":
		return writePrometheus(w, rep)
	default:
		return fmt.Errorf("unsupported output format %q (want table, json, jsonl, sarif, prometheus)", format)
	}
}

func writeTable(w io.Writer, rep Report) error {
	if len(rep.Findings) == 0 {
		_, err := fmt.Fprintf(w, "No findings. (scanned_events=%d censored=%d scanned_tasks=%d no_log=%d)\n",
			rep.Stats.ScannedEvents, rep.Stats.CensoredEvents, rep.Stats.ScannedTasks, rep.Stats.NoLogTasks)
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tRULE\tSURFACE\tORG/TARGET\tLOCATION\tCOUNT\tDETAIL")
	for _, f := range rep.Findings {
		target := f.Organization
		if f.JobTemplate != "" {
			if target != "" {
				target += "/" + f.JobTemplate
			} else {
				target = f.JobTemplate
			}
		}
		if target == "" {
			target = "-"
		}
		loc := f.TaskPath
		if loc == "" && f.File != "" {
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			} else {
				loc = f.File
			}
		}
		if f.JSONPath != "" {
			if loc != "" {
				loc += " (" + f.JSONPath + ")"
			} else {
				loc = f.JSONPath
			}
		}
		detail := f.Task
		if detail == "" {
			detail = f.Description
		}
		if len(detail) > 64 {
			detail = detail[:61] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			f.Severity, f.RuleID, f.Surface, target, loc, f.Occurrences, detail)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\nSummary: findings=%d (raw=%d suppressed=%d) events=%d censored=%d tasks=%d no_log=%d\n",
		len(rep.Findings), rep.Stats.RawFindings, rep.Stats.Suppressed,
		rep.Stats.ScannedEvents, rep.Stats.CensoredEvents, rep.Stats.ScannedTasks, rep.Stats.NoLogTasks)
	return err
}

func writeSARIF(w io.Writer, rep Report) error {
	ruleMap := make(map[string]map[string]any)
	results := make([]map[string]any, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if _, ok := ruleMap[f.RuleID]; !ok {
			ruleMap[f.RuleID] = map[string]any{
				"id":               f.RuleID,
				"shortDescription": map[string]string{"text": f.Description},
			}
		}
		level := "note"
		switch f.Severity {
		case SeverityConfirmed:
			level = "error"
		case SeverityLikely:
			level = "warning"
		}
		uri := f.File
		line := f.Line
		if uri == "" && f.TaskPath != "" {
			uri, line = splitPathLine(f.TaskPath)
		}
		if uri == "" {
			uri = f.Surface
		}
		region := map[string]any{}
		if line > 0 {
			region["startLine"] = line
		}
		msg := f.Description
		if f.Remediation != "" {
			msg += " " + f.Remediation
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]string{"text": msg},
			"partialFingerprints": map[string]string{
				"aapLeaksDedupKey": f.DedupKey,
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]string{"uri": uri},
						"region":           region,
					},
				},
			},
			"properties": map[string]any{
				"severity":     f.Severity,
				"surface":      f.Surface,
				"organization": f.Organization,
				"job_template": f.JobTemplate,
				"task_action":  f.TaskAction,
				"json_path":    f.JSONPath,
				"occurrences":  f.Occurrences,
			},
		})
	}
	rules := make([]map[string]any, 0, len(ruleMap))
	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	for _, id := range ruleIDs {
		rules = append(rules, ruleMap[id])
	}

	sarif := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":    rep.Tool,
						"version": rep.Version,
						"rules":   rules,
					},
				},
				"results": results,
			},
		},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarif)
}

func splitPathLine(p string) (string, int) {
	idx := strings.LastIndex(p, ":")
	if idx <= 0 || idx == len(p)-1 {
		return p, 0
	}
	n, err := strconv.Atoi(p[idx+1:])
	if err != nil {
		return p, 0
	}
	return p[:idx], n
}

func writePrometheus(w io.Writer, rep Report) error {
	type labelKey struct {
		controller string
		org        string
		severity   Severity
		surface    string
		ruleID     string
	}
	counts := make(map[labelKey]int)
	occurrences := make(map[labelKey]int)
	for _, f := range rep.Findings {
		k := labelKey{
			controller: f.Controller,
			org:        f.Organization,
			severity:   f.Severity,
			surface:    f.Surface,
			ruleID:     f.RuleID,
		}
		counts[k]++
		occurrences[k] += f.Occurrences
	}

	fmt.Fprintln(w, "# HELP aap_leaks_findings Deduplicated findings discovered in the scan.")
	fmt.Fprintln(w, "# TYPE aap_leaks_findings gauge")
	keys := make([]labelKey, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].org != keys[j].org {
			return keys[i].org < keys[j].org
		}
		if keys[i].severity != keys[j].severity {
			return keys[i].severity < keys[j].severity
		}
		if keys[i].surface != keys[j].surface {
			return keys[i].surface < keys[j].surface
		}
		return keys[i].ruleID < keys[j].ruleID
	})
	for _, k := range keys {
		fmt.Fprintf(w, "aap_leaks_findings{controller=%q,organization=%q,severity=%q,surface=%q,rule_id=%q} %d\n",
			k.controller, k.org, string(k.severity), k.surface, k.ruleID, counts[k])
	}
	fmt.Fprintln(w, "# HELP aap_leaks_occurrences Total matching occurrences across scanned events.")
	fmt.Fprintln(w, "# TYPE aap_leaks_occurrences gauge")
	for _, k := range keys {
		fmt.Fprintf(w, "aap_leaks_occurrences{controller=%q,organization=%q,severity=%q,surface=%q,rule_id=%q} %d\n",
			k.controller, k.org, string(k.severity), k.surface, k.ruleID, occurrences[k])
	}
	fmt.Fprintln(w, "# HELP aap_leaks_events_scanned Total AAP job events inspected.")
	fmt.Fprintln(w, "# TYPE aap_leaks_events_scanned gauge")
	fmt.Fprintf(w, "aap_leaks_events_scanned %d\n", rep.Stats.ScannedEvents)
	fmt.Fprintln(w, "# HELP aap_leaks_events_censored Total AAP job events protected by no_log.")
	fmt.Fprintln(w, "# TYPE aap_leaks_events_censored gauge")
	fmt.Fprintf(w, "aap_leaks_events_censored %d\n", rep.Stats.CensoredEvents)
	return nil
}
