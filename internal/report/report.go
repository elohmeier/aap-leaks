package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	DedupKey          string   `json:"dedup_key"`
	Severity          Severity `json:"severity"`
	RuleID            string   `json:"rule_id"`
	RelatedRules      []string `json:"related_rules,omitempty"`
	Description       string   `json:"description"`
	Remediation       string   `json:"remediation,omitempty"`
	Confidence        string   `json:"confidence,omitempty"`
	BaselineStatus    string   `json:"baseline_status,omitempty"`
	ObservedAtRuntime bool     `json:"observed_at_runtime,omitempty"`
	Surface           string   `json:"surface"`
	Controller        string   `json:"controller,omitempty"`
	Organization      string   `json:"organization,omitempty"`
	Project           string   `json:"project,omitempty"`
	JobTemplate       string   `json:"job_template,omitempty"`
	Playbook          string   `json:"playbook,omitempty"`
	Role              string   `json:"role,omitempty"`
	Task              string   `json:"task,omitempty"`
	TaskAction        string   `json:"task_action,omitempty"`
	TaskPath          string   `json:"task_path,omitempty"`
	SCMRevision       string   `json:"scm_revision,omitempty"`
	SourceURL         string   `json:"source_url,omitempty"`
	JSONPath          string   `json:"json_path,omitempty"`
	File              string   `json:"file,omitempty"`
	Line              int      `json:"line,omitempty"`
	RedactedMatch     string   `json:"redacted_match,omitempty"`
	SecretLength      int      `json:"secret_length,omitempty"`
	Entropy           float64  `json:"entropy,omitempty"`
	Encodings         []string `json:"encodings,omitempty"`
	Fingerprint       string   `json:"fingerprint,omitempty"`
	Occurrences       int      `json:"occurrences"`
	FirstSeen         string   `json:"first_seen,omitempty"`
	LastSeen          string   `json:"last_seen,omitempty"`
	SampleJobIDs      []int    `json:"sample_job_ids,omitempty"`
	Fingerprints      []string `json:"secret_fingerprints,omitempty"`
}

var (
	arrayIndexRe    = regexp.MustCompile(`\[\d+\]`)
	resultsPrefixRe = regexp.MustCompile(`^res\.results\[\*\]\.`)
	// fqdnSegRe collapses per-host FQDN keys inside structured results
	// (e.g. "patch_results.host01.sub.example.com.msg" -> "patch_results.<host>.msg")
	// so one leaking task across N patched servers stays 1 deduplicated finding.
	fqdnSegRe = regexp.MustCompile(`(\.)[a-zA-Z0-9-]+\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\.(msg|stdout|stderr|rc|changed|failed|results|output|content|status|value)\b`)
	ipv4SegRe = regexp.MustCompile(`(\.)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(\.|$)`)
)

// NormalizeJSONPath collapses array indices, loop result wrappers, and per-host FQDN/IP keys.
func NormalizeJSONPath(p string) string {
	n := arrayIndexRe.ReplaceAllString(p, "[*]")
	n = resultsPrefixRe.ReplaceAllString(n, "res.")
	n = fqdnSegRe.ReplaceAllString(n, "$1<host>.$2")
	n = ipv4SegRe.ReplaceAllString(n, "$1<ip>$2")
	return n
}

// ComputeDedupKey builds a deterministic task-level deduplication key so recurring
// scheduled jobs, loop iterations, and overlapping rules at the same location collapse cleanly.
func (f *Finding) ComputeDedupKey() string {
	normJSONPath := NormalizeJSONPath(f.JSONPath)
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

// locationKey groups overlapping detections on the exact same task field (e.g. gitlab-pat +
// gitlab-pat-routable-versioned on res.invocation.module_args.repo) into one finding.
func (f *Finding) locationKey() string {
	normJSONPath := NormalizeJSONPath(f.JSONPath)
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
	}
	return strings.Join(parts, "\x00")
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

// BaselineDiff tracks findings delta relative to a prior baseline report.
type BaselineDiff struct {
	NewCount      int `json:"new_count"`
	OpenCount     int `json:"open_count"`
	ResolvedCount int `json:"resolved_count"`
}

// OrgSummary aggregates risk counts for one AAP organization or repository group.
type OrgSummary struct {
	Organization string `json:"organization"`
	Confirmed    int    `json:"confirmed"`
	Likely       int    `json:"likely"`
	Hygiene      int    `json:"hygiene"`
	Total        int    `json:"total"`
	Occurrences  int    `json:"occurrences"`
	TopSurface   string `json:"top_surface,omitempty"`
}

// RuleSummary aggregates findings by severity, rule, and surface for an executive overview.
type RuleSummary struct {
	Severity      Severity `json:"severity"`
	RuleID        string   `json:"rule_id"`
	Surface       string   `json:"surface"`
	Findings      int      `json:"findings"`
	Organizations int      `json:"organizations"`
	Occurrences   int      `json:"occurrences"`
}

// SecretCluster identifies redacted secret(s) observed propagating across
// multiple templates, organizations, or artifact->extra_vars boundaries.
type SecretCluster struct {
	Fingerprint      string   `json:"fingerprint"`
	DistinctSecrets  int      `json:"distinct_secrets"`
	Severity         Severity `json:"severity"`
	RuleID           string   `json:"rule_id"`
	SecretLength     int      `json:"secret_length,omitempty"`
	Entropy          float64  `json:"entropy,omitempty"`
	Organizations    []string `json:"organizations"`
	JobTemplates     []string `json:"job_templates"`
	Surfaces         []string `json:"surfaces"`
	FindingCount     int      `json:"finding_count"`
	TotalOccurrences int      `json:"total_occurrences"`
}

// Report is the top-level serialized scan report.
type Report struct {
	Tool         string          `json:"tool"`
	Version      string          `json:"version"`
	GeneratedAt  time.Time       `json:"generated_at"`
	AAPUIURL     string          `json:"aap_ui_url,omitempty"`
	Stats        Stats           `json:"stats"`
	Diff         *BaselineDiff   `json:"baseline_diff,omitempty"`
	RuleSummary  []RuleSummary   `json:"rule_summary,omitempty"`
	OrgScorecard []OrgSummary    `json:"org_scorecard,omitempty"`
	BlastRadius  []SecretCluster `json:"blast_radius,omitempty"`
	Findings     []Finding       `json:"findings"`
}

// Enrich computes RuleSummary, OrgScorecard, BlastRadius, and runtime-to-static cross-references.
func (r *Report) Enrich() {
	r.crossReferenceRuntimeAndStatic()
	r.RuleSummary = ComputeRuleSummary(r.Findings)
	r.OrgScorecard = ComputeOrgScorecard(r.Findings)
	r.BlastRadius = ComputeBlastRadius(r.Findings)
}

func (r *Report) crossReferenceRuntimeAndStatic() {
	runtimePaths := make(map[string]struct{})
	for _, f := range r.Findings {
		if f.Surface == "playbook.static" || f.TaskPath == "" {
			continue
		}
		norm := normalizeRunnerTaskPath(f.TaskPath)
		if norm != "" {
			runtimePaths[norm] = struct{}{}
		}
	}
	if len(runtimePaths) == 0 {
		return
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Surface != "playbook.static" || f.File == "" {
			continue
		}
		file := filepath.ToSlash(f.File)
		withLine := file
		if f.Line > 0 {
			withLine = fmt.Sprintf("%s:%d", file, f.Line)
		}
		for rp := range runtimePaths {
			if strings.HasSuffix(withLine, "/"+rp) || withLine == rp {
				f.ObservedAtRuntime = true
				break
			}
		}
	}
}

func normalizeRunnerTaskPath(p string) string {
	for _, prefix := range []string{"/runner/project/", "/var/lib/awx/projects/"} {
		if idx := strings.Index(p, prefix); idx >= 0 {
			return strings.TrimLeft(p[idx+len(prefix):], "/")
		}
	}
	return strings.TrimLeft(p, "/")
}

// ComputeRuleSummary groups findings by (severity, rule_id, surface).
func ComputeRuleSummary(findings []Finding) []RuleSummary {
	type key struct {
		sev  Severity
		rule string
		surf string
	}
	type acc struct {
		summary RuleSummary
		orgs    map[string]struct{}
	}
	byKey := make(map[key]*acc)
	for _, f := range findings {
		k := key{sev: f.Severity, rule: f.RuleID, surf: f.Surface}
		a, ok := byKey[k]
		if !ok {
			a = &acc{
				summary: RuleSummary{
					Severity: f.Severity,
					RuleID:   f.RuleID,
					Surface:  f.Surface,
				},
				orgs: make(map[string]struct{}),
			}
			byKey[k] = a
		}
		a.summary.Findings++
		a.summary.Occurrences += max(1, f.Occurrences)
		org := f.Organization
		if org == "" && f.File != "" {
			org = strings.Split(filepath.ToSlash(f.File), "/")[0]
		}
		if org != "" {
			a.orgs[org] = struct{}{}
		}
	}
	out := make([]RuleSummary, 0, len(byKey))
	for _, a := range byKey {
		a.summary.Organizations = len(a.orgs)
		out = append(out, a.summary)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if out[i].Findings != out[j].Findings {
			return out[i].Findings > out[j].Findings
		}
		if out[i].Occurrences != out[j].Occurrences {
			return out[i].Occurrences > out[j].Occurrences
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Surface < out[j].Surface
	})
	return out
}

// ComputeOrgScorecard summarizes findings per organization sorted by severity weight.
func ComputeOrgScorecard(findings []Finding) []OrgSummary {
	type acc struct {
		summary  OrgSummary
		surfaces map[string]int
	}
	byOrg := make(map[string]*acc)
	for _, f := range findings {
		org := f.Organization
		if org == "" {
			if f.File != "" {
				org = strings.Split(filepath.ToSlash(f.File), "/")[0]
			} else {
				org = "(unassigned)"
			}
		}
		a, ok := byOrg[org]
		if !ok {
			a = &acc{
				summary:  OrgSummary{Organization: org},
				surfaces: make(map[string]int),
			}
			byOrg[org] = a
		}
		switch f.Severity {
		case SeverityConfirmed:
			a.summary.Confirmed++
		case SeverityLikely:
			a.summary.Likely++
		default:
			a.summary.Hygiene++
		}
		a.summary.Total++
		occ := f.Occurrences
		if occ <= 0 {
			occ = 1
		}
		a.summary.Occurrences += occ
		if f.Surface != "" {
			a.surfaces[f.Surface]++
		}
	}

	out := make([]OrgSummary, 0, len(byOrg))
	for _, a := range byOrg {
		topSurf := ""
		topCnt := 0
		for s, c := range a.surfaces {
			if c > topCnt || (c == topCnt && s < topSurf) {
				topSurf = s
				topCnt = c
			}
		}
		a.summary.TopSurface = topSurf
		out = append(out, a.summary)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confirmed != out[j].Confirmed {
			return out[i].Confirmed > out[j].Confirmed
		}
		if out[i].Likely != out[j].Likely {
			return out[i].Likely > out[j].Likely
		}
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].Organization < out[j].Organization
	})
	return out
}

// ComputeBlastRadius groups findings that share an identical redacted secret fingerprint
// across >= 2 distinct job templates, organizations, or surfaces.
func ComputeBlastRadius(findings []Finding) []SecretCluster {
	type acc struct {
		cluster SecretCluster
		orgs    map[string]struct{}
		jts     map[string]struct{}
		surfs   map[string]struct{}
	}
	byFP := make(map[string]*acc)
	for _, f := range findings {
		fps := f.Fingerprints
		if len(fps) == 0 && f.Fingerprint != "" {
			fps = []string{f.Fingerprint}
		}
		for _, fp := range fps {
			if fp == "" {
				continue
			}
			a, ok := byFP[fp]
			if !ok {
				a = &acc{
					cluster: SecretCluster{
						Fingerprint:  fp,
						Severity:     f.Severity,
						RuleID:       f.RuleID,
						SecretLength: f.SecretLength,
						Entropy:      f.Entropy,
					},
					orgs:  make(map[string]struct{}),
					jts:   make(map[string]struct{}),
					surfs: make(map[string]struct{}),
				}
				byFP[fp] = a
			}
			if SeverityRank(f.Severity) > SeverityRank(a.cluster.Severity) {
				a.cluster.Severity = f.Severity
				a.cluster.RuleID = f.RuleID
			}
			if f.SecretLength > a.cluster.SecretLength {
				a.cluster.SecretLength = f.SecretLength
			}
			if f.Entropy > a.cluster.Entropy {
				a.cluster.Entropy = f.Entropy
			}
			if f.Organization != "" {
				a.orgs[f.Organization] = struct{}{}
			}
			if f.JobTemplate != "" {
				a.jts[f.JobTemplate] = struct{}{}
			}
			if f.Surface != "" {
				a.surfs[f.Surface] = struct{}{}
			}
			a.cluster.FindingCount++
			occ := f.Occurrences
			if occ <= 0 {
				occ = 1
			}
			a.cluster.TotalOccurrences += occ
		}
	}

	// Keep only true cross-template, cross-org, or artifact->extra_vars propagation
	// (ignore same-template job_event.res + job_event.stdout duplicates), then collapse
	// identical propagation paths across ephemeral per-run tokens into one path row.
	byPath := make(map[string]*SecretCluster)
	for _, a := range byFP {
		_, hasArtifact := a.surfs["job.artifacts"]
		_, hasArtifactData := a.surfs["job_event.artifact_data"]
		_, hasExtraVars := a.surfs["job.extra_vars"]
		crossBoundary := (hasArtifact || hasArtifactData) && hasExtraVars
		if len(a.orgs) < 2 && len(a.jts) < 2 && !crossBoundary {
			continue
		}
		a.cluster.Organizations = sortedSet(a.orgs)
		a.cluster.JobTemplates = sortedSet(a.jts)
		a.cluster.Surfaces = sortedSet(a.surfs)
		a.cluster.DistinctSecrets = 1

		pathKey := strings.Join([]string{
			string(a.cluster.Severity),
			a.cluster.RuleID,
			strings.Join(a.cluster.Organizations, ","),
			strings.Join(a.cluster.JobTemplates, ","),
			strings.Join(a.cluster.Surfaces, ","),
		}, "\x00")
		if existing, ok := byPath[pathKey]; ok {
			existing.DistinctSecrets++
			existing.FindingCount += a.cluster.FindingCount
			existing.TotalOccurrences += a.cluster.TotalOccurrences
			if a.cluster.SecretLength > existing.SecretLength {
				existing.SecretLength = a.cluster.SecretLength
			}
			if a.cluster.Entropy > existing.Entropy {
				existing.Entropy = a.cluster.Entropy
			}
		} else {
			cp := a.cluster
			byPath[pathKey] = &cp
		}
	}

	out := make([]SecretCluster, 0, len(byPath))
	for _, c := range byPath {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if len(out[i].Organizations) != len(out[j].Organizations) {
			return len(out[i].Organizations) > len(out[j].Organizations)
		}
		if out[i].TotalOccurrences != out[j].TotalOccurrences {
			return out[i].TotalOccurrences > out[j].TotalOccurrences
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

func sortedSet(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Aggregator deduplicates findings by task-level DedupKey and coalesces
// overlapping runtime rules that hit the exact same location and secret field.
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
	occ := f.Occurrences
	if occ <= 0 {
		occ = 1
	}
	if existing, ok := a.byKey[f.DedupKey]; ok {
		existing.Occurrences += occ
		mergeFindingMeta(existing, f, jobID, timestamp)
		return
	}

	cp := f
	cp.Occurrences = occ
	if cp.FirstSeen == "" {
		cp.FirstSeen = timestamp
	}
	if cp.LastSeen == "" {
		cp.LastSeen = timestamp
	}
	if jobID > 0 && !slices.Contains(cp.SampleJobIDs, jobID) {
		cp.SampleJobIDs = append(cp.SampleJobIDs, jobID)
	}
	if f.Fingerprint != "" && !slices.Contains(cp.Fingerprints, f.Fingerprint) {
		cp.Fingerprints = append(cp.Fingerprints, f.Fingerprint)
	}
	a.byKey[cp.DedupKey] = &cp
	a.order = append(a.order, cp.DedupKey)
}

func mergeFindingMeta(dst *Finding, src Finding, jobID int, timestamp string) {
	if SeverityRank(src.Severity) > SeverityRank(dst.Severity) {
		dst.Severity = src.Severity
	}
	if dst.SourceURL == "" && src.SourceURL != "" {
		dst.SourceURL = src.SourceURL
	}
	for _, r := range src.RelatedRules {
		if r != dst.RuleID && !slices.Contains(dst.RelatedRules, r) {
			dst.RelatedRules = append(dst.RelatedRules, r)
		}
	}
	if src.FirstSeen != "" && (dst.FirstSeen == "" || src.FirstSeen < dst.FirstSeen) {
		dst.FirstSeen = src.FirstSeen
	}
	if src.LastSeen != "" && (dst.LastSeen == "" || src.LastSeen > dst.LastSeen) {
		dst.LastSeen = src.LastSeen
	}
	if timestamp != "" {
		if dst.FirstSeen == "" || timestamp < dst.FirstSeen {
			dst.FirstSeen = timestamp
		}
		if dst.LastSeen == "" || timestamp > dst.LastSeen {
			dst.LastSeen = timestamp
		}
	}
	if jobID > 0 && !slices.Contains(dst.SampleJobIDs, jobID) && len(dst.SampleJobIDs) < 5 {
		dst.SampleJobIDs = append(dst.SampleJobIDs, jobID)
	}
	for _, jid := range src.SampleJobIDs {
		if jid > 0 && !slices.Contains(dst.SampleJobIDs, jid) && len(dst.SampleJobIDs) < 5 {
			dst.SampleJobIDs = append(dst.SampleJobIDs, jid)
		}
	}
	if src.Fingerprint != "" && !slices.Contains(dst.Fingerprints, src.Fingerprint) && len(dst.Fingerprints) < 20 {
		dst.Fingerprints = append(dst.Fingerprints, src.Fingerprint)
	}
	for _, fp := range src.Fingerprints {
		if fp != "" && !slices.Contains(dst.Fingerprints, fp) && len(dst.Fingerprints) < 20 {
			dst.Fingerprints = append(dst.Fingerprints, fp)
		}
	}
}

func (a *Aggregator) RawCount() int { return a.raw }

// Findings returns deduplicated findings sorted by severity and occurrence count,
// coalescing overlapping runtime secret rules on the same location/field.
func (a *Aggregator) Findings() []Finding {
	rawList := make([]Finding, 0, len(a.order))
	for _, k := range a.order {
		rawList = append(rawList, *a.byKey[k])
	}

	// Coalesce overlapping runtime secret rules hitting the exact same location+field
	// (e.g. gitlab-pat + gitlab-pat-routable-versioned on res.invocation.module_args.repo).
	// Static playbook hygiene rules stay distinct because multiple static issues can apply to one task.
	byLoc := make(map[string]int)
	coalesced := make([]Finding, 0, len(rawList))
	for _, f := range rawList {
		if f.Surface == "playbook.static" || f.Surface == "job_template.config" || f.Surface == "survey_spec" || f.Surface == "workflow_survey_spec" {
			coalesced = append(coalesced, f)
			continue
		}
		lk := f.locationKey()
		idx, exists := byLoc[lk]
		if !exists {
			byLoc[lk] = len(coalesced)
			coalesced = append(coalesced, f)
			continue
		}
		cur := &coalesced[idx]
		if preferRule(f, *cur) {
			oldRule := cur.RuleID
			cur.RuleID = f.RuleID
			cur.Description = f.Description
			cur.Severity = f.Severity
			cur.Confidence = f.Confidence
			cur.RedactedMatch = f.RedactedMatch
			cur.SecretLength = f.SecretLength
			cur.Entropy = f.Entropy
			cur.DedupKey = f.DedupKey
			if oldRule != cur.RuleID && !slices.Contains(cur.RelatedRules, oldRule) {
				cur.RelatedRules = append(cur.RelatedRules, oldRule)
			}
		} else if f.RuleID != cur.RuleID && !slices.Contains(cur.RelatedRules, f.RuleID) {
			cur.RelatedRules = append(cur.RelatedRules, f.RuleID)
		}
		if f.Occurrences > cur.Occurrences {
			cur.Occurrences = f.Occurrences
		}
		mergeFindingMeta(cur, f, 0, "")
	}

	for i := range coalesced {
		sort.Strings(coalesced[i].RelatedRules)
	}

	sort.Slice(coalesced, func(i, j int) bool {
		ri, rj := SeverityRank(coalesced[i].Severity), SeverityRank(coalesced[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if coalesced[i].Occurrences != coalesced[j].Occurrences {
			return coalesced[i].Occurrences > coalesced[j].Occurrences
		}
		return coalesced[i].DedupKey < coalesced[j].DedupKey
	})
	return coalesced
}

func preferRule(candidate, existing Finding) bool {
	if SeverityRank(candidate.Severity) != SeverityRank(existing.Severity) {
		return SeverityRank(candidate.Severity) > SeverityRank(existing.Severity)
	}
	if candidate.SecretLength != existing.SecretLength {
		return candidate.SecretLength > existing.SecretLength
	}
	return len(candidate.RuleID) > len(existing.RuleID)
}

// LoadReport reads a serialized JSON Report from disk.
func LoadReport(path string) (*Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse report %q: %w", path, err)
	}
	return &rep, nil
}

// MergeReports combines multiple JSON reports (e.g. templates + jobs + es + playbooks)
// into one unified, deduplicated, enriched Report.
func MergeReports(version string, inputs ...Report) Report {
	agg := NewAggregator()
	var stats Stats
	var uiURL string
	for _, rep := range inputs {
		if uiURL == "" && rep.AAPUIURL != "" {
			uiURL = rep.AAPUIURL
		}
		stats.ScannedEvents += rep.Stats.ScannedEvents
		stats.CensoredEvents += rep.Stats.CensoredEvents
		stats.ScannedJobs += rep.Stats.ScannedJobs
		stats.ScannedTemplates += rep.Stats.ScannedTemplates
		stats.ScannedFiles += rep.Stats.ScannedFiles
		stats.ScannedTasks += rep.Stats.ScannedTasks
		stats.NoLogTasks += rep.Stats.NoLogTasks
		stats.RawFindings += rep.Stats.RawFindings
		for _, f := range rep.Findings {
			agg.Add(f, 0, "")
		}
	}
	findings := agg.Findings()
	stats.DedupedFindings = len(findings)
	if stats.RawFindings < agg.RawCount() {
		stats.RawFindings = agg.RawCount()
	}
	merged := Report{
		Tool:        "aap-leaks",
		Version:     version,
		GeneratedAt: time.Now().UTC(),
		AAPUIURL:    uiURL,
		Stats:       stats,
		Findings:    findings,
	}
	merged.Enrich()
	return merged
}

// SplitByOrg partitions a report into one scoped Report per organization.
func SplitByOrg(rep Report) map[string]Report {
	byOrg := make(map[string][]Finding)
	for _, f := range rep.Findings {
		org := f.Organization
		if org == "" {
			if f.File != "" {
				org = strings.Split(filepath.ToSlash(f.File), "/")[0]
			} else {
				org = "unassigned"
			}
		}
		byOrg[org] = append(byOrg[org], f)
	}
	out := make(map[string]Report, len(byOrg))
	for org, items := range byOrg {
		raw := 0
		for _, f := range items {
			raw += max(1, f.Occurrences)
		}
		sub := Report{
			Tool:        rep.Tool,
			Version:     rep.Version,
			GeneratedAt: rep.GeneratedAt,
			AAPUIURL:    rep.AAPUIURL,
			Stats: Stats{
				RawFindings:     raw,
				DedupedFindings: len(items),
			},
			Findings: items,
		}
		sub.Enrich()
		out[org] = sub
	}
	return out
}

// Baseline loads dedup keys from a prior JSON report.
type Baseline struct {
	keys map[string]struct{}
}

func LoadBaseline(path string) (*Baseline, error) {
	rep, err := LoadReport(path)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]struct{}, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.DedupKey != "" {
			keys[f.DedupKey] = struct{}{}
		}
	}
	return &Baseline{keys: keys}, nil
}

// Filter suppresses findings present in the baseline (default mode) and computes a BaselineDiff.
func (b *Baseline) Filter(findings []Finding, annotateOnly bool) ([]Finding, int, *BaselineDiff) {
	if b == nil {
		return findings, 0, nil
	}
	seenCurrent := make(map[string]struct{}, len(findings))
	var out []Finding
	suppressed := 0
	newCount := 0
	openCount := 0
	for _, f := range findings {
		seenCurrent[f.DedupKey] = struct{}{}
		if _, existed := b.keys[f.DedupKey]; existed {
			openCount++
			if annotateOnly {
				f.BaselineStatus = "open"
				out = append(out, f)
			} else {
				suppressed++
			}
			continue
		}
		newCount++
		f.BaselineStatus = "new"
		out = append(out, f)
	}
	resolved := 0
	for k := range b.keys {
		if _, stillPresent := seenCurrent[k]; !stillPresent {
			resolved++
		}
	}
	return out, suppressed, &BaselineDiff{
		NewCount:      newCount,
		OpenCount:     openCount,
		ResolvedCount: resolved,
	}
}

// Write renders a Report in table, json, jsonl, sarif, prometheus, html, markdown, or gitlab-codequality format.
func Write(w io.Writer, format string, rep Report) error {
	if len(rep.OrgScorecard) == 0 && len(rep.Findings) > 0 {
		rep.Enrich()
	}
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
	case "html":
		return writeHTML(w, rep)
	case "markdown", "md":
		return writeMarkdown(w, rep)
	case "gitlab-codequality", "codequality", "gitlab":
		return writeGitLabCodeQuality(w, rep)
	default:
		return fmt.Errorf("unsupported output format %q (want table, json, jsonl, sarif, prometheus, html, markdown, gitlab-codequality)", format)
	}
}

// FormatExtension returns the canonical file extension for a report format.
func FormatExtension(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "html":
		return ".html"
	case "markdown", "md":
		return ".md"
	case "sarif":
		return ".sarif"
	case "jsonl":
		return ".jsonl"
	case "prometheus", "prom":
		return ".prom"
	case "table", "":
		return ".txt"
	default:
		return ".json"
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
				"severity":      f.Severity,
				"surface":       f.Surface,
				"organization":  f.Organization,
				"job_template":  f.JobTemplate,
				"task_action":   f.TaskAction,
				"json_path":     f.JSONPath,
				"occurrences":   f.Occurrences,
				"related_rules": f.RelatedRules,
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
