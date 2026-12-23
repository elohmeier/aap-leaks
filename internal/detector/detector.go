package detector

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/config"
	blreport "github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/scan"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/betterleaks/betterleaks/v2/sources/prefilter"

	"github.com/elohmeier/aap-leaks/internal/aap"
	"github.com/elohmeier/aap-leaks/internal/flatten"
	"github.com/elohmeier/aap-leaks/internal/report"
	"github.com/elohmeier/aap-leaks/rules"
)

// Options configures the Betterleaks-backed AAP secret detector.
type Options struct {
	// ConfigPath optionally points to a custom Betterleaks v2 TOML config.
	// When empty, the embedded AAP ruleset (extending Betterleaks defaults) is used.
	ConfigPath string
	// FingerprintKey enables keyed HMAC-SHA256 fingerprints so secret hashes
	// cannot be rainbow-tabled across scans.
	FingerprintKey []byte
	// MaxDecodeDepth controls Betterleaks recursive decoding (base64, hex, URL, etc.).
	// Defaults to 2 when <= 0.
	MaxDecodeDepth int
	// KnownSecretVars seeds the structured flattener with custom AAP credential_type vars.
	KnownSecretVars []string
}

// Detector wraps Betterleaks v2 scan.Scanner with AAP-aware flattening,
// prefiltering, mandatory 100% redaction, and posture checks.
type Detector struct {
	scanner   *scan.Scanner
	prefilter sources.PrefilterFunc
	flattener *flatten.Flattener
}

// New constructs a Detector backed by Betterleaks v2.
func New(opts Options) (*Detector, error) {
	var (
		cfg *config.Config
		err error
	)
	if strings.TrimSpace(opts.ConfigPath) != "" {
		cfg, err = config.LoadFile(opts.ConfigPath)
	} else {
		cfg, err = config.ParseTOMLString(rules.DefaultAAPConfig, "embedded:ansible_aap.toml")
	}
	if err != nil {
		return nil, fmt.Errorf("load betterleaks config: %w", err)
	}

	decodeDepth := opts.MaxDecodeDepth
	if decodeDepth <= 0 {
		decodeDepth = 2
	}

	scanOpts := []scan.Option{
		scan.WithRedaction(100),
		scan.WithRedactedMetadata(),
		scan.WithMaxDecodeDepth(decodeDepth),
		scan.WithPrecompile(),
	}
	if len(opts.FingerprintKey) > 0 {
		scanOpts = append(scanOpts, scan.WithFingerprintKey(opts.FingerprintKey))
	}

	scanner, err := scan.New(cfg, scanOpts...)
	if err != nil {
		return nil, fmt.Errorf("init betterleaks scanner: %w", err)
	}

	skip, err := prefilter.Compile(cfg.PrefilterExpr, prefilter.Options{})
	if err != nil {
		return nil, fmt.Errorf("compile prefilter: %w", err)
	}

	return &Detector{
		scanner:   scanner,
		prefilter: skip,
		flattener: flatten.New(opts.KnownSecretVars...),
	}, nil
}

// Flattener exposes the configured structured flattener.
func (d *Detector) Flattener() *flatten.Flattener {
	return d.flattener
}

type sliceSource struct {
	fragments []sources.Fragment
	prefilter sources.PrefilterFunc
}

func (s *sliceSource) Fragments(ctx context.Context, yield sources.FragmentsFunc) error {
	for _, f := range s.fragments {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.prefilter != nil && s.prefilter(f.Attributes) {
			continue
		}
		if err := yield(f, nil); err != nil {
			return err
		}
	}
	return nil
}

// ScanFragments runs Betterleaks over a batch of structured AAP fragments and returns
// strictly redacted report.Finding entries.
func (d *Detector) ScanFragments(ctx context.Context, fragments []sources.Fragment) ([]report.Finding, error) {
	if len(fragments) == 0 {
		return nil, nil
	}
	src := &sliceSource{
		fragments: fragments,
		prefilter: d.prefilter,
	}
	var out []report.Finding
	_, err := d.scanner.Scan(ctx, src, func(bf blreport.Finding) error {
		secretLen := len(bf.Match.Value)
		redacted := bf.RedactedCopy(100)
		f := toReportFinding(redacted, secretLen)
		out = append(out, f)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ScanJobEvent scans one AAP job event and returns findings plus whether it was censored.
func (d *Detector) ScanJobEvent(ctx context.Context, ev aap.JobEvent) ([]report.Finding, bool, error) {
	frags, censored := d.flattener.JobEventFragments(ev)
	if censored || len(frags) == 0 {
		return nil, censored, nil
	}
	findings, err := d.ScanFragments(ctx, frags)
	return findings, false, err
}

// ScanJobMetadata scans job.extra_vars and job.artifacts (surfaces not protected by no_log).
func (d *Detector) ScanJobMetadata(ctx context.Context, job aap.Job, controller string) ([]report.Finding, error) {
	frags := d.flattener.JobMetadataFragments(job, controller)
	return d.ScanFragments(ctx, frags)
}

// ScanWorkflowJobMetadata scans workflow_job.extra_vars.
func (d *Detector) ScanWorkflowJobMetadata(ctx context.Context, wf aap.WorkflowJob, controller string) ([]report.Finding, error) {
	frags := d.flattener.WorkflowJobExtraVarsFragments(wf, controller)
	return d.ScanFragments(ctx, frags)
}

// ScanInventoryVariables scans AAP inventory, group, or host variables.
func (d *Detector) ScanInventoryVariables(ctx context.Context, kind, org, invName, entityName, rawVars, controller string) ([]report.Finding, error) {
	frags := d.flattener.InventoryVariablesFragments(kind, org, invName, entityName, rawVars, controller)
	return d.ScanFragments(ctx, frags)
}

// AuditJobTemplate inspects a job template's extra_vars, survey_spec, and logging posture.
func (d *Detector) AuditJobTemplate(ctx context.Context, jt aap.JobTemplate, spec *aap.SurveySpec, controller string) ([]report.Finding, error) {
	var all []report.Finding

	// 1. Static extra_vars secret scan.
	if frags := d.flattener.JobTemplateExtraVarsFragments(jt, controller); len(frags) > 0 {
		found, err := d.ScanFragments(ctx, frags)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}

	// 2. Survey spec checks: non-password secret questions + secret defaults.
	if spec != nil {
		if frags := d.flattener.SurveyDefaultFragments(jt, *spec, controller); len(frags) > 0 {
			found, err := d.ScanFragments(ctx, frags)
			if err != nil {
				return nil, err
			}
			all = append(all, found...)
		}
		for _, q := range spec.Spec {
			if q.Type != "password" && d.flattener.IsSecretKeyName(q.Variable) {
				f := report.Finding{
					Severity:     report.SeverityHygiene,
					RuleID:       "aap-survey-non-password-secret",
					Description:  fmt.Sprintf("Survey variable %q has a secret-like name but uses type %q instead of \"password\".", q.Variable, q.Type),
					Remediation:  "Change the survey question type to \"password\" so AAP encrypts the value as $encrypted$ instead of storing it in plaintext extra_vars.",
					Confidence:   "high",
					Surface:      "survey_spec",
					Controller:   controller,
					Organization: jt.OrgName(),
					Project:      jt.ProjectName(),
					JobTemplate:  jt.Name,
					Playbook:     jt.Playbook,
					JSONPath:     "survey." + q.Variable,
				}
				f.ComputeDedupKey()
				all = append(all, f)
			}
		}
	}

	// 3. Posture checks: diff_mode or high verbosity on templates with attached credentials.
	if jt.DiffMode && len(jt.SummaryFields.Credentials) > 0 {
		f := report.Finding{
			Severity:     report.SeverityHygiene,
			RuleID:       "aap-template-diff-mode-with-credentials",
			Description:  "Job template has diff_mode enabled together with attached credentials; template/file diffs can expose rendered secrets unless tasks set no_log: true.",
			Remediation:  "Disable diff_mode on the job template or ensure all tasks rendering sensitive files set no_log: true.",
			Confidence:   "medium",
			Surface:      "job_template.config",
			Controller:   controller,
			Organization: jt.OrgName(),
			Project:      jt.ProjectName(),
			JobTemplate:  jt.Name,
			Playbook:     jt.Playbook,
			JSONPath:     "diff_mode",
		}
		f.ComputeDedupKey()
		all = append(all, f)
	}
	if jt.Verbosity >= 2 && len(jt.SummaryFields.Credentials) > 0 {
		f := report.Finding{
			Severity:     report.SeverityHygiene,
			RuleID:       "aap-template-high-verbosity-with-credentials",
			Description:  fmt.Sprintf("Job template runs with verbosity=%d and attached credentials; verbose Ansible output increases secret exposure risk.", jt.Verbosity),
			Remediation:  "Lower default verbosity to 0 or 1 and audit tasks handling credentials for no_log: true.",
			Confidence:   "medium",
			Surface:      "job_template.config",
			Controller:   controller,
			Organization: jt.OrgName(),
			Project:      jt.ProjectName(),
			JobTemplate:  jt.Name,
			Playbook:     jt.Playbook,
			JSONPath:     "verbosity",
		}
		f.ComputeDedupKey()
		all = append(all, f)
	}

	return all, nil
}

// AuditWorkflowTemplate inspects a workflow job template's extra_vars and survey_spec.
func (d *Detector) AuditWorkflowTemplate(ctx context.Context, wf aap.WorkflowJobTemplate, spec *aap.SurveySpec, controller string) ([]report.Finding, error) {
	var all []report.Finding
	if frags := d.flattener.WorkflowTemplateExtraVarsFragments(wf, controller); len(frags) > 0 {
		found, err := d.ScanFragments(ctx, frags)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}
	if spec != nil {
		org := ""
		if wf.SummaryFields.Organization != nil {
			org = wf.SummaryFields.Organization.Name
		}
		for _, q := range spec.Spec {
			if q.Type != "password" && d.flattener.IsSecretKeyName(q.Variable) {
				f := report.Finding{
					Severity:     report.SeverityHygiene,
					RuleID:       "aap-survey-non-password-secret",
					Description:  fmt.Sprintf("Workflow survey variable %q has a secret-like name but uses type %q instead of \"password\".", q.Variable, q.Type),
					Remediation:  "Change the workflow survey question type to \"password\".",
					Confidence:   "high",
					Surface:      "workflow_survey_spec",
					Controller:   controller,
					Organization: org,
					JobTemplate:  wf.Name,
					JSONPath:     "survey." + q.Variable,
				}
				f.ComputeDedupKey()
				all = append(all, f)
			}
		}
	}
	return all, nil
}

func toReportFinding(bf blreport.Finding, secretLen int) report.Finding {
	attrs := bf.Attributes
	surface := attrs[flatten.AttrSurface]
	severity := classifySeverity(bf)
	var entropy float64
	if bf.Match.Entropy != "" {
		entropy, _ = strconv.ParseFloat(string(bf.Match.Entropy), 64)
	}
	f := report.Finding{
		Severity:      severity,
		RuleID:        bf.RuleID,
		Description:   bf.Description,
		Remediation:   remediationForSurface(surface, severity),
		Confidence:    bf.Confidence,
		Surface:       surface,
		Controller:    attrs[flatten.AttrController],
		Organization:  attrs[flatten.AttrOrg],
		Project:       attrs[flatten.AttrProject],
		JobTemplate:   attrs[flatten.AttrJobTemplate],
		Playbook:      attrs[flatten.AttrPlaybook],
		Role:          attrs[flatten.AttrRole],
		Task:          attrs[flatten.AttrTask],
		TaskAction:    attrs[flatten.AttrTaskAction],
		TaskPath:      attrs[flatten.AttrTaskPath],
		SCMRevision:   attrs[flatten.AttrSCMRevision],
		JSONPath:      attrs[flatten.AttrJSONPath],
		RedactedMatch: bf.Match.Full,
		SecretLength:  secretLen,
		Entropy:       entropy,
		Encodings:     bf.Encodings,
		Fingerprint:   bf.Match.Fingerprint,
	}
	f.ComputeDedupKey()
	return f
}

func classifySeverity(bf blreport.Finding) report.Severity {
	if bf.RuleID == "aap-structured-secret-field" || bf.RuleID == "aap-session-cookie" || strings.HasPrefix(bf.RuleID, "generic-") {
		return report.SeverityLikely
	}
	if strings.EqualFold(bf.Confidence, "low") {
		return report.SeverityLikely
	}
	return report.SeverityConfirmed
}

func remediationForSurface(surface string, sev report.Severity) string {
	prefix := ""
	if sev == report.SeverityConfirmed {
		prefix = "Rotate the exposed credential immediately and purge affected logs. "
	}
	switch surface {
	case "job.artifacts", "job_event.artifact_data":
		return prefix + "Remove secret values from set_stats; no_log: true does not stop AAP from persisting job.artifacts."
	case "job.extra_vars", "jt.extra_vars", "workflow_jt.extra_vars":
		return prefix + "Inject secrets via an AAP Credential or password-type survey instead of plaintext extra_vars."
	case "survey_spec.default":
		return prefix + "Remove hardcoded secret defaults from the survey specification."
	default:
		return prefix + "Add no_log: true to the task (or avoid returning/logging the secret value)."
	}
}
