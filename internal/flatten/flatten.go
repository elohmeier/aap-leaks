package flatten

import (
	"fmt"
	"maps"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/betterleaks/betterleaks/v2/sources"
	"go.yaml.in/yaml/v3"

	"github.com/elohmeier/aap-leaks/internal/aap"
)

// Attribute keys attached to Betterleaks fragments produced from AAP surfaces.
const (
	AttrSurface     = "aap.surface"
	AttrController  = "aap.controller"
	AttrOrg         = "aap.org"
	AttrProject     = "aap.project"
	AttrJobTemplate = "aap.job_template"
	AttrJobID       = "aap.job_id"
	AttrEvent       = "aap.event"
	AttrPlaybook    = "aap.playbook"
	AttrRole        = "aap.role"
	AttrTask        = "aap.task"
	AttrTaskAction  = "aap.task_action"
	AttrTaskPath    = "aap.task_path"
	AttrSCMRevision = "aap.scm_revision"
	AttrJSONPath    = "aap.json_path"
	AttrNoLog       = "aap.no_log"
	AttrSecretKey   = "aap.secret_key"
	AttrTimestamp   = "aap.timestamp"
)

// Flattener converts structured AAP/Ansible payloads into typed Betterleaks fragments.
type Flattener struct {
	knownSecretVars map[string]struct{}
}

// New constructs a Flattener seeded with optional org-specific secret variable names
// (e.g. synced from AAP /api/controller/v2/credential_types/).
func New(secretVars ...string) *Flattener {
	m := make(map[string]struct{}, len(secretVars))
	for _, v := range secretVars {
		if k := strings.ToLower(strings.TrimSpace(v)); k != "" {
			m[k] = struct{}{}
		}
	}
	return &Flattener{knownSecretVars: m}
}

var (
	secretKeyRe = regexp.MustCompile(`(?i)(?:^|[._-])(?:pass(?:w(?:or)?d)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth(?:orization)?|bearer|client[_-]?secret|cred(?:ential)?s?|vault[_-]?pass(?:word)?|session[_-]?id|jwt|cookie|set[_-]?cookie|ssh[_-]?key(?:_data)?|signing[_-]?key)(?:$|[._-])`)
	safeKeyRe   = regexp.MustCompile(`(?i)(?:^|[._-])(?:passno|key[_-]?(?:file|path|type|bits|comment|name|id|len|length|format|algo|algorithm|fingerprint|expiration(?:_date)?|expiry|expires(?:_at)?)|password[_-]?(?:file|path|hash[_-]?algo|policy|min[_-]?len|max[_-]?age|prompt|expiration(?:_date)?|expiry|expires(?:_at)?|age|days|rotation)|token[_-]?(?:url|uri|endpoint|type|ttl|expiry|expires(?:_at)?|expiration(?:_date)?|lifetime|header|name|scope|scopes|path|file|id)|secret[_-]?(?:name|path|id|ref|key[_-]?ref|store|engine|mount|version|arn|expiration(?:_date)?|expiry)|auth[_-]?(?:url|uri|endpoint|method|type|mode|scheme|domain|realm|enabled|required)|update_password|force_basic_auth|validate_certs|use_vault|vault_id|credentials_id|credential_type|galaxy_credentials|default_credential|expiration(?:_date)?(?:_match)?|expiry|expires_at|created_at|updated_at|rotated_at|regex|pattern)(?:$|[._-])`)
)

// IsSecretKeyName reports whether a JSON/YAML field key likely holds a secret value.
func (f *Flattener) IsSecretKeyName(key string) bool {
	if key == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	if f != nil {
		if _, ok := f.knownSecretVars[lower]; ok {
			return true
		}
	}
	if safeKeyRe.MatchString(lower) {
		return false
	}
	return secretKeyRe.MatchString(lower)
}

// JobEventFragments extracts scannable fragments from a single AAP job event.
// Returns the fragments and whether the event was already protected by no_log.
func (f *Flattener) JobEventFragments(ev aap.JobEvent) (fragments []sources.Fragment, censored bool) {
	censored = ev.IsNoLog()
	base := map[string]string{
		AttrController:  ev.Controller,
		AttrOrg:         ev.Organization,
		AttrProject:     ev.Project,
		AttrJobTemplate: ev.JobTemplate,
		AttrEvent:       ev.Event,
		AttrPlaybook:    ev.Playbook,
		AttrRole:        ev.Role,
		AttrTask:        ev.Task,
		AttrTaskAction:  ev.TaskAction(),
		AttrTaskPath:    ev.TaskPath(),
		AttrSCMRevision: ev.SCMRevision,
		AttrTimestamp:   ev.Created,
		AttrNoLog:       strconv.FormatBool(censored),
	}
	if ev.JobID > 0 {
		base[AttrJobID] = strconv.Itoa(ev.JobID)
	}
	if ev.TaskPath() != "" {
		base[sources.AttrPath] = ev.TaskPath()
	} else if ev.Playbook != "" {
		base[sources.AttrPath] = ev.Playbook
	}

	if censored {
		return nil, true
	}

	// 1. Structured event_data.res leaves.
	if res, ok := ev.EventData["res"]; ok && res != nil {
		f.walkValue(res, "res", "", "job_event.res", base, &fragments)
	}

	// 2. event_data.artifact_data (playbook_on_stats / set_stats).
	if art, ok := ev.EventData["artifact_data"]; ok && art != nil {
		f.walkValue(art, "artifact_data", "", "job_event.artifact_data", base, &fragments)
	}

	// 3. event_data.task_args (if non-empty string).
	if ta, ok := ev.EventData["task_args"].(string); ok && strings.TrimSpace(ta) != "" {
		attrs := maps.Clone(base)
		attrs[AttrSurface] = "job_event.task_args"
		attrs[AttrJSONPath] = "event_data.task_args"
		fragments = append(fragments, sources.Fragment{
			Raw:        ta,
			StartLine:  1,
			Attributes: attrs,
		})
	}

	// 4. Raw stdout text.
	if strings.TrimSpace(ev.Stdout) != "" {
		attrs := maps.Clone(base)
		attrs[AttrSurface] = "job_event.stdout"
		attrs[AttrJSONPath] = "stdout"
		fragments = append(fragments, sources.Fragment{
			Raw:        ev.Stdout,
			StartLine:  1,
			Attributes: attrs,
		})
	}

	return fragments, false
}

// JobMetadataFragments extracts fragments from job.extra_vars and job.artifacts.
func (f *Flattener) JobMetadataFragments(job aap.Job, controller string) []sources.Fragment {
	base := map[string]string{
		AttrController:   controller,
		AttrOrg:          job.OrgName(),
		AttrProject:      job.ProjectName(),
		AttrJobTemplate:  job.JobTemplateName(),
		AttrJobID:        strconv.Itoa(job.ID),
		AttrPlaybook:     job.Playbook,
		AttrSCMRevision:  job.SCMRevision,
		AttrTimestamp:    job.Finished,
		AttrNoLog:        "false",
		sources.AttrPath: fmt.Sprintf("job/%d/%s", job.ID, job.Playbook),
	}

	var fragments []sources.Fragment
	if strings.TrimSpace(job.ExtraVars) != "" {
		f.extractExtraVars(job.ExtraVars, "job.extra_vars", base, &fragments)
	}
	if len(job.Artifacts) > 0 {
		f.walkValue(job.Artifacts, "artifacts", "", "job.artifacts", base, &fragments)
	}
	return fragments
}

// JobTemplateExtraVarsFragments extracts fragments from a job template's static extra_vars.
func (f *Flattener) JobTemplateExtraVarsFragments(jt aap.JobTemplate, controller string) []sources.Fragment {
	if strings.TrimSpace(jt.ExtraVars) == "" {
		return nil
	}
	base := map[string]string{
		AttrController:   controller,
		AttrOrg:          jt.OrgName(),
		AttrProject:      jt.ProjectName(),
		AttrJobTemplate:  jt.Name,
		AttrPlaybook:     jt.Playbook,
		AttrNoLog:        "false",
		sources.AttrPath: fmt.Sprintf("job_template/%d/%s", jt.ID, jt.Name),
	}
	var fragments []sources.Fragment
	f.extractExtraVars(jt.ExtraVars, "jt.extra_vars", base, &fragments)
	return fragments
}

// WorkflowTemplateExtraVarsFragments extracts fragments from a workflow template's static extra_vars.
func (f *Flattener) WorkflowTemplateExtraVarsFragments(wf aap.WorkflowJobTemplate, controller string) []sources.Fragment {
	if strings.TrimSpace(wf.ExtraVars) == "" {
		return nil
	}
	org := ""
	if wf.SummaryFields.Organization != nil {
		org = wf.SummaryFields.Organization.Name
	}
	base := map[string]string{
		AttrController:   controller,
		AttrOrg:          org,
		AttrJobTemplate:  wf.Name,
		AttrNoLog:        "false",
		sources.AttrPath: fmt.Sprintf("workflow_job_template/%d/%s", wf.ID, wf.Name),
	}
	var fragments []sources.Fragment
	f.extractExtraVars(wf.ExtraVars, "workflow_jt.extra_vars", base, &fragments)
	return fragments
}

// WorkflowJobExtraVarsFragments extracts fragments from an executed workflow job's extra_vars.
func (f *Flattener) WorkflowJobExtraVarsFragments(wf aap.WorkflowJob, controller string) []sources.Fragment {
	if strings.TrimSpace(wf.ExtraVars) == "" {
		return nil
	}
	base := map[string]string{
		AttrController:   controller,
		AttrOrg:          wf.OrgName(),
		AttrJobTemplate:  wf.TemplateName(),
		AttrJobID:        strconv.Itoa(wf.ID),
		AttrTimestamp:    wf.Finished,
		AttrNoLog:        "false",
		sources.AttrPath: fmt.Sprintf("workflow_job/%d/%s", wf.ID, wf.TemplateName()),
	}
	var fragments []sources.Fragment
	f.extractExtraVars(wf.ExtraVars, "workflow_job.extra_vars", base, &fragments)
	return fragments
}

// InventoryVariablesFragments extracts fragments from AAP inventory, group, or host variables.
func (f *Flattener) InventoryVariablesFragments(kind, org, invName, entityName, rawVars, controller string) []sources.Fragment {
	if strings.TrimSpace(rawVars) == "" || strings.TrimSpace(rawVars) == "{}" || strings.TrimSpace(rawVars) == "---" {
		return nil
	}
	surface := kind + ".variables"
	target := invName
	if entityName != "" && entityName != invName {
		target = invName + "/" + entityName
	}
	base := map[string]string{
		AttrController:   controller,
		AttrOrg:          org,
		AttrJobTemplate:  target,
		AttrNoLog:        "false",
		sources.AttrPath: fmt.Sprintf("%s/%s", kind, target),
	}
	var fragments []sources.Fragment
	f.extractExtraVars(rawVars, surface, base, &fragments)
	return fragments
}

// SurveyDefaultFragments extracts fragments from non-empty survey default values.
func (f *Flattener) SurveyDefaultFragments(jt aap.JobTemplate, spec aap.SurveySpec, controller string) []sources.Fragment {
	base := map[string]string{
		AttrController:   controller,
		AttrOrg:          jt.OrgName(),
		AttrProject:      jt.ProjectName(),
		AttrJobTemplate:  jt.Name,
		AttrPlaybook:     jt.Playbook,
		AttrNoLog:        "false",
		sources.AttrPath: fmt.Sprintf("job_template/%d/survey_spec", jt.ID),
	}
	var fragments []sources.Fragment
	for _, q := range spec.Spec {
		if q.Default == nil {
			continue
		}
		if s, ok := q.Default.(string); ok && (s == "" || s == "$encrypted$") {
			continue
		}
		f.walkValue(q.Default, "survey."+q.Variable, q.Variable, "survey_spec.default", base, &fragments)
	}
	return fragments
}

func (f *Flattener) extractExtraVars(raw, surface string, base map[string]string, out *[]sources.Fragment) {
	var parsed any
	if err := yaml.Unmarshal([]byte(raw), &parsed); err == nil && parsed != nil {
		f.walkValue(parsed, "extra_vars", "", surface, base, out)
		return
	}
	attrs := maps.Clone(base)
	attrs[AttrSurface] = surface
	attrs[AttrJSONPath] = "extra_vars"
	*out = append(*out, sources.Fragment{
		Raw:        raw,
		StartLine:  1,
		Attributes: attrs,
	})
}

func (f *Flattener) walkValue(val any, path, leafKey, surface string, base map[string]string, out *[]sources.Fragment) {
	switch v := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := path + "." + k
			if path == "" {
				childPath = k
			}
			f.walkValue(v[k], childPath, k, surface, base, out)
		}
	case []any:
		for i, item := range v {
			f.walkValue(item, fmt.Sprintf("%s[%d]", path, i), leafKey, surface, base, out)
		}
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || trimmed == "$encrypted$" ||
			strings.Contains(trimmed, "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER") ||
			trimmed == "NOT_LOGGING_PASSWORD" {
			return
		}
		attrs := maps.Clone(base)
		attrs[AttrSurface] = surface
		attrs[AttrJSONPath] = path
		if f.IsSecretKeyName(leafKey) || isHTTPHeaderPath(path, leafKey) {
			attrs[AttrSecretKey] = "true"
		}
		// Include "key: value" context for HTTP header leaves so Authorization/API-key rules match cleanly.
		raw := v
		if isHTTPHeaderPath(path, leafKey) && !strings.Contains(v, ":") {
			raw = leafKey + ": " + v
		}
		*out = append(*out, sources.Fragment{
			Raw:        raw,
			StartLine:  1,
			Attributes: attrs,
		})
	}
}

func isHTTPHeaderPath(path, leafKey string) bool {
	lp := strings.ToLower(path)
	lk := strings.ToLower(leafKey)
	if !strings.Contains(lp, ".headers.") {
		return false
	}
	return lk == "authorization" || lk == "private-token" || lk == "x-api-key" || lk == "x-auth-token" || lk == "cookie"
}
