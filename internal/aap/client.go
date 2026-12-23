package aap

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ClientConfig configures a read-only AWX / AAP Controller API client.
type ClientConfig struct {
	BaseURL    string
	Username   string
	Password   string
	Token      string
	HostHeader string
	CABundle   string
	Insecure   bool
	Timeout    time.Duration
}

// Client performs strictly read-only GET requests against the AWX / AAP v2 API.
type Client struct {
	baseURL    *url.URL
	username   string
	password   string
	token      string
	hostHeader string
	httpClient *http.Client
}

// NewClient creates a new read-only AAP Controller API client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("aap base URL is required")
	}
	u, err := url.Parse(strings.TrimRight(cfg.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse aap base URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported aap URL scheme %q", u.Scheme)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.Insecure, //nolint:gosec // explicit opt-in for internal/tunnel certs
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
		timeout = 30 * time.Second
	}

	return &Client{
		baseURL:    u,
		username:   cfg.Username,
		password:   cfg.Password,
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

// apiPrefix normalizes controller v2 paths across AAP 2.5+ (/api/controller/v2) and AWX (/api/v2).
func (c *Client) resolveEndpoint(rel string) string {
	basePath := strings.TrimRight(c.baseURL.Path, "/")
	if basePath == "" {
		basePath = "/api/controller/v2"
	}
	if strings.HasPrefix(rel, "/api/") {
		return c.baseURL.Scheme + "://" + c.baseURL.Host + rel
	}
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	return c.baseURL.Scheme + "://" + c.baseURL.Host + basePath + rel
}

func (c *Client) getJSON(ctx context.Context, rawPath string, dst any) error {
	target := rawPath
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = c.resolveEndpoint(rawPath)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	if c.hostHeader != "" {
		req.Host = c.hostHeader
	}
	req.Header.Set("Accept", "application/json")
	switch {
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	case c.username != "":
		req.SetBasicAuth(c.username, c.password)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("aap GET %s: HTTP %d: %s", req.URL.Path, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

type pageEnvelope[T any] struct {
	Count   int     `json:"count"`
	Next    *string `json:"next"`
	Results []T     `json:"results"`
}

// nextPath turns a paginated AAP "next" link into a relative path+query so tunnels/hosts stay intact.
func nextPath(next *string) string {
	if next == nil || *next == "" {
		return ""
	}
	if u, err := url.Parse(*next); err == nil {
		if u.RawQuery != "" {
			return u.Path + "?" + u.RawQuery
		}
		return u.Path
	}
	return *next
}

// Ping returns AAP controller version info.
type PingInfo struct {
	Version string `json:"version"`
}

func (c *Client) Ping(ctx context.Context) (*PingInfo, error) {
	var out PingInfo
	if err := c.getJSON(ctx, "/ping/", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// NamedRef captures summary_fields entity metadata.
type NamedRef struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// Project represents an AAP SCM project.
type Project struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	SCMType      string `json:"scm_type"`
	SCMURL       string `json:"scm_url"`
	SCMBranch    string `json:"scm_branch"`
	Organization int    `json:"organization"`
}

// BuildSourceURL turns a project SCM URL, revision/branch, and Ansible task_path
// (e.g. "/runner/project/roles/app/tasks/main.yml:13") into a clickable browse URL.
// Returns "" for collection paths or unsupported/empty SCM URLs.
func BuildSourceURL(scmURL, revision, taskPath string) string {
	if strings.TrimSpace(scmURL) == "" || strings.TrimSpace(taskPath) == "" {
		return ""
	}
	// Only project-local files can be linked reliably to the project repository.
	if strings.Contains(taskPath, "/requirements_collections/") || strings.Contains(taskPath, "/ansible_collections/") {
		return ""
	}
	rel := taskPath
	for _, prefix := range []string{"/runner/project/", "/var/lib/awx/projects/"} {
		if idx := strings.Index(rel, prefix); idx >= 0 {
			rel = rel[idx+len(prefix):]
			break
		}
	}
	rel = strings.TrimLeft(rel, "/")
	if rel == "" {
		return ""
	}
	line := ""
	if colon := strings.LastIndex(rel, ":"); colon > 0 && colon < len(rel)-1 {
		if _, err := strconv.Atoi(rel[colon+1:]); err == nil {
			line = rel[colon+1:]
			rel = rel[:colon]
		}
	}

	base := normalizeSCMURL(scmURL)
	if base == "" {
		return ""
	}
	ref := strings.TrimSpace(revision)
	if ref == "" {
		ref = "main"
	}

	// GitHub uses /blob/<ref>/<path>#L<line>; GitLab (default for self-hosted) uses /-/blob/<ref>/<path>#L<line>.
	var out string
	if strings.Contains(strings.ToLower(base), "github.com") {
		out = fmt.Sprintf("%s/blob/%s/%s", base, url.PathEscape(ref), rel)
	} else {
		out = fmt.Sprintf("%s/-/blob/%s/%s", base, url.PathEscape(ref), rel)
	}
	if line != "" {
		out += "#L" + line
	}
	return out
}

func normalizeSCMURL(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".git")
	// Convert SCP-style git@host:group/repo to https://host/group/repo.
	if strings.HasPrefix(s, "git@") {
		rest := strings.TrimPrefix(s, "git@")
		if colon := strings.Index(rest, ":"); colon > 0 {
			s = "https://" + rest[:colon] + "/" + strings.TrimLeft(rest[colon+1:], "/")
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	// Never leak credentials embedded in an SCM URL into generated links.
	u.User = nil
	if u.Scheme == "ssh" || u.Scheme == "" {
		u.Scheme = "https"
	}
	return strings.TrimRight(u.String(), "/")
}

func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	var all []Project
	path := "/projects/?page_size=200"
	for path != "" {
		var page pageEnvelope[Project]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

// CredentialType models /credential_types/ objects.
type CredentialType struct {
	ID        int                  `json:"id"`
	Name      string               `json:"name"`
	Kind      string               `json:"kind"`
	Managed   bool                 `json:"managed"`
	Inputs    CredentialTypeInputs `json:"inputs"`
	Injectors CredentialInjectors  `json:"injectors"`
}

type CredentialTypeInputs struct {
	Fields []CredentialField `json:"fields"`
}

type CredentialField struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Type   string `json:"type"`
	Secret bool   `json:"secret"`
}

type CredentialInjectors struct {
	Env       map[string]string `json:"env"`
	ExtraVars map[string]string `json:"extra_vars"`
	File      map[string]string `json:"file"`
}

// SecretVarCatalog is a sanitized, shareable list of injected secret variable names
// extracted from AAP credential types (never contains any secret values).
type SecretVarCatalog struct {
	GeneratedAt     time.Time `json:"generated_at" yaml:"generated_at"`
	CredentialTypes int       `json:"credential_types" yaml:"credential_types"`
	ExtraVars       []string  `json:"extra_vars" yaml:"extra_vars"`
	EnvVars         []string  `json:"env_vars" yaml:"env_vars"`
	SecretFields    []string  `json:"secret_fields" yaml:"secret_fields"`
}

var jinjaVarRe = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\b`)

// ExtractSecretVarCatalog builds a deduplicated catalog of secret variable names
// from a list of AAP credential types.
func ExtractSecretVarCatalog(types []CredentialType) SecretVarCatalog {
	extraSet := make(map[string]struct{})
	envSet := make(map[string]struct{})
	fieldSet := make(map[string]struct{})

	for _, ct := range types {
		secretIDs := make(map[string]struct{})
		for _, f := range ct.Inputs.Fields {
			if f.Secret && f.ID != "" {
				secretIDs[f.ID] = struct{}{}
				fieldSet[f.ID] = struct{}{}
			}
		}
		if len(secretIDs) == 0 {
			continue
		}
		for k, tmpl := range ct.Injectors.ExtraVars {
			if referencesAny(tmpl, secretIDs) {
				extraSet[k] = struct{}{}
			}
		}
		for k, tmpl := range ct.Injectors.Env {
			if referencesAny(tmpl, secretIDs) {
				envSet[k] = struct{}{}
			}
		}
	}

	cat := SecretVarCatalog{
		GeneratedAt:     time.Now().UTC(),
		CredentialTypes: len(types),
		ExtraVars:       sortedKeys(extraSet),
		EnvVars:         sortedKeys(envSet),
		SecretFields:    sortedKeys(fieldSet),
	}
	return cat
}

func referencesAny(tmpl string, ids map[string]struct{}) bool {
	for _, m := range jinjaVarRe.FindAllStringSubmatch(tmpl, -1) {
		if _, ok := ids[m[1]]; ok {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (c *Client) ListCredentialTypes(ctx context.Context) ([]CredentialType, error) {
	var all []CredentialType
	path := "/credential_types/?page_size=200"
	for path != "" {
		var page pageEnvelope[CredentialType]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

// Job represents an AAP playbook job.
type Job struct {
	ID            int            `json:"id"`
	Name          string         `json:"name"`
	Status        string         `json:"status"`
	Playbook      string         `json:"playbook"`
	Verbosity     int            `json:"verbosity"`
	DiffMode      bool           `json:"diff_mode"`
	SCMRevision   string         `json:"scm_revision"`
	ExtraVars     string         `json:"extra_vars"`
	Artifacts     map[string]any `json:"artifacts"`
	Started       string         `json:"started"`
	Finished      string         `json:"finished"`
	SummaryFields struct {
		Organization *NamedRef `json:"organization"`
		Project      *NamedRef `json:"project"`
		JobTemplate  *NamedRef `json:"job_template"`
	} `json:"summary_fields"`
}

func (j *Job) OrgName() string {
	if j.SummaryFields.Organization != nil {
		return j.SummaryFields.Organization.Name
	}
	return ""
}

func (j *Job) ProjectName() string {
	if j.SummaryFields.Project != nil {
		return j.SummaryFields.Project.Name
	}
	return ""
}

func (j *Job) JobTemplateName() string {
	if j.SummaryFields.JobTemplate != nil {
		return j.SummaryFields.JobTemplate.Name
	}
	return j.Name
}

// ListJobsOptions controls job enumeration.
type ListJobsOptions struct {
	Since      time.Time
	MinID      int
	Statuses   []string
	Limit      int
	PerJT      bool
	PageSize   int
	OrderBy    string
	TemplateID int
}

func (c *Client) GetJob(ctx context.Context, id int) (*Job, error) {
	var job Job
	if err := c.getJSON(ctx, fmt.Sprintf("/jobs/%d/", id), &job); err != nil {
		return nil, err
	}
	return &job, nil
}

func (c *Client) ListJobs(ctx context.Context, opts ListJobsOptions) ([]Job, error) {
	q := url.Values{}
	ps := opts.PageSize
	if ps <= 0 || ps > 200 {
		ps = 100
	}
	q.Set("page_size", strconv.Itoa(ps))
	orderBy := opts.OrderBy
	if orderBy == "" {
		orderBy = "-id"
	}
	q.Set("order_by", orderBy)
	if !opts.Since.IsZero() {
		q.Set("finished__gte", opts.Since.UTC().Format(time.RFC3339))
	}
	if opts.MinID > 0 {
		q.Set("id__gt", strconv.Itoa(opts.MinID))
	}
	if len(opts.Statuses) > 0 {
		q.Set("status__in", strings.Join(opts.Statuses, ","))
	}
	if opts.TemplateID > 0 {
		q.Set("job_template", strconv.Itoa(opts.TemplateID))
	}

	path := "/jobs/?" + q.Encode()
	var out []Job
	seenJT := make(map[string]struct{})
	for path != "" {
		var page pageEnvelope[Job]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		for _, j := range page.Results {
			if opts.PerJT {
				key := j.OrgName() + "/" + j.JobTemplateName()
				if _, ok := seenJT[key]; ok {
					continue
				}
				seenJT[key] = struct{}{}
			}
			out = append(out, j)
			if opts.Limit > 0 && len(out) >= opts.Limit {
				return out, nil
			}
		}
		path = nextPath(page.Next)
	}
	return out, nil
}

// JobEvent represents one Ansible callback event from AAP or Elasticsearch.
type JobEvent struct {
	ID           int            `json:"id"`
	JobID        int            `json:"job"`
	Counter      int            `json:"counter"`
	Created      string         `json:"created"`
	Event        string         `json:"event"`
	Play         string         `json:"play"`
	Playbook     string         `json:"playbook"`
	Role         string         `json:"role"`
	Task         string         `json:"task"`
	HostName     string         `json:"host_name"`
	Stdout       string         `json:"stdout"`
	Verbosity    int            `json:"verbosity"`
	EventData    map[string]any `json:"event_data"`
	Organization string         `json:"organization,omitempty"`
	Project      string         `json:"project,omitempty"`
	JobTemplate  string         `json:"job_template,omitempty"`
	Controller   string         `json:"controller,omitempty"`
	SCMRevision  string         `json:"scm_revision,omitempty"`
}

// TaskAction returns the resolved_action or task_action from event_data.
func (e *JobEvent) TaskAction() string {
	if s, ok := e.EventData["resolved_action"].(string); ok && s != "" {
		return s
	}
	if s, ok := e.EventData["task_action"].(string); ok && s != "" {
		return s
	}
	return ""
}

// TaskPath returns event_data.task_path if present.
func (e *JobEvent) TaskPath() string {
	if s, ok := e.EventData["task_path"].(string); ok {
		return s
	}
	return ""
}

// IsNoLog reports whether Ansible marked this event result as censored / no_log.
func (e *JobEvent) IsNoLog() bool {
	res, ok := e.EventData["res"].(map[string]any)
	if !ok {
		return false
	}
	if _, hasCensored := res["censored"]; hasCensored {
		return true
	}
	if b, ok := res["_ansible_no_log"].(bool); ok && b {
		return true
	}
	return false
}

// DefaultRunnerEvents limits AAP job_events API queries to result-bearing events,
// skipping high-volume boilerplate (playbook_on_task_start, runner_on_start, runner_on_skipped).
var DefaultRunnerEvents = []string{
	"runner_on_ok",
	"runner_item_on_ok",
	"runner_on_failed",
	"runner_item_on_failed",
	"runner_on_unreachable",
	"runner_on_async_ok",
	"runner_on_async_failed",
	"playbook_on_stats",
}

// StreamJobEvents streams paginated job_events for a single job to yield.
// If eventTypes is non-empty, AAP filters events server-side via event__in.
func (c *Client) StreamJobEvents(ctx context.Context, jobID int, eventTypes []string, yield func(JobEvent) error) error {
	q := url.Values{}
	q.Set("page_size", "200")
	q.Set("order_by", "counter")
	if len(eventTypes) > 0 {
		q.Set("event__in", strings.Join(eventTypes, ","))
	}
	path := fmt.Sprintf("/jobs/%d/job_events/?%s", jobID, q.Encode())
	for path != "" {
		var page pageEnvelope[JobEvent]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return err
		}
		for _, ev := range page.Results {
			if ev.JobID == 0 {
				ev.JobID = jobID
			}
			if err := yield(ev); err != nil {
				return err
			}
		}
		path = nextPath(page.Next)
	}
	return nil
}

// LatestTemplateJob returns the most recent job for a job template matching status
// (or any status when status == ""), or nil if none exists.
func (c *Client) LatestTemplateJob(ctx context.Context, templateID int, status string) (*Job, error) {
	q := url.Values{}
	q.Set("job_template", strconv.Itoa(templateID))
	q.Set("order_by", "-id")
	q.Set("page_size", "1")
	if status != "" {
		q.Set("status", status)
	}
	var page pageEnvelope[Job]
	if err := c.getJSON(ctx, "/jobs/?"+q.Encode(), &page); err != nil {
		return nil, err
	}
	if len(page.Results) == 0 {
		return nil, nil
	}
	j := page.Results[0]
	return &j, nil
}

// JobTemplate represents an AAP job template for posture & secret auditing.
type JobTemplate struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Playbook      string `json:"playbook"`
	Verbosity     int    `json:"verbosity"`
	DiffMode      bool   `json:"diff_mode"`
	SurveyEnabled bool   `json:"survey_enabled"`
	ExtraVars     string `json:"extra_vars"`
	LastJobRun    string `json:"last_job_run"`
	SummaryFields struct {
		Organization *NamedRef  `json:"organization"`
		Project      *NamedRef  `json:"project"`
		Credentials  []NamedRef `json:"credentials"`
	} `json:"summary_fields"`
}

func (jt *JobTemplate) OrgName() string {
	if jt.SummaryFields.Organization != nil {
		return jt.SummaryFields.Organization.Name
	}
	return ""
}

func (jt *JobTemplate) ProjectName() string {
	if jt.SummaryFields.Project != nil {
		return jt.SummaryFields.Project.Name
	}
	return ""
}

func (c *Client) ListJobTemplates(ctx context.Context) ([]JobTemplate, error) {
	var all []JobTemplate
	path := "/job_templates/?page_size=200"
	for path != "" {
		var page pageEnvelope[JobTemplate]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

// SurveySpec models /job_templates/<id>/survey_spec/.
type SurveySpec struct {
	Name string           `json:"name"`
	Spec []SurveyQuestion `json:"spec"`
}

type SurveyQuestion struct {
	QuestionName string `json:"question_name"`
	Variable     string `json:"variable"`
	Type         string `json:"type"`
	Default      any    `json:"default"`
	Required     bool   `json:"required"`
}

func (c *Client) GetSurveySpec(ctx context.Context, jtID int) (*SurveySpec, error) {
	var spec SurveySpec
	if err := c.getJSON(ctx, fmt.Sprintf("/job_templates/%d/survey_spec/", jtID), &spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

// WorkflowJobTemplate represents an AAP workflow template.
type WorkflowJobTemplate struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	SurveyEnabled bool   `json:"survey_enabled"`
	ExtraVars     string `json:"extra_vars"`
	LastJobRun    string `json:"last_job_run"`
	SummaryFields struct {
		Organization *NamedRef `json:"organization"`
	} `json:"summary_fields"`
}

func (c *Client) ListWorkflowJobTemplates(ctx context.Context) ([]WorkflowJobTemplate, error) {
	var all []WorkflowJobTemplate
	path := "/workflow_job_templates/?page_size=200"
	for path != "" {
		var page pageEnvelope[WorkflowJobTemplate]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

func (c *Client) GetWorkflowSurveySpec(ctx context.Context, wfID int) (*SurveySpec, error) {
	var spec SurveySpec
	if err := c.getJSON(ctx, fmt.Sprintf("/workflow_job_templates/%d/survey_spec/", wfID), &spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

// WorkflowJob represents an executed AAP workflow job.
type WorkflowJob struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	ExtraVars     string `json:"extra_vars"`
	Started       string `json:"started"`
	Finished      string `json:"finished"`
	SummaryFields struct {
		Organization        *NamedRef `json:"organization"`
		WorkflowJobTemplate *NamedRef `json:"workflow_job_template"`
	} `json:"summary_fields"`
}

func (w *WorkflowJob) OrgName() string {
	if w.SummaryFields.Organization != nil {
		return w.SummaryFields.Organization.Name
	}
	return ""
}

func (w *WorkflowJob) TemplateName() string {
	if w.SummaryFields.WorkflowJobTemplate != nil {
		return w.SummaryFields.WorkflowJobTemplate.Name
	}
	return w.Name
}

// LatestWorkflowJob returns the latest workflow job for a workflow job template.
func (c *Client) LatestWorkflowJob(ctx context.Context, wfTemplateID int, status string) (*WorkflowJob, error) {
	q := url.Values{}
	q.Set("workflow_job_template", strconv.Itoa(wfTemplateID))
	q.Set("order_by", "-id")
	q.Set("page_size", "1")
	if status != "" {
		q.Set("status", status)
	}
	var page pageEnvelope[WorkflowJob]
	if err := c.getJSON(ctx, "/workflow_jobs/?"+q.Encode(), &page); err != nil {
		return nil, err
	}
	if len(page.Results) == 0 {
		return nil, nil
	}
	wf := page.Results[0]
	return &wf, nil
}

// Inventory, Group, and Host represent AAP inventory variable containers.
type Inventory struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Variables     string `json:"variables"`
	SummaryFields struct {
		Organization *NamedRef `json:"organization"`
	} `json:"summary_fields"`
}

func (i *Inventory) OrgName() string {
	if i.SummaryFields.Organization != nil {
		return i.SummaryFields.Organization.Name
	}
	return ""
}

type Group struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Inventory     int    `json:"inventory"`
	Variables     string `json:"variables"`
	SummaryFields struct {
		Inventory *NamedRef `json:"inventory"`
	} `json:"summary_fields"`
}

type Host struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Inventory     int    `json:"inventory"`
	Variables     string `json:"variables"`
	SummaryFields struct {
		Inventory *NamedRef `json:"inventory"`
	} `json:"summary_fields"`
}

func (c *Client) ListInventories(ctx context.Context) ([]Inventory, error) {
	var all []Inventory
	path := "/inventories/?page_size=200"
	for path != "" {
		var page pageEnvelope[Inventory]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

func (c *Client) ListGroups(ctx context.Context) ([]Group, error) {
	var all []Group
	path := "/groups/?page_size=200"
	for path != "" {
		var page pageEnvelope[Group]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

func (c *Client) ListHosts(ctx context.Context) ([]Host, error) {
	var all []Host
	path := "/hosts/?page_size=200"
	for path != "" {
		var page pageEnvelope[Host]
		if err := c.getJSON(ctx, path, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Results...)
		path = nextPath(page.Next)
	}
	return all, nil
}

// ReadEventsFromFile loads AAP job events from a JSON array, AAP paginated envelope, or JSONL file.
func ReadEventsFromFile(path string, yield func(JobEvent) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	return ReadEventsFromReader(f, yield)
}

// ReadEventsFromReader streams AAP job events from JSON array, paginated JSON, or JSONL.
func ReadEventsFromReader(r io.Reader, yield func(JobEvent) error) error {
	br := bufio.NewReader(r)
	var first byte
	for {
		b, err := br.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		first = b
		if err := br.UnreadByte(); err != nil {
			return err
		}
		break
	}

	if first == '[' {
		var list []JobEvent
		if err := json.NewDecoder(br).Decode(&list); err != nil {
			return fmt.Errorf("decode job events array: %w", err)
		}
		for _, ev := range list {
			if err := yield(ev); err != nil {
				return err
			}
		}
		return nil
	}

	// Could be JSONL or a single JSON object (e.g. AAP envelope with "results").
	dec := json.NewDecoder(br)
	for {
		var raw map[string]json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("decode job events stream: %w", err)
		}
		if resRaw, ok := raw["results"]; ok {
			var list []JobEvent
			if err := json.Unmarshal(resRaw, &list); err != nil {
				return fmt.Errorf("decode envelope results: %w", err)
			}
			for _, ev := range list {
				if err := yield(ev); err != nil {
					return err
				}
			}
			continue
		}
		b, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var ev JobEvent
		if err := json.Unmarshal(b, &ev); err != nil {
			return fmt.Errorf("decode job event: %w", err)
		}
		if err := yield(ev); err != nil {
			return err
		}
	}
}
