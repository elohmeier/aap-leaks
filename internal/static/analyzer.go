package static

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/elohmeier/aap-leaks/internal/flatten"
	"github.com/elohmeier/aap-leaks/internal/report"
)

// Options controls static Ansible playbook and role analysis.
type Options struct {
	// KnownSecretVars adds custom variable names (e.g. from AAP credential_types)
	// as taint sources.
	KnownSecretVars []string
	// SecretModulePatterns adds extra regex patterns matching custom secret/PAM/vault modules.
	SecretModulePatterns []string
	// IncludeVendored scans vendored collections/ansible_collections and integration tests
	// when true (skipped by default to reduce third-party noise).
	IncludeVendored bool
}

// Result contains static findings plus scan coverage stats.
type Result struct {
	FilesScanned int
	TasksScanned int
	NoLogTasks   int
	Findings     []report.Finding
}

// Analyzer performs static AST + lightweight variable taint analysis over Ansible YAML
// to identify tasks missing no_log: true or misusing set_stats / dynamic no_log.
type Analyzer struct {
	flattener          *flatten.Flattener
	secretModuleRegex  []*regexp.Regexp
	allowCommentMarker string
	includeVendored    bool
}

var (
	jinjaExprRe          = regexp.MustCompile(`\{\{(.*?)\}\}`)
	identRe              = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\b`)
	defaultFalseRe       = regexp.MustCompile(`(?i)\bdefault\s*\(\s*(?:false|no|0)\b`)
	verbosityRefRe       = regexp.MustCompile(`(?i)\bansible_verbosity\b`)
	secretLookupRe       = regexp.MustCompile(`(?i)lookup\s*\(\s*['"]([^'"]+)['"]`)
	secretAuthHeaderRe   = regexp.MustCompile(`(?i)(?:^|\b)(?:authorization|private-token|x-api-key|x-auth-token|cookie)\b`)
	authEndpointRe       = regexp.MustCompile(`(?i)/(?:auth|oauth|oauth2|login|signin|token|tokens|session|sessions|secret|secrets|credentials?)(?:/|\?|$)`)
	defaultSecretModules = []string{
		`(?i)(?:cyberark|conjur|hashicorp_vault|vault|aws_secret|secretsmanager|keyvault|bitwarden|onepassword|gopass|passwordstore)`,
		`(?i)(?:^|\.)(?:password|secret|credential|token)(?:_|$)`,
	}
	ansibleTaskMetaKeys = map[string]struct{}{
		"name": {}, "register": {}, "when": {}, "loop": {}, "with_items": {}, "with_dict": {},
		"with_list": {}, "with_fileglob": {}, "with_together": {}, "with_subelements": {},
		"loop_control": {}, "vars": {}, "tags": {}, "become": {}, "become_user": {},
		"become_method": {}, "become_flags": {}, "delegate_to": {}, "delegate_facts": {},
		"changed_when": {}, "failed_when": {}, "until": {}, "retries": {}, "delay": {},
		"ignore_errors": {}, "ignore_unreachable": {}, "no_log": {}, "notify": {},
		"listen": {}, "environment": {}, "check_mode": {}, "diff": {}, "run_once": {},
		"throttle": {}, "async": {}, "poll": {}, "args": {}, "collections": {},
		"module_defaults": {}, "connection": {}, "any_errors_fatal": {}, "debugger": {},
		"block": {}, "rescue": {}, "always": {},
	}
	jinjaKeywords = map[string]struct{}{
		"true": {}, "false": {}, "none": {}, "null": {}, "and": {}, "or": {}, "not": {},
		"in": {}, "is": {}, "if": {}, "else": {}, "for": {}, "default": {}, "omit": {},
		"lookup": {}, "query": {}, "item": {}, "ansible_facts": {}, "hostvars": {},
		"vars": {}, "groups": {}, "group_names": {}, "inventory_hostname": {},
	}
)

// New creates a static Ansible no_log analyzer.
func New(opts Options) (*Analyzer, error) {
	patterns := append(slices.Clone(defaultSecretModules), opts.SecretModulePatterns...)
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("compile secret module pattern %q: %w", p, err)
		}
		compiled = append(compiled, re)
	}
	return &Analyzer{
		flattener:          flatten.New(opts.KnownSecretVars...),
		secretModuleRegex:  compiled,
		allowCommentMarker: "aap-leaks:allow",
		includeVendored:    opts.IncludeVendored,
	}, nil
}

// ScanPath walks a file or directory and analyzes all Ansible task/playbook YAML files.
func (a *Analyzer) ScanPath(root string) (*Result, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	res := &Result{}
	if !info.IsDir() {
		if err := a.scanFile(root, root, res); err != nil {
			return nil, err
		}
		return res, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == ".venv" || name == "venv" || name == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		if !a.includeVendored && isVendoredOrTestPath(rel) {
			return nil
		}
		if !isLikelyAnsibleFile(rel, d.Name()) {
			return nil
		}
		return a.scanFile(path, rel, res)
	})
	return res, err
}

func isVendoredOrTestPath(rel string) bool {
	slash := "/" + filepath.ToSlash(rel) + "/"
	return strings.Contains(slash, "/collections/ansible_collections/") ||
		strings.Contains(slash, "/tests/integration/") ||
		strings.Contains(slash, "/molecule/")
}

func isLikelyAnsibleFile(rel, name string) bool {
	lowerName := strings.ToLower(name)
	if lowerName == ".gitlab-ci.yml" || lowerName == ".ansible-lint" || lowerName == "galaxy.yml" ||
		lowerName == "requirements.yml" || lowerName == "chart.yaml" || lowerName == "values.yaml" ||
		lowerName == "slim.yml" || lowerName == "docker-compose.yml" || lowerName == "compose.yaml" {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, seg := range parts {
		if seg == "tasks" || seg == "handlers" || seg == "playbooks" || seg == "roles" {
			return true
		}
	}
	return strings.HasPrefix(lowerName, "pb_") ||
		strings.HasPrefix(lowerName, "playbook") ||
		lowerName == "site.yml" || lowerName == "site.yaml" ||
		lowerName == "main.yml" || lowerName == "main.yaml"
}

func (a *Analyzer) scanFile(absPath, displayPath string, res *Result) error {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}
	text := string(raw)
	if strings.Contains(text, "$ANSIBLE_VAULT;") {
		return nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}
	rootNode := doc.Content[0]
	if rootNode.Kind != yaml.SequenceNode {
		return nil
	}

	// Verify this YAML sequence actually looks like an Ansible play list or task list.
	if !looksLikeAnsibleSequence(rootNode) {
		return nil
	}

	res.FilesScanned++
	lines := strings.Split(text, "\n")
	tainted := make(map[string]struct{})
	a.walkSequence(rootNode, filepath.ToSlash(displayPath), lines, false, tainted, res)
	return nil
}

func looksLikeAnsibleSequence(seq *yaml.Node) bool {
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		if hasKey(item, "hosts") || hasKey(item, "tasks") || hasKey(item, "block") ||
			hasKey(item, "import_playbook") || hasKey(item, "ansible.builtin.import_playbook") {
			return true
		}
		if _, _, ok := findTaskAction(item); ok {
			return true
		}
	}
	return false
}

func (a *Analyzer) walkSequence(seq *yaml.Node, file string, lines []string, parentNoLog bool, tainted map[string]struct{}, res *Result) {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return
	}
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		// Play-level node.
		if hasKey(item, "hosts") || hasKey(item, "tasks") || hasKey(item, "pre_tasks") || hasKey(item, "post_tasks") {
			playTainted := copySet(tainted)
			if varsNode := mapGet(item, "vars"); varsNode != nil {
				a.seedTaintedVars(varsNode, playTainted)
			}
			playNoLog, _ := evalStaticNoLog(mapGet(item, "no_log"), parentNoLog)
			for _, section := range []string{"pre_tasks", "tasks", "post_tasks", "handlers"} {
				if sec := mapGet(item, section); sec != nil {
					a.walkSequence(sec, file, lines, playNoLog, playTainted, res)
				}
			}
			continue
		}
		// Block node.
		if hasKey(item, "block") {
			blockNoLogNode := mapGet(item, "no_log")
			blockNoLog, dynExpr := evalStaticNoLog(blockNoLogNode, parentNoLog)
			if dynExpr != "" && isUnsafeDynamicNoLog(dynExpr) && !hasAllowComment(lines, blockNoLogNode.Line, a.allowCommentMarker) {
				a.emit(res, report.Finding{
					Severity:    report.SeverityHygiene,
					RuleID:      "nolog-dynamic-default-false",
					Description: fmt.Sprintf("Block uses dynamic no_log expression %q that defaults to false or depends on verbosity.", dynExpr),
					Remediation: "Default no_log expressions to true (e.g. | default(true)) and never disable no_log automatically via ansible_verbosity.",
					Confidence:  "high",
					Surface:     "playbook.static",
					File:        file,
					Line:        blockNoLogNode.Line,
					Task:        stringVal(mapGet(item, "name")),
				})
			}
			for _, section := range []string{"block", "rescue", "always"} {
				if sec := mapGet(item, section); sec != nil {
					a.walkSequence(sec, file, lines, blockNoLog, tainted, res)
				}
			}
			continue
		}

		// Task node.
		a.inspectTask(item, file, lines, parentNoLog, tainted, res)
	}
}

func (a *Analyzer) inspectTask(task *yaml.Node, file string, lines []string, parentNoLog bool, tainted map[string]struct{}, res *Result) {
	action, actionVal, ok := findTaskAction(task)
	if !ok {
		return
	}
	res.TasksScanned++
	taskName := stringVal(mapGet(task, "name"))
	noLogNode := mapGet(task, "no_log")
	effectiveNoLog, dynExpr := evalStaticNoLog(noLogNode, parentNoLog)
	if effectiveNoLog {
		res.NoLogTasks++
	}

	taskLine := task.Line
	if hasTaskAllowComment(task, lines, a.allowCommentMarker) {
		a.propagateTaint(task, action, actionVal, tainted)
		return
	}

	// Rule: unsafe dynamic no_log expression (default(false) or ansible_verbosity).
	if dynExpr != "" && isUnsafeDynamicNoLog(dynExpr) {
		line := noLogNode.Line
		if !hasAllowComment(lines, line, a.allowCommentMarker) {
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-dynamic-default-false",
				Description: fmt.Sprintf("Task uses dynamic no_log expression %q that defaults to false or depends on verbosity.", dynExpr),
				Remediation: "Set no_log: true or change the default to true (| default(true)).",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        line,
				Task:        taskName,
				TaskAction:  action,
			})
		}
	}

	// Collect all referenced variables & lookup expressions across task arguments.
	refs := a.collectSecretSignals(task, action, actionVal, tainted)
	shortAct := shortAction(action)

	// Rule: set_stats persists artifacts even when no_log: true is set!
	if shortAct == "set_stats" && refs.hasSecretRef {
		a.emit(res, report.Finding{
			Severity:    report.SeverityLikely,
			RuleID:      "nolog-set-stats-secret",
			Description: fmt.Sprintf("set_stats exports secret-like variable(s) (%s); no_log: true does NOT stop AAP from persisting job.artifacts.", strings.Join(refs.secretVars, ", ")),
			Remediation: "Remove secret values from set_stats and pass credentials between workflow nodes via AAP Credentials or a secret manager.",
			Confidence:  "high",
			Surface:     "playbook.static",
			File:        file,
			Line:        taskLine,
			Task:        taskName,
			TaskAction:  action,
		})
	}

	if !effectiveNoLog {
		switch {
		case shortAct == "debug" && refs.hasSecretRef:
			a.emit(res, report.Finding{
				Severity:    report.SeverityLikely,
				RuleID:      "nolog-debug-secret",
				Description: fmt.Sprintf("debug task prints secret-like variable(s) (%s) without no_log: true.", strings.Join(refs.secretVars, ", ")),
				Remediation: "Remove the debug task, print only non-secret metadata fields, or guard it with no_log: true.",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		case shortAct == "uri" && (refs.hasAuthHeader || refs.hasSecretRef):
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-uri-auth",
				Description: "uri task uses authentication headers or secret references without no_log: true (Ansible does not mask headers or response bodies).",
				Remediation: "Add no_log: true to this uri task.",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		case shortAct == "git" && refs.hasSecretRef:
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-git-auth",
				Description: fmt.Sprintf("git task references secret-like variable(s) (%s) without no_log: true (Ansible logs invocation.module_args.repo verbatim).", strings.Join(refs.secretVars, ", ")),
				Remediation: "Add no_log: true to this git task or use an SSH key / credential helper instead of embedding tokens in the repo URL.",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		case shortAct == "set_fact" && refs.hasSecretRef:
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-set-fact-secret",
				Description: fmt.Sprintf("set_fact handles secret-like variable(s) (%s) without no_log: true (set_fact echoes all assigned values in event_data.res.ansible_facts).", strings.Join(refs.secretVars, ", ")),
				Remediation: "Add no_log: true to this set_fact task.",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		case isShellAction(shortAct) && refs.hasSecretRef:
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-shell-secret",
				Description: fmt.Sprintf("%s task references secret-like variable(s) (%s) without no_log: true (cmd, stdout, and stderr are logged).", shortAct, strings.Join(refs.secretVars, ", ")),
				Remediation: "Add no_log: true and prefer passing secrets via environment variables or stdin rather than command arguments.",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		case isFileAction(shortAct) && isTrueNode(mapGet(task, "diff")) && refs.hasSecretRef:
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-diff-secret",
				Description: fmt.Sprintf("%s task has diff: true with secret-like references (%s) and no_log is not enabled.", shortAct, strings.Join(refs.secretVars, ", ")),
				Remediation: "Add no_log: true (or set diff: false) to avoid logging rendered file diffs.",
				Confidence:  "high",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		case a.isSecretModule(action) || refs.hasSecretLookup:
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-secret-module",
				Description: fmt.Sprintf("Task invokes secret/vault module or lookup (%s) without no_log: true.", action),
				Remediation: "Add no_log: true to tasks retrieving or mutating secrets.",
				Confidence:  "medium",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		}
		if refs.loopLabelOnlyOnSecret {
			a.emit(res, report.Finding{
				Severity:    report.SeverityHygiene,
				RuleID:      "nolog-loop-label-only",
				Description: "Task loops over a secret-like variable using loop_control.label without no_log: true; loop_control.label only masks stdout, not event_data.res.item.",
				Remediation: "Add no_log: true to the task so AAP job_events and external logs do not store the raw item.",
				Confidence:  "medium",
				Surface:     "playbook.static",
				File:        file,
				Line:        taskLine,
				Task:        taskName,
				TaskAction:  action,
			})
		}
	}

	a.propagateTaint(task, action, actionVal, tainted)
}

type taskSignals struct {
	hasSecretRef          bool
	hasAuthHeader         bool
	hasSecretLookup       bool
	loopLabelOnlyOnSecret bool
	secretVars            []string
}

func (a *Analyzer) collectSecretSignals(task *yaml.Node, action string, actionVal *yaml.Node, tainted map[string]struct{}) taskSignals {
	var sig taskSignals
	seenVars := make(map[string]struct{})
	addVar := func(v string) {
		sig.hasSecretRef = true
		if _, ok := seenVars[v]; !ok && len(sig.secretVars) < 5 {
			seenVars[v] = struct{}{}
			sig.secretVars = append(sig.secretVars, v)
		}
	}

	// Check uri headers specifically.
	if shortAction(action) == "uri" && actionVal != nil && actionVal.Kind == yaml.MappingNode {
		if headers := mapGet(actionVal, "headers"); headers != nil && headers.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(headers.Content); i += 2 {
				hk := headers.Content[i].Value
				if secretAuthHeaderRe.MatchString(hk) {
					sig.hasAuthHeader = true
				}
			}
		}
	}

	// Check loop_control.label on tainted loop expression.
	loopNode := mapGet(task, "loop")
	if loopNode == nil {
		loopNode = mapGet(task, "with_items")
	}
	if loopNode != nil && mapGet(task, "loop_control") != nil {
		if a.nodeHasSecretVar(loopNode, tainted) {
			sig.loopLabelOnlyOnSecret = true
		}
	}

	// Walk all keys of the task except "name" and "when".
	for i := 0; i+1 < len(task.Content); i += 2 {
		k := task.Content[i].Value
		if k == "name" || k == "when" || k == "tags" || k == "notify" || k == "changed_when" || k == "failed_when" {
			continue
		}
		a.walkYAMLForSecrets(task.Content[i+1], k, tainted, addVar, &sig)
	}

	return sig
}

func (a *Analyzer) walkYAMLForSecrets(n *yaml.Node, parentKey string, tainted map[string]struct{}, addVar func(string), sig *taskSignals) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			v := n.Content[i+1]
			if a.flattener.IsSecretKeyName(k) && v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) != "" {
				// Avoid flagging static boolean/mode keys like update_password already filtered by IsSecretKeyName.
				addVar(k)
			}
			a.walkYAMLForSecrets(v, k, tainted, addVar, sig)
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			a.walkYAMLForSecrets(item, parentKey, tainted, addVar, sig)
		}
	case yaml.ScalarNode:
		val := n.Value
		for _, lm := range secretLookupRe.FindAllStringSubmatch(val, -1) {
			plugin := strings.ToLower(lm[1])
			if strings.Contains(plugin, "cyberark") || strings.Contains(plugin, "conjur") ||
				strings.Contains(plugin, "vault") || strings.Contains(plugin, "password") ||
				strings.Contains(plugin, "secret") ||
				strings.Contains(plugin, "random_string") {
				sig.hasSecretLookup = true
				addVar("lookup:" + lm[1])
			}
			if plugin == "env" || plugin == "ansible.builtin.env" {
				if a.flattener.IsSecretKeyName(val) {
					addVar("env")
				}
			}
		}
		for _, jm := range jinjaExprRe.FindAllStringSubmatch(val, -1) {
			expr := jm[1]
			for _, im := range identRe.FindAllStringSubmatch(expr, -1) {
				id := im[1]
				lower := strings.ToLower(id)
				if _, kw := jinjaKeywords[lower]; kw {
					continue
				}
				if _, isTainted := tainted[id]; isTainted || a.flattener.IsSecretKeyName(id) {
					addVar(id)
				}
			}
		}
		// debug: { var: my_secret_var } (no {{ }} braces)
		if parentKey == "var" {
			base := strings.Split(strings.TrimSpace(val), ".")[0]
			if _, isTainted := tainted[base]; isTainted || a.flattener.IsSecretKeyName(base) {
				addVar(base)
			}
		}
	}
}

func (a *Analyzer) nodeHasSecretVar(n *yaml.Node, tainted map[string]struct{}) bool {
	found := false
	sig := &taskSignals{}
	a.walkYAMLForSecrets(n, "", tainted, func(string) { found = true }, sig)
	return found
}

func (a *Analyzer) propagateTaint(task *yaml.Node, action string, actionVal *yaml.Node, tainted map[string]struct{}) {
	shortAct := shortAction(action)
	if reg := stringVal(mapGet(task, "register")); reg != "" {
		// Only taint registered results when the variable name itself looks secret,
		// the module/lookup produces secrets, or a uri call targets an auth/token endpoint.
		sig := &taskSignals{}
		a.walkYAMLForSecrets(actionVal, "", tainted, func(string) {}, sig)
		if a.isSecretModule(action) || sig.hasSecretLookup || a.flattener.IsSecretKeyName(reg) || isURIAuthEndpoint(shortAct, actionVal) {
			tainted[reg] = struct{}{}
		}
	}
	if shortAct == "set_fact" && actionVal != nil && actionVal.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(actionVal.Content); i += 2 {
			k := actionVal.Content[i].Value
			v := actionVal.Content[i+1]
			if a.flattener.IsSecretKeyName(k) || a.nodeHasSecretVar(v, tainted) {
				tainted[k] = struct{}{}
			}
		}
	}
	if varsNode := mapGet(task, "vars"); varsNode != nil {
		a.seedTaintedVars(varsNode, tainted)
	}
}

func isURIAuthEndpoint(shortAct string, actionVal *yaml.Node) bool {
	if shortAct != "uri" || actionVal == nil || actionVal.Kind != yaml.MappingNode {
		return false
	}
	urlStr := stringVal(mapGet(actionVal, "url"))
	return urlStr != "" && authEndpointRe.MatchString(urlStr)
}

func (a *Analyzer) seedTaintedVars(varsNode *yaml.Node, tainted map[string]struct{}) {
	if varsNode.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(varsNode.Content); i += 2 {
		k := varsNode.Content[i].Value
		if a.flattener.IsSecretKeyName(k) {
			tainted[k] = struct{}{}
		}
	}
}

func (a *Analyzer) isSecretModule(action string) bool {
	for _, re := range a.secretModuleRegex {
		if re.MatchString(action) {
			return true
		}
	}
	return false
}

func (a *Analyzer) emit(res *Result, f report.Finding) {
	f.ComputeDedupKey()
	res.Findings = append(res.Findings, f)
}

func evalStaticNoLog(node *yaml.Node, inherited bool) (effective bool, dynamicExpr string) {
	if node == nil {
		return inherited, ""
	}
	if node.Kind != yaml.ScalarNode {
		return inherited, ""
	}
	v := strings.TrimSpace(node.Value)
	switch strings.ToLower(v) {
	case "true", "yes", "1":
		return true, ""
	case "false", "no", "0":
		return false, ""
	}
	if strings.Contains(v, "{{") {
		if isUnsafeDynamicNoLog(v) {
			return false, v
		}
		return true, v
	}
	return inherited, ""
}

func isUnsafeDynamicNoLog(expr string) bool {
	return defaultFalseRe.MatchString(expr) || verbosityRefRe.MatchString(expr)
}

func hasTaskAllowComment(task *yaml.Node, lines []string, marker string) bool {
	if hasAllowComment(lines, task.Line, marker) {
		return true
	}
	for i := 0; i < len(task.Content); i += 2 {
		if hasAllowComment(lines, task.Content[i].Line, marker) {
			return true
		}
	}
	return false
}

func hasAllowComment(lines []string, line int, marker string) bool {
	if line <= 0 || line > len(lines) {
		return false
	}
	if strings.Contains(lines[line-1], marker) {
		return true
	}
	if line >= 2 && strings.Contains(lines[line-2], marker) {
		return true
	}
	return false
}

func findTaskAction(m *yaml.Node) (string, *yaml.Node, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return "", nil, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i].Value
		if _, meta := ansibleTaskMetaKeys[k]; meta {
			continue
		}
		return k, m.Content[i+1], true
	}
	return "", nil, false
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func hasKey(m *yaml.Node, key string) bool {
	return mapGet(m, key) != nil
}

func stringVal(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func isTrueNode(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.ScalarNode {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(n.Value)) {
	case "true", "yes", "1":
		return true
	default:
		return false
	}
}

func shortAction(action string) string {
	parts := strings.Split(action, ".")
	return parts[len(parts)-1]
}

func isShellAction(short string) bool {
	switch short {
	case "shell", "command", "raw", "win_shell", "win_command", "script":
		return true
	default:
		return false
	}
}

func isFileAction(short string) bool {
	switch short {
	case "template", "copy", "lineinfile", "blockinfile", "replace":
		return true
	default:
		return false
	}
}

func copySet(in map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for k := range in {
		out[k] = struct{}{}
	}
	return out
}
