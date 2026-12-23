# aap-leaks

Secret exposure and `no_log` hygiene scanner for **Ansible Automation Platform (AAP)**, **AWX**, and **Ansible playbooks**, powered by the [Betterleaks v2](https://github.com/betterleaks/betterleaks) Go SDK.

`aap-leaks` combines two complementary layers in a single static binary:

1. **Runtime secret exposure detection** across AAP/AWX `job_events`, `job.extra_vars`, `job.artifacts` (`set_stats`), `job_templates`, `workflow_job_templates`, `survey_spec`, and external Elasticsearch/OpenSearch `awx.analytics.job_events` logs.
2. **Shift-left static playbook analysis** (`aap-leaks playbooks`) using YAML AST parsing and lightweight variable taint tracking to find tasks missing `no_log: true`, unsafe dynamic `no_log` expressions, and `set_stats` secret leaks *before* jobs run.

All runtime findings are **100% redacted before output** and optionally fingerprinted with keyed HMAC-SHA256 (`--fingerprint-key`) so the scanner never becomes a secondary secret store.

## Key Capabilities

- **Betterleaks v2 engine:** Inherits 200+ built-in secret rules, Aho-Corasick prefiltering, recursive decoding (base64, hex, URL), and Expr `prefilter`/`filter` rules tailored to Ansible JSON structures (`aap.json_path`, `aap.task_action`, `aap.surface`, `aap.secret_key`).
- **Auto-discovery of custom `credential_types`:** `aap-leaks sync-vars` reads `/api/controller/v2/credential_types/` (metadata only, zero secret values) to learn org-specific injected `extra_vars` and `env` variable names dynamically.
- **Covers surfaces `no_log: true` cannot protect:** `job.extra_vars`, `job.artifacts` (`set_stats`), `job_template.extra_vars`, non-password survey variables, `diff_mode` + credentials, and `loop_control.label` without `no_log`.
- **Task-level deduplication & blast-radius clustering:** Collapses recurring scheduled jobs, loop iterations, and overlapping rules into one prioritized finding, and highlights single secret fingerprints propagating across multiple templates or orgs (e.g. `set_stats` → `extra_vars`).
- **Rich offline reporting:** `table`, `json`, `jsonl`, `sarif` (2.1.0), `prometheus`, print-first static **`html`** (zero JS/CDN deps, ready to print to PDF), **`markdown`**, and **`gitlab-codequality`**, plus `aap-leaks merge`, `--split-by-org`, `--baseline` / `--baseline-annotate`, and `--fail-on` CI exit codes (`0` clean, `1` findings, `2` error).

## Installation

```sh
go install github.com/elohmeier/aap-leaks/cmd/aap-leaks@latest
```

Or build from source (`CGO_ENABLED=0`):

```sh
make build
```

## Usage

### 1. Export Custom Credential Variable Names (Optional, Recommended)

```sh
export AAP_URL="https://aap.example.com"
export AAP_USERNAME="aap-auditor"
export AAP_PASSWORD="..."

aap-leaks sync-vars --output cred-vars.json
```

### 2. Static Playbook & Role `no_log` Audit (CI / Shift-Left)

```sh
aap-leaks playbooks --cred-vars cred-vars.json --format sarif --output aap-leaks.sarif ./playbooks
```

Suppress an audited false positive inline on the task or preceding line:

```yaml
- name: Fetch non-secret account metadata
  my_org.vault.account_info: # aap-leaks:allow reason="returns account ID only"
    name: app-user
```

### 3. Scan a Single AAP Job (Read-Only Auditor Account)

```sh
aap-leaks job 123456
```

### 4. Audit All Job Templates & Workflow Templates

Checks static `extra_vars`, survey variables with secret-like names not using `type: password`, survey defaults, and `diff_mode` / high `verbosity` with attached credentials:

```sh
aap-leaks templates --format json --output template-audit.json
```

### 5. Full-History Template Sweep, Inventories & Workflows

```sh
# Scan latest successful + latest failed job (metadata + runner/stats events) for every active job template
aap-leaks sweep --workers 4 --format json --output sweep.json

# Audit all inventory, group, and host variables
aap-leaks inventories --format json --output inventories.json

# Audit latest workflow job extra_vars across all workflow templates
aap-leaks workflows --format json --output workflows.json

# Lightweight: scan extra_vars & artifacts of the last 200 jobs
aap-leaks jobs --since 24h --limit 200
```

### 6. Scan `awx.analytics.job_events` in Elasticsearch / OpenSearch

Recommended for high-volume AAP deployments where external logging streams `job_events` to Elasticsearch (zero extra query load on AAP Controller):

```sh
export ES_URL="https://elasticsearch.example.com:9200"
export ES_API_KEY="..."

aap-leaks es \
  --index "logs-aap-*" \
  --since 15m \
  --cred-vars cred-vars.json \
  --format prometheus
```

### 7. Offline JSON / JSONL Event Exports

```sh
aap-leaks file ./job-events.jsonl --format json
cat ./job-events.jsonl | aap-leaks file -
```

### 8. Merge Multiple Scans into One Interactive HTML / Markdown Report

```sh
# Combine template posture, job metadata, ES runtime events, and static playbook scans
aap-leaks merge \
  --aap-ui-url "https://aap.example.com" \
  --format html \
  --output report.html \
  --split-by-org ./org-reports \
  templates.json jobs-meta.json es-events.json playbooks.json

# Or generate a GitLab Code Quality artifact in CI
aap-leaks playbooks --format gitlab-codequality --output gl-code-quality-report.json ./playbooks
```

## Custom Rules

Pass `--config custom.toml` to extend Betterleaks v2 defaults with organization-specific rules or Expr filters. Any `attributes["aap.*"]` field can be referenced in `prefilter` and `filter`:

- `aap.surface` (`job_event.res`, `job_event.stdout`, `job_event.task_args`, `job_event.artifact_data`, `job.extra_vars`, `job.artifacts`, `jt.extra_vars`, `survey_spec.default`)
- `aap.task_action`, `aap.task_path`, `aap.json_path`, `aap.secret_key`, `aap.no_log`, `aap.org`, `aap.project`, `aap.job_template`

## License

MIT — see [LICENSE](LICENSE).
