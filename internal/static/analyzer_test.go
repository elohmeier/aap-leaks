package static

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzer_PlaybookRulesAndTaintPropagation(t *testing.T) {
	dir := t.TempDir()
	tasksDir := filepath.Join(dir, "roles", "demo", "tasks")
	if err := os.MkdirAll(tasksDir, 0o755); err != nil {
		t.Fatal(err)
	}

	playbook := `---
- name: Demo playbook
  hosts: localhost
  tasks:
    - name: Fetch token via uri without no_log
      ansible.builtin.uri:
        url: https://api.example.com/auth
        headers:
          Authorization: "Bearer {{ custom_api_key }}"
      register: auth_resp

    - name: Store extracted token without no_log
      ansible.builtin.set_fact:
        session_val: "{{ auth_resp.json.value }}"

    - name: Print tainted variable
      ansible.builtin.debug:
        var: session_val

    - name: Export tainted variable via set_stats even with no_log
      ansible.builtin.set_stats:
        data:
          exported: "{{ session_val }}"
      no_log: true

    - name: Shell using tainted variable
      ansible.builtin.shell: "echo {{ session_val }} | app-cli login"

    - name: Unsafe dynamic no_log defaulting to false
      ansible.builtin.uri:
        url: https://api.example.com/data
        headers:
          X-Api-Key: "{{ custom_api_key }}"
      no_log: "{{ role_hide_logs | default(False) }}"

    - name: Loop with label only over secret list
      ansible.builtin.command: "process {{ item.name }}"
      loop: "{{ account_credentials }}"
      loop_control:
        label: "{{ item.name }}"

    - name: Properly protected block
      no_log: true
      block:
        - name: Safe uri call inside no_log block
          ansible.builtin.uri:
            url: https://api.example.com/safe
            headers:
              Authorization: "Bearer {{ custom_api_key }}"

    - name: Git clone with embedded token without no_log
      ansible.builtin.git:
        repo: "https://oauth2:{{ custom_api_key }}@git.example.com/team/repo.git"
        dest: /tmp/repo

    - name: Non-auth uri call using auth header must not taint response
      ansible.builtin.uri:
        url: https://api.example.com/health
        headers:
          Authorization: "Bearer {{ custom_api_key }}"
      register: health_resp
      no_log: true

    - name: Print non-secret health response
      ansible.builtin.debug:
        var: health_resp

    - name: Explicitly allowed task
      my_org.vault.account_info: # aap-leaks:allow reason="metadata only"
        name: demo
`
	if err := os.WriteFile(filepath.Join(dir, "pb_demo.yml"), []byte(playbook), 0o644); err != nil {
		t.Fatal(err)
	}

	// Vault-encrypted file must be skipped cleanly.
	vaultFile := "$ANSIBLE_VAULT;1.1;AES256\n30313233\n"
	if err := os.WriteFile(filepath.Join(tasksDir, "vault.yml"), []byte(vaultFile), 0o644); err != nil {
		t.Fatal(err)
	}

	analyzer, err := New(Options{
		KnownSecretVars: []string{"custom_api_key"},
	})
	if err != nil {
		t.Fatalf("New analyzer: %v", err)
	}

	res, err := analyzer.ScanPath(dir)
	if err != nil {
		t.Fatalf("ScanPath error: %v", err)
	}
	if res.FilesScanned != 1 {
		t.Fatalf("expected 1 scanned file (vault skipped), got %d", res.FilesScanned)
	}
	if res.TasksScanned != 12 {
		t.Fatalf("expected 12 tasks scanned, got %d", res.TasksScanned)
	}

	seen := make(map[string]int)
	for _, f := range res.Findings {
		seen[f.RuleID]++
		if f.Line <= 0 {
			t.Errorf("expected positive line number for %s", f.RuleID)
		}
		if f.Task == "Safe uri call inside no_log block" {
			t.Errorf("block no_log inheritance failed; flagged %+v", f)
		}
		if f.Task == "Print non-secret health response" {
			t.Errorf("non-auth uri response was over-tainted: %+v", f)
		}
		if f.Task == "Explicitly allowed task" {
			t.Errorf("aap-leaks:allow failed; flagged %+v", f)
		}
	}

	expectedRules := []string{
		"nolog-uri-auth",
		"nolog-git-auth",
		"nolog-set-fact-secret",
		"nolog-debug-secret",
		"nolog-set-stats-secret",
		"nolog-shell-secret",
		"nolog-dynamic-default-false",
		"nolog-loop-label-only",
	}
	for _, r := range expectedRules {
		if seen[r] == 0 {
			t.Errorf("expected rule %q to fire; got %v", r, seen)
		}
	}
}
