package rules

import _ "embed"

// DefaultAAPConfig contains the embedded Betterleaks v2 TOML ruleset
// tailored for Ansible Automation Platform (AAP) and AWX payloads.
//
//go:embed ansible_aap.toml
var DefaultAAPConfig string
