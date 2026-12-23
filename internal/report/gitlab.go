package report

import (
	"encoding/json"
	"io"
	"strings"
)

type gitlabCodeQualityIssue struct {
	Description string                    `json:"description"`
	CheckName   string                    `json:"check_name"`
	Fingerprint string                    `json:"fingerprint"`
	Severity    string                    `json:"severity"`
	Location    gitlabCodeQualityLocation `json:"location"`
}

type gitlabCodeQualityLocation struct {
	Path  string                 `json:"path"`
	Lines gitlabCodeQualityLines `json:"lines"`
}

type gitlabCodeQualityLines struct {
	Begin int `json:"begin"`
}

// writeGitLabCodeQuality renders findings in GitLab's native Code Quality JSON format
// for merge request diff annotations.
func writeGitLabCodeQuality(w io.Writer, rep Report) error {
	issues := make([]gitlabCodeQualityIssue, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		path := f.File
		line := f.Line
		if path == "" && f.TaskPath != "" {
			path, line = splitPathLine(f.TaskPath)
			path = strings.TrimPrefix(path, "/runner/project/")
		}
		if path == "" {
			path = f.Surface
		}
		if line <= 0 {
			line = 1
		}
		sev := "minor"
		switch f.Severity {
		case SeverityConfirmed:
			sev = "critical"
		case SeverityLikely:
			sev = "major"
		}
		desc := f.Description
		if f.Remediation != "" {
			desc += " " + f.Remediation
		}
		issues = append(issues, gitlabCodeQualityIssue{
			Description: desc,
			CheckName:   f.RuleID,
			Fingerprint: f.DedupKey,
			Severity:    sev,
			Location: gitlabCodeQualityLocation{
				Path:  path,
				Lines: gitlabCodeQualityLines{Begin: line},
			},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(issues)
}
