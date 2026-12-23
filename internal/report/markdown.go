package report

import (
	"fmt"
	"io"
	"strings"
	"time"
)

func writeMarkdown(w io.Writer, rep Report) error {
	var confirmed, likely, hygiene int
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityConfirmed:
			confirmed++
		case SeverityLikely:
			likely++
		default:
			hygiene++
		}
	}

	gen := rep.GeneratedAt.UTC().Format(time.RFC3339)
	if rep.GeneratedAt.IsZero() {
		gen = time.Now().UTC().Format(time.RFC3339)
	}

	fmt.Fprintf(w, "# aap-leaks Report\n\n")
	fmt.Fprintf(w, "- **Generated:** `%s` (`aap-leaks %s`)\n", gen, rep.Version)
	fmt.Fprintf(w, "- **Findings:** **%d** confirmed · **%d** likely · **%d** hygiene (raw=%d, deduped=%d)\n",
		confirmed, likely, hygiene, rep.Stats.RawFindings, len(rep.Findings))
	if rep.Stats.ScannedEvents > 0 {
		pct := 100.0 * float64(rep.Stats.CensoredEvents) / float64(rep.Stats.ScannedEvents)
		fmt.Fprintf(w, "- **Runtime Coverage:** %d events scanned (%d censored, %.1f%% `no_log`), %d jobs\n",
			rep.Stats.ScannedEvents, rep.Stats.CensoredEvents, pct, rep.Stats.ScannedJobs)
	}
	if rep.Stats.ScannedTemplates > 0 {
		fmt.Fprintf(w, "- **Templates Audited:** %d\n", rep.Stats.ScannedTemplates)
	}
	if rep.Stats.ScannedTasks > 0 {
		pct := 100.0 * float64(rep.Stats.NoLogTasks) / float64(rep.Stats.ScannedTasks)
		fmt.Fprintf(w, "- **Static Coverage:** %d tasks across %d files (%d with `no_log`, %.1f%%)\n",
			rep.Stats.ScannedTasks, rep.Stats.ScannedFiles, rep.Stats.NoLogTasks, pct)
	}
	if rep.Diff != nil {
		fmt.Fprintf(w, "- **Baseline Delta:** +%d new · %d open · -%d resolved\n",
			rep.Diff.NewCount, rep.Diff.OpenCount, rep.Diff.ResolvedCount)
	}
	fmt.Fprintln(w)

	if len(rep.RuleSummary) > 0 {
		fmt.Fprintln(w, "## Findings by Type")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Severity | Rule | Surface | Findings | Orgs | Occurrences |")
		fmt.Fprintln(w, "| --- | --- | --- | ---: | ---: | ---: |")
		for _, rs := range rep.RuleSummary {
			fmt.Fprintf(w, "| `%s` | `%s` | `%s` | %d | %d | %d |\n",
				rs.Severity, rs.RuleID, rs.Surface, rs.Findings, rs.Organizations, rs.Occurrences)
		}
		fmt.Fprintln(w)
	}

	if len(rep.BlastRadius) > 0 {
		fmt.Fprintln(w, "## Secret Propagation")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Severity | Rule | Distinct Secrets | Orgs | Templates | Surfaces | Occurrences |")
		fmt.Fprintln(w, "| --- | --- | ---: | --- | --- | --- | ---: |")
		for _, c := range rep.BlastRadius {
			fmt.Fprintf(w, "| `%s` | `%s` | %d | %s | %s | %s | %d |\n",
				c.Severity, c.RuleID, c.DistinctSecrets,
				mdCodeList(c.Organizations), mdCodeList(c.JobTemplates), mdCodeList(c.Surfaces),
				c.TotalOccurrences)
		}
		fmt.Fprintln(w)
	}

	if len(rep.OrgScorecard) > 0 {
		fmt.Fprintln(w, "## Organization Scorecard")
		fmt.Fprintln(w)
		fmt.Fprintln(w, "| Organization | Confirmed | Likely | Hygiene | Total | Occurrences | Top Surface |")
		fmt.Fprintln(w, "| --- | ---: | ---: | ---: | ---: | ---: | --- |")
		for _, o := range rep.OrgScorecard {
			fmt.Fprintf(w, "| `%s` | %d | %d | %d | %d | %d | `%s` |\n",
				o.Organization, o.Confirmed, o.Likely, o.Hygiene, o.Total, o.Occurrences, o.TopSurface)
		}
		fmt.Fprintln(w)
	}

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, "No findings detected.")
		return nil
	}

	fmt.Fprintln(w, "## Findings")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Severity | Rule | Org / Target | Surface | Location | Occ | Remediation |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | ---: | --- |")
	for _, f := range rep.Findings {
		target := f.Organization
		if f.JobTemplate != "" {
			if target != "" {
				target += " / " + f.JobTemplate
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
		if loc == "" {
			loc = f.JSONPath
		}
		locCell := fmt.Sprintf("`%s`", mdEscape(loc))
		if f.SourceURL != "" {
			locCell = fmt.Sprintf("[`%s`](%s)", mdEscape(loc), f.SourceURL)
		}
		if f.JSONPath != "" && f.JSONPath != loc {
			locCell += fmt.Sprintf(" (`%s`)", mdEscape(f.JSONPath))
		}
		rem := f.Remediation
		if rem == "" {
			rem = f.Description
		}
		fmt.Fprintf(w, "| `%s` | `%s` | `%s` | `%s` | %s | %d | %s |\n",
			f.Severity, f.RuleID, mdEscape(target), f.Surface, locCell, max(1, f.Occurrences), mdEscape(rem))
	}
	return nil
}

func mdCodeList(items []string) string {
	if len(items) == 0 {
		return "-"
	}
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = "`" + mdEscape(s) + "`"
	}
	return strings.Join(parts, ", ")
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}
