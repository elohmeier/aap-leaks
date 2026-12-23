package report

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed templates/report.html.tmpl
var htmlTemplateFS embed.FS

var htmlReportTmpl = template.Must(
	template.New("report.html.tmpl").
		Funcs(template.FuncMap{
			"join":       strings.Join,
			"shortFP":    shortFingerprint,
			"findingOrg": findingOrgLabel,
			"findingLoc": findingLocationLabel,
			"sevLabel":   severityLabel,
		}).
		ParseFS(htmlTemplateFS, "templates/report.html.tmpl"),
)

type staticHygieneGroup struct {
	Repo              string
	RuleID            string
	Count             int
	ObservedAtRuntime int
	SampleLocation    string
}

type htmlTemplateData struct {
	Title          string
	Version        string
	GeneratedAt    string
	AAPUIURL       string
	ConfirmedCount int
	LikelyCount    int
	HygieneCount   int
	NoLogCoverage  string
	Stats          Stats
	Diff           *BaselineDiff
	RuleSummary    []RuleSummary
	BlastRadius    []SecretCluster
	OrgScorecard   []OrgSummary
	Confirmed      []Finding
	Likely         []Finding
	PostureHygiene []Finding
	StaticHygiene  []Finding
	StaticGrouped  []staticHygieneGroup
}

func writeHTML(w io.Writer, rep Report) error {
	var confirmed, likely, postureHygiene, staticHygiene []Finding
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityConfirmed:
			confirmed = append(confirmed, f)
		case SeverityLikely:
			likely = append(likely, f)
		default:
			if f.Surface == "playbook.static" {
				staticHygiene = append(staticHygiene, f)
			} else {
				postureHygiene = append(postureHygiene, f)
			}
		}
	}

	var staticGrouped []staticHygieneGroup
	// When a unified report contains >50 static hygiene rows, group them by (repo, rule)
	// so the printed PDF stays concise instead of expanding by dozens of pages.
	if len(staticHygiene) > 50 {
		staticGrouped = groupStaticHygiene(staticHygiene)
		staticHygiene = nil
	}

	hygieneTotal := len(postureHygiene) + len(staticHygiene)
	for _, g := range staticGrouped {
		hygieneTotal += g.Count
	}

	noLogCoverage := ""
	if rep.Stats.ScannedEvents > 0 {
		pct := 100.0 * float64(rep.Stats.CensoredEvents) / float64(rep.Stats.ScannedEvents)
		noLogCoverage = fmt.Sprintf("%.1f%% (%d / %d events)", pct, rep.Stats.CensoredEvents, rep.Stats.ScannedEvents)
	} else if rep.Stats.ScannedTasks > 0 {
		pct := 100.0 * float64(rep.Stats.NoLogTasks) / float64(rep.Stats.ScannedTasks)
		noLogCoverage = fmt.Sprintf("%.1f%% (%d / %d tasks)", pct, rep.Stats.NoLogTasks, rep.Stats.ScannedTasks)
	}

	gen := rep.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC")
	if rep.GeneratedAt.IsZero() {
		gen = time.Now().UTC().Format("2006-01-02 15:04 UTC")
	}

	data := htmlTemplateData{
		Title:          "AAP Secret Exposure & no_log Report",
		Version:        rep.Version,
		GeneratedAt:    gen,
		AAPUIURL:       strings.TrimRight(rep.AAPUIURL, "/"),
		ConfirmedCount: len(confirmed),
		LikelyCount:    len(likely),
		HygieneCount:   hygieneTotal,
		NoLogCoverage:  noLogCoverage,
		Stats:          rep.Stats,
		Diff:           rep.Diff,
		RuleSummary:    rep.RuleSummary,
		BlastRadius:    rep.BlastRadius,
		OrgScorecard:   rep.OrgScorecard,
		Confirmed:      confirmed,
		Likely:         likely,
		PostureHygiene: postureHygiene,
		StaticHygiene:  staticHygiene,
		StaticGrouped:  staticGrouped,
	}
	return htmlReportTmpl.Execute(w, data)
}

func groupStaticHygiene(items []Finding) []staticHygieneGroup {
	type key struct {
		repo string
		rule string
	}
	byKey := make(map[key]*staticHygieneGroup)
	for _, f := range items {
		parts := strings.Split(filepath.ToSlash(f.File), "/")
		repo := f.File
		if len(parts) >= 3 {
			repo = strings.Join(parts[:3], "/")
		} else if len(parts) >= 2 {
			repo = strings.Join(parts[:2], "/")
		}
		k := key{repo: repo, rule: f.RuleID}
		g, ok := byKey[k]
		if !ok {
			g = &staticHygieneGroup{
				Repo:           repo,
				RuleID:         f.RuleID,
				SampleLocation: findingLocationLabel(f),
			}
			byKey[k] = g
		}
		g.Count++
		if f.ObservedAtRuntime {
			g.ObservedAtRuntime++
		}
	}
	out := make([]staticHygieneGroup, 0, len(byKey))
	for _, g := range byKey {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ObservedAtRuntime != out[j].ObservedAtRuntime {
			return out[i].ObservedAtRuntime > out[j].ObservedAtRuntime
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Repo != out[j].Repo {
			return out[i].Repo < out[j].Repo
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func severityLabel(s Severity) string {
	switch s {
	case SeverityConfirmed:
		return "Confirmed"
	case SeverityLikely:
		return "Likely"
	case SeverityHygiene:
		return "Hygiene"
	default:
		return string(s)
	}
}

func shortFingerprint(fp string) string {
	if len(fp) <= 24 {
		return fp
	}
	return fp[:24] + "…"
}

func findingOrgLabel(f Finding) string {
	if f.Organization != "" {
		return f.Organization
	}
	if f.File != "" {
		return strings.Split(filepath.ToSlash(f.File), "/")[0]
	}
	return "—"
}

func findingLocationLabel(f Finding) string {
	if f.TaskPath != "" {
		return f.TaskPath
	}
	if f.File != "" {
		if f.Line > 0 {
			return fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		return f.File
	}
	if f.JSONPath != "" {
		return f.JSONPath
	}
	return "—"
}
