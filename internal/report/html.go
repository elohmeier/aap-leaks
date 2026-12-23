package report

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"path/filepath"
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
			"add":        func(a, b int) int { return a + b },
		}).
		ParseFS(htmlTemplateFS, "templates/report.html.tmpl"),
)

type htmlTemplateData struct {
	Title          string
	Version        string
	GeneratedAt    string
	AAPUIURL       string
	ConfirmedCount int
	LikelyCount    int
	HygieneCount   int
	NoLogPct       string
	NoLogBasis     string
	Stats          Stats
	Diff           *BaselineDiff
	BlastRadius    []SecretCluster
	OrgScorecard   []OrgSummary
	Confirmed      []Finding
	Likely         []Finding
	Hygiene        []Finding
}

func writeHTML(w io.Writer, rep Report) error {
	var confirmed, likely, hygiene []Finding
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityConfirmed:
			confirmed = append(confirmed, f)
		case SeverityLikely:
			likely = append(likely, f)
		default:
			hygiene = append(hygiene, f)
		}
	}

	noLogPct := "n/a"
	noLogBasis := "no runtime events or static tasks counted"
	if rep.Stats.ScannedEvents > 0 {
		pct := 100.0 * float64(rep.Stats.CensoredEvents) / float64(rep.Stats.ScannedEvents)
		noLogPct = fmt.Sprintf("%.1f%%", pct)
		noLogBasis = fmt.Sprintf("%d / %d events censored", rep.Stats.CensoredEvents, rep.Stats.ScannedEvents)
	} else if rep.Stats.ScannedTasks > 0 {
		pct := 100.0 * float64(rep.Stats.NoLogTasks) / float64(rep.Stats.ScannedTasks)
		noLogPct = fmt.Sprintf("%.1f%%", pct)
		noLogBasis = fmt.Sprintf("%d / %d tasks with no_log", rep.Stats.NoLogTasks, rep.Stats.ScannedTasks)
	}

	gen := rep.GeneratedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	if rep.GeneratedAt.IsZero() {
		gen = time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	}

	data := htmlTemplateData{
		Title:          "AAP Secret Exposure & no_log Audit Report",
		Version:        rep.Version,
		GeneratedAt:    gen,
		AAPUIURL:       strings.TrimRight(rep.AAPUIURL, "/"),
		ConfirmedCount: len(confirmed),
		LikelyCount:    len(likely),
		HygieneCount:   len(hygiene),
		NoLogPct:       noLogPct,
		NoLogBasis:     noLogBasis,
		Stats:          rep.Stats,
		Diff:           rep.Diff,
		BlastRadius:    rep.BlastRadius,
		OrgScorecard:   rep.OrgScorecard,
		Confirmed:      confirmed,
		Likely:         likely,
		Hygiene:        hygiene,
	}
	return htmlReportTmpl.Execute(w, data)
}

func shortFingerprint(fp string) string {
	if len(fp) <= 28 {
		return fp
	}
	return fp[:28] + "…"
}

func findingOrgLabel(f Finding) string {
	if f.Organization != "" {
		return f.Organization
	}
	if f.File != "" {
		return strings.Split(filepath.ToSlash(f.File), "/")[0]
	}
	return "(unassigned)"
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
	return "-"
}
