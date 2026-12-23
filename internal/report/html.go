package report

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"
)

//go:embed templates/report.html.tmpl
var htmlTemplateFS embed.FS

var htmlReportTmpl = template.Must(template.ParseFS(htmlTemplateFS, "templates/report.html.tmpl"))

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
	ReportJSON     template.JS
}

func writeHTML(w io.Writer, rep Report) error {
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

	noLogPct := "n/a"
	noLogBasis := "no runtime events or static tasks counted"
	if rep.Stats.ScannedEvents > 0 {
		pct := 100.0 * float64(rep.Stats.CensoredEvents) / float64(rep.Stats.ScannedEvents)
		noLogPct = fmt.Sprintf("%.1f%%", pct)
		noLogBasis = fmt.Sprintf("%d / %d events censored", rep.Stats.CensoredEvents, rep.Stats.ScannedEvents)
	} else if rep.Stats.ScannedTasks > 0 {
		pct := 100.0 * float64(rep.Stats.NoLogTasks) / float64(rep.Stats.ScannedTasks)
		noLogPct = fmt.Sprintf("%.1f%%", pct)
		noLogBasis = fmt.Sprintf("%d / %d tasks have no_log", rep.Stats.NoLogTasks, rep.Stats.ScannedTasks)
	}

	rawJSON, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("marshal html report payload: %w", err)
	}
	// Escape "<" and ">" inside JSON embedded in a <script> tag to prevent </script> breakout.
	safeJSON := strings.ReplaceAll(string(rawJSON), "<", `\u003c`)
	safeJSON = strings.ReplaceAll(safeJSON, ">", `\u003e`)
	safeJSON = strings.ReplaceAll(safeJSON, "&", `\u0026`)

	gen := rep.GeneratedAt.UTC().Format(time.RFC3339)
	if rep.GeneratedAt.IsZero() {
		gen = time.Now().UTC().Format(time.RFC3339)
	}

	data := htmlTemplateData{
		Title:          "aap-leaks Report",
		Version:        rep.Version,
		GeneratedAt:    gen,
		AAPUIURL:       strings.TrimRight(rep.AAPUIURL, "/"),
		ConfirmedCount: confirmed,
		LikelyCount:    likely,
		HygieneCount:   hygiene,
		NoLogPct:       noLogPct,
		NoLogBasis:     noLogBasis,
		Stats:          rep.Stats,
		Diff:           rep.Diff,
		BlastRadius:    rep.BlastRadius,
		OrgScorecard:   rep.OrgScorecard,
		ReportJSON:     template.JS(safeJSON), //nolint:gosec // JSON-marshaled & angle-bracket escaped
	}
	return htmlReportTmpl.Execute(w, data)
}
