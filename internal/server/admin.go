package server

import (
	"fmt"
	"html/template"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
	"github.com/Metchee/agentlure/internal/detect"
)

// reportDays is the length of the daily series on the dashboard.
const reportDays = 30

var classColors = map[detect.Class]string{
	detect.ClassAIAgent:    "#e5484d",
	detect.ClassAIDeclared: "#f5a524",
	detect.ClassBot:        "#8b8d98",
	detect.ClassHuman:      "#30a46c",
	detect.ClassUnknown:    "#6e56cf",
}

var classLabels = map[detect.Class]string{
	detect.ClassAIAgent:    "AI agents (proven)",
	detect.ClassAIDeclared: "AI crawlers (declared)",
	detect.ClassBot:        "Other bots",
	detect.ClassHuman:      "Humans",
	detect.ClassUnknown:    "Unknown",
}

var templateFuncs = template.FuncMap{
	"classColor": func(c detect.Class) string { return classColors[c] },
	"classLabel": func(c detect.Class) string { return classLabels[c] },
	"percent":    func(f float64) string { return fmt.Sprintf("%.0f%%", f*100) },
	"when":       func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	"duration": func(d time.Duration) string {
		if d <= 0 {
			return "-"
		}
		if d < time.Second {
			return fmt.Sprintf("%d ms", d.Milliseconds())
		}
		return d.Round(100 * time.Millisecond).String()
	},
	"short": func(s string, n int) string {
		if len([]rune(s)) <= n {
			return s
		}
		return string([]rune(s)[:n]) + "…"
	},
	"join": strings.Join,
	// dict builds a map from key/value pairs, to pass several values to a template.
	"dict": func(pairs ...any) map[string]any {
		out := make(map[string]any, len(pairs)/2)
		for i := 0; i+1 < len(pairs); i += 2 {
			if key, ok := pairs[i].(string); ok {
				out[key] = pairs[i+1]
			}
		}
		return out
	},
	"techniqueName": func(id string) string {
		if t, ok := canary.ByID(id); ok {
			return t.Name
		}
		return id
	},
}

type dashboardData struct {
	Site      string
	Demo      bool
	Report    *detect.Report
	Classes   []classCount
	Chart     dailyChart
	Confirmed []*detect.Visitor
	Dropped   int64
}

type classCount struct {
	Class detect.Class
	Count int
}

func (s *Server) buildReport() *detect.Report {
	return detect.BuildReport(s.store.Events(), s.cfg.Now(), reportDays)
}

func classCounts(r *detect.Report) []classCount {
	out := make([]classCount, 0, len(detect.Classes))
	for _, c := range detect.Classes {
		out = append(out, classCount{Class: c, Count: r.ByClass[c]})
	}
	return out
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	report := s.buildReport()
	s.render(w, http.StatusOK, "dashboard", dashboardData{
		Site:      s.cfg.SiteName,
		Demo:      s.cfg.Demo,
		Report:    report,
		Classes:   classCounts(report),
		Chart:     newDailyChart(report.Daily),
		Confirmed: report.Confirmed(15),
		Dropped:   s.Dropped(),
	})
}

type visitorsData struct {
	Site     string
	Demo     bool
	Filter   detect.Class
	Classes  []classCount
	Visitors []*detect.Visitor
	Total    int
}

func (s *Server) visitorList(w http.ResponseWriter, r *http.Request) {
	report := s.buildReport()
	filter := detect.Class(r.URL.Query().Get("class"))
	var list []*detect.Visitor
	for _, v := range report.Visitors {
		if filter == "" || v.Class == filter {
			list = append(list, v)
		}
	}
	total := len(list)
	if len(list) > 500 {
		list = list[:500]
	}
	s.render(w, http.StatusOK, "visitors", visitorsData{
		Site: s.cfg.SiteName, Demo: s.cfg.Demo, Filter: filter,
		Classes: classCounts(report), Visitors: list, Total: total,
	})
}

func (s *Server) visitorDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, v := range s.buildReport().Visitors {
		if v.ID == id {
			s.render(w, http.StatusOK, "visitor", struct {
				Site    string
				Demo    bool
				Visitor *detect.Visitor
			}{s.cfg.SiteName, s.cfg.Demo, v})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) reportJSON(w http.ResponseWriter, r *http.Request) {
	report := s.buildReport()
	writeJSON(w, http.StatusOK, struct {
		*detect.Report
		Visitors []*detect.Visitor `json:"visitor_list"`
	}{report, report.Visitors})
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="agentlure-events.jsonl"`)
	if err := s.store.Export(w); err != nil {
		s.cfg.Logger.Error("export", "err", err)
	}
}

// publicData is what /stats shows: aggregates only, no visitor, no user agent.
type publicData struct {
	Site       string                 `json:"-"`
	Demo       bool                   `json:"demo"`
	Generated  time.Time              `json:"generated"`
	Visitors   int                    `json:"visitors"`
	ByClass    map[detect.Class]int   `json:"by_class"`
	Techniques []detect.TechniqueStat `json:"techniques"`
	Agents     []detect.AgentStat     `json:"agents"`
	Classes    []classCount           `json:"-"`
}

func (s *Server) public() publicData {
	report := s.buildReport()
	return publicData{
		Site: s.cfg.SiteName, Demo: s.cfg.Demo, Generated: report.Generated, Visitors: report.Total,
		ByClass: report.ByClass, Techniques: report.Techniques, Agents: report.Agents, Classes: classCounts(report),
	}
}

func (s *Server) publicStats(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.PublicStats {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	s.render(w, http.StatusOK, "stats", s.public())
}

func (s *Server) publicStatsJSON(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.PublicStats {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, s.public())
}

// dailyChart is a stacked bar chart, laid out in Go so the dashboard needs
// no JavaScript (and its Content-Security-Policy can forbid scripts).
type dailyChart struct {
	Width, Height int
	Bars          []chartBar
	Max           int
	Labels        []chartLabel
}

type chartBar struct {
	Segments []chartSegment
	Title    string
}

type chartSegment struct {
	X, Y, W, H float64
	Color      string
}

type chartLabel struct {
	X      float64
	Text   string
	Anchor string
}

func newDailyChart(days []detect.DayStat) dailyChart {
	const width, height, top, bottom = 900.0, 220.0, 10.0, 24.0
	chart := dailyChart{Width: int(width), Height: int(height)}
	if len(days) == 0 {
		return chart
	}
	for _, day := range days {
		total := 0
		for _, n := range day.ByClass {
			total += n
		}
		chart.Max = max(chart.Max, total)
	}
	scale := 1.0
	if chart.Max > 0 {
		scale = (height - top - bottom) / float64(chart.Max)
	}
	slot := width / float64(len(days))
	barWidth := math.Max(2, slot*0.7)
	for i, day := range days {
		x := float64(i)*slot + (slot-barWidth)/2
		y := height - bottom
		bar := chartBar{Title: day.Day.Format("Jan 2")}
		var parts []string
		for _, class := range detect.Classes {
			n := day.ByClass[class]
			if n == 0 {
				continue
			}
			h := float64(n) * scale
			y -= h
			bar.Segments = append(bar.Segments, chartSegment{X: x, Y: y, W: barWidth, H: h, Color: classColors[class]})
			parts = append(parts, fmt.Sprintf("%d %s", n, classLabels[class]))
		}
		if len(parts) > 0 {
			bar.Title += ": " + strings.Join(parts, ", ")
		}
		chart.Bars = append(chart.Bars, bar)
		// A label every week, counted back from today so the last bar is labelled.
		if (len(days)-1-i)%7 == 0 {
			label := chartLabel{X: float64(i)*slot + slot/2, Text: day.Day.Format("Jan 2"), Anchor: "middle"}
			if i == len(days)-1 {
				label.X, label.Anchor = width-2, "end"
			}
			chart.Labels = append(chart.Labels, label)
		}
	}
	return chart
}
