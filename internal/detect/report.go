package detect

import (
	"sort"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
	"github.com/Metchee/agentlure/internal/store"
)

// Report aggregates everything the dashboard shows.
type Report struct {
	Generated  time.Time       `json:"generated"`
	Visitors   []*Visitor      `json:"-"`
	ByClass    map[Class]int   `json:"by_class"`
	Total      int             `json:"visitors"`
	PageViews  int             `json:"page_views"`
	Hits       int             `json:"canary_hits"`
	Techniques []TechniqueStat `json:"techniques"`
	Agents     []AgentStat     `json:"agents"`
	Daily      []DayStat       `json:"daily"`
}

// TechniqueStat is the effectiveness of one hiding place.
type TechniqueStat struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
	// Served counts the responses that carried this canary.
	Served int `json:"served"`
	// Fooled counts the distinct visitors who followed it.
	Fooled int `json:"fooled"`
	// Rate is Fooled divided by the visitors it was served to.
	Rate     float64 `json:"rate"`
	audience map[string]bool
}

// AgentStat groups visitors by declared agent (or lack of declaration).
type AgentStat struct {
	Name      string `json:"name"`
	Operator  string `json:"operator,omitempty"`
	Visitors  int    `json:"visitors"`
	Confirmed int    `json:"confirmed"`
}

// DayStat counts visitors first seen on a day, by class.
type DayStat struct {
	Day     time.Time     `json:"day"`
	ByClass map[Class]int `json:"by_class"`
}

// Undeclared groups visitors that do not name themselves.
const Undeclared = "Undeclared (browser or unknown)"

// BuildReport analyses events. days bounds the daily series.
func BuildReport(events []store.Event, now time.Time, days int) *Report {
	visitors := Analyze(events)
	r := &Report{
		Generated: now,
		Visitors:  visitors,
		ByClass:   make(map[Class]int),
		Total:     len(visitors),
	}

	stats := make(map[string]*TechniqueStat)
	for _, technique := range canary.Techniques() {
		stats[technique.ID] = &TechniqueStat{
			ID: technique.ID, Name: technique.Name, Visibility: technique.Visibility,
			audience: make(map[string]bool),
		}
	}
	for _, event := range events {
		switch {
		case event.Kind == store.KindRequest && len(event.Served) > 0:
			if event.Visit != "" {
				r.PageViews++
			}
			for _, id := range event.Served {
				if stat, ok := stats[id]; ok {
					stat.Served++
					stat.audience[event.Visitor] = true
				}
			}
		case event.Kind == store.KindCanary:
			r.Hits++
		}
	}

	agents := make(map[string]*AgentStat)
	for _, v := range visitors {
		r.ByClass[v.Class]++
		for _, id := range v.Techniques {
			if stat, ok := stats[id]; ok {
				stat.Fooled++
			}
		}
		name := v.Agent
		if name == "" {
			name = Undeclared
		}
		a, ok := agents[name]
		if !ok {
			a = &AgentStat{Name: name, Operator: v.Operator}
			agents[name] = a
		}
		a.Visitors++
		if v.Class == ClassAIAgent {
			a.Confirmed++
		}
	}

	for _, technique := range canary.Techniques() {
		stat := stats[technique.ID]
		if audience := len(stat.audience); audience > 0 {
			stat.Rate = float64(stat.Fooled) / float64(audience)
		}
		r.Techniques = append(r.Techniques, *stat)
	}
	sort.SliceStable(r.Techniques, func(i, j int) bool { return r.Techniques[i].Rate > r.Techniques[j].Rate })

	for _, a := range agents {
		r.Agents = append(r.Agents, *a)
	}
	sort.Slice(r.Agents, func(i, j int) bool {
		if r.Agents[i].Visitors != r.Agents[j].Visitors {
			return r.Agents[i].Visitors > r.Agents[j].Visitors
		}
		return r.Agents[i].Name < r.Agents[j].Name
	})

	r.Daily = daily(visitors, now, days)
	return r
}

func daily(visitors []*Visitor, now time.Time, days int) []DayStat {
	if days <= 0 {
		return nil
	}
	today := now.UTC().Truncate(24 * time.Hour)
	series := make([]DayStat, days)
	for i := range series {
		series[i] = DayStat{Day: today.AddDate(0, 0, i-days+1), ByClass: make(map[Class]int)}
	}
	for _, v := range visitors {
		day := v.FirstSeen.UTC().Truncate(24 * time.Hour)
		index := int(day.Sub(series[0].Day) / (24 * time.Hour))
		if index >= 0 && index < days {
			series[index].ByClass[v.Class]++
		}
	}
	return series
}

// Confirmed returns the visitors proven to be AI agents, most recent first.
func (r *Report) Confirmed(limit int) []*Visitor {
	var out []*Visitor
	for _, v := range r.Visitors {
		if v.Class == ClassAIAgent {
			out = append(out, v)
			if len(out) == limit {
				break
			}
		}
	}
	return out
}
