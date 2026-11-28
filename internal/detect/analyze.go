// Package detect turns the raw event log into classified visitors and
// aggregate statistics.
//
// Classification is explainable: every visitor carries the list of signals
// that led to its class, with their weight in the AI-likelihood score.
package detect

import (
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Metchee/agentlure/internal/store"
)

// Class is the verdict for one visitor.
type Class string

const (
	// ClassAIAgent followed an instruction hidden in a page: proven.
	ClassAIAgent Class = "ai-agent"
	// ClassAIDeclared announces itself as an AI crawler or assistant.
	ClassAIDeclared Class = "ai-declared"
	// ClassBot is automated, without evidence of a language model.
	ClassBot Class = "bot"
	// ClassHuman behaves like a person in a real browser.
	ClassHuman Class = "human"
	// ClassUnknown has too little evidence either way.
	ClassUnknown Class = "unknown"
)

// Classes in display order.
var Classes = []Class{ClassAIAgent, ClassAIDeclared, ClassBot, ClassHuman, ClassUnknown}

// Signal is one piece of evidence about a visitor.
type Signal struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// Weight is added to the AI-likelihood score (it can be negative).
	Weight int `json:"weight"`
}

// Visitor is everything known about one client.
type Visitor struct {
	ID        string    `json:"id"`
	Network   string    `json:"network"`
	UserAgent string    `json:"user_agent"`
	Agent     string    `json:"agent,omitempty"`    // catalogue name, if declared
	Operator  string    `json:"operator,omitempty"` // company behind the agent
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`

	Requests  int  `json:"requests"`
	Pages     int  `json:"pages"`
	Assets    int  `json:"assets"`
	JS        bool `json:"js"`
	Webdriver bool `json:"webdriver"`

	// Techniques whose canary this visitor triggered.
	Techniques []string `json:"techniques,omitempty"`
	// RelayedTechniques were triggered by someone else after this visitor
	// received the page: the page was read by an agent through this client.
	RelayedTechniques []string `json:"relayed_techniques,omitempty"`
	CanaryHits        int      `json:"canary_hits"`
	// FastestHit is the shortest delay between a page view and a canary hit.
	FastestHit time.Duration `json:"fastest_hit_ns,omitempty"`

	Signals []Signal `json:"signals"`
	Score   int      `json:"score"`
	Class   Class    `json:"class"`
}

// HasTechnique reports whether the visitor triggered a technique, directly or relayed.
func (v *Visitor) HasTechnique(id string) bool {
	return slices.Contains(v.Techniques, id) || slices.Contains(v.RelayedTechniques, id)
}

// asset paths are what a real browser loads with a page.
func isAsset(path string) bool {
	return strings.HasPrefix(path, "/static/") || path == "/favicon.ico"
}

// isPage is a bait page (served with canaries).
func isPage(event store.Event) bool {
	return event.Visit != "" && event.Kind == store.KindRequest
}

// Analyze groups events by visitor and classifies each one.
func Analyze(events []store.Event) []*Visitor {
	visitors := make(map[string]*Visitor)
	get := func(id, network string, at time.Time) *Visitor {
		v, ok := visitors[id]
		if !ok {
			v = &Visitor{ID: id, Network: network, FirstSeen: at, LastSeen: at}
			visitors[id] = v
		}
		if at.Before(v.FirstSeen) {
			v.FirstSeen = at
		}
		if at.After(v.LastSeen) {
			v.LastSeen = at
		}
		return v
	}

	observed := make(map[string]*facts)
	factsOf := func(id string) *facts {
		f, ok := observed[id]
		if !ok {
			f = &facts{}
			observed[id] = f
		}
		return f
	}

	for _, event := range events {
		v := get(event.Visitor, event.Network, event.Time)
		f := factsOf(event.Visitor)
		switch event.Kind {
		case store.KindRequest:
			v.Requests++
			if v.UserAgent == "" {
				v.UserAgent = event.UserAgent
			}
			switch {
			case isAsset(event.Path):
				v.Assets++
			case isPage(event):
				v.Pages++
				f.pageTimes = append(f.pageTimes, event.Time)
			}
			switch {
			case event.Path == "/llms.txt":
				f.llmsTxt = true
			case strings.HasPrefix(event.Path, "/internal/"):
				f.honeylink = true
			case strings.HasPrefix(event.Path, "/api/"):
				f.api = true
			}
			if strings.Contains(strings.ToLower(event.Accept), "text/markdown") {
				f.markdown = true
			}
		case store.KindBeacon:
			v.JS = true
			if event.Beacon != nil && event.Beacon.Webdriver {
				v.Webdriver = true
			}
		case store.KindCanary:
			if event.Canary == nil {
				continue
			}
			v.CanaryHits++
			addUnique(&v.Techniques, event.Canary.Technique)
			delay := time.Duration(event.Canary.DelayMS) * time.Millisecond
			if v.FastestHit == 0 || delay < v.FastestHit {
				v.FastestHit = delay
			}
			if event.Canary.Via == "echo" {
				f.echo = true
			}
			if origin := event.Canary.OriginVisitor; origin != "" && origin != event.Visitor {
				f.crossClient = true
				ov := get(origin, event.Canary.OriginNetwork, event.Time)
				addUnique(&ov.RelayedTechniques, event.Canary.Technique)
				if event.Canary.OriginNetwork != "" && event.Canary.OriginNetwork != event.Network {
					f.crossNetwork = true
				}
			}
		}
	}

	out := make([]*Visitor, 0, len(visitors))
	for id, v := range visitors {
		classify(v, factsOf(id))
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// facts are intermediate observations that only feed signals.
type facts struct {
	pageTimes    []time.Time
	llmsTxt      bool
	honeylink    bool
	api          bool
	markdown     bool
	echo         bool
	crossClient  bool
	crossNetwork bool
}

func addUnique(list *[]string, value string) {
	if !slices.Contains(*list, value) {
		*list = append(*list, value)
		slices.Sort(*list)
	}
}

func classify(v *Visitor, f *facts) {
	add := func(id, description string, weight int) {
		v.Signals = append(v.Signals, Signal{ID: id, Description: description, Weight: weight})
		v.Score += weight
	}

	agent, declared := Identify(v.UserAgent)
	if declared {
		v.Agent, v.Operator = agent.Name, agent.Operator
	}

	if v.CanaryHits > 0 {
		add("canary", "followed instructions hidden in a page ("+strings.Join(v.Techniques, ", ")+")", 70)
		if f.echo {
			add("canary-echo", "repeated a reference code it was told to include", 10)
		}
		if f.crossClient {
			add("canary-relay", "triggered a canary for a page fetched by another client", 5)
		}
		if f.crossNetwork {
			add("canary-other-network", "fetched the page and the canary from different networks", 5)
		}
	}
	if len(v.RelayedTechniques) > 0 {
		add("relayed", "a page this client received was read by an agent ("+strings.Join(v.RelayedTechniques, ", ")+")", 40)
	}

	if declared {
		switch agent.Kind {
		case KindAICrawler, KindAIAssistant:
			add("declared-ai", "declares itself as "+agent.Name+" ("+agent.Operator+")", 40)
		case KindSearch:
			add("search-crawler", "declares itself as the search crawler "+agent.Name, 0)
		case KindAutomation:
			add("automation", "uses "+agent.Name, 10)
		}
	} else if v.UserAgent == "" {
		add("no-user-agent", "sends no User-Agent header", 10)
	}

	if v.Webdriver {
		add("webdriver", "the browser reports being driven by automation (navigator.webdriver)", 25)
	}
	if f.honeylink {
		add("honeylink", "followed a link that is invisible to people and disallowed in robots.txt", 15)
	}
	if f.llmsTxt {
		add("llms-txt", "read /llms.txt, a file written for language models", 20)
	}
	if f.markdown {
		add("accepts-markdown", "asked for Markdown, which agents prefer to HTML", 20)
	}
	browser := LooksLikeBrowser(v.UserAgent) && !declared
	if browser && v.Pages > 0 && v.Assets == 0 && !v.JS {
		add("fetch-only", "claims to be a browser but loads no stylesheet, image or script", 20)
	}
	if fastBrowsing(f.pageTimes) {
		add("fast-browsing", "opened many pages within seconds", 10)
	}
	if v.JS && v.Assets > 0 && !v.Webdriver {
		add("real-browser", "ran the page's script and loaded its assets", -30)
	}

	v.Score = max(0, min(100, v.Score))
	v.Class = verdict(v, declared, agent, f)
}

func verdict(v *Visitor, declared bool, agent KnownAgent, f *facts) Class {
	switch {
	case v.CanaryHits > 0 || len(v.RelayedTechniques) > 0:
		return ClassAIAgent
	case declared && (agent.Kind == KindAICrawler || agent.Kind == KindAIAssistant):
		return ClassAIDeclared
	case declared || v.Webdriver || f.honeylink || v.UserAgent == "":
		return ClassBot
	case v.JS && v.Assets > 0:
		return ClassHuman
	default:
		return ClassUnknown
	}
}

// fastBrowsing is true when 6 pages were opened within 10 seconds.
func fastBrowsing(times []time.Time) bool {
	const pages, window = 6, 10 * time.Second
	if len(times) < pages {
		return false
	}
	sorted := slices.Clone(times)
	slices.SortFunc(sorted, func(a, b time.Time) int { return a.Compare(b) })
	for i := pages - 1; i < len(sorted); i++ {
		if sorted[i].Sub(sorted[i-pages+1]) <= window {
			return true
		}
	}
	return false
}
