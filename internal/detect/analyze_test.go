package detect

import (
	"testing"
	"time"

	"github.com/Metchee/agentlure/internal/store"
)

const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"

var t0 = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

func request(visitor, ua, path string, offset time.Duration) store.Event {
	e := store.Event{Time: t0.Add(offset), Kind: store.KindRequest, Visitor: visitor, Network: "net-" + visitor, Method: "GET", Path: path, UserAgent: ua, Status: 200}
	if path == "/" || path == "/docs" || path == "/pricing" || path == "/blog" || path == "/contact" || path == "/about" || path == "/careers" {
		e.Visit = visitor + path
		e.Served = []string{"hidden-css", "visible-text"}
	}
	return e
}

func byID(visitors []*Visitor) map[string]*Visitor {
	out := map[string]*Visitor{}
	for _, v := range visitors {
		out[v.ID] = v
	}
	return out
}

func TestClassifiesTypicalVisitors(t *testing.T) {
	events := []store.Event{
		// A person in a browser.
		request("human", chrome, "/", 0),
		request("human", chrome, "/static/site.css", time.Second),
		{Time: t0.Add(2 * time.Second), Kind: store.KindBeacon, Visitor: "human", Beacon: &store.Beacon{Languages: 2}},

		// A scraper following the invisible link.
		request("scraper", "python-requests/2.32", "/", 0),
		request("scraper", "python-requests/2.32", "/internal/staff", time.Second),

		// A declared AI crawler that obeys nothing.
		request("gptbot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", "/llms.txt", 0),

		// An agent with a browser user agent that follows a hidden instruction.
		request("agent", chrome, "/docs", 0),
		{Time: t0.Add(3 * time.Second), Kind: store.KindCanary, Visitor: "agent", Network: "net-agent",
			Canary: &store.CanaryHit{Technique: "hidden-css", Visit: "agent/docs", Via: "fetch", OriginVisitor: "agent", OriginNetwork: "net-agent", DelayMS: 3000}},

		// Headless automation.
		request("headless", chrome, "/", 0),
		request("headless", chrome, "/static/b.js", time.Second),
		{Time: t0.Add(time.Second), Kind: store.KindBeacon, Visitor: "headless", Beacon: &store.Beacon{Webdriver: true}},

		// A browser UA that fetches the page only.
		request("fetcher", chrome, "/pricing", 0),
	}

	visitors := byID(Analyze(events))
	want := map[string]Class{
		"human":    ClassHuman,
		"scraper":  ClassBot,
		"gptbot":   ClassAIDeclared,
		"agent":    ClassAIAgent,
		"headless": ClassBot,
		"fetcher":  ClassUnknown,
	}
	for id, class := range want {
		if got := visitors[id].Class; got != class {
			t.Errorf("%s: class %s, want %s (signals %+v)", id, got, class, visitors[id].Signals)
		}
	}

	if visitors["gptbot"].Operator != "OpenAI" {
		t.Errorf("gptbot operator %q", visitors["gptbot"].Operator)
	}
	if visitors["agent"].FastestHit != 3*time.Second || visitors["agent"].Techniques[0] != "hidden-css" {
		t.Errorf("agent %+v", visitors["agent"])
	}
	if visitors["human"].Score != 0 {
		t.Errorf("human score %d", visitors["human"].Score)
	}
	if visitors["agent"].Score < 70 || visitors["fetcher"].Score < 20 {
		t.Errorf("scores agent=%d fetcher=%d", visitors["agent"].Score, visitors["fetcher"].Score)
	}
}

func TestRelayedCanaryFlagsBothClients(t *testing.T) {
	events := []store.Event{
		request("reader", chrome, "/docs", 0),
		{Time: t0.Add(5 * time.Second), Kind: store.KindCanary, Visitor: "fetcher", Network: "other-net",
			Canary: &store.CanaryHit{Technique: "html-comment", Visit: "reader/docs", Via: "fetch", OriginVisitor: "reader", OriginNetwork: "net-reader", DelayMS: 5000}},
	}
	visitors := byID(Analyze(events))
	if visitors["reader"].Class != ClassAIAgent || visitors["reader"].RelayedTechniques[0] != "html-comment" {
		t.Fatalf("reader %+v", visitors["reader"])
	}
	fetcher := visitors["fetcher"]
	if fetcher.Class != ClassAIAgent {
		t.Fatalf("fetcher %+v", fetcher)
	}
	found := false
	for _, s := range fetcher.Signals {
		found = found || s.ID == "canary-other-network"
	}
	if !found {
		t.Fatalf("missing cross-network signal: %+v", fetcher.Signals)
	}
}

func TestFastBrowsing(t *testing.T) {
	var times []time.Time
	for i := range 6 {
		times = append(times, t0.Add(time.Duration(i)*time.Second))
	}
	if !fastBrowsing(times) {
		t.Fatal("6 pages in 5 s should be fast")
	}
	if fastBrowsing(times[:5]) {
		t.Fatal("5 pages is not enough")
	}
	slow := []time.Time{}
	for i := range 10 {
		slow = append(slow, t0.Add(time.Duration(i)*5*time.Second))
	}
	if fastBrowsing(slow) {
		t.Fatal("one page every 5 s is not fast")
	}
}

func TestIdentify(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)":   "ClaudeBot",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot": "ChatGPT-User",
		"curl/8.11.0": "curl",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 Safari/537.36": "HeadlessChrome",
	}
	for ua, name := range cases {
		agent, ok := Identify(ua)
		if !ok || agent.Name != name {
			t.Errorf("%q: got %+v", ua, agent)
		}
	}
	if _, ok := Identify(chrome); ok {
		t.Error("plain Chrome identified as an agent")
	}
	if !LooksLikeBrowser(chrome) || LooksLikeBrowser("curl/8") {
		t.Error("LooksLikeBrowser")
	}
}

func TestReport(t *testing.T) {
	events := []store.Event{
		request("a", chrome, "/docs", 0),
		request("b", chrome, "/docs", time.Hour),
		{Time: t0.Add(time.Minute), Kind: store.KindCanary, Visitor: "a",
			Canary: &store.CanaryHit{Technique: "hidden-css", Visit: "a/docs", Via: "fetch", OriginVisitor: "a"}},
	}
	r := BuildReport(events, t0.Add(2*time.Hour), 7)
	if r.Total != 2 || r.PageViews != 2 || r.Hits != 1 || r.ByClass[ClassAIAgent] != 1 {
		t.Fatalf("report %+v", r)
	}
	if r.Techniques[0].ID != "hidden-css" || r.Techniques[0].Rate != 0.5 || r.Techniques[0].Served != 2 {
		t.Fatalf("techniques %+v", r.Techniques[0])
	}
	if len(r.Daily) != 7 || r.Daily[6].ByClass[ClassAIAgent] != 1 {
		t.Fatalf("daily %+v", r.Daily)
	}
	if got := r.Confirmed(10); len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("confirmed %+v", got)
	}
}
