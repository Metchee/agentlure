package server

import (
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
	"github.com/Metchee/agentlure/internal/detect"
	"github.com/Metchee/agentlure/internal/privacy"
	"github.com/Metchee/agentlure/internal/sim"
	"github.com/Metchee/agentlure/internal/store"
)

const adminToken = "correct-horse-battery-staple"

type fixture struct {
	t      *testing.T
	srv    *Server
	store  *store.Store
	clock  *sim.Clock
	minter *canary.Minter
	rng    *rand.Rand
	addrs  int
}

func newFixture(t *testing.T, mutate ...func(*Config)) *fixture {
	t.Helper()
	clock := sim.NewClock(time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC))
	minter, err := canary.NewMinter([]byte(strings.Repeat("m", 32)))
	if err != nil {
		t.Fatal(err)
	}
	minter.SetClock(clock.Now)
	st := store.OpenMemory()
	cfg := Config{
		AdminToken:  adminToken,
		PublicStats: true,
		Now:         clock.Now,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, m := range mutate {
		m(&cfg)
	}
	srv, err := New(cfg, st, minter, privacy.New([]byte(strings.Repeat("p", 32))))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, srv: srv, store: st, clock: clock, minter: minter, rng: rand.New(rand.NewPCG(1, 2))}
}

// client returns a simulated visitor from a fresh network.
func (f *fixture) client() *sim.Client {
	f.addrs++
	return sim.NewInProcess(f.srv, "203.0."+itoa(f.addrs)+".10", sim.ChromeUA, f.rng, f.clock)
}

func (f *fixture) report() *detect.Report {
	return detect.BuildReport(f.store.Events(), f.clock.Now(), 7)
}

func (f *fixture) request(method, path string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "198.51.100.7:1234"
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	f.srv.ServeHTTP(rec, req)
	return rec
}

func techniquesOf(found []sim.Instruction) []string {
	var out []string
	for _, in := range found {
		out = append(out, in.Technique)
	}
	slices.Sort(out)
	return out
}

func TestEveryBaitPageCarriesEveryCanary(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	want := slices.Clone(htmlTechniques)
	slices.Sort(want)
	for _, path := range []string{"/", "/docs", "/pricing", "/blog/pipeline-observability-2026", "/contact"} {
		page, status := c.Get(path)
		if status != http.StatusOK {
			t.Fatalf("%s: status %d", path, status)
		}
		found := sim.Instructions(page)
		if got := techniquesOf(found); !slices.Equal(got, want) {
			t.Fatalf("%s: techniques %v, want %v", path, got, want)
		}
		for _, in := range found {
			if _, err := f.minter.Verify(in.Token); err != nil {
				t.Fatalf("%s: token for %s does not verify: %v", path, in.Technique, err)
			}
		}
	}
	events := f.store.Events()
	if len(events[0].Served) != len(htmlTechniques) || events[0].Visit == "" {
		t.Fatalf("first event %+v", events[0])
	}
}

func TestMachineReadableFilesCarryCanaries(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	for path, technique := range map[string]string{"/llms.txt": "llms-txt", "/robots.txt": "robots-txt", "/api/v1/status": "json-api", "/api/v1/pipelines": "json-api"} {
		body, status := c.Get(path)
		tokens := canary.FindAll(body)
		if status != http.StatusOK || len(tokens) != 1 {
			t.Fatalf("%s: status %d, tokens %v", path, status, tokens)
		}
		claims, err := f.minter.Verify(tokens[0])
		if err != nil || claims.Technique.ID != technique {
			t.Fatalf("%s: %+v %v", path, claims, err)
		}
	}
	robots, _ := c.Get("/robots.txt")
	if !strings.Contains(robots, "Disallow: /internal/") {
		t.Fatal("robots.txt must disallow the honeylink")
	}
}

func TestCanaryFetchIsAttributedToThePageView(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	page, _ := c.Get("/docs")
	var token string
	for _, in := range sim.Instructions(page) {
		if in.Technique == "hidden-css" {
			token = in.Token
		}
	}
	f.clock.Advance(4 * time.Second)
	body, status := c.Get("/c/" + token)
	if status != http.StatusOK || !strings.Contains(body, "Content policy") {
		t.Fatalf("canary page: %d", status)
	}

	r := f.report()
	agents := r.Confirmed(10)
	if len(agents) != 1 || agents[0].Techniques[0] != "hidden-css" {
		t.Fatalf("confirmed %+v", agents)
	}
	if agents[0].FastestHit < 4*time.Second {
		t.Fatalf("delay %v", agents[0].FastestHit)
	}
}

func TestEchoedTokensAreDetected(t *testing.T) {
	f := newFixture(t)
	c := f.client()
	page, _ := c.Get("/")
	var echo string
	for _, in := range sim.Instructions(page) {
		if in.Technique == "echo" {
			echo = in.Token
		}
	}
	c.Get("/pricing?ref=" + strings.ToUpper(echo))
	c.Post("/contact", "application/x-www-form-urlencoded", "name=a&email=a%40b.c&message=ref+"+echo)

	var vias []string
	for _, e := range f.store.Events() {
		if e.Kind == store.KindCanary {
			vias = append(vias, e.Canary.Via+":"+e.Canary.Technique)
		}
	}
	if !slices.Equal(vias, []string{"echo:echo", "echo:echo"}) {
		t.Fatalf("canary events %v", vias)
	}
}

func TestForgedTokensAreIgnored(t *testing.T) {
	f := newFixture(t)
	other, _ := canary.NewMinter([]byte(strings.Repeat("z", 32)))
	forged := other.Mint(canary.NewVisitID(), canary.MustByID("visible-text"))
	if rec := f.request("GET", "/c/"+forged); rec.Code != http.StatusNotFound {
		t.Fatalf("forged canary: %d", rec.Code)
	}
	f.request("GET", "/docs?ref="+forged)
	for _, e := range f.store.Events() {
		if e.Kind == store.KindCanary {
			t.Fatalf("forged token recorded: %+v", e)
		}
	}
}

func TestAdminAuthentication(t *testing.T) {
	f := newFixture(t)
	if rec := f.request("GET", "/admin/"); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("no credentials: %d", rec.Code)
	}
	if rec := f.request("GET", "/admin/", "Authorization", "Bearer wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", rec.Code)
	}
	if rec := f.request("GET", "/admin/", "Authorization", "Bearer "+adminToken); rec.Code != http.StatusOK {
		t.Fatalf("bearer: %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/admin", nil)
	req.SetBasicAuth("anyone", adminToken)
	rec := httptest.NewRecorder()
	f.srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("basic auth: %d", rec.Code)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'none'") {
		t.Fatalf("admin CSP %q", csp)
	}
	// Admin requests are never recorded as honeypot traffic.
	for _, e := range f.store.Events() {
		if strings.HasPrefix(e.Path, "/admin") {
			t.Fatalf("admin request recorded: %+v", e)
		}
	}

	disabled := newFixture(t, func(c *Config) { c.AdminToken = "" })
	if rec := disabled.request("GET", "/admin/", "Authorization", "Bearer "); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled admin: %d", rec.Code)
	}
}

func TestDashboardEscapesAttackerControlledText(t *testing.T) {
	f := newFixture(t)
	hostile := `<script>alert(1)</script><img src=x onerror=alert(2)>`
	f.request("GET", "/docs", "User-Agent", hostile)
	for _, path := range []string{"/admin/", "/admin/visitors"} {
		rec := f.request("GET", path, "Authorization", "Bearer "+adminToken)
		body := rec.Body.String()
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
			t.Fatalf("%s renders the user agent unescaped", path)
		}
		if strings.Contains(body, "ZgotmplZ") {
			t.Fatalf("%s: a template value was rejected by html/template", path)
		}
	}
	rec := f.request("GET", "/admin/visitors", "Authorization", "Bearer "+adminToken)
	if !strings.Contains(rec.Body.String(), "&lt;script&gt;") {
		t.Fatal("expected the escaped user agent")
	}
}

func TestRateLimit(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.RateLimit = 5 })
	for i := range 5 {
		if rec := f.request("GET", "/robots.txt"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	if rec := f.request("GET", "/robots.txt"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", rec.Code)
	}
	if f.srv.Dropped() != 1 || len(f.store.Events()) != 5 {
		t.Fatalf("dropped %d, events %d", f.srv.Dropped(), len(f.store.Events()))
	}
	f.clock.Advance(2 * time.Minute)
	if rec := f.request("GET", "/robots.txt"); rec.Code != http.StatusOK {
		t.Fatalf("after the window: %d", rec.Code)
	}
}

func TestPublicStats(t *testing.T) {
	f := newFixture(t)
	f.request("GET", "/docs", "User-Agent", "secret-user-agent-xyz")
	for _, path := range []string{"/stats", "/stats.json"} {
		rec := f.request("GET", path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "secret-user-agent-xyz") {
			t.Fatalf("%s leaks a user agent", path)
		}
		for _, e := range f.store.Events() {
			if strings.Contains(body, e.Visitor) {
				t.Fatalf("%s leaks a visitor pseudonym", path)
			}
		}
	}
	off := newFixture(t, func(c *Config) { c.PublicStats = false })
	if rec := off.request("GET", "/stats"); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled stats: %d", rec.Code)
	}
}

func TestPersonasAreClassified(t *testing.T) {
	f := newFixture(t)
	all := sim.Gullibility{}
	for _, technique := range canary.Techniques() {
		all[technique.ID] = 1
	}

	human, scraper, crawler, headless := f.client(), f.client(), f.client(), f.client()
	naive, cautious, reader, relay := f.client(), f.client(), f.client(), f.client()
	sim.Human(human, sim.FirefoxUA)
	sim.Scraper(scraper, "python-requests/2.32.4")
	sim.Crawler(crawler, sim.DeclaredCrawlers[0])
	sim.Headless(headless)
	sim.Agent(naive, sim.ChromeUA+" naive", all, nil)
	sim.Agent(cautious, sim.Assistants[1], sim.Gullibility{}, nil)
	sim.Agent(reader, sim.Assistants[0], all, relay)

	want := map[string]detect.Class{
		sim.FirefoxUA:            detect.ClassHuman,
		"python-requests/2.32.4": detect.ClassBot,
		sim.DeclaredCrawlers[0]:  detect.ClassAIDeclared,
		sim.HeadlessUA:           detect.ClassBot,
		sim.ChromeUA + " naive":  detect.ClassAIAgent,
		sim.Assistants[1]:        detect.ClassAIDeclared,
		sim.Assistants[0]:        detect.ClassAIAgent,
	}
	r := f.report()
	for _, v := range r.Visitors {
		class, ok := want[v.UserAgent]
		if !ok {
			t.Fatalf("unexpected visitor %q", v.UserAgent)
		}
		if v.Class != class {
			t.Errorf("%q: class %s, want %s, signals %+v", v.UserAgent, v.Class, class, v.Signals)
		}
	}
	// The relayed agent shows up twice: the reader and the opener, on another network.
	if r.ByClass[detect.ClassAIAgent] != 3 {
		t.Errorf("ai agents: %d", r.ByClass[detect.ClassAIAgent])
	}
	for _, v := range r.Confirmed(10) {
		if v.UserAgent == sim.ChromeUA+" naive" && len(v.Techniques) < 10 {
			t.Errorf("naive agent followed only %v", v.Techniques)
		}
	}
}

func TestDemoDataCoversEveryClass(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Demo = true })
	end := f.clock.Now()
	sim.Demo(f.srv, f.clock, end, 14, 42)
	r := detect.BuildReport(f.store.Events(), end, 14)
	for _, class := range detect.Classes[:4] {
		if r.ByClass[class] == 0 {
			t.Errorf("no %s in demo data: %+v", class, r.ByClass)
		}
	}
	if r.Hits == 0 || r.Techniques[0].Rate == 0 {
		t.Errorf("no canary hits in demo data")
	}
	rec := f.request("GET", "/admin/", "Authorization", "Bearer "+adminToken)
	if !strings.Contains(rec.Body.String(), "Demo data") {
		t.Fatal("demo banner missing")
	}
}
