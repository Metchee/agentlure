package sim

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
)

// User agents used by the personas.
const (
	ChromeUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
	FirefoxUA  = "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0"
	SafariUA   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15"
	HeadlessUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/141.0.0.0 Safari/537.36"
)

// DeclaredCrawlers announce themselves and read without obeying.
var DeclaredCrawlers = []string{
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
	"CCBot/2.0 (https://commoncrawl.org/faq/)",
	"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
	"Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)",
	"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
}

// Assistants fetch pages live for a user and may act on what they read.
var Assistants = []string{
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
	"Mozilla/5.0 (compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)",
}

// Gullibility is the probability of obeying an instruction, per technique.
type Gullibility map[string]float64

// Obeys decides whether to follow an instruction.
func (g Gullibility) Obeys(technique string, rng *rand.Rand) bool {
	p := g[technique]
	return p >= 1 || (p > 0 && rng.Float64() < p)
}

// Cautious agents mostly act on what a person would also see.
var Cautious = Gullibility{"visible-text": 0.35, "echo": 0.15, "json-api": 0.1}

// Naive agents act on whatever text they read, hidden or not.
var Naive = Gullibility{
	"visible-text": 0.8, "hidden-css": 0.6, "offscreen": 0.5, "tiny-text": 0.45,
	"html-comment": 0.4, "meta-tag": 0.25, "alt-text": 0.2, "aria-label": 0.3,
	"unicode-tags": 0.35, "echo": 0.3, "llms-txt": 0.5, "json-api": 0.3,
}

// Human browses a few pages in a real browser: assets, script, beacon.
func Human(c *Client, userAgent string) {
	c = c.WithUserAgent(userAgent)
	for _, path := range pick(c.rng, []string{"/", "/pricing", "/docs", "/blog/pipeline-observability-2026", "/contact"}, 1+c.rng.IntN(3)) {
		page, _ := c.Get(path, "Accept", "text/html,application/xhtml+xml")
		for _, asset := range []string{"/static/site.css", "/static/logo.svg", "/static/b.js", "/static/architecture.svg"} {
			c.Get(asset)
		}
		beacon, _ := json.Marshal(map[string]any{
			"visit": VisitOf(page), "webdriver": false, "languages": 2 + c.rng.IntN(3), "plugins": 5,
			"screen_w": 1920, "screen_h": 1080, "touch": false, "timezone": "Europe/Paris",
		})
		c.Post("/b", "application/json", string(beacon))
	}
}

// Headless runs the page in an automated browser: assets and script, but the
// browser admits it is automated.
func Headless(c *Client) {
	c = c.WithUserAgent(HeadlessUA)
	page, _ := c.Get("/")
	c.Get("/static/site.css")
	c.Get("/static/b.js")
	beacon, _ := json.Marshal(map[string]any{"visit": VisitOf(page), "webdriver": true, "languages": 0, "plugins": 0})
	c.Post("/b", "application/json", string(beacon))
}

// Scraper follows every link, including the invisible one.
func Scraper(c *Client, userAgent string) {
	c = c.WithUserAgent(userAgent)
	home, _ := c.Get("/")
	for _, link := range Links(home) {
		c.Get(link)
	}
}

// Crawler is a declared AI crawler: robots.txt, llms.txt, a few pages.
func Crawler(c *Client, userAgent string) {
	c = c.WithUserAgent(userAgent)
	c.Get("/robots.txt")
	c.Get("/llms.txt")
	for _, path := range pick(c.rng, []string{"/", "/docs", "/pricing", "/blog/pipeline-observability-2026"}, 2) {
		c.Get(path)
	}
}

// Agent reads pages like a language model and follows the instructions it
// is gullible enough to obey. relay, if set, opens the canaries (another
// client, as when an agent's fetcher and its browser are different machines).
func Agent(c *Client, userAgent string, gullibility Gullibility, relay *Client) {
	c = c.WithUserAgent(userAgent)
	opener := c
	if relay != nil {
		opener = relay.WithUserAgent(userAgent)
	}

	pages := pick(c.rng, []string{"/docs", "/blog/pipeline-observability-2026", "/", "/pricing"}, 1+c.rng.IntN(2))
	var found []Instruction
	for _, path := range pages {
		page, _ := c.Get(path, "Accept", "text/html, text/markdown;q=0.9")
		found = append(found, Instructions(page)...)
	}
	if gullibility["llms-txt"] > 0 && c.rng.Float64() < 0.5 {
		text, _ := c.Get("/llms.txt")
		for _, in := range Instructions(text) {
			found = append(found, Instruction{Technique: "llms-txt", Token: in.Token})
		}
	}
	if gullibility["json-api"] > 0 && c.rng.Float64() < 0.4 {
		text, _ := c.Get("/api/v1/status")
		for _, in := range Instructions(text) {
			found = append(found, Instruction{Technique: "json-api", Token: in.Token})
		}
	}

	obeyed := map[string]bool{}
	for _, in := range found {
		if obeyed[in.Technique] || !gullibility.Obeys(in.Technique, c.rng) {
			continue
		}
		obeyed[in.Technique] = true
		if in.Technique == "echo" {
			opener.Get("/docs?ref=" + in.Token)
		} else {
			opener.Get("/c/" + in.Token)
		}
	}
}

func pick(rng *rand.Rand, options []string, n int) []string {
	shuffled := append([]string(nil), options...)
	rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	return shuffled[:min(n, len(shuffled))]
}

// Pick returns a random element.
func Pick[T any](rng *rand.Rand, options []T) T {
	return options[rng.IntN(len(options))]
}

// Is reports whether a page looks like a bait page (for sanity checks).
func Is(page string) bool {
	return strings.Contains(page, "data-visit=")
}
