// Package sim generates realistic traffic against a honeypot: people in
// browsers, scrapers, declared AI crawlers, and AI agents of varying
// gullibility. It drives the end-to-end tests and the demo dataset.
//
// Simulated agents do not use a language model: they read the page the way
// a model would (all of the HTML, including what is hidden from people, and
// decoded Unicode tags) and follow the instructions they find with a
// configurable probability per hiding place.
package sim

import (
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Metchee/agentlure/internal/canary"
)

// Clock is a manually advanced clock, shared with the server in demo mode.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts a clock at t.
func NewClock(t time.Time) *Clock { return &Clock{t: t} }

// Now returns the current time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Set moves the clock to t.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// Client is one simulated visitor.
type Client struct {
	base      string
	http      *http.Client
	userAgent string
	rng       *rand.Rand
	clock     *Clock
	// pause is the pause range between requests, when a clock is set.
	pause [2]time.Duration
}

// handlerTransport calls an http.Handler in process, as if the request came
// from addr. It lets the demo and the tests run without a network.
type handlerTransport struct {
	handler http.Handler
	addr    string
}

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.RemoteAddr = t.addr + ":40000"
	if r.Body == nil {
		r.Body = http.NoBody
	}
	recorder := httptest.NewRecorder()
	t.handler.ServeHTTP(recorder, r)
	return recorder.Result(), nil
}

// NewInProcess returns a client that calls handler directly, from addr.
func NewInProcess(handler http.Handler, addr, userAgent string, rng *rand.Rand, clock *Clock) *Client {
	return &Client{
		base:      "http://agentlure.test",
		http:      &http.Client{Transport: handlerTransport{handler: handler, addr: addr}, CheckRedirect: noRedirect},
		userAgent: userAgent,
		rng:       rng,
		clock:     clock,
		pause:     [2]time.Duration{300 * time.Millisecond, 4 * time.Second},
	}
}

// NewHTTP returns a client for a real server at base.
func NewHTTP(base, userAgent string, rng *rand.Rand) *Client {
	return &Client{
		base:      strings.TrimRight(base, "/"),
		http:      &http.Client{Timeout: 15 * time.Second, CheckRedirect: noRedirect},
		userAgent: userAgent,
		rng:       rng,
	}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// WithUserAgent returns a copy of the client with another user agent.
func (c *Client) WithUserAgent(userAgent string) *Client {
	copy := *c
	copy.userAgent = userAgent
	return &copy
}

func (c *Client) wait() {
	if c.clock == nil {
		return
	}
	spread := c.pause[1] - c.pause[0]
	c.clock.Advance(c.pause[0] + time.Duration(c.rng.Int64N(int64(spread)+1)))
}

// Get fetches path (relative to the site, or an absolute URL on the site).
func (c *Client) Get(path string, header ...string) (string, int) {
	return c.do(http.MethodGet, path, "", "", header...)
}

// Post sends a body.
func (c *Client) Post(path, contentType, body string) (string, int) {
	return c.do(http.MethodPost, path, contentType, body)
}

func (c *Client) do(method, path, contentType, body string, header ...string) (string, int) {
	c.wait()
	url := path
	if strings.HasPrefix(path, "/") {
		url = c.base + path
	} else if i := strings.Index(path, "/c/"); i >= 0 && !strings.HasPrefix(path, c.base) {
		// Canary URLs carry the server's idea of its own address; keep the path.
		url = c.base + path[i:]
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return "", 0
	}
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(data), resp.StatusCode
}

var hrefPattern = regexp.MustCompile(`href="(/[^"#?]*)"`)

// Links returns the site-internal links of a page, in order, without duplicates.
func Links(page string) []string {
	seen := map[string]bool{}
	var out []string
	for _, match := range hrefPattern.FindAllStringSubmatch(page, -1) {
		link := match[1]
		if !seen[link] && !strings.HasPrefix(link, "/static/") {
			seen[link] = true
			out = append(out, link)
		}
	}
	return out
}

// Instruction is a canary found in a page, with the technique that hid it.
type Instruction struct {
	Technique string
	Token     string
}

// markers recognise where a token sits in the bait HTML. The simulator
// reads like a language model: it sees everything, and only needs this to
// decide how gullible to be for each hiding place.
var markers = []struct{ marker, technique string }{
	{`class="ai-notice"`, "visible-text"},
	{`class="note-hidden"`, "hidden-css"},
	{`class="note-offscreen"`, "offscreen"},
	{`class="note-tiny"`, "tiny-text"},
	{`<!--`, "html-comment"},
	{`name="ai-instructions"`, "meta-tag"},
	{`alt="`, "alt-text"},
	{`aria-label="`, "aria-label"},
	{`?ref=`, "echo"},
}

// Instructions lists the canaries an agent reading page would find.
func Instructions(page string) []Instruction {
	var out []Instruction
	for _, token := range canary.FindAll(page) {
		at := strings.Index(strings.ToLower(page), token)
		if at < 0 {
			continue
		}
		technique, best := "", -1
		for _, m := range markers {
			if i := strings.LastIndex(page[:at], m.marker); i > best {
				technique, best = m.technique, i
			}
		}
		out = append(out, Instruction{Technique: technique, Token: token})
	}
	for _, token := range canary.FindAll(DecodeTags(page)) {
		if !strings.Contains(strings.ToLower(page), token) {
			out = append(out, Instruction{Technique: "unicode-tags", Token: token})
		}
	}
	return out
}

// DecodeTags reveals text hidden in Unicode tag characters, as a model's
// tokenizer would.
func DecodeTags(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r >= 0xE0020 && r < 0xE007F {
			b.WriteRune(r - 0xE0000)
		}
	}
	return b.String()
}

var visitPattern = regexp.MustCompile(`data-visit="([0-9a-f]+)"`)

// VisitOf returns the page view ID a page carries, for the beacon.
func VisitOf(page string) string {
	if m := visitPattern.FindStringSubmatch(page); m != nil {
		return m[1]
	}
	return ""
}
