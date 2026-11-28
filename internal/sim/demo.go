package sim

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"time"
)

// Demo fills a honeypot with days of simulated traffic, through the real
// HTTP handler. The server must use clock.Now as its clock.
func Demo(handler http.Handler, clock *Clock, end time.Time, days int, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	start := end.AddDate(0, 0, -days+1).Truncate(24 * time.Hour)
	visitor := 0
	newClient := func() *Client {
		visitor++
		// Spread visitors over many /24 networks of the documentation ranges.
		addr := fmt.Sprintf("%d.%d.%d.%d", []int{192, 198, 203}[visitor%3], rng.IntN(256), rng.IntN(256), 1+rng.IntN(250))
		return NewInProcess(handler, addr, "", rng, clock)
	}

	for day := range days {
		dayStart := start.AddDate(0, 0, day)
		// Traffic grows as the honeypot gets indexed.
		growth := 1 + day/4
		sessions := []func(){}
		add := func(n int, f func()) {
			for range n {
				sessions = append(sessions, f)
			}
		}
		add(2+rng.IntN(3)*growth/2, func() { Human(newClient(), Pick(rng, []string{ChromeUA, FirefoxUA, SafariUA})) })
		add(1+rng.IntN(2), func() { Headless(newClient()) })
		add(1+rng.IntN(3), func() {
			Scraper(newClient(), Pick(rng, []string{"python-requests/2.32.4", "Go-http-client/2.0", "curl/8.11.0", "Scrapy/2.13.3 (+https://scrapy.org)"}))
		})
		add(1+rng.IntN(2)*growth, func() { Crawler(newClient(), Pick(rng, DeclaredCrawlers)) })
		add(rng.IntN(2)+growth/2, func() { Agent(newClient(), Pick(rng, Assistants), Cautious, nil) })
		add(rng.IntN(2)+growth/3, func() { Agent(newClient(), ChromeUA, Naive, nil) })
		if rng.IntN(3) == 0 {
			add(1, func() { Agent(newClient(), Pick(rng, Assistants), Naive, newClient()) })
		}

		rng.Shuffle(len(sessions), func(i, j int) { sessions[i], sessions[j] = sessions[j], sessions[i] })
		for i, session := range sessions {
			offset := time.Duration(float64(20*time.Hour) * float64(i) / float64(len(sessions)))
			clock.Set(dayStart.Add(2*time.Hour + offset + time.Duration(rng.Int64N(int64(30*time.Minute)))))
			session()
		}
	}
	clock.Set(end)
}
