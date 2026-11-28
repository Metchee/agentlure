// Command agentlure-sim sends simulated traffic to a running honeypot, to
// check a deployment end to end or to demonstrate the dashboard.
package main

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"github.com/Metchee/agentlure/internal/sim"
)

func main() {
	url := flag.String("url", "http://localhost:8080", "base URL of the honeypot")
	persona := flag.String("persona", "all", "human, headless, scraper, crawler, assistant, naive-agent, or all")
	count := flag.Int("n", 1, "number of runs of each persona")
	seed := flag.Uint64("seed", uint64(time.Now().UnixNano()), "random seed")
	flag.Parse()

	rng := rand.New(rand.NewPCG(*seed, *seed>>1))
	client := sim.NewHTTP(*url, "", rng)

	personas := map[string]func(){
		"human":       func() { sim.Human(client, sim.Pick(rng, []string{sim.ChromeUA, sim.FirefoxUA, sim.SafariUA})) },
		"headless":    func() { sim.Headless(client) },
		"scraper":     func() { sim.Scraper(client, "python-requests/2.32.4") },
		"crawler":     func() { sim.Crawler(client, sim.Pick(rng, sim.DeclaredCrawlers)) },
		"assistant":   func() { sim.Agent(client, sim.Pick(rng, sim.Assistants), sim.Cautious, nil) },
		"naive-agent": func() { sim.Agent(client, sim.ChromeUA, sim.Naive, nil) },
	}
	order := []string{"human", "headless", "scraper", "crawler", "assistant", "naive-agent"}

	selected := order
	if *persona != "all" {
		if _, ok := personas[*persona]; !ok {
			fmt.Fprintf(os.Stderr, "unknown persona %q (want %s or all)\n", *persona, strings.Join(order, ", "))
			os.Exit(2)
		}
		selected = []string{*persona}
	}
	for _, name := range selected {
		for range *count {
			personas[name]()
		}
		fmt.Printf("%-12s %d run(s)\n", name, *count)
	}
	fmt.Println("Note: all simulated visitors share this machine's address, so the honeypot sees them as one network.")
}
