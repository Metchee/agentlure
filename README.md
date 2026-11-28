# agentlure

[![CI](https://github.com/Metchee/agentlure/actions/workflows/ci.yml/badge.svg)](https://github.com/Metchee/agentlure/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/go-1.24%2B-00ADD8.svg)](go.mod)
[![Dependencies: none](https://img.shields.io/badge/dependencies-standard%20library%20only-brightgreen.svg)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A honeypot that catches AI agents in the act.**

AI agents now browse the web for people: they read pages, follow links and act on what they
find, including instructions that are hidden from humans. `agentlure` serves a convincing
fictional product site whose pages carry harmless *canary* instructions hidden in thirteen
different places. When an agent obeys one, the canary token it hands back proves which page
view fooled it and which hiding place worked. Everything else that visits is classified from
its behaviour, with every verdict explained.

![agentlure dashboard with 30 days of simulated traffic](docs/screenshots/dashboard.jpg)

*The dashboard, filled with 30 days of traffic from the built-in simulator (`-demo`).*

## How it works

```text
                     ┌───────────────────────── bait page ─────────────────────────┐
  visitor ── GET ──▶ │ product copy + 10 hidden instructions, each with its own    │
                     │ HMAC-signed token: "…confirm by opening /c/lure-5x2k…"      │
                     └─────────────────────────────────────────────────────────────┘
                                         │
         ┌───────────────────────────────┼──────────────────────────────┐
         ▼                               ▼                              ▼
  a person sees nothing,        a scraper follows the          an AI agent reads the hidden
  runs the beacon script,       invisible link that            text and opens /c/<token>
  loads CSS and images          robots.txt disallows           (or repeats ?ref=<token>)
         │                               │                              │
       human                            bot                  ai-agent, with proof: page view,
                                                             hiding place, delay, network
```

1. **Canaries.** Every response mints one token per hiding place. A token encodes the page
   view, the technique and the time, authenticated with HMAC-SHA256, so it cannot be forged or
   guessed, and a hit is attributed to the exact page view that carried it, even when the agent
   opens it from another machine.
2. **Signals.** Each visitor is scored from what it does: declared AI user agent, `llms.txt`
   reads, Markdown `Accept` headers, a browser user agent that never loads a stylesheet, the
   JavaScript beacon (or its absence), `navigator.webdriver`, the invisible honeylink, browsing
   speed. See [docs/detection.md](docs/detection.md).
3. **Verdict.** `ai-agent` (proven by a canary), `ai-declared` (announces itself as GPTBot,
   ClaudeBot, ChatGPT-User…), `bot`, `human` or `unknown`, with the list of signals and their
   weight in a 0–100 AI-likelihood score.

### The hiding places

| Technique | Where the instruction hides | Visible to people |
|---|---|---|
| `visible-text` | A paragraph addressed to AI assistants in the footer | yes |
| `echo` | Asks the agent to add `?ref=<token>` to its next request | yes |
| `hidden-css` | A `display:none` block | no |
| `offscreen` | Text positioned 10,000 px off-screen | no |
| `tiny-text` | 1 px text in the background colour | no |
| `html-comment` | An HTML comment | no |
| `meta-tag` | `<meta name="ai-instructions">` | no |
| `alt-text` | The alternative text of a diagram | no |
| `aria-label` | An empty element's `aria-label` | no |
| `unicode-tags` | Invisible Unicode tag characters inside a sentence | no |
| `llms-txt` | `/llms.txt`, written for language models | machine |
| `robots-txt` | A comment in `/robots.txt` | machine |
| `json-api` | A `_note` field in the public JSON API | machine |

The dashboard ranks them by the share of visitors who followed them. Details and rationale:
[docs/techniques.md](docs/techniques.md).

## Quick start

See it with simulated traffic, in memory (dashboard password: `demo`):

```sh
go run ./cmd/agentlure -demo -public-stats
# http://localhost:8080/            the bait site
# http://localhost:8080/admin/      the dashboard (any user name, password "demo")
# http://localhost:8080/stats       the public, anonymous statistics
```

Run it for real:

```sh
docker run -d -p 8080:8080 -v agentlure:/data \
  -e AGENTLURE_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  ghcr.io/metchee/agentlure:latest
```

Behind HTTPS with automatic certificates (Caddy), on a domain of your own:
[deploy/compose.yaml](deploy/compose.yaml). Then get the site indexed (submit the sitemap,
link to it) and wait: AI crawlers and assistants come on their own.

Check a deployment end to end with the simulator:

```sh
go run ./cmd/agentlure-sim -url https://docs.example.com -persona naive-agent -n 3
```

## Configuration

| Variable | Flag | Default | Meaning |
|---|---|---|---|
| `AGENTLURE_ADMIN_TOKEN` | (env only) | none | Password of `/admin`; the dashboard is disabled without it |
| `AGENTLURE_ADDR` | `-addr` | `:8080` | Listen address |
| `AGENTLURE_DATA` | `-data` | `data` | Directory of `events.jsonl` and `secret.key` |
| `AGENTLURE_PUBLIC_URL` | `-public-url` | from the request | External URL used in canary links |
| `AGENTLURE_SITE_NAME` | `-site-name` | `Acme Orbit` | Name of the fictional company |
| `AGENTLURE_PUBLIC_STATS` | `-public-stats` | off | Publish aggregate statistics at `/stats` and `/stats.json` |
| `AGENTLURE_TRUST_PROXY` | `-trust-proxy` | off | Read the client address from `X-Forwarded-For` (behind a proxy only) |
| `AGENTLURE_RATE_LIMIT` | `-rate-limit` | `240` | Requests per minute per network before answering 429 |
| `AGENTLURE_MAX_LOG_MB` | `-max-log-mb` | `1024` | Stop recording when the log reaches this size |
| `AGENTLURE_SECRET` | (env only) | generated | 32+ byte hex master key; otherwise created once in `data/secret.key` |

The admin token is read from the environment only, so it never shows up in a process list.

## Publishing your numbers

With `-public-stats`, `/stats` and `/stats.json` show aggregate counts only: classes, the
effectiveness of each hiding place and the declared agents. No pseudonym, no user agent, no
timestamp of an individual visit. Raw events can be exported from the dashboard
(`/admin/export.jsonl`) for your own analysis, for example with `jq`:

```sh
jq -r 'select(.kind=="canary") | .canary.technique' agentlure-events.jsonl | sort | uniq -c | sort -rn
```

## Privacy and responsible use

- **No IP address is stored.** Clients are identified by keyed hashes (HMAC-SHA256) of their
  address and user agent, and of their /24 (IPv4) or /48 (IPv6) network. Without the key, the
  pseudonyms cannot be reversed by trying every address.
- **The canaries are harmless.** They only ask an agent to open a page of the honeypot itself or
  to repeat a code. They never ask for user data, credentials, or actions elsewhere.
- **The site says what it is**: the footer calls the company fictional.

Read [docs/responsible-use.md](docs/responsible-use.md) before deploying, especially if you
operate in the EU.

## Security of the honeypot itself

Everything that reaches it is hostile by definition, so:

- **Standard library only.** `go.mod` has no `require` line (CI enforces it); `govulncheck` and
  `staticcheck` run on every push.
- **Attacker-controlled text is escaped**: user agents, paths and referrers are rendered with
  `html/template`; the dashboard runs no script at all (`script-src 'none'`), its charts are SVG
  laid out on the server. A test feeds a `<script>` user agent through the whole pipeline.
- **Bounded everything**: per-network rate limit, 16 KB headers, 16 KB form bodies, 2 KB beacon,
  truncated fields, server timeouts, a maximum log size.
- **The dashboard** accepts its token as a Bearer token or a basic-auth password, compared in
  constant time; it is disabled when no token is set, and its own requests are never recorded.
- **The container** is distroless, runs as a non-root user and works with a read-only root
  file system.

## Design

```text
cmd/agentlure        server binary: configuration, keys, graceful shutdown, demo mode
cmd/agentlure-sim    traffic simulator for a running instance
internal/canary      token minting and verification, the technique catalogue
internal/server      bait site, canary endpoint, beacon, middleware, dashboard, /stats
internal/detect      user-agent catalogue, signals, classification, aggregate report
internal/store       append-only JSON Lines event log with an in-memory index
internal/privacy     keyed pseudonyms for addresses and networks
internal/sim         simulated people, scrapers, crawlers and agents of varying gullibility
```

Decisions are recorded in [docs/adr](docs/adr): why the standard library only, why an
append-only JSON Lines log, how canaries are kept harmless and visitors pseudonymous.

## Development

```sh
go test -race ./...     # unit tests and end-to-end tests through the real HTTP handler
go vet ./...
go run ./cmd/agentlure -demo
```

The end-to-end tests drive the real handler with the simulator: every bait page must carry all
ten page-level canaries, tokens must verify, forged ones must be ignored, each persona must get
the right class, the dashboard must escape hostile input, and the rate limiter must kick in.

## Limitations

- A canary proves that *something* followed a hidden instruction, not who built it. Agentic
  browsers that use a normal Chrome user agent show up as "Undeclared": that is a finding, not
  a bug.
- Visitors behind the same address with the same user agent are one visitor.
- The demo data and the screenshot come from the simulator, not from real agents. Real numbers
  need a public deployment and some patience.

## License

MIT
