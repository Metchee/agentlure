# Detection

A visitor is a pair (address, user agent), stored as a keyed pseudonym. Its requests, beacon
reports and canary hits are turned into signals; the signals give a 0–100 AI-likelihood score
and a class. Everything is computed from the event log, so improving a rule re-classifies past
traffic too.

## Signals

| Signal | Evidence | Weight |
|---|---|---|
| `canary` | Brought back a valid canary token | +70 |
| `canary-echo` | Repeated a reference code it was told to include | +10 |
| `canary-relay` | Triggered a canary minted for a page another client fetched | +5 |
| `canary-other-network` | Fetched the page and the canary from different networks | +5 |
| `relayed` | A page this client received was later read by an agent | +40 |
| `declared-ai` | User agent of a known AI crawler or assistant | +40 |
| `llms-txt` | Read `/llms.txt` | +20 |
| `accepts-markdown` | Sent `Accept: text/markdown` | +20 |
| `fetch-only` | Browser user agent, but no stylesheet, image or script loaded | +20 |
| `webdriver` | The beacon reported `navigator.webdriver` | +25 |
| `honeylink` | Followed the invisible link that robots.txt disallows | +15 |
| `automation` | User agent of an HTTP library or automation framework | +10 |
| `no-user-agent` | No `User-Agent` header | +10 |
| `fast-browsing` | Six pages within ten seconds | +10 |
| `search-crawler` | User agent of a search engine | 0 |
| `real-browser` | Ran the beacon and loaded assets, without webdriver | −30 |

## Classes

Checked in this order:

1. **`ai-agent`**: brought back a canary, or received a page whose canary someone brought back.
   This is proof that a language model (or a script written to obey page text) acted on a hidden
   instruction.
2. **`ai-declared`**: announces itself as an AI crawler or assistant (catalogue in
   [`internal/detect/useragents.go`](../internal/detect/useragents.go)) but obeyed nothing.
3. **`bot`**: automation user agent, search crawler, webdriver, honeylink, or no user agent.
4. **`human`**: ran the beacon script and loaded the page's assets.
5. **`unknown`**: everything else, usually a browser user agent that fetched a page and left.
   The score tells how suspicious it is.

## Relayed canaries

Some agents fetch a page from one place (a server-side fetcher, a cache) and act from another
(the user's browser, a different data centre). Because each token encodes its page view, the
honeypot links the two: the client that received the page is marked `relayed`, the one that
opened the canary gets `canary-relay` and, when the networks differ, `canary-other-network`.

## Limits

User agents are claims. A canary hit is evidence of behaviour, not of identity, and an agent
that refuses to act on page content will look like any other crawler. That refusal is exactly
what the per-technique table measures.
