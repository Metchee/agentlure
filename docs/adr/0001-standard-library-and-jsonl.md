# ADR 0001: Standard library only, append-only JSON Lines

**Status:** accepted

## Context

A honeypot is visited only by untrusted clients and is often left running unattended for
months. Every dependency is code that parses hostile input or must be kept patched. The data
volume is modest (thousands to millions of events) and its main consumers are the dashboard and
ad-hoc analysis.

## Decision

- Use the Go standard library only: `net/http` (with method-and-path routing), `html/template`,
  `crypto/hmac`, `log/slog`, `encoding/json`, `embed`. CI fails if `go.mod` ever gains a
  `require` line.
- Store events in an append-only JSON Lines file, one event per line, and keep them in memory
  for analysis. On start, the file is replayed; a line truncated by a crash is skipped.
- Compute the dashboard from the full event list on each request instead of maintaining
  incremental aggregates.

## Consequences

- A single static binary, a tiny distroless image, `govulncheck` covers everything.
- The log is trivial to inspect (`jq`), back up, rotate and analyse elsewhere.
- Analysis is a pure function of the log: improving a rule re-classifies past traffic.
- Memory grows with the log; with the 1 GB default limit this stays in the hundreds of MB. A
  database becomes worth it if a deployment needs more than that, behind the same `store` API.
