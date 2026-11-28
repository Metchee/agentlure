# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-11-28

First release.

### Added

- Bait site for a fictional company with thirteen canary hiding places: visible notice,
  `display:none`, off-screen and background-coloured text, HTML comment, meta tag, alt text,
  ARIA label, Unicode tags, reference code, `llms.txt`, `robots.txt` and a JSON API field.
- HMAC-signed canary tokens tied to the page view and technique, detected when opened or
  repeated in a later request.
- Behavioural detection with explainable signals, an AI-likelihood score and five classes;
  catalogue of AI crawler, assistant, search and automation user agents.
- Admin dashboard (no JavaScript) with daily chart, technique effectiveness, agent table,
  visitor details, JSON report and JSONL export; optional anonymous `/stats` page.
- Append-only JSON Lines storage, keyed pseudonyms instead of IP addresses.
- Traffic simulator (`agentlure-sim`) and `-demo` mode with 30 days of simulated traffic.
- Distroless container image, Caddy deployment example, binaries for Linux, macOS and Windows.
