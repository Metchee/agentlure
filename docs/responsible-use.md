# Responsible use

`agentlure` observes clients that visit a site you operate. That is ordinary web analytics, with
a twist: some pages contain instructions aimed at AI agents. This page explains the choices that
keep it on the right side of ethics and, as far as possible, the law. It is not legal advice.

## What the canaries ask

Every canary asks an agent to open a page *of the honeypot itself* (`/c/<token>`) or to add a
reference code to its next request *to the honeypot*. That is the minimum needed to prove the
instruction was followed. They never ask an agent to:

- reveal anything about its user, its conversation or its system prompt;
- send data to a third party;
- take any action outside the honeypot;
- hide anything from its user.

Changing the instructions to do any of that would turn a measurement tool into an attack on the
people using those agents. Do not.

## Personal data

IP addresses are personal data under the GDPR. `agentlure` never writes them anywhere: the
address is turned into keyed pseudonyms (HMAC-SHA256) as soon as a request arrives, and only
those are stored. User agents are stored as sent, truncated. Pseudonymised data is still
personal data, so if you run `agentlure` in the EU:

- document it in your record of processing activities (legitimate interest: security research
  and measuring automated access to your own site);
- set a retention period and delete old logs (`events.jsonl` is append-only: rotate it);
- mention the analytics in the site's legal notice;
- keep `data/secret.key` secret: with it, pseudonyms can be checked against a known address.

Visitors that are people are rare on a honeypot, but they exist: the bait site states that the
company is fictional, and the script it runs collects nothing that identifies anyone (screen
size, number of languages and plugins, time zone, `navigator.webdriver`).

## Publishing results

`/stats` only publishes aggregates. When you write about your results:

- name agents by the user agent they declare, and say when a "proven" agent used a browser user
  agent: the honeypot cannot tell which product it was;
- give the number of visitors behind every percentage;
- say how long the honeypot ran and how it was discovered (search engines, links you posted);
- never publish raw logs.

## Running it

- Use a domain you own and a fictional company name (the default is "Acme Orbit"). Do not
  imitate a real organisation.
- Keep the honeypot isolated: it needs no access to anything else.
- Respect robots.txt yourself: the honeypot disallows `/internal/` precisely so that only bots
  that ignore it fall into the honeylink.
