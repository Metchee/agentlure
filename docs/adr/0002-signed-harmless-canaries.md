# ADR 0002: Signed, harmless canaries and pseudonymous visitors

**Status:** accepted

## Context

To prove that an agent followed a hidden instruction, the instruction must make it do something
observable. Anything observable can also be faked by someone who wants to pollute published
statistics, and the people using those agents must not be harmed by the experiment.

## Decision

- A canary token is `lure-` followed by the base32 of: an 8-byte random page-view ID, a 1-byte
  technique index, a 4-byte issue time in minutes, and the first 6 bytes of an HMAC-SHA256 of
  those fields. It cannot be forged or guessed, and it ties a hit to one page view.
- Tokens are minted per response and per technique, so the same page view yields ten distinct
  tokens and a hit reveals which hiding place worked.
- Instructions only ask the agent to open a page of the honeypot or repeat a code to it. Never
  data about the user, never an action elsewhere.
- Client addresses are replaced on arrival by HMAC pseudonyms (address + user agent, and /24 or
  /48 network). Keys for tokens and pseudonyms are derived separately from one master secret.

## Consequences

- Published numbers can be trusted: a hit needs a token the server issued.
- Hits that come from a different client or network than the page view are detectable, which
  documents how agents split fetching and acting.
- Losing `secret.key` invalidates outstanding tokens and starts new pseudonyms; leaking it
  allows checking whether a known address visited. It is created with mode 0600.
