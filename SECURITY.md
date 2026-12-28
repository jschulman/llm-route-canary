# Security Policy

## Reporting a Vulnerability

Please do not open a public issue for security vulnerabilities. Report them privately through GitHub's Private Vulnerability Reporting feature (Security -> Advisories -> Report a vulnerability).

Include:

- A description of the issue (for example credential redaction bypass, Worker data exposure, or parser flaw).
- Minimal steps to reproduce.
- Affected runtime versions (Bun, Cloudflare Workers).

Only the latest version is supported. Expect a first reply within about a month.

## What is stored, and what isn't

- The catcher Worker grants no access. Its only binding is the D1 `hits` table.
- **No free text from a visitor is stored.** The hostname label is kept only if it has the exact shape of one this tool makes. The method, path, query and client name are reduced to fixed lists of known words. Other headers, bodies, cookies, usernames and Referers are not stored.
- A row also holds what Cloudflare reports: time, IP address, network and country.
- Any string of exactly 24 letters and digits, the shape of a bait password, is stored as an unsalted SHA-256 hash. This works for the password on its own in plain text, percent-encoded or in a Basic sign-in header. In any other form it isn't recognized, and isn't stored either. Only the first 50 different strings of that shape in a request are checked, so a password after those is missed.
- Requests to hostnames this tool could not have made, and requests with a body over 8 KB, are not recorded.
- Provider errors are stored and shown after redaction, which removes exact copies of the API keys in use and the current run's bait passwords, and control characters. An encoded or cut-off copy of a key could survive.
- Both databases delete rows after 400 days. **The alert file is never trimmed.** It holds IP addresses, so rotate or delete it yourself.
- Keep Cloudflare's invocation logs off for this Worker, as the example config does. They record full request URLs.
- Never put real credentials, customer data or internal hostnames in a canary prompt.
