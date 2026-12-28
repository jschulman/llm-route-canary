# llm-route-canary

![Charcoal drawing: a person at a small mine entrance holds a cord that runs down through a maze of hidden tunnels to a blue canary in a cage.](assets/header.webp)

Detects changes in the observable signs of which servers answer for an LLM model, and requests to a link you put only in a prompt.

**Inspired by HD Moore.** This tool exists because of his Dragos post, ["Three breaches, endless leaks: Your AI supply chain needs canaries"](https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens) (November 2026). The method is his, with thanks to him for publishing it. This is an independent implementation, not affiliated with HD Moore or Dragos.

**Status:** tested only with mock providers and a local copy of the Worker. No live provider and no real Cloudflare setup has been tested.

The general idea of a canary token was popularized by Thinkst's free service at [canarytokens.org](https://canarytokens.org). If you want one quick check, start there.

It runs two checks on each provider and model:

- **Route check:** did the error messages, reply IDs or image fetches for this model change since the last run?
- **Prompt canary:** did a link or password that appeared only in one prompt turn up in a web request?

## Is it for you?

It suits teams that want an early warning when a provider's back end seems to change or a prompt gets used somewhere else. Silence doesn't prove nothing leaked.

Skip this if:

- you don't want to run a small Cloudflare Worker on a domain of its own
- your models run locally and prompts never leave your network
- your provider opens links in prompts by design, as search products do

## Try it offline

You need [Bun](https://bun.sh) 1.2 or later. This uses no account, API key or paid call. From a fresh clone:

```bash
cd llm-route-canary
bun test
bun examples/demo.ts
```

The demo runs a mock provider and catcher on your machine. Part of its output:

```text
Day 1: first trace sets the baseline
no alert

Day 2: the provider quietly moves to another back end
ALERT MEDIUM LLM route change: 1 target(s)
gateway-demo/demo-vision-model:
  +backend:google-image-decode
  +backend:vllm
  ...
A canary prompt, and what later requests to its link mean
  link fetched after 30s: early
  link fetched after 45m: late
  password seen after 5s: credential
```

## How it works

Blue lines are the route check and orange lines are the prompt canary. Arrows show which way data moves. Dotted lines may never happen, and that proves nothing. Health alerts and the self-test are left out.

```mermaid
flowchart TB
    Send["Sender<br/>(canary.ts send)"] -->|"Then starts"| Trace["Tracer<br/>(src/trace.ts)"]
    Send -->|"Prompt canary:<br/>own link + password"| Provider["Model Provider"]
    Trace -->|"Route check:<br/>small probes"| Provider
    Provider -->|"Errors, reply IDs,<br/>token counts"| Trace

    Provider -.->|"Fetches the<br/>probe image"| Worker["Catcher: Cloudflare Worker<br/>on its own domain"]
    Provider -.->|"Prompt gets used<br/>somewhere else"| Anyone["Anyone with the prompt<br/>(provider included)"]
    Anyone -.->|"Opens the link or<br/>uses the password"| Worker
    Worker -->|"Logs the request"| D1["Cloudflare D1"]

    D1 -->|"Image fetches"| Trace
    D1 -->|"Prompt link hits"| Poller["Poller<br/>(canary.ts poll)"]
    Trace -->|"New image fetcher<br/>or error source"| Alerts["Alerts File<br/>(JSON lines)"]
    Poller -->|"Early, late or<br/>password alert"| Alerts

    linkStyle 2,3,4,8,10 stroke:#2f81f7,stroke-width:2px
    linkStyle 1,5,6,9,11 stroke:#d9730d,stroke-width:2px
```

1. You deploy the catcher, a Worker that logs requests to links this tool could have made on your canary domain.
2. `send` gives each target a prompt with its own link and a random password. Only the password's hash is saved.
3. `send` and `trace` also send small probe requests. The error messages, IDs and image fetches that come back form a route signature.
4. A new image fetcher or error-reporting server raises an alert at once. Other changes, and parts missing from two traces in a row, only update the map that `routes` prints.
5. `poll` reads the catcher's log, matches each request to the prompt its link came from, and appends alerts to a file.

| Probe | What it shows |
|---|---|
| `pass`, `deny` | Who fetches an image link, and how a failed fetch is reported |
| `logprobs`, `undeclared-tool`, `unknown-tool-type`, `bad-data-uri` | Which software rejects a slightly broken request |
| `ptok` | How many tokens a fixed prompt counts as |

Anthropic targets use only `pass` and `deny`. The route check needs `"imageCapable": true`; the prompt canary works on any target.

| Alert | Level | Meaning |
|---|---|---|
| Password observed in a request | HIGH | The prompt's password appeared somewhere in a request. This is stronger evidence of exposure, not proof of a login attempt |
| Late fetch | MEDIUM | The link was requested more than 10 minutes after the request |
| Early fetch | MEDIUM | The link was requested sooner, often by the provider itself |
| Route change | MEDIUM | A new image fetcher or error-reporting server appeared |
| Health | MEDIUM | A self-test or trace failed, every traced target returned nothing, one target's sends failed three runs in a row, or no real run happened in 26 hours |

None of these can tell you who made the request, or whether it was allowed. Scanners, link previews and your own visits raise the same alerts. The 26-hour check starts only after your first `send` without `--smoke`.

## Set it up

You need a Cloudflare account, a domain you use for nothing else, and [Node.js](https://nodejs.org) 22.19 or later, which Cloudflare's Wrangler tool requires. Use the whole domain. Cloudflare's free certificate covers `files-abc.example.net` but not `files-abc.canary.example.net`, so a nested name fails silently.

1. Add the domain to Cloudflare. Create a **proxied** DNS record: type `AAAA`, name `*`, content `100::`. That address is a placeholder; the Worker answers instead.

2. Create the database:

   ```bash
   cd worker
   bun install
   cp wrangler.example.jsonc wrangler.jsonc
   bunx wrangler login
   bunx wrangler d1 create llm-canary
   ```

3. In `wrangler.jsonc`, put your domain in all three places that say `example.net`, and the new database ID in `database_id`. If Wrangler offered to add the database to the file for you, decline; the entry is already there.

4. **Reword the sign-in page** in `src/index.ts`. Anyone can read the published wording and learn to ignore it.

Finish step 6 before you do step 5, so the rate limit is already in place when the catcher goes public.

5. Create the table and deploy:

   ```bash
   bunx wrangler d1 execute llm-canary --remote --file=./schema.sql
   bunx wrangler deploy
   cd ..
   ```

6. In the Cloudflare dashboard, add a rate limiting rule that covers all paths on the domain. The Worker has no limit of its own.

7. Create a Cloudflare API token with only the **D1 Read** permission. Then copy the local settings:

   ```bash
   cp .env.example .env
   cp targets.example.json targets.json
   cp prompts.example.json prompts.json
   ```

   Fill in `.env`, list your models in `targets.json`, and **rewrite the prompts** in `prompts.json` for the same reason as step 4. Each prompt needs `{host}` and `{password}`. Git ignores all three files.

8. Prove the catcher works before you trust its silence:

   ```bash
   bun src/canary.ts selftest
   ```

9. Preview, then make one real test run. `send` makes paid calls:

   ```bash
   bun src/canary.ts trace --dry
   bun src/canary.ts send --smoke
   bun src/canary.ts poll
   ```

10. Schedule `send` once a day, `poll` every few minutes and `selftest` once a day, with cron or similar. Alerts are only appended to `LLM_CANARY_ALERTS`, one JSON object per line. Connect that file to whatever notifies you, and rotate or delete it yourself: it holds visitors' IP addresses, and nothing here ever trims it.

`status` shows the last self-test, failures and hits. `routes` shows the current signatures. Run `bun src/canary.ts` for all commands.

In `targets.json`, `maxTokensField` sets the name of the output limit. Newer OpenAI models want `max_completion_tokens`; the default is `max_tokens`. For OpenRouter, `blockedProviders` on its own picks one allowed seller and pins requests to it. `"expandProviders": true` tests several sellers, each pinned, up to `maxProviders` (6 by default). If no allowed seller can be found, nothing is sent and that target is reported as failed.

## Limits

- **Silence proves nothing.** Logging, storage or training that never opens the link is invisible here.
- **Strangers can cost you money.** Each request to a link shaped like this tool's adds a row to your database, even if the link was never sent. On Cloudflare's free plan, running out of daily writes stops the catcher from recording. On a paid plan, extra writes are billed. The rate limit reduces this but doesn't remove it; watch your usage. Requests to other hostnames, and requests with a body over 8 KB, are not recorded at all.
- **Every alert can be forged.** Anyone who sees a prompt, including the provider, can request its link or repeat its password. Treat an alert as a reason to ask, not as proof.
- A provider that changes servers but keeps the same errors, IDs and fetcher looks unchanged. One that only rewords an error can look changed.
- A provider can recognize these requests. They identify as `llm-route-canary/1.0` unless you set `LLM_CANARY_USER_AGENT`, and the probes are public in this repository.
- The catcher recognizes the password on its own as plain text, percent-encoded, or in a Basic sign-in header. It misses other encodings, and a password with letters or digits stuck to it. It checks only the first 50 different password-shaped strings in a request.
- It stores the visitor's IP address, network, country and, for ten common clients, the client's name. Both databases delete rows after 400 days: the Worker nightly, the local copy on each `poll`. The alert file is never trimmed. See [SECURITY.md](SECURITY.md) for what is stored.
- Each run costs a few small requests per target. OpenRouter targets with `expandProviders` multiply that by the number of sellers.
- Your canary domain's public registration may identify you. This tool doesn't make you anonymous.
- Check that your provider's terms allow test prompts like these.

## Support and issues

Shared as is. Issues are welcome and reviewed monthly; no response promised. Report security problems privately, not in an issue (see [SECURITY.md](SECURITY.md)).

## License

MIT. See [LICENSE](LICENSE).
