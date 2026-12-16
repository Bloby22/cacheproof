# cacheproof

A stateful, model-based tester for HTTP cache and conditional-request
behaviour. cacheproof generates deterministic sequences of requests
with distinct canary identities, checks the recorded trace against
invariants derived from [RFC 9111](https://www.rfc-editor.org/rfc/rfc9111)
(HTTP Caching), and — when it finds a leak — shrinks the failing
sequence to a minimal reproduction you can paste into a bug report or
gate CI on.

Written in Go, standard library only.

## Why not a header scanner?

A header scanner reads one response and tells you it says
`Cache-Control: private`. That is not where cache bugs live. The bug is
in the *sequence*: the CDN honours `private` on one path but not
another, the cache key ignores `Vary: X-Tenant`, the edge caches an
authorized response because the origin forgot `public` was required to
share it, a `POST` updates the origin but nobody invalidates the cached
`GET`. None of that is visible in a single response. It only appears
when you prime the cache as one user and ask as another.

So cacheproof does that, with proof instead of heuristics:

- Each identity carries a unique canary (`Authorization: Bearer
  canary-alice`, `X-Cacheproof-Canary: canary-alice`, tenant markers).
  If bob's response contains alice's canary, that is a proven leak, not
  a suspicion.
- If the target never echoes canaries (it personalises by session,
  say), a cache-busting ground-truth request establishes what bob
  *should* see. Bob receiving alice's exact body while his ground truth
  differs is still a leak. Identical public content for everyone
  produces identical ground truth, so there is no false alarm.
- A cache that simply chooses not to cache is never flagged. RFC 9111
  mostly says what caches MUST NOT do; cacheproof only reports
  violations of must-not rules (plus one explicitly labelled policy
  rule for `Set-Cookie`), never the absence of caching.

## Invariants

Run `cacheproof invariants` for the live list.

| Invariant | Rule |
|---|---|
| `private-no-store-leak` | A `private`/`no-store` response is never served to a different identity (RFC 9111 §3, §5.2.2). |
| `authorized-leak` | A response to an `Authorization` request is not shared from a shared cache unless it is `public`, `s-maxage`, or `must-revalidate` (RFC 9111 §3.5). |
| `vary-leak` | Requests differing in a `Vary` header never receive each other's stored response (RFC 9111 §4.1). |
| `set-cookie-leak` | A response carrying `Set-Cookie` is not shared with another identity. This is policy stricter than RFC 9111 (which permits storage but warns about exactly this leak in §7); most shared caches refuse, and sharing a session cookie is a leak regardless of what the RFC permits. |
| `cross-identity-leak` | One identity's canary-marked body is never served to another, whatever the headers claim. |
| `etag-validation` | `If-None-Match` with the current ETag returns `304` with an empty body (RFC 9110 §13.1.2). |
| `etag-false-304` | `If-None-Match` with a fabricated ETag does **not** return `304` — the negative control proving validation actually compares tags. |
| `invalidation` | A successful unsafe method (`POST`/`PUT`/`DELETE`) invalidates the cached `GET` for the same URI (RFC 9111 §4.4). |
| `stale-must-revalidate` | A stale `must-revalidate`/`proxy-revalidate`/`s-maxage` response is not served without validation (RFC 9111 §4.3.5), judged by the cache's own `Age` header. |
| `stale-beyond-swr` | A response is not served stale beyond its `stale-while-revalidate` window (RFC 5861), judged by its own `Age` header. |

Staleness is judged by the `Age` header the cache itself sent, not by
wall-clock timing. CDN propagation delay therefore cannot produce false
alarms: the check is "you said this response is 120 seconds old, and
your own directives forbade serving it that old".

Coverage is reported per invariant. If the target never returns an
ETag, `etag-validation` shows as *not exercised* instead of silently
passing.

## Quick start: local demo

cacheproof ships with built-in test origins — a shared cache in front
of an origin — in one correct mode and four deliberately broken modes,
so you can see a detection before pointing it at anything real.

```sh
go build -o cacheproof ./cmd/cacheproof

# Terminal 1: a correct cache
./cacheproof serve --mode correct --addr 127.0.0.1:8080
# Terminal 2:
./cacheproof check --url http://127.0.0.1:8080/resource
# PASS: no cache invariant violations found   (exit 0)

# Now a cache that stores private/authorized/Set-Cookie responses
# and serves them to anyone:
./cacheproof serve --mode leaky-private --addr 127.0.0.1:8081
./cacheproof check --url http://127.0.0.1:8081/resource
# FAIL: 4 invariant violation(s)              (exit 1)
# [critical] authorized-leak ...
# [critical] private-no-store-leak ...
# [critical] set-cookie-leak ...
# minimal reproduction (2 steps, 17 shrink trials):
#   curl ... as alice   # prime
#   curl ... as bob     # probe: receives alice's body
```

Other broken modes: `leaky-vary` (cache key ignores `Vary`),
`bad-etag` (ignores `If-None-Match`), `no-invalidate` (unsafe methods
do not invalidate the cached `GET`).

## Checking a real target

```sh
./cacheproof check --url https://staging.example.com/account \
  --seed 1 --steps 32 --format json
```

Options:

- `--seed N` — sequence generation seed. The same seed produces the
  same sequence structure on every machine, so a CI failure replays
  exactly. Scenario blocks (private, no-store, auth, cookie, vary,
  etag, invalidation) are shuffled by seed and padded with filler
  requests on distinct cache keys.
- `--steps N` — sequence length including filler (default 32; the
  scenario base is 21 steps and is never truncated).
- `--format text|json` — JSON includes the full trace, coverage,
  violations with evidence, and the minimal reproduction as both steps
  and curl commands.
- `--skip a,b` — skip invariants by name, e.g. `--skip invalidation`
  if the target must not receive a mutating request.
- `--shrink` (default on) / `--max-shrink-trials N` — shrink a failing
  sequence. Each shrink trial runs with a fresh run ID, so a cache
  primed by an earlier trial can neither fake nor mask the failure.
- `--run-id ID` — isolates cache keys per run (default: time-based).
  Re-running with a fresh run ID is important: a cache already primed
  by a previous run can hide an invalidation bug.
- `--timeout` — per-request timeout.

Exit codes: `0` pass, `1` violation found, `2` usage or network error
(the target could not be tested — never reported as a pass).

### What endpoint should I point it at?

The most informative target is an endpoint that personalises its
response by identity (a `/whoami`, `/account`, or tenant-scoped
resource) behind the cache you want to test. cacheproof appends
`cp_profile`/`cp_scenario`/`cp_run` query parameters; the built-in
test origins use `cp_profile` to select response types, real targets
ignore it and return whatever they return — the evaluator judges only
actual headers and bodies. Note that if your CDN strips or ignores
query strings in its cache key, that is itself behaviour worth knowing,
and it can affect which scenarios are distinguishable.

For the invalidation check, cacheproof sends one `POST` with an
`X-Cacheproof-Version: v2-<run>` header and body, then checks whether
the next `GET` reflects the change. This only proves something if the
endpoint actually reflects mutations in its `GET` representation;
otherwise use `--skip invalidation`.

### CI usage

```sh
./cacheproof check --url "$STAGING_URL/account" --seed 1 --format json \
  > cacheproof-report.json
# exit code 1 fails the job; the report contains the minimal repro
```

Pin the seed in CI so failures are reproducible, and let the run ID
vary so each run tests a cold cache key.

## Safety

Only test systems you own or are authorised to test — your staging
environment, your own CDN configuration. cacheproof sends canary
identities (`canary-alice`, `canary-bob`), which are not real
credentials, plus one mutating `POST` per run for the invalidation
check (skippable). It does not attempt to access real user data; the
canaries exist precisely so a leak is proven with synthetic values
instead of someone's actual session.

## How it works

- `internal/model` — a pure RFC 9111 model: Cache-Control parsing,
  storeability (§3, §3.5), freshness lifetime (§4.2.1, including
  heuristic freshness), age calculation (§4.2.2), serve decisions
  (fresh / stale-while-revalidate / validate-first, §4.2–4.3, RFC
  5861), `Vary` matching (§4.1), ETag comparison and `If-None-Match`
  (RFC 9110 §8.8, §13.1.2), and invalidation (§4.4). Every decision
  carries reasons citing the rule. The model distinguishes MUST NOT
  from MAY, which is what keeps the tester free of false alarms.
- `internal/probe` — the step/trace types, the HTTP runner (redirects
  are not followed; they are cache-relevant behaviour), and the
  invariant evaluator over traces.
- `internal/gen` — deterministic seeded sequence generation from
  scenario templates, and the shrinker: ddmin-style chunk removal
  followed by greedy single-step removal until the sequence is
  1-minimal (removing any remaining step makes the failure disappear).
  `ETagFrom` indices are remapped as steps are removed.
- `internal/origin` — the built-in test origins. The correct mode
  dogfoods `internal/model` for its store/reuse decisions; each broken
  mode disables exactly one rule.

## Limitations

- **Shared vs private caches.** cacheproof tests the cache as seen
  from outside, which for a CDN or reverse proxy is a shared cache.
  Rules that only bind shared caches (`private`, the Authorization
  rule) are applied on that basis. Pointing it at something that is
  really a single-user private cache can produce findings that are
  legal for that cache type.
- **One target URL.** Scenarios vary query parameters, headers, and
  identity against a single resource. Bugs that only appear across
  different paths, hosts, or cache-key normalisation rules are out of
  scope for now.
- **Timing.** Staleness checks rely on the `Age` header; a cache that
  serves stale without sending `Age` will not be caught by the stale
  invariants. cacheproof deliberately does not guess from wall-clock
  time, because CDN timing variance makes that flaky.
- **CDN variance.** Anycast edges mean consecutive requests may hit
  different caches; a leak that needs priming and probing on the same
  edge may need several runs (vary `--seed`, or run in a loop) to
  surface. A pass is evidence, not proof.
- **Invalidation** is only meaningful where the `GET` representation
  reflects the mutation, as described above.
- Range requests, partial content, `Vary: *` handling beyond the
  model, and stale-if-error are modelled or noted but not yet probed
  end-to-end.

## Roadmap

- Multi-URL scenario templates and cache-key normalisation probes
  (query ordering, trailing slash, header casing).
- `stale-if-error` and disconnected-operation probes with a
  controllable origin.
- Weak/strong ETag and `If-Match`/`If-Unmodified-Since` precondition
  coverage.
- Recording and replaying traces from production-like traffic shapes.
- A `cacheproof model` command exposing the RFC 9111 model directly
  for debugging individual header sets.

## Development

```sh
go vet ./...
go test ./...
go test -race ./...
```

## License

MIT — see [LICENSE](LICENSE).
