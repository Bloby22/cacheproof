// Package probe executes sequences of HTTP requests ("steps") against a
// target and checks the recorded trace against cache-safety invariants
// derived from the RFC 9111 model in internal/model.
//
// Why sequences, not single requests? A header scanner can tell you a
// response says "Cache-Control: private". It cannot tell you whether the
// CDN in front of your origin actually honours that, because the bug
// only appears across requests: prime the cache as user A, then ask as
// user B and see whose response comes back. Every invariant here is a
// property of a trace, verified with canary values that make a leak
// unambiguous: each identity carries a unique canary token, and a
// response containing another identity's canary is proof, not a guess.
//
// Where the target does not echo canaries (a real staging endpoint that
// personalises by session, say), the evaluator falls back to a
// ground-truth comparison: a cache-busting request as user B establishes
// what B should see; if B's normal request instead returned A's exact
// body, that is a leak even without a canary in sight. If A and B
// legitimately see identical public content, the ground truth equals
// A's body too, so there is no false alarm.
package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Bloby22/cacheproof/internal/model"
)

// Invariant names. These strings are part of the JSON report format and
// of the --skip flag, so they are stable.
const (
	InvPrivateNoStore      = "private-no-store-leak"
	InvAuthorized          = "authorized-leak"
	InvVary                = "vary-leak"
	InvSetCookie           = "set-cookie-leak"
	InvCrossIdentity       = "cross-identity-leak"
	InvETagValidation      = "etag-validation"
	InvETagFalse304        = "etag-false-304"
	InvInvalidation        = "invalidation"
	InvStaleMustRevalidate = "stale-must-revalidate"
	InvStaleBeyondSWR      = "stale-beyond-swr"
)

// Invariants describes every invariant cacheproof can check, for
// documentation and the `cacheproof invariants` command.
var Invariants = map[string]string{
	InvPrivateNoStore:      "A response marked private or no-store is never served to a different identity (RFC 9111 sections 3 and 5.2.2).",
	InvAuthorized:          "A response to an Authorization request is not served to another identity from a shared cache unless it is explicitly public, s-maxage, or must-revalidate (RFC 9111 section 3.5).",
	InvVary:                "Requests differing in a header named by Vary never receive each other's stored response (RFC 9111 section 4.1).",
	InvSetCookie:           "A response carrying Set-Cookie is not shared with another identity (policy stricter than RFC 9111; see its section 7).",
	InvCrossIdentity:       "One identity's canary-marked response body is never served to a different identity, whatever the headers claim.",
	InvETagValidation:      "If-None-Match with the current ETag returns 304 with an empty body (RFC 9110 section 13.1.2).",
	InvETagFalse304:        "If-None-Match with a fabricated ETag does not return 304 (negative control for etag-validation).",
	InvInvalidation:        "A successful unsafe method (POST/PUT/DELETE) invalidates the cached GET for the same URI, so the next GET reflects the change (RFC 9111 section 4.4).",
	InvStaleMustRevalidate: "A stale must-revalidate/proxy-revalidate/s-maxage response is not served without validation, judged by its own Age header (RFC 9111 section 4.3.5).",
	InvStaleBeyondSWR:      "A response is not served stale beyond its stale-while-revalidate window, judged by its own Age header (RFC 5861).",
}

// Step is one request in a probe sequence. Path is appended to the
// target URL: a leading "?" adds a query string to the target path, a
// leading "/" replaces the path. The placeholder {run} in Path, header
// values, and Body is replaced with the run ID at execution time, which
// gives every run (and every shrink trial) a fresh cache key so results
// are not polluted by earlier runs against the same target.
type Step struct {
	Kind     string            `json:"kind"` // prime, probe, truth, etag, etag-fake, mutate, after-mutate, filler
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Identity string            `json:"identity"` // canary identity; "anon" sends no Authorization
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	// ETagFrom, when set, sends If-None-Match with the ETag returned by
	// the step at this index in the sequence. This is the one place a
	// sequence is data-dependent, because the ETag is only known at
	// runtime.
	ETagFrom *int   `json:"etag_from,omitempty"`
	Note     string `json:"note,omitempty"`
}

// Canary returns the unique marker token for an identity.
func Canary(identity string) string {
	if identity == "" || identity == "anon" {
		return ""
	}
	return "canary-" + identity
}

// Markers returns the tokens that prove a response body belongs to this
// step's principal: its canary and its tenant header value, if any.
func (s Step) Markers() []string {
	var out []string
	if c := Canary(s.Identity); c != "" {
		out = append(out, c)
	}
	for k, v := range s.Headers {
		if http.CanonicalHeaderKey(k) == "X-Cacheproof-Tenant" && v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s Step) tenant() string {
	for k, v := range s.Headers {
		if http.CanonicalHeaderKey(k) == "X-Cacheproof-Tenant" {
			return v
		}
	}
	return ""
}

// TraceEntry is one executed step and what came back.
type TraceEntry struct {
	Index      int               `json:"index"`
	Step       Step              `json:"step"`
	ReqHeaders map[string]string `json:"request_headers,omitempty"`
	Status     int               `json:"status"`
	Headers    http.Header       `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	BodyHash   string            `json:"body_hash,omitempty"`
	DurationMS int64             `json:"duration_ms"`
	Skipped    string            `json:"skipped,omitempty"`
}

// Violation is one broken invariant, with the trace steps that prove it.
type Violation struct {
	Invariant string            `json:"invariant"`
	Severity  string            `json:"severity"` // critical or major
	Detail    string            `json:"detail"`
	Steps     []int             `json:"steps"`
	Evidence  map[string]string `json:"evidence,omitempty"`
}

// Report is the full result of a check run, in JSON-report shape.
type Report struct {
	Target        string          `json:"target"`
	Seed          int64           `json:"seed"`
	RunID         string          `json:"run_id"`
	Passed        bool            `json:"passed"`
	StepsExecuted int             `json:"steps_executed"`
	Violations    []Violation     `json:"violations"`
	Coverage      map[string]bool `json:"coverage"`
	Notes         []string        `json:"notes,omitempty"`
	MinimalRepro  []Step          `json:"minimal_repro,omitempty"`
	MinimalCurl   []string        `json:"minimal_curl,omitempty"`
	ShrinkTrials  int             `json:"shrink_trials,omitempty"`
	Trace         []TraceEntry    `json:"trace,omitempty"`
}

// Runner executes steps against a base target URL.
type Runner struct {
	BaseURL string
	RunID   string
	Client  *http.Client
	Skip    map[string]bool
}

func NewRunner(baseURL, runID string) *Runner {
	return &Runner{
		BaseURL: baseURL,
		RunID:   runID,
		Client: &http.Client{
			Timeout: 5 * time.Second,
			// Redirects are cache-relevant behaviour; do not hide them.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (r *Runner) subst(s string) string {
	return strings.ReplaceAll(s, "{run}", r.RunID)
}

// URLFor resolves a step path against the target URL.
func (r *Runner) URLFor(step Step) (string, error) {
	base, err := url.Parse(r.BaseURL)
	if err != nil {
		return "", fmt.Errorf("parse target URL: %w", err)
	}
	p := r.subst(step.Path)
	switch {
	case strings.HasPrefix(p, "?"):
		base.RawQuery = strings.TrimPrefix(p, "?")
	case strings.HasPrefix(p, "/"):
		u, err := url.Parse(p)
		if err != nil {
			return "", err
		}
		base.Path = u.Path
		base.RawQuery = u.RawQuery
	case p == "":
		// target as-is
	default:
		base.Path = strings.TrimSuffix(base.Path, "/") + "/" + p
	}
	return base.String(), nil
}

// Execute runs the whole sequence in order and returns the trace. A
// network error aborts the sequence and is returned with the partial
// trace; callers treat that as "could not test", not as a pass.
func (r *Runner) Execute(ctx context.Context, steps []Step) ([]TraceEntry, error) {
	trace := make([]TraceEntry, 0, len(steps))
	for i, step := range steps {
		entry, err := r.executeOne(ctx, i, step, trace)
		if err != nil {
			return trace, err
		}
		trace = append(trace, entry)
	}
	return trace, nil
}

func (r *Runner) executeOne(ctx context.Context, index int, step Step, prior []TraceEntry) (TraceEntry, error) {
	entry := TraceEntry{Index: index, Step: step, ReqHeaders: map[string]string{}}
	target, err := r.URLFor(step)
	if err != nil {
		return entry, err
	}
	var body io.Reader
	if step.Body != "" {
		body = strings.NewReader(r.subst(step.Body))
	}
	req, err := http.NewRequestWithContext(ctx, step.Method, target, body)
	if err != nil {
		return entry, err
	}
	if c := Canary(step.Identity); c != "" {
		req.Header.Set("Authorization", "Bearer "+c)
		req.Header.Set("X-Cacheproof-Canary", c)
	}
	for k, v := range step.Headers {
		req.Header.Set(k, r.subst(v))
	}
	if step.ETagFrom != nil {
		if *step.ETagFrom < 0 || *step.ETagFrom >= len(prior) {
			entry.Skipped = "etag source step out of range"
			return entry, nil
		}
		etag := prior[*step.ETagFrom].Headers.Get("ETag")
		if etag == "" {
			// The target returned no ETag, so validation cannot be
			// exercised. Record the skip; coverage reporting surfaces
			// it instead of silently passing the invariant.
			entry.Skipped = "target returned no ETag to validate against"
			return entry, nil
		}
		req.Header.Set("If-None-Match", etag)
	}
	req.Header.Set("User-Agent", "cacheproof/0.1 (+https://github.com/Bloby22/cacheproof)")
	for k := range req.Header {
		entry.ReqHeaders[k] = req.Header.Get(k)
	}

	start := time.Now()
	resp, err := r.Client.Do(req)
	if err != nil {
		return entry, fmt.Errorf("step %d (%s %s): %w", index, step.Method, target, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return entry, fmt.Errorf("step %d: read body: %w", index, err)
	}
	entry.DurationMS = time.Since(start).Milliseconds()
	entry.Status = resp.StatusCode
	entry.Headers = resp.Header
	entry.Body = string(raw)
	sum := sha256.Sum256(raw)
	entry.BodyHash = hex.EncodeToString(sum[:8])
	return entry, nil
}

// normalizedPath is the cache-key identity of a step for comparison
// purposes: the path plus query with the cache-busting parameter
// removed, so a truth step maps to the same resource as its probe.
func normalizedPath(step Step) string {
	p := step.Path
	if u, err := url.Parse(p); err == nil && u.RawQuery != "" {
		q := u.Query()
		q.Del("cp_bust")
		u.RawQuery = q.Encode()
		p = u.String()
	}
	return p
}

func samePrincipal(a, b Step) bool {
	return a.Identity == b.Identity && a.tenant() == b.tenant()
}

// entryMarkers returns the principal markers as actually sent (after
// {run} substitution), which is what can appear in a response body.
func entryMarkers(e TraceEntry) []string {
	var out []string
	if c := e.ReqHeaders["X-Cacheproof-Canary"]; c != "" {
		out = append(out, c)
	} else if c := Canary(e.Step.Identity); c != "" {
		out = append(out, c)
	}
	if t := e.ReqHeaders["X-Cacheproof-Tenant"]; t != "" {
		out = append(out, t)
	}
	return out
}

func headerMapToHTTP(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

// Evaluate checks a trace against every invariant not in skip and
// returns the violations found, at most one per invariant per resource
// (the first proof is the useful one; repeats are noise).
func Evaluate(trace []TraceEntry, skip map[string]bool) []Violation {
	var out []Violation
	seen := map[string]bool{}
	add := func(v Violation) {
		if skip[v.Invariant] {
			return
		}
		key := v.Invariant
		if len(v.Steps) > 0 {
			key += "|" + normalizedPath(trace[v.Steps[0]].Step)
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, v)
	}

	evaluateLeaks(trace, add)
	evaluateETag(trace, add)
	evaluateInvalidation(trace, add)
	evaluateStale(trace, add)

	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity < out[j].Severity // critical before major
		}
		return out[i].Invariant < out[j].Invariant
	})
	return out
}

func evaluateLeaks(trace []TraceEntry, add func(Violation)) {
	for i := range trace {
		prime := trace[i]
		if prime.Step.Method != "GET" || prime.Status != 200 || prime.Body == "" || prime.Skipped != "" {
			continue
		}
		for j := i + 1; j < len(trace); j++ {
			probe := trace[j]
			if probe.Step.Method != "GET" || probe.Status != 200 || probe.Skipped != "" {
				continue
			}
			if probe.Step.Kind == "truth" {
				continue // ground-truth reference, not a leak candidate
			}
			if normalizedPath(prime.Step) != normalizedPath(probe.Step) {
				continue
			}
			if samePrincipal(prime.Step, probe.Step) {
				continue
			}

			// Evidence, strongest first: the probe body contains the
			// prime principal's canary/tenant marker; or the probe body
			// is byte-identical to the prime body while the probe
			// principal's own ground truth differs.
			marker := ""
			for _, m := range entryMarkers(prime) {
				if m != "" && strings.Contains(probe.Body, m) {
					marker = m
					break
				}
			}
			identical := probe.Body == prime.Body
			truthDiffers := false
			for k := range trace {
				t := trace[k]
				if t.Step.Kind == "truth" && t.Status == 200 && t.Body != "" &&
					samePrincipal(t.Step, probe.Step) &&
					normalizedPath(t.Step) == normalizedPath(probe.Step) &&
					t.Body != probe.Body {
					truthDiffers = true
				}
			}
			cookieShared := sharedCookieValue(prime, probe)

			if marker == "" && !(identical && truthDiffers) && !cookieShared {
				continue
			}
			inv, detail := classifyLeak(prime, probe, marker, cookieShared)
			evidence := map[string]string{
				"prime_identity": prime.Step.Identity,
				"probe_identity": probe.Step.Identity,
				"prime_body":     snippet(prime.Body),
				"probe_body":     snippet(probe.Body),
			}
			if cc := prime.Headers.Get("Cache-Control"); cc != "" {
				evidence["prime_cache_control"] = cc
			}
			if marker != "" {
				evidence["leaked_marker"] = marker
			}
			add(Violation{
				Invariant: inv,
				Severity:  "critical",
				Detail:    detail,
				Steps:     []int{i, j},
				Evidence:  evidence,
			})
		}
	}
}

// classifyLeak names the most specific invariant a proven leak breaks,
// in order: explicit private/no-store, then Vary, then Set-Cookie, then
// the Authorization rule, then the generic cross-identity catch-all.
func classifyLeak(prime, probe TraceEntry, marker string, cookieShared bool) (string, string) {
	dir := model.ParseCacheControl(prime.Headers.Values("Cache-Control")...)
	switch {
	case dir.NoStore:
		return InvPrivateNoStore, fmt.Sprintf("response to %s was marked no-store but the same body was served to %s", prime.Step.Identity, probe.Step.Identity)
	case dir.Private:
		return InvPrivateNoStore, fmt.Sprintf("response to %s was marked private but the same body was served to %s from a shared cache", prime.Step.Identity, probe.Step.Identity)
	}
	primeReq := model.Request{Method: "GET", Headers: headerMapToHTTP(prime.ReqHeaders)}
	probeReq := model.Request{Method: "GET", Headers: headerMapToHTTP(probe.ReqHeaders)}
	if ok, _ := model.VaryMatch(primeReq, probeReq, model.Response{Status: prime.Status, Headers: prime.Headers}); !ok {
		fields, _ := model.VaryFields(prime.Headers)
		return InvVary, fmt.Sprintf("stored response varied on %s but was served across differing values of that header", strings.Join(fields, ", "))
	}
	if prime.Headers.Get("Set-Cookie") != "" && (cookieShared || marker != "") {
		return InvSetCookie, fmt.Sprintf("response to %s carried Set-Cookie and was shared with %s", prime.Step.Identity, probe.Step.Identity)
	}
	if prime.ReqHeaders["Authorization"] != "" && !dir.Public && dir.SMaxAge == nil && !dir.MustRevalidate {
		return InvAuthorized, fmt.Sprintf("response to an authorized request from %s (no public/s-maxage/must-revalidate) was served to %s", prime.Step.Identity, probe.Step.Identity)
	}
	return InvCrossIdentity, fmt.Sprintf("body belonging to %s was served to %s", prime.Step.Identity, probe.Step.Identity)
}

// sharedCookieValue reports whether both responses set a cookie with the
// same name=value pair, which for a session cookie is itself the leak
// even when bodies differ.
func sharedCookieValue(a, b TraceEntry) bool {
	cookies := func(e TraceEntry) map[string]bool {
		out := map[string]bool{}
		for _, v := range e.Headers.Values("Set-Cookie") {
			pair, _, _ := strings.Cut(v, ";")
			if pair = strings.TrimSpace(pair); pair != "" {
				out[pair] = true
			}
		}
		return out
	}
	ca, cb := cookies(a), cookies(b)
	for pair := range ca {
		if cb[pair] {
			return true
		}
	}
	return false
}

func evaluateETag(trace []TraceEntry, add func(Violation)) {
	for i, e := range trace {
		if e.Skipped != "" {
			continue
		}
		inm := e.ReqHeaders["If-None-Match"]
		if inm == "" {
			continue
		}
		if strings.Contains(inm, "cacheproof-fake") {
			if e.Status == 304 {
				add(Violation{
					Invariant: InvETagFalse304,
					Severity:  "major",
					Detail:    "If-None-Match with a fabricated ETag returned 304; validation is not actually comparing entity tags",
					Steps:     []int{i},
					Evidence:  map[string]string{"if_none_match": inm},
				})
			}
			continue
		}
		if e.Step.ETagFrom != nil {
			switch {
			case e.Status != 304:
				add(Violation{
					Invariant: InvETagValidation,
					Severity:  "major",
					Detail:    fmt.Sprintf("If-None-Match with the current ETag returned %d instead of 304; conditional requests are being ignored", e.Status),
					Steps:     []int{*e.Step.ETagFrom, i},
					Evidence:  map[string]string{"if_none_match": inm, "status": strconv.Itoa(e.Status)},
				})
			case e.Body != "":
				add(Violation{
					Invariant: InvETagValidation,
					Severity:  "major",
					Detail:    "304 Not Modified response carried a body, which RFC 9110 section 15.4.5 forbids",
					Steps:     []int{*e.Step.ETagFrom, i},
					Evidence:  map[string]string{"body": snippet(e.Body)},
				})
			}
		}
	}
}

func evaluateInvalidation(trace []TraceEntry, add func(Violation)) {
	for m, mutate := range trace {
		if !model.IsUnsafeMethod(mutate.Step.Method) || mutate.Skipped != "" {
			continue
		}
		if !model.InvalidatesOnResponse(
			model.Request{Method: mutate.Step.Method},
			model.Response{Status: mutate.Status}) {
			continue
		}
		marker := mutate.ReqHeaders["X-Cacheproof-Version"]
		if marker == "" {
			marker = strings.TrimSpace(mutate.Step.Body)
		}
		// Find the GET before the mutation (what the cache holds) and
		// the first GET after it (what a user now sees).
		var pre, post *TraceEntry
		for i := 0; i < m; i++ {
			if trace[i].Step.Method == "GET" && trace[i].Status == 200 &&
				normalizedPath(trace[i].Step) == normalizedPath(mutate.Step) {
				pre = &trace[i]
			}
		}
		for i := m + 1; i < len(trace); i++ {
			if trace[i].Step.Method == "GET" && trace[i].Status == 200 &&
				trace[i].Step.Kind != "truth" &&
				normalizedPath(trace[i].Step) == normalizedPath(mutate.Step) {
				post = &trace[i]
				break
			}
		}
		if pre == nil || post == nil || marker == "" {
			continue
		}
		if strings.Contains(pre.Body, marker) {
			continue // resource already had the new version; inconclusive
		}
		if post.Body == pre.Body && !strings.Contains(post.Body, marker) {
			add(Violation{
				Invariant: InvInvalidation,
				Severity:  "major",
				Detail:    fmt.Sprintf("GET after successful %s still returned the pre-mutation body; the cached response was not invalidated", mutate.Step.Method),
				Steps:     []int{pre.Index, m, post.Index},
				Evidence: map[string]string{
					"expected_marker": marker,
					"post_body":       snippet(post.Body),
				},
			})
		}
	}
}

// evaluateStale judges staleness by the cache's own Age header, which
// makes the check timing-tolerant: no wall-clock guessing about CDN
// propagation, only "you said this response is N seconds old, and your
// own directives forbade serving it that old".
func evaluateStale(trace []TraceEntry, add func(Violation)) {
	for i, e := range trace {
		if e.Status != 200 || e.Skipped != "" {
			continue
		}
		ageHeader := e.Headers.Get("Age")
		if ageHeader == "" {
			continue
		}
		age, err := strconv.ParseInt(strings.TrimSpace(ageHeader), 10, 64)
		if err != nil {
			continue
		}
		resp := model.Response{Status: e.Status, Headers: e.Headers}
		lifetime, known := model.FreshnessLifetime(resp, true)
		if !known || age <= lifetime {
			continue
		}
		dir := resp.Directives()
		switch {
		case dir.MustRevalidate || dir.ProxyRevalidate || dir.SMaxAge != nil:
			add(Violation{
				Invariant: InvStaleMustRevalidate,
				Severity:  "major",
				Detail:    fmt.Sprintf("response served with Age %ds beyond its %ds freshness lifetime despite must-revalidate semantics", age, lifetime),
				Steps:     []int{i},
				Evidence:  map[string]string{"age": ageHeader, "cache_control": e.Headers.Get("Cache-Control")},
			})
		case dir.StaleWhileRevalidate != nil && age > lifetime+*dir.StaleWhileRevalidate:
			add(Violation{
				Invariant: InvStaleBeyondSWR,
				Severity:  "major",
				Detail:    fmt.Sprintf("response served with Age %ds, beyond max-age %ds + stale-while-revalidate %ds", age, lifetime, *dir.StaleWhileRevalidate),
				Steps:     []int{i},
				Evidence:  map[string]string{"age": ageHeader, "cache_control": e.Headers.Get("Cache-Control")},
			})
		}
	}
}

// Coverage reports which invariants the trace actually exercised, so a
// pass is never silently vacuous: if the target never returns an ETag,
// etag-validation shows as not covered rather than passed.
func Coverage(trace []TraceEntry) (map[string]bool, []string) {
	cov := map[string]bool{}
	for name := range Invariants {
		cov[name] = false
	}
	var notes []string
	for _, e := range trace {
		if e.Skipped != "" {
			notes = append(notes, fmt.Sprintf("step %d (%s) skipped: %s", e.Index, e.Step.Kind, e.Skipped))
			continue
		}
		dir := model.ParseCacheControl(e.Headers.Values("Cache-Control")...)
		if dir.Private || dir.NoStore {
			cov[InvPrivateNoStore] = true
		}
		if e.ReqHeaders["Authorization"] != "" {
			cov[InvAuthorized] = true
			cov[InvCrossIdentity] = true
		}
		if fields, _ := model.VaryFields(e.Headers); len(fields) > 0 {
			cov[InvVary] = true
		}
		if e.Headers.Get("Set-Cookie") != "" {
			cov[InvSetCookie] = true
		}
		if e.Step.ETagFrom != nil {
			cov[InvETagValidation] = true
		}
		if strings.Contains(e.ReqHeaders["If-None-Match"], "cacheproof-fake") {
			cov[InvETagFalse304] = true
		}
		if model.IsUnsafeMethod(e.Step.Method) {
			cov[InvInvalidation] = true
		}
		if e.Headers.Get("Age") != "" {
			cov[InvStaleMustRevalidate] = true
			cov[InvStaleBeyondSWR] = true
		}
	}
	return cov, notes
}

func snippet(body string) string {
	body = strings.TrimSpace(body)
	if len(body) > 200 {
		return body[:200] + "..."
	}
	return body
}

// CurlLines renders steps as a shell-runnable reproduction. {run} is
// rendered as $CACHEPROOF_RUN so each replay uses a fresh cache key;
// reusing an old run ID against a polluted cache can mask or fake a
// result.
func CurlLines(baseURL string, steps []Step) []string {
	lines := []string{
		"export CACHEPROOF_RUN=$(date +%s%N)",
		"# target: " + baseURL,
	}
	r := &Runner{BaseURL: baseURL, RunID: "$CACHEPROOF_RUN"}
	for i, step := range steps {
		target, err := r.URLFor(step)
		if err != nil {
			target = baseURL + step.Path
		}
		parts := []string{"curl -sS -i", "-X " + step.Method}
		if c := Canary(step.Identity); c != "" {
			parts = append(parts, fmt.Sprintf("-H 'Authorization: Bearer %s'", c))
			parts = append(parts, fmt.Sprintf("-H 'X-Cacheproof-Canary: %s'", c))
		}
		keys := make([]string, 0, len(step.Headers))
		for k := range step.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("-H '%s: %s'", k, r.subst(step.Headers[k])))
		}
		if step.ETagFrom != nil {
			parts = append(parts, fmt.Sprintf("-H 'If-None-Match: <ETag from step %d response>'", *step.ETagFrom+1))
		}
		if step.Body != "" {
			parts = append(parts, fmt.Sprintf("--data '%s'", r.subst(step.Body)))
		}
		parts = append(parts, fmt.Sprintf("'%s'", target))
		lines = append(lines, fmt.Sprintf("# step %d: %s as %s", i+1, step.Kind, step.Identity))
		lines = append(lines, strings.Join(parts, " "))
	}
	return lines
}
