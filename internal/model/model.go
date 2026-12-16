// Package model is a pure, side-effect-free model of the HTTP caching
// rules in RFC 9111 (HTTP Caching) plus the conditional-request rules in
// RFC 9110 section 13 that a cache relies on for validation.
//
// The model deliberately distinguishes three kinds of rule, because a
// tester that confuses them produces false alarms:
//
//   - MUST NOT store / MUST NOT serve: hard rules. Breaking one is a
//     correctness or privacy bug (for example serving a "private"
//     response from a shared cache to a different user).
//   - MAY store / MAY serve: permissions. A cache that declines to cache
//     a cacheable response is not broken, so cacheproof never reports a
//     violation for a cache simply not caching.
//   - Policy stricter than the RFC: for example, many shared caches
//     refuse to store responses carrying Set-Cookie even though RFC 9111
//     does not forbid it outright. cacheproof checks this as its own
//     invariant and labels it as policy, not as an RFC MUST.
//
// Section references below are to RFC 9111 unless stated otherwise.
package model

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Directives is a parsed Cache-Control header field (section 5.2).
// Pointer fields distinguish "directive absent" from "directive = 0",
// which matters: max-age=0 means immediately stale, while an absent
// max-age falls back to Expires or heuristic freshness.
type Directives struct {
	// Request and response directives.
	NoStore     bool // sections 5.2.1.5 / 5.2.2: store nothing at all
	NoCache     bool // store, but validate before every reuse
	NoTransform bool
	MaxAge      *int64 // seconds

	// Request-only directives (section 5.2.1).
	MaxStale     *int64 // client accepts staleness up to N seconds; -1 = any
	MinFresh     *int64
	OnlyIfCached bool

	// Response-only directives (section 5.2.2).
	SMaxAge              *int64 // like max-age, shared caches only; implies proxy-revalidate
	Private              bool
	PrivateFields        []string // private="field, ..." form
	Public               bool
	MustRevalidate       bool
	ProxyRevalidate      bool
	MustUnderstand       bool
	Immutable            bool
	StaleWhileRevalidate *int64 // RFC 5861
	StaleIfError         *int64 // RFC 5861

	// Extensions keeps unrecognised directives verbatim. Caches MUST
	// ignore extensions they do not understand (section 5.2), so the
	// model records them but never acts on them.
	Extensions map[string]string
}

// ParseCacheControl parses one or more Cache-Control header values.
// Directive names are case-insensitive; values may be quoted strings.
func ParseCacheControl(values ...string) Directives {
	d := Directives{Extensions: map[string]string{}}
	for _, v := range values {
		for _, part := range splitDirectives(v) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value, hasValue := strings.Cut(part, "=")
			name = strings.ToLower(strings.TrimSpace(name))
			value = strings.TrimSpace(value)
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				if unq, err := strconv.Unquote(value); err == nil {
					value = unq
				} else {
					value = strings.Trim(value, `"`)
				}
			}
			seconds := func() *int64 {
				if !hasValue {
					return nil
				}
				n, err := strconv.ParseInt(value, 10, 64)
				if err != nil || n < 0 {
					// A malformed delta-seconds makes the directive
					// invalid; caches ignore it rather than guess.
					return nil
				}
				return &n
			}
			switch name {
			case "no-store":
				d.NoStore = true
			case "no-cache":
				d.NoCache = true
			case "no-transform":
				d.NoTransform = true
			case "max-age":
				d.MaxAge = seconds()
			case "max-stale":
				if hasValue {
					d.MaxStale = seconds()
				} else {
					anyStale := int64(-1)
					d.MaxStale = &anyStale
				}
			case "min-fresh":
				d.MinFresh = seconds()
			case "only-if-cached":
				d.OnlyIfCached = true
			case "s-maxage":
				d.SMaxAge = seconds()
			case "private":
				d.Private = true
				if hasValue && value != "" {
					for _, f := range strings.Split(value, ",") {
						if f = strings.TrimSpace(f); f != "" {
							d.PrivateFields = append(d.PrivateFields, http.CanonicalHeaderKey(f))
						}
					}
				}
			case "public":
				d.Public = true
			case "must-revalidate":
				d.MustRevalidate = true
			case "proxy-revalidate":
				d.ProxyRevalidate = true
			case "must-understand":
				d.MustUnderstand = true
			case "immutable":
				d.Immutable = true
			case "stale-while-revalidate":
				d.StaleWhileRevalidate = seconds()
			case "stale-if-error":
				d.StaleIfError = seconds()
			default:
				d.Extensions[name] = value
			}
		}
	}
	return d
}

// splitDirectives splits on commas that are not inside a quoted string,
// so private="Set-Cookie, X-Foo" stays one directive.
func splitDirectives(v string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '"' && (i == 0 || v[i-1] != '\\'):
			inQuote = !inQuote
			cur.WriteByte(c)
		case c == ',' && !inQuote:
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

// Request is the part of an HTTP request the cache model cares about.
type Request struct {
	Method  string
	URI     string
	Headers http.Header
}

// Response is the part of an HTTP response the cache model cares about.
type Response struct {
	Status  int
	Headers http.Header
}

func (r Request) Directives() Directives {
	return ParseCacheControl(r.Headers.Values("Cache-Control")...)
}

func (r Response) Directives() Directives {
	return ParseCacheControl(r.Headers.Values("Cache-Control")...)
}

// CacheableByDefault reports whether the status code is cacheable by
// default (section 3, referencing the status code registry): a cache may
// store such a response even without explicit freshness information.
func CacheableByDefault(status int) bool {
	switch status {
	case 200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501:
		return true
	}
	return false
}

// understoodMethods are the methods this model understands well enough to
// apply section 3 to. A cache MUST NOT store a response to a request
// whose method it does not understand.
var understoodMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"DELETE": true, "PATCH": true, "OPTIONS": true,
}

// Decision is the outcome of a model question, with human-readable
// reasons citing the rule that produced it. Reasons matter for a tester:
// a violation report should say which rule was broken, not just "bad".
type Decision struct {
	Allowed bool
	Reasons []string
}

// Storeable decides whether a cache may store the response to req,
// implementing section 3 ("Storing Responses in Caches") and section 3.5
// ("Storing Responses to Authenticated Requests").
//
// shared=true models a shared cache (CDN edge, reverse proxy);
// shared=false models a private cache (one user's browser).
func Storeable(req Request, resp Response, shared bool) Decision {
	reqDir := req.Directives()
	respDir := resp.Directives()
	var reasons []string
	deny := func(reason string) Decision {
		return Decision{Allowed: false, Reasons: append(reasons, reason)}
	}

	if !understoodMethods[strings.ToUpper(req.Method)] {
		return deny("request method not understood: a cache MUST NOT store the response (RFC 9111 section 3)")
	}
	// Only GET and HEAD responses are stored for later reuse in practice;
	// other methods are handled by invalidation (section 4.4), not storage.
	if m := strings.ToUpper(req.Method); m != "GET" && m != "HEAD" {
		return deny("only GET/HEAD responses are stored for reuse; unsafe methods invalidate instead (RFC 9111 sections 3 and 4.4)")
	}
	if reqDir.NoStore {
		return deny("request Cache-Control: no-store forbids storing any part of the request or response (RFC 9111 section 5.2.1.5)")
	}
	if respDir.NoStore {
		return deny("response Cache-Control: no-store forbids storing any part of the response (RFC 9111 section 5.2.2)")
	}
	if shared && respDir.Private && len(respDir.PrivateFields) == 0 {
		return deny("response Cache-Control: private forbids storage in a shared cache (RFC 9111 section 5.2.2)")
	}
	if shared && respDir.Private && len(respDir.PrivateFields) > 0 {
		reasons = append(reasons, "private with field names: a shared cache may store the response only after removing the named fields (RFC 9111 section 5.2.2)")
	}
	if req.Headers.Get("Authorization") != "" {
		// Section 3.5: a shared cache MUST NOT store a response to a
		// request with Authorization unless the response explicitly
		// permits it via must-revalidate, public, or s-maxage.
		if shared && !respDir.Public && respDir.SMaxAge == nil && !respDir.MustRevalidate {
			return deny("request carries Authorization and response has none of public, s-maxage, must-revalidate: a shared cache MUST NOT store it (RFC 9111 section 3.5)")
		}
		reasons = append(reasons, "request carries Authorization; storage permitted only because the response explicitly allows shared caching (RFC 9111 section 3.5)")
	}
	// Section 3: the response must contain at least one piece of explicit
	// cacheability/freshness information, or have a status that is
	// cacheable by default. Otherwise there is nothing to base reuse on.
	explicit := respDir.Public || respDir.MaxAge != nil ||
		(shared && respDir.SMaxAge != nil) ||
		(!shared && respDir.Private) ||
		resp.Headers.Get("Expires") != ""
	if !explicit && !CacheableByDefault(resp.Status) {
		return deny("no explicit freshness information and status is not cacheable by default (RFC 9111 section 3)")
	}
	if resp.Headers.Get("Set-Cookie") != "" {
		// Not an RFC MUST: RFC 9111 permits storing such a response, but
		// section 7 (Security Considerations) warns that Set-Cookie in a
		// shared cache can leak one user's session to another. Most
		// shared caches refuse. The model allows storage but flags it;
		// cacheproof's probe checks sharing as a policy invariant.
		reasons = append(reasons, "response carries Set-Cookie: storage is permitted by RFC 9111 but sharing it from a shared cache risks leaking a session (section 7); most shared caches refuse")
	}
	reasons = append(reasons, "response may be stored (RFC 9111 section 3); note a cache MAY still choose not to store it")
	return Decision{Allowed: true, Reasons: reasons}
}

// FreshnessLifetime computes how long a stored response stays fresh, in
// seconds, following section 4.2.1. The second return value reports
// whether any lifetime could be determined at all.
//
// Precedence: s-maxage (shared caches) > max-age > Expires minus Date >
// heuristic freshness (section 4.2.3: 10% of the time since
// Last-Modified, only for statuses cacheable by default).
func FreshnessLifetime(resp Response, shared bool) (int64, bool) {
	dir := resp.Directives()
	if shared && dir.SMaxAge != nil {
		return *dir.SMaxAge, true
	}
	if dir.MaxAge != nil {
		return *dir.MaxAge, true
	}
	date, dateErr := http.ParseTime(resp.Headers.Get("Date"))
	if expires := resp.Headers.Get("Expires"); expires != "" {
		exp, err := http.ParseTime(expires)
		if err != nil {
			// An invalid Expires date (including "0") means the response
			// is already stale (section 5.3).
			return 0, true
		}
		if dateErr != nil {
			return 0, true
		}
		if secs := int64(exp.Sub(date).Seconds()); secs > 0 {
			return secs, true
		}
		return 0, true
	}
	if CacheableByDefault(resp.Status) {
		if lm, err := http.ParseTime(resp.Headers.Get("Last-Modified")); err == nil && dateErr == nil {
			if since := date.Sub(lm); since > 0 {
				return int64(since.Seconds()) / 10, true
			}
		}
	}
	return 0, false
}

// Age computes the current age of a stored response in seconds using the
// algorithm in section 4.2.2, which corrects for clock skew between the
// origin and the cache using the Date and Age header fields.
func Age(resp Response, requestTime, responseTime, now time.Time) int64 {
	dateValue, err := http.ParseTime(resp.Headers.Get("Date"))
	if err != nil {
		dateValue = responseTime
	}
	apparentAge := int64(responseTime.Sub(dateValue).Seconds())
	if apparentAge < 0 {
		apparentAge = 0
	}
	ageValue := int64(0)
	if v := resp.Headers.Get("Age"); v != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			ageValue = n
		}
	}
	responseDelay := int64(responseTime.Sub(requestTime).Seconds())
	if responseDelay < 0 {
		responseDelay = 0
	}
	correctedAgeValue := ageValue + responseDelay
	correctedInitialAge := apparentAge
	if correctedAgeValue > correctedInitialAge {
		correctedInitialAge = correctedAgeValue
	}
	residentTime := int64(now.Sub(responseTime).Seconds())
	if residentTime < 0 {
		residentTime = 0
	}
	return correctedInitialAge + residentTime
}

// ServeAction is what a cache may do with a stored response.
type ServeAction int

const (
	// ServeFresh: response is fresh; serve without contacting origin.
	ServeFresh ServeAction = iota
	// ServeStaleWhileRevalidate: stale, but inside the
	// stale-while-revalidate window (RFC 5861); serve and revalidate
	// in the background.
	ServeStaleWhileRevalidate
	// ValidateFirst: must revalidate with the origin before serving
	// (stale, no-cache, or must-revalidate). A successful validation
	// (304) makes the stored response usable again.
	ValidateFirst
	// DoNotServe: request directives (e.g. only-if-cached with nothing
	// usable, or max-age exceeded) forbid serving the stored response.
	DoNotServe
)

func (a ServeAction) String() string {
	switch a {
	case ServeFresh:
		return "serve-fresh"
	case ServeStaleWhileRevalidate:
		return "serve-stale-while-revalidate"
	case ValidateFirst:
		return "validate-first"
	case DoNotServe:
		return "do-not-serve"
	}
	return "unknown"
}

// ServeDecision decides what a cache may do with a stored response of the
// given age, implementing section 4.2 (freshness), section 4.3.4/4.3.5
// (handling and serving stale responses), the request directives of
// section 5.2.1, and RFC 5861 stale-while-revalidate.
func ServeDecision(req Request, resp Response, shared bool, ageSeconds int64) (ServeAction, []string) {
	reqDir := req.Directives()
	respDir := resp.Directives()
	lifetime, known := FreshnessLifetime(resp, shared)
	if !known {
		lifetime = 0
	}
	fresh := lifetime > ageSeconds

	if reqDir.NoCache || respDir.NoCache {
		// Request no-cache (5.2.1.4) and response no-cache (5.2.2) both
		// mean: stored, but validate before every reuse. This applies
		// even to a fresh response.
		return ValidateFirst, []string{"no-cache requires successful validation before reuse, even when fresh (RFC 9111 section 5.2)"}
	}
	if reqDir.MaxAge != nil && ageSeconds > *reqDir.MaxAge {
		// Client refuses responses older than max-age (section 5.2.1.1).
		if reqDir.OnlyIfCached {
			return DoNotServe, []string{"stored response is older than the request max-age and only-if-cached forbids contacting the origin (RFC 9111 section 5.2.1)"}
		}
		return ValidateFirst, []string{"stored response is older than the request max-age (RFC 9111 section 5.2.1.1)"}
	}
	if fresh {
		if reqDir.MinFresh != nil && lifetime-ageSeconds < *reqDir.MinFresh {
			return ValidateFirst, []string{"response will go stale sooner than the request min-fresh allows (RFC 9111 section 5.2.1.3)"}
		}
		return ServeFresh, []string{"freshness lifetime exceeds current age (RFC 9111 section 4.2)"}
	}

	// Stale from here on.
	staleness := ageSeconds - lifetime
	mustRevalidate := respDir.MustRevalidate ||
		(shared && (respDir.ProxyRevalidate || respDir.SMaxAge != nil))
	if mustRevalidate {
		// Section 4.3.5: must-revalidate (and proxy-revalidate /
		// s-maxage for shared caches) forbids serving stale, including
		// inside a stale-while-revalidate window.
		return ValidateFirst, []string{"stale response with must-revalidate/proxy-revalidate/s-maxage must not be served without successful validation (RFC 9111 sections 4.3.5 and 5.2.2)"}
	}
	if respDir.StaleWhileRevalidate != nil && staleness <= *respDir.StaleWhileRevalidate {
		return ServeStaleWhileRevalidate, []string{"stale but inside the stale-while-revalidate window (RFC 5861 section 3)"}
	}
	if reqDir.MaxStale != nil && (*reqDir.MaxStale < 0 || staleness <= *reqDir.MaxStale) {
		return ServeStaleWhileRevalidate, []string{"client explicitly accepts this much staleness via max-stale (RFC 9111 section 5.2.1.2)"}
	}
	if reqDir.OnlyIfCached {
		return DoNotServe, []string{"stored response is stale and only-if-cached forbids contacting the origin; respond 504 (RFC 9111 section 5.2.1.7)"}
	}
	return ValidateFirst, []string{"stale response must be validated before serving (RFC 9111 section 4.3)"}
}

// VaryFields parses a Vary header field (RFC 9110 section 12.5.5,
// used by RFC 9111 section 4.1). star is true for "Vary: *".
func VaryFields(h http.Header) (fields []string, star bool) {
	for _, v := range h.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			f = strings.TrimSpace(f)
			if f == "*" {
				star = true
			} else if f != "" {
				fields = append(fields, http.CanonicalHeaderKey(f))
			}
		}
	}
	return fields, star
}

// VaryMatch decides whether a stored response selected by Vary may be
// reused for a new request: every field named in Vary must have the same
// value in the stored request and the new request (section 4.1).
// "Vary: *" never matches; such a response must always be validated.
func VaryMatch(storedReq, newReq Request, storedResp Response) (bool, []string) {
	fields, star := VaryFields(storedResp.Headers)
	if star {
		return false, []string{"Vary: * means the stored response must never be reused without validation (RFC 9111 section 4.1)"}
	}
	for _, f := range fields {
		if headerValue(storedReq.Headers, f) != headerValue(newReq.Headers, f) {
			return false, []string{"Vary field " + f + " differs between the stored request and the new request (RFC 9111 section 4.1)"}
		}
	}
	return true, []string{"all Vary fields match (RFC 9111 section 4.1)"}
}

// headerValue normalises a header field for comparison: absent and empty
// are equivalent for Vary purposes, and surrounding whitespace and
// repeated fields are joined per RFC 9110 field-line combining.
func headerValue(h http.Header, name string) string {
	vals := h.Values(name)
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ", ")
}

// ETag is a parsed entity tag (RFC 9110 section 8.8.3).
type ETag struct {
	Weak   bool
	Opaque string // including the surrounding quotes, as sent
}

// ParseETag parses a single entity tag value such as `"abc"` or `W/"abc"`.
func ParseETag(v string) (ETag, bool) {
	v = strings.TrimSpace(v)
	var e ETag
	if strings.HasPrefix(v, "W/") {
		e.Weak = true
		v = strings.TrimSpace(v[2:])
	}
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return ETag{}, false
	}
	e.Opaque = v
	return e, true
}

// WeakEqual is the weak comparison function (RFC 9110 section 8.8.3.2):
// opaque tags equal, weakness ignored. Used by If-None-Match.
func WeakEqual(a, b ETag) bool { return a.Opaque == b.Opaque }

// StrongEqual is the strong comparison function: both tags strong and
// opaque tags equal. Used by If-Match and range requests.
func StrongEqual(a, b ETag) bool { return !a.Weak && !b.Weak && a.Opaque == b.Opaque }

// IfNoneMatch evaluates an If-None-Match header field against the current
// ETag of the selected representation (RFC 9110 section 13.1.2).
//
// It returns matched=true when the precondition matches, meaning: for
// GET/HEAD the server responds 304 Not Modified with no body; for other
// methods it responds 412 Precondition Failed. "*" matches any current
// representation.
func IfNoneMatch(headerValue, currentETag, method string) (matched bool) {
	current, hasCurrent := ParseETag(currentETag)
	for _, part := range splitDirectives(headerValue) {
		part = strings.TrimSpace(part)
		if part == "*" {
			return hasCurrent
		}
		if tag, ok := ParseETag(part); ok && hasCurrent && WeakEqual(tag, current) {
			return true
		}
	}
	return false
}

// ExpectedStatusForIfNoneMatch returns the status a correct server or
// cache returns for a request carrying If-None-Match, or 0 when the
// precondition does not match and the request proceeds normally.
func ExpectedStatusForIfNoneMatch(headerValue, currentETag, method string) int {
	if !IfNoneMatch(headerValue, currentETag, method) {
		return 0
	}
	if m := strings.ToUpper(method); m == "GET" || m == "HEAD" {
		return 304
	}
	return 412
}

// IsUnsafeMethod reports whether the method is unsafe (RFC 9110 section
// 9.2.1): not read-only, so a successful response invalidates caches.
func IsUnsafeMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS", "TRACE":
		return false
	}
	return true
}

// InvalidatesOnResponse decides whether receiving resp to req obliges a
// cache to invalidate stored responses for the target URI (section 4.4):
// a non-error (2xx or 3xx) response to an unsafe method. Location and
// Content-Location URIs on the same origin are invalidated too; the
// caller compares origins because the model does not parse URIs.
func InvalidatesOnResponse(req Request, resp Response) bool {
	if !IsUnsafeMethod(req.Method) {
		return false
	}
	return resp.Status >= 200 && resp.Status < 400
}
