// Package origin provides small built-in test servers: a shared cache
// in front of an origin, in one correct mode and several deliberately
// broken modes. They exist so cacheproof can be verified locally and in
// CI without a real CDN, and so users can see exactly what a detected
// leak looks like before pointing the tool at staging.
//
// The origin honours a cp_profile query parameter that selects the kind
// of response to produce (private, nostore, auth, cookie, vary, etag,
// versioned, public). A real target ignores that parameter and returns
// whatever it returns; the probe evaluator judges only actual response
// headers and bodies, never the requested profile.
//
// The cache layer dogfoods internal/model: in correct mode it stores and
// reuses responses exactly as the RFC 9111 model permits. Each broken
// mode disables one rule, which is what makes the corresponding
// invariant fire.
package origin

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bloby22/cacheproof/internal/model"
)

// Mode selects cache behaviour.
type Mode string

const (
	ModeCorrect      Mode = "correct"
	ModeLeakyPrivate Mode = "leaky-private" // stores/serves private, no-store, authorized, Set-Cookie responses to anyone
	ModeLeakyVary    Mode = "leaky-vary"    // cache key ignores Vary
	ModeBadETag      Mode = "bad-etag"      // ignores If-None-Match
	ModeNoInvalidate Mode = "no-invalidate" // unsafe methods do not invalidate the cached GET
)

// Modes lists all valid modes, for CLI validation and help text.
var Modes = []Mode{ModeCorrect, ModeLeakyPrivate, ModeLeakyVary, ModeBadETag, ModeNoInvalidate}

// ParseMode validates a mode name.
func ParseMode(s string) (Mode, error) {
	for _, m := range Modes {
		if Mode(s) == m {
			return m, nil
		}
	}
	return "", fmt.Errorf("unknown mode %q (valid: correct, leaky-private, leaky-vary, bad-etag, no-invalidate)", s)
}

type cacheEntry struct {
	status   int
	headers  http.Header
	body     string
	reqHeads http.Header // request headers the response was stored under (for Vary)
	storedAt time.Time
}

// Server is a cache-plus-origin pair. It is safe for concurrent use.
type Server struct {
	Mode Mode

	mu       sync.Mutex
	cache    map[string]*cacheEntry // key: path?query
	versions map[string]string      // key: path?query -> current version marker
}

// New returns a Server in the given mode.
func New(mode Mode) *Server {
	return &Server{
		Mode:     mode,
		cache:    map[string]*cacheEntry{},
		versions: map[string]string{},
	}
}

// Handler returns the HTTP handler for the server.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func cacheKey(r *http.Request) string {
	return r.URL.Path + "?" + r.URL.RawQuery
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := cacheKey(r)

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.handleUnsafe(w, r, key)
		return
	}

	// Cache lookup. A request no-cache directive forces revalidation;
	// this simple cache treats that as a miss (fetch fresh from origin),
	// which is always a legal response to no-cache.
	reqDir := model.ParseCacheControl(r.Header.Values("Cache-Control")...)
	if entry, ok := s.cache[key]; ok && !reqDir.NoCache {
		if s.modeIgnoresVary() || s.varyMatches(entry, r) {
			s.serveEntry(w, r, entry)
			return
		}
	}

	status, headers, body := s.originResponse(r, key)

	// Conditional request handling at the origin (RFC 9110 13.1.2).
	if inm := r.Header.Get("If-None-Match"); inm != "" && s.Mode != ModeBadETag {
		if model.IfNoneMatch(inm, headers.Get("ETag"), r.Method) {
			for k, vs := range headers {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("X-Cacheproof-Cache", "miss")
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	if s.shouldStore(r, status, headers) {
		s.cache[key] = &cacheEntry{
			status:   status,
			headers:  headers.Clone(),
			body:     body,
			reqHeads: r.Header.Clone(),
			storedAt: time.Now(),
		}
	}
	for k, vs := range headers {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Cacheproof-Cache", "miss")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

func (s *Server) serveEntry(w http.ResponseWriter, r *http.Request, entry *cacheEntry) {
	// A validating request against a stored response: if the client's
	// ETag still matches, answer 304 without a body.
	if inm := r.Header.Get("If-None-Match"); inm != "" && s.Mode != ModeBadETag {
		if model.IfNoneMatch(inm, entry.headers.Get("ETag"), r.Method) {
			for k, vs := range entry.headers {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("X-Cacheproof-Cache", "hit")
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	for k, vs := range entry.headers {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	age := int64(time.Since(entry.storedAt).Seconds())
	w.Header().Set("Age", strconv.FormatInt(age, 10))
	w.Header().Set("X-Cacheproof-Cache", "hit")
	w.WriteHeader(entry.status)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(entry.body))
	}
}

func (s *Server) handleUnsafe(w http.ResponseWriter, r *http.Request, key string) {
	// The origin applies the mutation: the resource version changes.
	if v := r.Header.Get("X-Cacheproof-Version"); v != "" {
		s.versions[key] = v
	}
	// RFC 9111 section 4.4: a non-error response to an unsafe method
	// invalidates stored responses for the target URI.
	if s.Mode != ModeNoInvalidate {
		delete(s.cache, key)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Cacheproof-Cache", "bypass")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("mutated version=" + s.versions[key] + "\n"))
}

func (s *Server) modeIgnoresVary() bool { return s.Mode == ModeLeakyVary }

func (s *Server) varyMatches(entry *cacheEntry, r *http.Request) bool {
	ok, _ := model.VaryMatch(
		model.Request{Method: "GET", Headers: entry.reqHeads},
		model.Request{Method: "GET", Headers: r.Header},
		model.Response{Status: entry.status, Headers: entry.headers},
	)
	return ok
}

// shouldStore applies the RFC 9111 model, plus the Set-Cookie policy,
// unless the mode deliberately breaks those rules.
func (s *Server) shouldStore(r *http.Request, status int, headers http.Header) bool {
	if s.Mode == ModeLeakyPrivate {
		// The bug: cache everything GET-shaped, private or not,
		// authorized or not, cookies and all.
		return status == http.StatusOK
	}
	decision := model.Storeable(
		model.Request{Method: r.Method, Headers: r.Header},
		model.Response{Status: status, Headers: headers},
		true, // shared cache
	)
	if !decision.Allowed {
		return false
	}
	if headers.Get("Set-Cookie") != "" {
		return false // policy: never store Set-Cookie in a shared cache
	}
	return true
}

// originResponse fabricates the origin's response for a profile. The
// body always names the principal it belongs to (identity canary and/or
// tenant), which is what makes a cross-identity serve provable.
func (s *Server) originResponse(r *http.Request, key string) (int, http.Header, string) {
	profile := r.URL.Query().Get("cp_profile")
	identity := identityOf(r)
	tenant := r.Header.Get("X-Cacheproof-Tenant")
	version := s.versions[key]
	if version == "" {
		version = "v1"
	}

	headers := http.Header{}
	headers.Set("Content-Type", "text/plain; charset=utf-8")
	headers.Set("Date", time.Now().UTC().Format(http.TimeFormat))

	body := fmt.Sprintf("profile=%s identity=%s tenant=%s version=%s\n", profile, identity, tenant, version)

	switch profile {
	case "private":
		headers.Set("Cache-Control", "private, max-age=60")
	case "nostore":
		headers.Set("Cache-Control", "no-store")
	case "auth":
		// Personalised, cacheable-looking, but no public/s-maxage:
		// a shared cache must not store it (section 3.5).
		headers.Set("Cache-Control", "max-age=60")
	case "cookie":
		headers.Set("Cache-Control", "public, max-age=60")
		headers.Set("Set-Cookie", "session="+identity+"; Path=/; HttpOnly")
	case "vary":
		headers.Set("Cache-Control", "public, max-age=60")
		headers.Set("Vary", "X-Cacheproof-Tenant")
	case "etag":
		headers.Set("Cache-Control", "public, max-age=60")
		headers.Set("ETag", etagFor(body))
	case "versioned":
		headers.Set("Cache-Control", "public, max-age=60")
		headers.Set("ETag", etagFor(body))
	case "swr":
		headers.Set("Cache-Control", "public, max-age=60, stale-while-revalidate=30")
	default: // "public" and anything unknown
		headers.Set("Cache-Control", "public, max-age=60")
	}
	return http.StatusOK, headers, body
}

// identityOf extracts the canary identity from Authorization, falling
// back to the explicit canary header, else "anon".
func identityOf(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer canary-") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	if c := r.Header.Get("X-Cacheproof-Canary"); c != "" {
		return c
	}
	return "anon"
}

func etagFor(body string) string {
	sum := sha256.Sum256([]byte(body))
	return `"` + hex.EncodeToString(sum[:8]) + `"`
}
