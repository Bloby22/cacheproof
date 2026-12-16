package model

import (
	"net/http"
	"testing"
	"time"
)

func hdr(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

func TestParseCacheControl(t *testing.T) {
	d := ParseCacheControl(`private="Set-Cookie, X-Foo", max-age=60, stale-while-revalidate=30, x-custom=1`)
	if !d.Private || len(d.PrivateFields) != 2 || d.PrivateFields[0] != "Set-Cookie" {
		t.Fatalf("private fields not parsed: %+v", d)
	}
	if d.MaxAge == nil || *d.MaxAge != 60 {
		t.Fatalf("max-age: %+v", d.MaxAge)
	}
	if d.StaleWhileRevalidate == nil || *d.StaleWhileRevalidate != 30 {
		t.Fatalf("swr: %+v", d.StaleWhileRevalidate)
	}
	if d.Extensions["x-custom"] != "1" {
		t.Fatalf("extension lost: %+v", d.Extensions)
	}
	// max-age=0 is present-but-zero, distinct from absent.
	if z := ParseCacheControl("max-age=0"); z.MaxAge == nil || *z.MaxAge != 0 {
		t.Fatalf("max-age=0 must be a present zero: %+v", z.MaxAge)
	}
	if a := ParseCacheControl("public"); a.MaxAge != nil {
		t.Fatalf("absent max-age must be nil")
	}
	// Malformed delta-seconds is ignored, not guessed.
	if bad := ParseCacheControl("max-age=banana"); bad.MaxAge != nil {
		t.Fatalf("malformed max-age must be ignored")
	}
	if ms := ParseCacheControl("max-stale"); ms.MaxStale == nil || *ms.MaxStale != -1 {
		t.Fatalf("bare max-stale means any staleness")
	}
}

func TestStoreable(t *testing.T) {
	auth := hdr("Authorization", "Bearer canary-alice")
	tests := []struct {
		name   string
		req    Request
		resp   Response
		shared bool
		want   bool
	}{
		{"public max-age shared", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "public, max-age=60")}, true, true},
		{"private in shared cache", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "private, max-age=60")}, true, false},
		{"private in private cache", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "private, max-age=60")}, false, true},
		{"private with fields in shared cache", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", `private="Set-Cookie", max-age=60`)}, true, true},
		{"no-store response", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "no-store")}, false, false},
		{"no-store request", Request{"GET", "/a", hdr("Cache-Control", "no-store")}, Response{200, hdr("Cache-Control", "public, max-age=60")}, true, false},
		{"authorized, plain max-age, shared", Request{"GET", "/a", auth}, Response{200, hdr("Cache-Control", "max-age=60")}, true, false},
		{"authorized, public, shared", Request{"GET", "/a", auth}, Response{200, hdr("Cache-Control", "public, max-age=60")}, true, true},
		{"authorized, s-maxage, shared", Request{"GET", "/a", auth}, Response{200, hdr("Cache-Control", "s-maxage=60")}, true, true},
		{"authorized, must-revalidate, shared", Request{"GET", "/a", auth}, Response{200, hdr("Cache-Control", "must-revalidate, max-age=60")}, true, true},
		{"authorized, private cache", Request{"GET", "/a", auth}, Response{200, hdr("Cache-Control", "max-age=60")}, false, true},
		{"404 cacheable by default", Request{"GET", "/a", hdr()}, Response{404, hdr()}, true, true},
		{"500 without freshness info", Request{"GET", "/a", hdr()}, Response{500, hdr()}, true, false},
		{"500 with max-age", Request{"GET", "/a", hdr()}, Response{500, hdr("Cache-Control", "max-age=10")}, true, true},
		{"POST response not stored", Request{"POST", "/a", hdr()}, Response{200, hdr("Cache-Control", "public, max-age=60")}, true, false},
		{"unknown method", Request{"FROBNICATE", "/a", hdr()}, Response{200, hdr("Cache-Control", "public")}, true, false},
		{"set-cookie allowed by RFC but flagged", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "public, max-age=60", "Set-Cookie", "session=alice")}, true, true},
		{"no-cache response is storable", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "no-cache")}, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Storeable(tc.req, tc.resp, tc.shared)
			if got.Allowed != tc.want {
				t.Fatalf("Storeable = %v, want %v (reasons: %v)", got.Allowed, tc.want, got.Reasons)
			}
			if len(got.Reasons) == 0 {
				t.Fatalf("decision must carry a reason")
			}
		})
	}
}

func TestFreshnessLifetime(t *testing.T) {
	date := "Wed, 01 Jan 2025 00:00:00 GMT"
	tests := []struct {
		name   string
		resp   Response
		shared bool
		want   int64
		known  bool
	}{
		{"s-maxage beats max-age in shared cache", Response{200, hdr("Cache-Control", "max-age=10, s-maxage=99", "Date", date)}, true, 99, true},
		{"s-maxage ignored by private cache", Response{200, hdr("Cache-Control", "max-age=10, s-maxage=99", "Date", date)}, false, 10, true},
		{"max-age beats Expires", Response{200, hdr("Cache-Control", "max-age=10", "Date", date, "Expires", "Wed, 01 Jan 2025 01:00:00 GMT")}, true, 10, true},
		{"Expires minus Date", Response{200, hdr("Date", date, "Expires", "Wed, 01 Jan 2025 00:01:00 GMT")}, true, 60, true},
		{"invalid Expires means already stale", Response{200, hdr("Date", date, "Expires", "0")}, true, 0, true},
		{"heuristic 10 percent of Last-Modified age", Response{200, hdr("Date", date, "Last-Modified", "Tue, 31 Dec 2024 23:58:20 GMT")}, true, 10, true},
		{"no heuristic for non-default status", Response{500, hdr("Date", date, "Last-Modified", "Tue, 31 Dec 2024 23:58:20 GMT")}, true, 0, false},
		{"nothing known", Response{200, hdr("Date", date)}, true, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, known := FreshnessLifetime(tc.resp, tc.shared)
			if got != tc.want || known != tc.known {
				t.Fatalf("FreshnessLifetime = (%d, %v), want (%d, %v)", got, known, tc.want, tc.known)
			}
		})
	}
}

func TestAge(t *testing.T) {
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	// Origin clock 10s behind cache clock: apparent age dominates.
	resp := Response{200, hdr("Date", base.Add(-10*time.Second).Format(http.TimeFormat))}
	if got := Age(resp, base, base, base.Add(5*time.Second)); got != 15 {
		t.Fatalf("apparent age: got %d want 15", got)
	}
	// Upstream Age header plus response delay dominates apparent age.
	resp = Response{200, hdr("Date", base.Format(http.TimeFormat), "Age", "30")}
	if got := Age(resp, base, base.Add(2*time.Second), base.Add(2*time.Second)); got != 32 {
		t.Fatalf("corrected age: got %d want 32", got)
	}
	// Future Date (origin clock ahead) must not produce negative age.
	resp = Response{200, hdr("Date", base.Add(time.Hour).Format(http.TimeFormat))}
	if got := Age(resp, base, base, base); got != 0 {
		t.Fatalf("future Date: got %d want 0", got)
	}
}

func TestServeDecision(t *testing.T) {
	tests := []struct {
		name   string
		req    Request
		resp   Response
		shared bool
		age    int64
		want   ServeAction
	}{
		{"fresh", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 10, ServeFresh},
		{"stale plain", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 61, ValidateFirst},
		{"stale inside SWR window", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "max-age=60, stale-while-revalidate=30")}, true, 80, ServeStaleWhileRevalidate},
		{"stale beyond SWR window", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "max-age=60, stale-while-revalidate=30")}, true, 91, ValidateFirst},
		{"must-revalidate overrides SWR", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "max-age=60, must-revalidate, stale-while-revalidate=30")}, true, 80, ValidateFirst},
		{"s-maxage implies proxy-revalidate when stale", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "s-maxage=60, stale-while-revalidate=30")}, true, 80, ValidateFirst},
		{"response no-cache validates even when fresh", Request{"GET", "/a", hdr()}, Response{200, hdr("Cache-Control", "no-cache, max-age=60")}, true, 1, ValidateFirst},
		{"request no-cache validates even when fresh", Request{"GET", "/a", hdr("Cache-Control", "no-cache")}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 1, ValidateFirst},
		{"request max-age exceeded", Request{"GET", "/a", hdr("Cache-Control", "max-age=5")}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 10, ValidateFirst},
		{"request max-stale accepts staleness", Request{"GET", "/a", hdr("Cache-Control", "max-stale=30")}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 80, ServeStaleWhileRevalidate},
		{"only-if-cached with stale response", Request{"GET", "/a", hdr("Cache-Control", "only-if-cached")}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 80, DoNotServe},
		{"min-fresh not met", Request{"GET", "/a", hdr("Cache-Control", "min-fresh=55")}, Response{200, hdr("Cache-Control", "max-age=60")}, true, 10, ValidateFirst},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reasons := ServeDecision(tc.req, tc.resp, tc.shared, tc.age)
			if got != tc.want {
				t.Fatalf("ServeDecision = %v, want %v (%v)", got, tc.want, reasons)
			}
		})
	}
}

func TestVaryMatch(t *testing.T) {
	resp := Response{200, hdr("Vary", "Accept-Language, X-Tenant", "Cache-Control", "public, max-age=60")}
	stored := Request{"GET", "/a", hdr("Accept-Language", "en", "X-Tenant", "acme")}
	same := Request{"GET", "/a", hdr("Accept-Language", "en", "X-Tenant", "acme")}
	diffTenant := Request{"GET", "/a", hdr("Accept-Language", "en", "X-Tenant", "globex")}
	missing := Request{"GET", "/a", hdr("Accept-Language", "en")}
	if ok, _ := VaryMatch(stored, same, resp); !ok {
		t.Fatal("identical varied headers must match")
	}
	if ok, _ := VaryMatch(stored, diffTenant, resp); ok {
		t.Fatal("different tenant must not match")
	}
	if ok, _ := VaryMatch(stored, missing, resp); ok {
		t.Fatal("absent varied header must not match a present one")
	}
	star := Response{200, hdr("Vary", "*")}
	if ok, _ := VaryMatch(stored, same, star); ok {
		t.Fatal("Vary: * must never match")
	}
	noVary := Response{200, hdr("Cache-Control", "public")}
	if ok, _ := VaryMatch(stored, diffTenant, noVary); !ok {
		t.Fatal("no Vary means any request matches on this axis")
	}
}

func TestIfNoneMatch(t *testing.T) {
	tests := []struct {
		header, current, method string
		wantStatus              int
	}{
		{`"abc"`, `"abc"`, "GET", 304},
		{`W/"abc"`, `"abc"`, "GET", 304}, // weak comparison
		{`"abc"`, `W/"abc"`, "HEAD", 304},
		{`"xyz", "abc"`, `"abc"`, "GET", 304}, // list form
		{`*`, `"abc"`, "GET", 304},
		{`*`, ``, "GET", 0}, // no current representation
		{`"fake"`, `"abc"`, "GET", 0},
		{`"abc"`, `"abc"`, "PUT", 412},
		{``, `"abc"`, "GET", 0},
	}
	for _, tc := range tests {
		if got := ExpectedStatusForIfNoneMatch(tc.header, tc.current, tc.method); got != tc.wantStatus {
			t.Errorf("If-None-Match %q vs %q (%s): got status %d want %d", tc.header, tc.current, tc.method, got, tc.wantStatus)
		}
	}
	strong, _ := ParseETag(`"abc"`)
	weak, _ := ParseETag(`W/"abc"`)
	if StrongEqual(strong, weak) {
		t.Error("strong comparison must reject weak tags")
	}
	if !WeakEqual(strong, weak) {
		t.Error("weak comparison must ignore weakness")
	}
}

func TestInvalidation(t *testing.T) {
	tests := []struct {
		method string
		status int
		want   bool
	}{
		{"POST", 200, true},
		{"PUT", 204, true},
		{"DELETE", 404, false}, // error response: no invalidation required
		{"PATCH", 302, true},
		{"GET", 200, false},
		{"HEAD", 200, false},
		{"POST", 500, false},
	}
	for _, tc := range tests {
		if got := InvalidatesOnResponse(Request{Method: tc.method}, Response{Status: tc.status}); got != tc.want {
			t.Errorf("%s %d: got %v want %v", tc.method, tc.status, got, tc.want)
		}
	}
}
