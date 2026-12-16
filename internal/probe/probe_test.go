package probe_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bloby22/cacheproof/internal/gen"
	"github.com/Bloby22/cacheproof/internal/origin"
	"github.com/Bloby22/cacheproof/internal/probe"
)

func runAgainst(t *testing.T, mode origin.Mode, runID string) []probe.Violation {
	t.Helper()
	srv := httptest.NewServer(origin.New(mode).Handler())
	defer srv.Close()
	steps := gen.Generate(1, 32)
	runner := probe.NewRunner(srv.URL+"/resource", runID)
	trace, err := runner.Execute(context.Background(), steps)
	if err != nil {
		t.Fatalf("execute against %s: %v", mode, err)
	}
	return probe.Evaluate(trace, nil)
}

func invariantSet(violations []probe.Violation) map[string]bool {
	out := map[string]bool{}
	for _, v := range violations {
		out[v.Invariant] = true
	}
	return out
}

func TestCorrectOriginPasses(t *testing.T) {
	violations := runAgainst(t, origin.ModeCorrect, "test-correct")
	if len(violations) != 0 {
		t.Fatalf("correct origin must pass, got %+v", violations)
	}
}

func TestLeakyModesDetected(t *testing.T) {
	tests := []struct {
		mode origin.Mode
		want []string
	}{
		{origin.ModeLeakyPrivate, []string{probe.InvPrivateNoStore, probe.InvAuthorized, probe.InvSetCookie}},
		{origin.ModeLeakyVary, []string{probe.InvVary}},
		{origin.ModeBadETag, []string{probe.InvETagValidation}},
		{origin.ModeNoInvalidate, []string{probe.InvInvalidation}},
	}
	for _, tc := range tests {
		t.Run(string(tc.mode), func(t *testing.T) {
			got := invariantSet(runAgainst(t, tc.mode, "test-"+string(tc.mode)))
			for _, want := range tc.want {
				if !got[want] {
					t.Fatalf("mode %s: invariant %s not detected (got %v)", tc.mode, want, got)
				}
			}
		})
	}
}

// TestLeakyVaryDoesNotFalsePositiveOthers: a vary bug must not be
// misreported as a private leak and vice versa; classification matters
// for the bug report.
func TestClassificationIsSpecific(t *testing.T) {
	got := invariantSet(runAgainst(t, origin.ModeLeakyVary, "test-classify"))
	if got[probe.InvPrivateNoStore] || got[probe.InvAuthorized] {
		t.Fatalf("leaky-vary misclassified: %v", got)
	}
}

// TestGroundTruthWithoutCanary: a target that personalises by session
// and never echoes the canary is still caught, because bob's probe body
// equals alice's while bob's cache-busting truth differs. And identical
// public content for everyone is not flagged.
func TestGroundTruthWithoutCanary(t *testing.T) {
	mk := func(identity, kind, body, cc string) probe.TraceEntry {
		return probe.TraceEntry{
			Step:       probe.Step{Kind: kind, Method: "GET", Path: "?cp_profile=auth", Identity: identity},
			ReqHeaders: map[string]string{"Authorization": "Bearer canary-" + identity},
			Status:     200,
			Headers:    http.Header{"Cache-Control": {cc}},
			Body:       body,
		}
	}
	leak := []probe.TraceEntry{
		mk("alice", "prime", "hello alice, your balance is 10", "max-age=60"),
		mk("bob", "probe", "hello alice, your balance is 10", "max-age=60"),
		mk("bob", "truth", "hello bob, your balance is 99", "max-age=60"),
	}
	for i := range leak {
		leak[i].Index = i
	}
	violations := probe.Evaluate(leak, nil)
	if len(violations) != 1 || violations[0].Invariant != probe.InvAuthorized {
		t.Fatalf("ground-truth leak not detected as authorized-leak: %+v", violations)
	}

	public := []probe.TraceEntry{
		mk("alice", "prime", "same public page", "public, max-age=60"),
		mk("bob", "probe", "same public page", "public, max-age=60"),
		mk("bob", "truth", "same public page", "public, max-age=60"),
	}
	for i := range public {
		public[i].Index = i
	}
	if v := probe.Evaluate(public, nil); len(v) != 0 {
		t.Fatalf("identical public content must not be flagged: %+v", v)
	}
}

func TestStaleInvariantsFromAgeHeader(t *testing.T) {
	entry := func(cc, age string) probe.TraceEntry {
		return probe.TraceEntry{
			Step:    probe.Step{Kind: "probe", Method: "GET", Path: "?x=1", Identity: "anon"},
			Status:  200,
			Headers: http.Header{"Cache-Control": {cc}, "Age": {age}},
			Body:    "body",
		}
	}
	cases := []struct {
		cc, age, want string
	}{
		{"public, max-age=60, must-revalidate", "120", probe.InvStaleMustRevalidate},
		{"public, s-maxage=60", "120", probe.InvStaleMustRevalidate},
		{"public, max-age=60, stale-while-revalidate=30", "120", probe.InvStaleBeyondSWR},
		{"public, max-age=60, stale-while-revalidate=30", "80", ""}, // inside SWR window: legal
		{"public, max-age=60", "30", ""},                            // fresh: legal
	}
	for _, tc := range cases {
		violations := probe.Evaluate([]probe.TraceEntry{entry(tc.cc, tc.age)}, nil)
		if tc.want == "" {
			if len(violations) != 0 {
				t.Errorf("%s Age %s: unexpected violations %+v", tc.cc, tc.age, violations)
			}
			continue
		}
		if len(violations) != 1 || violations[0].Invariant != tc.want {
			t.Errorf("%s Age %s: got %+v want %s", tc.cc, tc.age, violations, tc.want)
		}
	}
}

func TestETagFalse304NegativeControl(t *testing.T) {
	trace := []probe.TraceEntry{{
		Index:      0,
		Step:       probe.Step{Kind: "etag-fake", Method: "GET", Path: "?cp_profile=etag", Identity: "alice"},
		ReqHeaders: map[string]string{"If-None-Match": `"cacheproof-fake-1"`},
		Status:     304,
		Headers:    http.Header{},
	}}
	violations := probe.Evaluate(trace, nil)
	if len(violations) != 1 || violations[0].Invariant != probe.InvETagFalse304 {
		t.Fatalf("fake ETag 304 not detected: %+v", violations)
	}
}

func TestSkipSuppressesInvariant(t *testing.T) {
	violations := runAgainst(t, origin.ModeLeakyVary, "test-skip")
	if len(violations) == 0 {
		t.Fatal("precondition: leaky-vary must produce a violation")
	}
	srv := httptest.NewServer(origin.New(origin.ModeLeakyVary).Handler())
	defer srv.Close()
	runner := probe.NewRunner(srv.URL+"/resource", "test-skip-2")
	trace, err := runner.Execute(context.Background(), gen.Generate(1, 32))
	if err != nil {
		t.Fatal(err)
	}
	if v := probe.Evaluate(trace, map[string]bool{probe.InvVary: true}); len(v) != 0 {
		t.Fatalf("skipped invariant still reported: %+v", v)
	}
}

func TestJSONReportShape(t *testing.T) {
	report := probe.Report{
		Target: "http://localhost/resource", Seed: 1, RunID: "r1",
		Passed: false, StepsExecuted: 2,
		Violations: []probe.Violation{{Invariant: probe.InvVary, Severity: "critical", Detail: "x", Steps: []int{0, 1}}},
		Coverage:   map[string]bool{probe.InvVary: true},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"target", "seed", "run_id", "passed", "steps_executed", "violations", "coverage"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON report missing key %q: %s", key, raw)
		}
	}
	violations := decoded["violations"].([]any)
	first := violations[0].(map[string]any)
	if first["invariant"] != probe.InvVary || first["severity"] != "critical" {
		t.Errorf("violation shape wrong: %v", first)
	}
	if !strings.Contains(string(raw), `"passed":false`) {
		t.Errorf("passed flag not serialised: %s", raw)
	}
}
