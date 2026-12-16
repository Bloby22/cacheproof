package gen_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Bloby22/cacheproof/internal/gen"
	"github.com/Bloby22/cacheproof/internal/origin"
	"github.com/Bloby22/cacheproof/internal/probe"
)

func TestGenerateDeterministic(t *testing.T) {
	a := gen.Generate(42, 40)
	b := gen.Generate(42, 40)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("same seed must produce the same sequence")
	}
	if len(a) != 40 {
		t.Fatalf("want 40 steps, got %d", len(a))
	}
	c := gen.Generate(43, 40)
	if reflect.DeepEqual(a, c) {
		t.Fatal("different seeds should produce different sequences")
	}
	// Below the base, the full scenario set is returned untruncated.
	if got := gen.Generate(1, 5); len(got) != gen.BaseSteps() {
		t.Fatalf("want base %d steps, got %d", gen.BaseSteps(), len(got))
	}
	// The etag validation step points at the etag prime.
	steps := gen.Generate(7, 32)
	for i, s := range steps {
		if s.Kind == "etag" {
			if s.ETagFrom == nil || steps[*s.ETagFrom].Kind != "etag-prime" {
				t.Fatalf("step %d etag_from does not point at etag-prime", i)
			}
		}
	}
}

// TestShrinkSyntheticPredicate: failure = a prime step for profile
// private appears before a probe step for the same profile. The
// shrinker must reduce a padded sequence to exactly those two steps.
func TestShrinkSyntheticPredicate(t *testing.T) {
	steps := gen.Generate(3, 48)
	pred := func(ctx context.Context, candidate []probe.Step) (bool, error) {
		seenPrime := false
		for _, s := range candidate {
			if s.Kind == "prime" && strings.Contains(s.Path, "cp_profile=private") {
				seenPrime = true
			}
			if seenPrime && s.Kind == "probe" && strings.Contains(s.Path, "cp_profile=private") {
				return true, nil
			}
		}
		return false, nil
	}
	minimal, trials, err := gen.Shrink(context.Background(), steps, pred, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(minimal) != 2 {
		t.Fatalf("want 2-step minimal repro, got %d steps: %+v", len(minimal), minimal)
	}
	if minimal[0].Kind != "prime" || minimal[1].Kind != "probe" {
		t.Fatalf("minimal repro has wrong steps: %+v", minimal)
	}
	t.Logf("shrunk %d -> %d steps in %d trials", len(steps), len(minimal), trials)
}

// TestShrinkAgainstLeakyOrigin is the end-to-end version: a padded
// failing sequence against the leaky-private origin shrinks to the
// prime/probe pair that proves the leak, with a fresh run ID per trial
// so cache pollution cannot fake the result.
func TestShrinkAgainstLeakyOrigin(t *testing.T) {
	srv := httptest.NewServer(origin.New(origin.ModeLeakyPrivate).Handler())
	defer srv.Close()

	steps := gen.Generate(1, 40)
	trial := 0
	pred := func(ctx context.Context, candidate []probe.Step) (bool, error) {
		trial++
		runner := probe.NewRunner(srv.URL+"/resource", fmt.Sprintf("shrink-test-%d", trial))
		trace, err := runner.Execute(ctx, candidate)
		if err != nil {
			return false, err
		}
		for _, v := range probe.Evaluate(trace, nil) {
			if v.Invariant == probe.InvPrivateNoStore {
				return true, nil
			}
		}
		return false, nil
	}
	minimal, trials, err := gen.Shrink(context.Background(), steps, pred, 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(minimal) != 2 {
		t.Fatalf("want 2-step minimal repro, got %d: %+v", len(minimal), minimal)
	}
	if minimal[0].Identity != "alice" || minimal[1].Identity != "bob" {
		t.Fatalf("minimal repro identities wrong: %+v", minimal)
	}
	t.Logf("shrunk %d -> %d steps in %d trials", len(steps), len(minimal), trials)
}

// TestShrinkETagKeepsPrime: removing the etag prime must make the
// failure disappear (ETagFrom remapping), so the prime survives.
func TestShrinkETagKeepsPrime(t *testing.T) {
	srv := httptest.NewServer(origin.New(origin.ModeBadETag).Handler())
	defer srv.Close()
	steps := gen.Generate(1, 32)
	trial := 0
	pred := func(ctx context.Context, candidate []probe.Step) (bool, error) {
		trial++
		runner := probe.NewRunner(srv.URL+"/resource", fmt.Sprintf("etag-shrink-%d", trial))
		trace, err := runner.Execute(ctx, candidate)
		if err != nil {
			return false, err
		}
		for _, v := range probe.Evaluate(trace, nil) {
			if v.Invariant == probe.InvETagValidation {
				return true, nil
			}
		}
		return false, nil
	}
	minimal, _, err := gen.Shrink(context.Background(), steps, pred, 300)
	if err != nil {
		t.Fatal(err)
	}
	if len(minimal) != 2 || minimal[0].Kind != "etag-prime" || minimal[1].Kind != "etag" {
		t.Fatalf("want [etag-prime etag], got %+v", minimal)
	}
	if minimal[1].ETagFrom == nil || *minimal[1].ETagFrom != 0 {
		t.Fatalf("etag_from not remapped to 0: %+v", minimal[1].ETagFrom)
	}
}

func TestShrinkRejectsNonFailingSequence(t *testing.T) {
	pred := func(ctx context.Context, candidate []probe.Step) (bool, error) { return false, nil }
	if _, _, err := gen.Shrink(context.Background(), gen.Generate(1, 32), pred, 10); err == nil {
		t.Fatal("shrinking a passing sequence must error")
	}
}
