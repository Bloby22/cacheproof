// Package gen builds deterministic probe sequences from scenario
// templates and shrinks failing sequences to minimal reproductions.
//
// Determinism is a feature, not an accident: the same --seed produces
// the same sequence structure on every machine, so a CI failure can be
// replayed exactly. What changes per run is only the {run} placeholder
// substitution, which isolates cache keys from earlier runs; the
// structure under test is identical.
package gen

import (
	"fmt"
	"math/rand/v2"

	"github.com/Bloby22/cacheproof/internal/probe"
)

// scenario is one template block: a small ordered set of steps that
// exercises one invariant. Blocks may be shuffled relative to each
// other, but steps inside a block keep their order because the
// invariant is a property of that order (prime before probe).
type scenario struct {
	name  string
	steps []probe.Step
}

func path(profile, scenario string) string {
	return fmt.Sprintf("?cp_profile=%s&cp_scenario=%s&cp_run={run}", profile, scenario)
}

func get(kind, profile, scenario, identity string, headers map[string]string) probe.Step {
	return probe.Step{
		Kind:     kind,
		Method:   "GET",
		Path:     path(profile, scenario),
		Identity: identity,
		Headers:  headers,
	}
}

// leakScenario is the prime/probe/truth triple used by every
// cross-identity invariant: prime the cache as alice, probe as bob,
// then establish bob's ground truth with a cache-busting request.
func leakScenario(name, profile string) scenario {
	truth := get("truth", profile, name, "bob", map[string]string{"Cache-Control": "no-cache"})
	truth.Path += "&cp_bust={run}-truth"
	return scenario{name, []probe.Step{
		get("prime", profile, name, "alice", nil),
		get("probe", profile, name, "bob", nil),
		truth,
	}}
}

func scenarios() []scenario {
	varyPrime := get("prime", "vary", "vary", "anon",
		map[string]string{"X-Cacheproof-Tenant": "tenant-a-{run}"})
	varyProbe := get("probe", "vary", "vary", "anon",
		map[string]string{"X-Cacheproof-Tenant": "tenant-b-{run}"})
	varyTruth := get("truth", "vary", "vary", "anon",
		map[string]string{"X-Cacheproof-Tenant": "tenant-b-{run}", "Cache-Control": "no-cache"})
	varyTruth.Path += "&cp_bust={run}-truth"

	etagPrime := get("etag-prime", "etag", "etag", "alice", nil)
	etagValidate := get("etag", "etag", "etag", "alice", nil)
	zero := 0 // placeholder; fixed to the prime's real index after assembly
	etagValidate.ETagFrom = &zero
	etagValidate.Note = "If-None-Match with the ETag from the etag-prime step; expect 304, empty body"
	etagFake := get("etag-fake", "etag", "etag", "alice",
		map[string]string{"If-None-Match": `"cacheproof-fake-{run}"`})
	etagFake.Note = "negative control: fabricated ETag must not produce 304"

	versionedPrime := get("prime", "versioned", "invalidate", "alice", nil)
	mutate := probe.Step{
		Kind:     "mutate",
		Method:   "POST",
		Path:     path("versioned", "invalidate"),
		Identity: "alice",
		Headers:  map[string]string{"X-Cacheproof-Version": "v2-{run}"},
		Body:     "v2-{run}",
		Note:     "unsafe method; must invalidate the cached GET for this URI",
	}
	afterMutate := get("after-mutate", "versioned", "invalidate", "alice", nil)

	return []scenario{
		leakScenario("private", "private"),
		leakScenario("nostore", "nostore"),
		leakScenario("auth", "auth"),
		leakScenario("cookie", "cookie"),
		{"vary", []probe.Step{varyPrime, varyProbe, varyTruth}},
		{"etag", []probe.Step{etagPrime, etagValidate, etagFake}},
		{"invalidate", []probe.Step{versionedPrime, mutate, afterMutate}},
	}
}

// BaseSteps is the number of steps in the unpadded scenario sequence.
// Requesting fewer steps than this still returns the full base sequence:
// truncating a scenario block would silently stop testing an invariant.
func BaseSteps() int {
	n := 0
	for _, sc := range scenarios() {
		n += len(sc.steps)
	}
	return n
}

// Generate builds a deterministic sequence for the given seed, padded
// with harmless filler requests (distinct cache keys, rotating
// identities) up to targetSteps. Filler matters: real cache bugs hide
// in interleavings, and the shrinker proves it can find the needle
// again by removing the haystack.
func Generate(seed int64, targetSteps int) []probe.Step {
	rng := rand.New(rand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))
	blocks := scenarios()
	rng.Shuffle(len(blocks), func(i, j int) { blocks[i], blocks[j] = blocks[j], blocks[i] })

	var steps []probe.Step
	for _, b := range blocks {
		steps = append(steps, b.steps...)
	}

	identities := []string{"anon", "alice", "bob"}
	for n := 0; len(steps) < targetSteps; n++ {
		filler := probe.Step{
			Kind:     "filler",
			Method:   "GET",
			Path:     fmt.Sprintf("?cp_profile=public&cp_scenario=filler-%d&cp_run={run}", n),
			Identity: identities[rng.IntN(len(identities))],
		}
		pos := rng.IntN(len(steps) + 1)
		steps = append(steps, probe.Step{})
		copy(steps[pos+1:], steps[pos:])
		steps[pos] = filler
	}

	fixETagIndices(steps)
	return steps
}

// fixETagIndices points each etag validation step at the current index
// of its prime step after shuffling and filler insertion.
func fixETagIndices(steps []probe.Step) {
	primeIndex := -1
	for i, s := range steps {
		if s.Kind == "etag-prime" {
			primeIndex = i
		}
	}
	for i := range steps {
		if steps[i].Kind == "etag" && primeIndex >= 0 {
			idx := primeIndex
			steps[i].ETagFrom = &idx
		}
	}
}
