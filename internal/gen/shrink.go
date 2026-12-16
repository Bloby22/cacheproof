package gen

import (
	"context"
	"fmt"

	"github.com/Bloby22/cacheproof/internal/probe"
)

// Predicate reports whether a candidate sequence still reproduces the
// failure. It is supplied by the caller, which executes the sequence
// against the target (with a fresh run ID per trial, so a cache primed
// by an earlier trial cannot fake or mask the result) and checks that
// the same invariant still fires.
type Predicate func(ctx context.Context, steps []probe.Step) (bool, error)

// Shrink reduces a failing sequence to a 1-minimal one: removing any
// single remaining step makes the failure disappear. It first tries
// removing large chunks (ddmin-style, which disposes of filler fast),
// then greedily removes single steps until none can go.
//
// 1-minimal is not guaranteed globally smallest, but it is the useful
// property for a bug report: every step in the reproduction earns its
// place. maxTrials bounds the number of predicate executions, because
// each trial is real traffic against the target; when the budget runs
// out, the best sequence found so far is returned.
func Shrink(ctx context.Context, seq []probe.Step, pred Predicate, maxTrials int) (minimal []probe.Step, trials int, err error) {
	if maxTrials <= 0 {
		maxTrials = 200
	}
	current := cloneSteps(seq)

	fails := func(candidate []probe.Step) (bool, error) {
		if trials >= maxTrials {
			return false, nil
		}
		trials++
		return pred(ctx, candidate)
	}

	ok, err := fails(current)
	if err != nil {
		return nil, trials, fmt.Errorf("shrink: initial sequence: %w", err)
	}
	if !ok {
		return nil, trials, fmt.Errorf("shrink: initial sequence does not reproduce the failure")
	}

	// Chunk removal: try deleting halves, quarters, ... of the sequence.
	for chunk := len(current) / 2; chunk >= 2; chunk /= 2 {
		for start := 0; start+chunk <= len(current); {
			candidate := removeRange(current, start, start+chunk)
			ok, err := fails(candidate)
			if err != nil {
				return current, trials, err
			}
			if ok {
				current = candidate // retry at same offset; sequence shifted
			} else {
				start += chunk
			}
			if trials >= maxTrials {
				return current, trials, nil
			}
		}
	}

	// Single-step removal until 1-minimal.
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(current); i++ {
			candidate := removeRange(current, i, i+1)
			ok, err := fails(candidate)
			if err != nil {
				return current, trials, err
			}
			if ok {
				current = candidate
				changed = true
				i-- // re-examine the step that shifted into position i
			}
			if trials >= maxTrials {
				return current, trials, nil
			}
		}
	}
	return current, trials, nil
}

// removeRange returns seq without steps [lo, hi), remapping ETagFrom
// indices: a validation step whose prime was removed loses its
// If-None-Match (becoming a plain GET), which correctly makes the
// etag failure disappear and therefore keeps the prime in the minimal
// reproduction.
func removeRange(seq []probe.Step, lo, hi int) []probe.Step {
	kept := make([]probe.Step, 0, len(seq)-(hi-lo))
	newIndex := make(map[int]int, len(seq))
	for i, s := range seq {
		if i >= lo && i < hi {
			continue
		}
		newIndex[i] = len(kept)
		kept = append(kept, cloneStep(s))
	}
	for i := range kept {
		if kept[i].ETagFrom != nil {
			if ni, ok := newIndex[*kept[i].ETagFrom]; ok {
				kept[i].ETagFrom = &ni
			} else {
				kept[i].ETagFrom = nil
			}
		}
	}
	return kept
}

func cloneSteps(seq []probe.Step) []probe.Step {
	out := make([]probe.Step, len(seq))
	for i, s := range seq {
		out[i] = cloneStep(s)
	}
	return out
}

func cloneStep(s probe.Step) probe.Step {
	out := s
	if s.Headers != nil {
		out.Headers = make(map[string]string, len(s.Headers))
		for k, v := range s.Headers {
			out.Headers[k] = v
		}
	}
	if s.ETagFrom != nil {
		idx := *s.ETagFrom
		out.ETagFrom = &idx
	}
	return out
}
