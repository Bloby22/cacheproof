// Command cacheproof is a stateful, model-based tester for HTTP cache
// and conditional-request behaviour. It generates deterministic
// sequences of requests with distinct canary identities, checks the
// trace against RFC 9111 invariants, and shrinks any failing sequence
// to a minimal reproduction suitable for a bug report or CI gate.
//
// Exit codes: 0 = pass, 1 = invariant violation found,
// 2 = usage or network error (the target could not be tested).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Bloby22/cacheproof/internal/gen"
	"github.com/Bloby22/cacheproof/internal/origin"
	"github.com/Bloby22/cacheproof/internal/probe"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "check":
		return runCheck(args[1:])
	case "serve":
		return runServe(args[1:])
	case "invariants":
		return runInvariants()
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "cacheproof: unknown command %q\n\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `cacheproof - stateful HTTP cache and conditional-request tester

Usage:
  cacheproof check --url URL [--seed N] [--steps N] [--format text|json]
                   [--skip invariant,...] [--shrink] [--run-id ID]
  cacheproof serve --mode MODE [--addr host:port]
  cacheproof invariants

check exit codes: 0 pass, 1 violation found, 2 usage/network error.
serve modes: correct, leaky-private, leaky-vary, bad-etag, no-invalidate.

Only test systems you own or are authorised to test (staging, your own
CDN configuration). cacheproof sends canary identities and one mutating
request (POST) per run for the invalidation check; use --skip
invalidation if the target must not be mutated.
`)
}

func runInvariants() int {
	names := make([]string, 0, len(probe.Invariants))
	for name := range probe.Invariants {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("%-26s %s\n", name, probe.Invariants[name])
	}
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	modeFlag := fs.String("mode", "correct", "cache behaviour: correct|leaky-private|leaky-vary|bad-etag|no-invalidate")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	mode, err := origin.ParseMode(*modeFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cacheproof serve:", err)
		return 2
	}
	fmt.Printf("cacheproof test origin mode=%s listening on http://%s/\n", mode, *addr)
	fmt.Printf("try: cacheproof check --url http://%s/resource\n", *addr)
	srv := &http.Server{Addr: *addr, Handler: origin.New(mode).Handler()}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "cacheproof serve:", err)
		return 2
	}
	return 0
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "target URL to test (required), e.g. http://localhost:8080/resource")
	seed := fs.Int64("seed", 1, "sequence generation seed (same seed = same sequence structure)")
	stepsFlag := fs.Int("steps", 32, "number of steps, padded with filler (minimum is the scenario base)")
	format := fs.String("format", "text", "report format: text or json")
	skipFlag := fs.String("skip", "", "comma-separated invariant names to skip")
	shrink := fs.Bool("shrink", true, "shrink a failing sequence to a minimal reproduction")
	maxShrinkTrials := fs.Int("max-shrink-trials", 200, "maximum shrink trial executions against the target")
	runID := fs.String("run-id", "", "run identifier isolating cache keys (default: time-based)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *urlFlag == "" {
		fmt.Fprintln(os.Stderr, "cacheproof check: --url is required")
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(os.Stderr, "cacheproof check: --format must be text or json, got %q\n", *format)
		return 2
	}
	skip := map[string]bool{}
	if *skipFlag != "" {
		for _, name := range strings.Split(*skipFlag, ",") {
			name = strings.TrimSpace(name)
			if _, ok := probe.Invariants[name]; !ok {
				fmt.Fprintf(os.Stderr, "cacheproof check: unknown invariant %q (see `cacheproof invariants`)\n", name)
				return 2
			}
			skip[name] = true
		}
	}
	if *runID == "" {
		*runID = fmt.Sprintf("%d", time.Now().UnixNano())
	}

	ctx := context.Background()
	steps := gen.Generate(*seed, *stepsFlag)
	runner := probe.NewRunner(*urlFlag, *runID)
	runner.Client.Timeout = *timeout
	runner.Skip = skip

	trace, err := runner.Execute(ctx, steps)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cacheproof check: could not test target:", err)
		return 2
	}
	violations := probe.Evaluate(trace, skip)
	coverage, notes := probe.Coverage(trace)

	report := probe.Report{
		Target:        *urlFlag,
		Seed:          *seed,
		RunID:         *runID,
		Passed:        len(violations) == 0,
		StepsExecuted: len(trace),
		Violations:    violations,
		Coverage:      coverage,
		Notes:         notes,
		Trace:         trace,
	}
	if report.Violations == nil {
		report.Violations = []probe.Violation{}
	}

	if len(violations) > 0 && *shrink {
		// Shrink against the first (most severe) invariant. Every trial
		// uses a fresh run ID so a cache primed by an earlier trial can
		// neither fake nor mask the failure.
		targetInvariant := violations[0].Invariant
		trial := 0
		pred := func(ctx context.Context, candidate []probe.Step) (bool, error) {
			trial++
			trialRunner := probe.NewRunner(*urlFlag, fmt.Sprintf("%s-shrink-%d", *runID, trial))
			trialRunner.Client.Timeout = *timeout
			trialTrace, err := trialRunner.Execute(ctx, candidate)
			if err != nil {
				return false, err
			}
			for _, v := range probe.Evaluate(trialTrace, skip) {
				if v.Invariant == targetInvariant {
					return true, nil
				}
			}
			return false, nil
		}
		minimal, trials, err := gen.Shrink(ctx, steps, pred, *maxShrinkTrials)
		if err != nil {
			report.Notes = append(report.Notes, "shrinking failed: "+err.Error())
		} else {
			report.MinimalRepro = minimal
			report.MinimalCurl = probe.CurlLines(*urlFlag, minimal)
			report.ShrinkTrials = trials
		}
	}

	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(os.Stderr, "cacheproof check: encode report:", err)
			return 2
		}
	} else {
		printTextReport(report)
	}

	if len(violations) > 0 {
		return 1
	}
	return 0
}

func printTextReport(r probe.Report) {
	fmt.Printf("cacheproof check %s (seed=%d run=%s steps=%d)\n", r.Target, r.Seed, r.RunID, r.StepsExecuted)
	if r.Passed {
		fmt.Println("PASS: no cache invariant violations found")
	} else {
		fmt.Printf("FAIL: %d invariant violation(s)\n", len(r.Violations))
		for _, v := range r.Violations {
			fmt.Printf("\n[%s] %s (steps %v)\n  %s\n", v.Severity, v.Invariant, v.Steps, v.Detail)
			keys := make([]string, 0, len(v.Evidence))
			for k := range v.Evidence {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Printf("  %s: %s\n", k, v.Evidence[k])
			}
		}
	}
	var uncovered []string
	for name, covered := range r.Coverage {
		if !covered {
			uncovered = append(uncovered, name)
		}
	}
	sort.Strings(uncovered)
	if len(uncovered) > 0 {
		fmt.Printf("\nnot exercised by this target: %s\n", strings.Join(uncovered, ", "))
	}
	for _, note := range r.Notes {
		fmt.Println("note:", note)
	}
	if len(r.MinimalCurl) > 0 {
		fmt.Printf("\nminimal reproduction (%d steps, %d shrink trials):\n", len(r.MinimalRepro), r.ShrinkTrials)
		for _, line := range r.MinimalCurl {
			fmt.Println(line)
		}
	}
}
