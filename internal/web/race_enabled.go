//go:build race

package web

// c06RaceEnabled reports whether the binary was built with -race. The race
// detector adds large per-operation overhead, so performance-budget assertions
// are relaxed under race builds (see TestC06PerfBudget100k). The native gate
// (`make test`, no race) enforces the real plan §8 budget.
const c06RaceEnabled = true
