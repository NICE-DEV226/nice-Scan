package hacker

import "time"

// Event is one observable moment of a run, emitted to every registered
// sink (the live UI today, a TUI or webhook tomorrow). Events carry
// already-redacted-safe structs — Finding goes through the same
// sanitization rules as every other sink; consumers must still treat
// remote text as hostile.
type Event struct {
	Kind   EventKind `json:"kind"`
	At     time.Time `json:"at"`
	Action string    `json:"action,omitempty"`
	// Detail is a short human line (action description, session note).
	Detail string `json:"detail,omitempty"`
	// Decision is set on kind=decision — the planner's verdict, live.
	Decision *Decision `json:"decision,omitempty"`
	// Finding is set on kind=finding — as the action produced it,
	// before end-of-run revalidation adjusts Confidence.
	Finding *Finding `json:"finding,omitempty"`
	// Coverage snapshots the ledger after each finished action.
	Coverage *Coverage `json:"coverage,omitempty"`
	// Duration is nanoseconds (time.Duration's native JSON form);
	// Count carries the finding total for action_done.
	Duration time.Duration `json:"duration_ns,omitempty"`
	Count    int           `json:"findings,omitempty"`
	// Report is set on kind=done — the full engagement report.
	Report *Report `json:"report,omitempty"`
}

type EventKind string

const (
	EventActionStart EventKind = "action_start"
	EventActionDone  EventKind = "action_done"
	EventDecision    EventKind = "decision"
	EventFinding     EventKind = "finding"
	EventSession     EventKind = "session"
	EventCoverage    EventKind = "coverage"
	EventDone        EventKind = "done"
)

func covPtr(c Coverage) *Coverage { return &c }

// SetEventSink registers a callback invoked synchronously on the run
// goroutine for every Event. The sink MUST NOT block — the UI server
// fans out on buffered channels and drops for slow subscribers, so a
// nil-safe, fast send is the contract. Pass nil to detach.
func (b *Brain) SetEventSink(f func(Event)) { b.eventSink = f }

// emit records the timestamp and fans the event out. A nil sink makes
// this a no-op — the deterministic path pays nothing for observability
// it does not use.
func (b *Brain) emit(e Event) {
	if b.eventSink == nil {
		return
	}
	if e.At.IsZero() {
		e.At = time.Now()
	}
	b.eventSink(e)
}
